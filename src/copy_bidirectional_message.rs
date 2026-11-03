use crate::async_stream::MessageReadStatus;
use futures::ready;
use tokio::io::ReadBuf;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::async_stream::AsyncMessageStream;
use crate::util::allocate_vec;

// Informed by https://stackoverflow.com/questions/14856639/udp-hole-punching-timeout
pub const DEFAULT_ASSOCIATION_TIMEOUT_SECS: u32 = 200;

struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    need_write_ping: bool,
    cache_length: usize,
    has_message: bool,
    buf: Box<[u8]>,
    read_count: usize,
}

impl CopyBuffer {
    pub fn new(need_flush: bool) -> Self {
        Self {
            read_done: false,
            need_flush,
            need_write_ping: false,
            cache_length: 0,
            has_message: false,
            buf: allocate_vec(65535).into_boxed_slice(),
            read_count: 0,
        }
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncMessageStream + ?Sized,
        W: AsyncMessageStream + ?Sized,
    {
        loop {
            // Each datagram consumes a budget unit, including empty datagrams.
            let coop = ready!(tokio::task::coop::poll_proceed(cx));
            let mut did_read = false;
            let mut did_write = false;
            let mut read_pending = false;
            let mut write_pending = false;

            if !self.read_done && !self.has_message {
                let me = &mut *self;
                let mut buf = ReadBuf::new(&mut me.buf);
                match reader.as_mut().poll_read_message(cx, &mut buf) {
                    Poll::Ready(val) => {
                        let status = val?;
                        let n = buf.filled().len();
                        if status == MessageReadStatus::Eof {
                            self.read_done = true;
                        } else {
                            self.cache_length = n;
                            self.has_message = true;
                            did_read = true;
                            // Activity tracks datagrams rather than byte count:
                            // an empty datagram must refresh association expiry.
                            self.read_count = self.read_count.wrapping_add(1);
                            coop.made_progress();
                        }
                    }
                    Poll::Pending => {
                        read_pending = true;
                    }
                }
            }

            if self.has_message {
                let me = &mut *self;
                match writer
                    .as_mut()
                    .poll_write_message(cx, &me.buf[0..me.cache_length])
                {
                    Poll::Ready(val) => {
                        val?;
                        self.cache_length = 0;
                        self.has_message = false;
                        self.need_flush = true;
                        // Don't bother writing ping, since we just wrote.
                        self.need_write_ping = false;
                        did_write = true;
                        coop.made_progress();
                    }
                    Poll::Pending => {
                        write_pending = true;
                    }
                }
            }

            if !write_pending && self.need_write_ping {
                match writer.as_mut().poll_write_ping(cx) {
                    Poll::Ready(val) => {
                        let written = val?;
                        self.need_write_ping = false;
                        if written {
                            self.need_flush = true;
                            coop.made_progress();
                        }
                    }
                    Poll::Pending => {
                        write_pending = true;
                    }
                }
            }

            if did_read && did_write && !read_pending && !write_pending {
                continue;
            }

            if self.need_flush {
                ready!(writer.as_mut().poll_flush_message(cx))?;
                self.need_flush = false;
                coop.made_progress();
                continue;
            }

            // If we've written all the data and we've seen EOF, finish the transfer.
            if self.read_done && !self.has_message {
                return Poll::Ready(Ok(()));
            }

            // Return Pending to prevent task starvation
            if read_pending || write_pending {
                return Poll::Pending;
            }
        }
    }
}

enum TransferState {
    Running,
    ShuttingDown,
    Done,
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_buf: CopyBuffer,
    b_buf: CopyBuffer,
    a_to_b: TransferState,
    b_to_a: TransferState,
    sleep_future: Pin<Box<tokio::time::Sleep>>,
    last_active: Instant,
}

fn transfer_one_direction<A, B>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    buf: &mut CopyBuffer,
    r: &mut A,
    w: &mut B,
) -> Poll<io::Result<()>>
where
    A: AsyncMessageStream + ?Sized,
    B: AsyncMessageStream + ?Sized,
{
    let mut r = Pin::new(r);
    let mut w = Pin::new(w);

    loop {
        match state {
            TransferState::Running => {
                ready!(buf.poll_copy(cx, r.as_mut(), w.as_mut()))?;
                *state = TransferState::ShuttingDown;
            }
            TransferState::ShuttingDown => {
                ready!(w.as_mut().poll_shutdown_message(cx))?;
                *state = TransferState::Done;
            }
            TransferState::Done => return Poll::Ready(Ok(())),
        }
    }
}

impl<A, B> Future for CopyBidirectional<'_, A, B>
where
    A: AsyncMessageStream + ?Sized,
    B: AsyncMessageStream + ?Sized,
{
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let CopyBidirectional {
            a,
            b,
            a_buf,
            b_buf,
            a_to_b,
            b_to_a,
            sleep_future,
            last_active,
        } = &mut *self;

        let ping_fired = sleep_future.as_mut().poll(cx).is_ready();
        if ping_fired {
            // a_buf writes to b - so we need to check if b supports ping, and similarly
            // for b_buf.
            a_buf.need_write_ping = b.supports_ping();
            b_buf.need_write_ping = a.supports_ping();
            sleep_future
                .as_mut()
                .reset(tokio::time::Instant::now() + std::time::Duration::from_secs(60));
        }

        let a_count = a_buf.read_count;
        let b_count = b_buf.read_count;

        let a_to_b = transfer_one_direction(cx, a_to_b, &mut *a_buf, &mut *a, &mut *b);
        let b_to_a = transfer_one_direction(cx, b_to_a, &mut *b_buf, &mut *b, &mut *a);

        if a_buf.read_count != a_count || b_buf.read_count != b_count {
            *last_active = Instant::now();
        } else if last_active.elapsed().as_secs() >= DEFAULT_ASSOCIATION_TIMEOUT_SECS.into() {
            return Poll::Ready(Ok(()));
        }

        if a_to_b.is_ready() {
            return a_to_b;
        } else if b_to_a.is_ready() {
            return b_to_a;
        }

        Poll::Pending
    }
}

/// Copies data in both directions between `a` and `b`.
///
/// This function returns a future that will read from both streams,
/// writing any data read to the opposing stream.
/// This happens in both directions concurrently.
///
/// Empty datagrams are forwarded normally. Explicit EOF on either stream
/// flushes and shuts down the opposing message writer, then completes the
/// association. An idle association also completes after its timeout.
///
/// # Errors
///
/// The future will immediately return an error if any IO operation on `a`
/// or `b` returns an error. Some data read from either stream may be lost (not
/// written to the other stream) in this case.
///
pub async fn copy_bidirectional_message<A, B>(
    a: &mut A,
    b: &mut B,
    a_initial_flush: bool,
    b_initial_flush: bool,
) -> Result<(), std::io::Error>
where
    A: AsyncMessageStream + ?Sized,
    B: AsyncMessageStream + ?Sized,
{
    // Unlike tcp copy_bidirectional, we always run a sleep future so that we can expire
    // connections.
    let sleep_future = Box::pin(tokio::time::sleep(std::time::Duration::from_secs(60)));

    CopyBidirectional {
        a,
        b,
        // this is correctly reversed - CopyBuffer will copy from a (reader) to b (writer) using
        // a_buf, which means that the need_flush signal is for the writer (b), and vice versa for
        // b_buf.
        a_buf: CopyBuffer::new(b_initial_flush),
        b_buf: CopyBuffer::new(a_initial_flush),
        a_to_b: TransferState::Running,
        b_to_a: TransferState::Running,
        sleep_future,
        last_active: Instant::now(),
    }
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::async_stream::{
        AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::sync::mpsc;

    struct ChannelStream {
        incoming: mpsc::UnboundedReceiver<Vec<u8>>,
        outgoing: mpsc::UnboundedSender<Vec<u8>>,
        shutdown: Arc<AtomicBool>,
        delay_write_once: bool,
    }

    impl AsyncReadMessage for ChannelStream {
        fn poll_read_message(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<MessageReadStatus>> {
            match self.incoming.poll_recv(cx) {
                Poll::Ready(Some(message)) => {
                    buf.put_slice(&message);
                    Poll::Ready(Ok(MessageReadStatus::Message))
                }
                Poll::Ready(None) => Poll::Ready(Ok(MessageReadStatus::Eof)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
    impl AsyncWriteMessage for ChannelStream {
        fn poll_write_message(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.delay_write_once) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.outgoing.send(buf.to_vec()).unwrap();
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncFlushMessage for ChannelStream {
        fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncShutdownMessage for ChannelStream {
        fn poll_shutdown_message(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.shutdown.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncPing for ChannelStream {
        fn supports_ping(&self) -> bool {
            false
        }
        fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }
    impl AsyncMessageStream for ChannelStream {}

    fn channel_stream(
        delay_write_once: bool,
    ) -> (
        ChannelStream,
        mpsc::UnboundedSender<Vec<u8>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let (input, incoming) = mpsc::unbounded_channel();
        let (outgoing, output) = mpsc::unbounded_channel();
        (
            ChannelStream {
                incoming,
                outgoing,
                shutdown: Arc::new(AtomicBool::new(false)),
                delay_write_once,
            },
            input,
            output,
        )
    }

    #[tokio::test]
    async fn empty_datagrams_survive_backpressure_in_both_directions_and_eof_closes() {
        let (mut a, a_input, mut a_output) = channel_stream(true);
        let (mut b, b_input, mut b_output) = channel_stream(true);
        let b_shutdown = b.shutdown.clone();
        let task =
            tokio::spawn(
                async move { copy_bidirectional_message(&mut a, &mut b, false, false).await },
            );
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for payload in [b"".as_slice(), b"after-empty", b""] {
                a_input.send(payload.to_vec()).unwrap();
                assert_eq!(b_output.recv().await.unwrap(), payload);
                b_input.send(payload.to_vec()).unwrap();
                assert_eq!(a_output.recv().await.unwrap(), payload);
            }
            assert!(!task.is_finished());
            drop(a_input);
            task.await.unwrap().unwrap();
            assert!(b_shutdown.load(Ordering::SeqCst));
        })
        .await
        .expect("empty message or EOF did not make progress");
    }

    #[tokio::test]
    async fn empty_datagram_refreshes_an_expired_association() {
        let (mut a, a_input, _a_output) = channel_stream(false);
        let (mut b, _b_input, mut b_output) = channel_stream(false);
        a_input.send(Vec::new()).unwrap();
        let mut copy = Box::pin(CopyBidirectional {
            a: &mut a,
            b: &mut b,
            a_buf: CopyBuffer::new(false),
            b_buf: CopyBuffer::new(false),
            a_to_b: TransferState::Running,
            b_to_a: TransferState::Running,
            sleep_future: Box::pin(tokio::time::sleep(std::time::Duration::from_secs(60))),
            last_active: Instant::now()
                - std::time::Duration::from_secs(u64::from(DEFAULT_ASSOCIATION_TIMEOUT_SECS) + 1),
        });
        std::future::poll_fn(|cx| {
            assert!(copy.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(copy.a_buf.read_count, 1);
        assert!(copy.last_active.elapsed().as_secs() < 1);
        assert!(b_output.try_recv().unwrap().is_empty());
    }
}
