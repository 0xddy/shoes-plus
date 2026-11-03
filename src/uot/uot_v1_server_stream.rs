//! Packet-address stream implementation shared by UoT V1/V2 non-connect and h2mux.
//!
//! Frame format:
//! ```text
//! | ATYP | address  | port  | length | data     |
//! | u8   | variable | u16be | u16be  | variable |
//! ```
//!
//! The address serializer depends on the transport:
//! - UoT V1 and V2 non-connect use sing `AddrParser`
//! - h2mux `packet_addr` uses SOCKS-style `SocksaddrSerializer`

use crate::async_stream::MessageReadStatus;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::ready;
use tokio::io::ReadBuf;

use super::socks_addr::{parse_socks_packet_address, write_socks_packet_address};
use super::uot_common::{parse_uot_address, write_uot_address};
use crate::address::{Address, NetLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadTargetedMessage,
    AsyncShutdownMessage, AsyncStream, AsyncTargetedMessageStream, AsyncWriteMessage,
    AsyncWriteSourcedMessage,
};
use crate::slide_buffer::SlideBuffer;
use crate::util::allocate_vec;

/// Buffer size for reading and writing packet-address frames.
const BUFFER_SIZE: usize = 65535;

type ParseFn = fn(&[u8]) -> std::io::Result<Option<(NetLocation, usize)>>;

struct AddressCodec {
    parse: ParseFn,
    write: fn(&mut [u8], &NetLocation) -> std::io::Result<usize>,
}

const UOT_ADDR_CODEC: AddressCodec = AddressCodec {
    parse: parse_uot_address,
    write: write_uot_address,
};

const SOCKS_ADDR_CODEC: AddressCodec = AddressCodec {
    parse: parse_socks_packet_address,
    write: write_socks_packet_address,
};

const VLESS_PACKET_ADDR_CODEC: AddressCodec = AddressCodec {
    parse: parse_vless_packet_address,
    write: |buf, location| {
        let addr = location
            .to_socket_addr_nonblocking()
            .ok_or_else(|| std::io::Error::other("VLESS packetaddr requires an IP address"))?;
        Ok(write_vless_packet_address(buf, &addr))
    },
};

fn parse_vless_packet_address(data: &[u8]) -> std::io::Result<Option<(NetLocation, usize)>> {
    let Some(&address_type) = data.first() else {
        return Ok(None);
    };
    match address_type {
        1 => {
            if data.len() < 7 {
                return Ok(None);
            }
            let address = std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok(Some((NetLocation::new(Address::Ipv4(address), port), 7)))
        }
        2 => {
            if data.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok(Some((
                NetLocation::new(Address::Ipv6(std::net::Ipv6Addr::from(octets)), port),
                19,
            )))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported VLESS packetaddr address type {address_type}"),
        )),
    }
}

fn write_vless_packet_address(data: &mut [u8], address: &SocketAddr) -> usize {
    match address {
        SocketAddr::V4(address) => {
            data[0] = 1;
            data[1..5].copy_from_slice(&address.ip().octets());
            data[5..7].copy_from_slice(&address.port().to_be_bytes());
            7
        }
        SocketAddr::V6(address) => {
            data[0] = 2;
            data[1..17].copy_from_slice(&address.ip().octets());
            data[17..19].copy_from_slice(&address.port().to_be_bytes());
            19
        }
    }
}

/// Packet-address stream for multi-destination UDP transports.
pub struct PacketAddrStream<S> {
    stream: S,
    codec: &'static AddressCodec,

    /// Buffer for reading - accumulates bytes until we have a complete packet
    read_buf: SlideBuffer,

    /// Buffer for writing - holds a complete packet before sending (boxed to avoid stack overflow)
    write_buf: Box<[u8]>,
    write_buf_len: usize,
    write_buf_sent: usize,

    is_eof: bool,
}

impl<S: AsyncStream> PacketAddrStream<S> {
    fn new_with_codec(stream: S, codec: &'static AddressCodec) -> Self {
        Self {
            stream,
            codec,
            read_buf: SlideBuffer::new(BUFFER_SIZE),
            write_buf: allocate_vec(BUFFER_SIZE).into_boxed_slice(),
            write_buf_len: 0,
            write_buf_sent: 0,
            is_eof: false,
        }
    }

    /// Create a stream that uses sing UoT `AddrParser` packet addresses.
    pub fn new_uot(stream: S) -> Self {
        Self::new_with_codec(stream, &UOT_ADDR_CODEC)
    }

    /// Create a stream that uses sing-mux SOCKS packet addresses.
    pub fn new_socks(stream: S) -> Self {
        Self::new_with_codec(stream, &SOCKS_ADDR_CODEC)
    }

    /// Create a stream using v2fly VLESS packetaddr's IP-only encoding.
    pub fn new_vless_packet_addr(stream: S) -> Self {
        Self::new_with_codec(stream, &VLESS_PACKET_ADDR_CODEC)
    }

    /// Feed initial data that was read before the stream was created.
    /// This is needed when a higher-level handshake leaves packet bytes buffered.
    pub fn feed_initial_data(&mut self, data: &[u8]) {
        if !data.is_empty() {
            let len = data.len().min(self.read_buf.remaining_capacity());
            self.read_buf.extend_from_slice(&data[..len]);
        }
    }

    /// Try to parse a complete packet-address frame from the read buffer.
    /// Returns Ok(Some((location, payload_start, payload_len))) if a complete packet is available.
    /// Returns Ok(None) if more data is needed.
    /// Returns Err if the data is malformed (unknown ATYP, invalid UTF-8, etc).
    #[inline]
    fn try_parse_packet(&self) -> std::io::Result<Option<(NetLocation, usize, usize)>> {
        let data = self.read_buf.as_slice();

        // Try to parse the address
        let (location, addr_len) = match (self.codec.parse)(data)? {
            Some(result) => result,
            None => return Ok(None),
        };

        // Need at least address + 2 bytes for length prefix
        if data.len() < addr_len + 2 {
            return Ok(None);
        }

        // Read length prefix
        let payload_len = u16::from_be_bytes([data[addr_len], data[addr_len + 1]]) as usize;
        let payload_start = addr_len + 2;
        let total_len = payload_start + payload_len;

        // Check if we have the complete packet
        if data.len() < total_len {
            return Ok(None);
        }

        Ok(Some((location, payload_start, payload_len)))
    }
}

impl<S: AsyncStream> AsyncReadTargetedMessage for PacketAddrStream<S> {
    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<NetLocation>> {
        let this = self.get_mut();

        log::trace!(
            "PacketAddrStream::poll_read_targeted_message: is_eof={}, buf_len={}",
            this.is_eof,
            this.read_buf.len()
        );

        if this.is_eof {
            return Poll::Ready(Ok(NetLocation::UNSPECIFIED));
        }

        loop {
            // Try to parse a complete packet from buffered data
            match this.try_parse_packet()? {
                Some((location, payload_start, payload_len)) => {
                    let data = this.read_buf.as_slice();
                    buf.put_slice(&data[payload_start..payload_start + payload_len]);

                    // Consume the entire packet from the buffer
                    let total_consumed = payload_start + payload_len;
                    this.read_buf.consume(total_consumed);

                    log::trace!(
                        "PacketAddrStream: parsed packet to {}, payload_len={}",
                        location,
                        payload_len
                    );
                    return Poll::Ready(Ok(location));
                }
                None => {
                    let data = this.read_buf.as_slice();
                    let preview: Vec<u8> = data.iter().take(20).copied().collect();
                    log::trace!(
                        "PacketAddrStream: incomplete packet, buf_len={}, first_bytes={:02x?}",
                        this.read_buf.len(),
                        preview
                    );
                    // Need more data - continue below
                }
            }

            // Need more data - compact buffer if needed
            this.read_buf.maybe_compact(4096);

            if this.read_buf.remaining_capacity() == 0 {
                return Poll::Ready(Err(std::io::Error::other(
                    "packet-address read buffer full but no complete packet",
                )));
            }

            // Read more data from the underlying stream
            let write_slice = this.read_buf.write_slice();
            let mut read_buf = ReadBuf::new(write_slice);

            match Pin::new(&mut this.stream).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let bytes_read = read_buf.filled().len();
                    log::trace!("PacketAddrStream: read {} bytes from stream", bytes_read);
                    if bytes_read == 0 {
                        this.is_eof = true;
                        return Poll::Ready(Ok(NetLocation::UNSPECIFIED));
                    }
                    this.read_buf.advance_write(bytes_read);
                    // Loop to try parsing again
                }
                Poll::Ready(Err(e)) => {
                    log::trace!("PacketAddrStream: read error: {}", e);
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    log::trace!("PacketAddrStream: poll_read pending");
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S: AsyncStream> AsyncWriteSourcedMessage for PacketAddrStream<S> {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        source: &SocketAddr,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        // If there's pending data to send, flush it first
        while this.write_buf_sent < this.write_buf_len {
            let remaining = &this.write_buf[this.write_buf_sent..this.write_buf_len];
            match Pin::new(&mut this.stream).poll_write(cx, remaining) {
                Poll::Ready(Ok(n)) => {
                    this.write_buf_sent += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Reset write buffer
        this.write_buf_len = 0;
        this.write_buf_sent = 0;

        // Calculate required space: address + length(2) + payload
        let addr_len = match source {
            SocketAddr::V4(_) => 7,  // ATYP + IPv4(4) + Port(2)
            SocketAddr::V6(_) => 19, // ATYP + IPv6(16) + Port(2)
        };
        let total_len = addr_len + 2 + buf.len();

        if total_len > this.write_buf.len() {
            return Poll::Ready(Err(std::io::Error::other(format!(
                "packet-address frame too large: {total_len} > {}",
                this.write_buf.len()
            ))));
        }

        let offset = (this.codec.write)(
            &mut this.write_buf,
            &NetLocation::from_ip_addr(source.ip(), source.port()),
        )?;

        // Write length prefix (u16be)
        let len_bytes = (buf.len() as u16).to_be_bytes();
        this.write_buf[offset..offset + 2].copy_from_slice(&len_bytes);
        let data_start = offset + 2;

        // Write payload
        this.write_buf[data_start..data_start + buf.len()].copy_from_slice(buf);
        this.write_buf_len = data_start + buf.len();

        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncStream> AsyncFlushMessage for PacketAddrStream<S> {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        // Flush any pending write data
        while this.write_buf_sent < this.write_buf_len {
            let remaining = &this.write_buf[this.write_buf_sent..this.write_buf_len];
            match Pin::new(&mut this.stream).poll_write(cx, remaining) {
                Poll::Ready(Ok(n)) => {
                    this.write_buf_sent += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        this.write_buf_len = 0;
        this.write_buf_sent = 0;

        // Flush the underlying stream
        Pin::new(&mut this.stream).poll_flush(cx)
    }
}

impl<S: AsyncStream> AsyncShutdownMessage for PacketAddrStream<S> {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.get_mut();
        ready!(Pin::new(&mut this).poll_flush_message(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncPing for PacketAddrStream<S> {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl<S: AsyncStream> AsyncTargetedMessageStream for PacketAddrStream<S> {}

pub type UotV1ServerStream<S> = PacketAddrStream<S>;
pub type SocksPacketAddrStream<S> = PacketAddrStream<S>;

/// Bind the multi-destination packetaddr primitive to the single destination
/// represented by shoes' outbound UDP interface.
pub struct VlessPacketAddrClientStream {
    inner: PacketAddrStream<Box<dyn AsyncStream>>,
    target: SocketAddr,
}

impl VlessPacketAddrClientStream {
    pub fn new(stream: Box<dyn AsyncStream>, target: SocketAddr) -> Self {
        Self {
            inner: PacketAddrStream::new_vless_packet_addr(stream),
            target,
        }
    }
}

impl AsyncReadMessage for VlessPacketAddrClientStream {
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<MessageReadStatus>> {
        ready!(Pin::new(&mut self.inner).poll_read_targeted_message(cx, buf))?;
        Poll::Ready(Ok(if self.inner.is_eof {
            MessageReadStatus::Eof
        } else {
            MessageReadStatus::Message
        }))
    }
}

impl AsyncWriteMessage for VlessPacketAddrClientStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<()>> {
        let target = self.target;
        Pin::new(&mut self.inner).poll_write_sourced_message(cx, buf, &target)
    }
}

impl AsyncFlushMessage for VlessPacketAddrClientStream {
    fn poll_flush_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for VlessPacketAddrClientStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for VlessPacketAddrClientStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for VlessPacketAddrClientStream {}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn tcp_pair() -> std::io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let accept = listener.accept();
        let connect = TcpStream::connect(addr);
        let ((server, _), client) = tokio::try_join!(accept, connect)?;
        Ok((client, server))
    }

    async fn read_packet<S: AsyncStream>(
        stream: &mut PacketAddrStream<S>,
    ) -> std::io::Result<(NetLocation, Vec<u8>)> {
        let mut payload = vec![0u8; 1024];
        let mut read_buf = ReadBuf::new(&mut payload);
        let location =
            poll_fn(|cx| Pin::new(&mut *stream).poll_read_targeted_message(cx, &mut read_buf))
                .await?;
        Ok((location, read_buf.filled().to_vec()))
    }

    async fn write_packet<S: AsyncStream>(
        stream: &mut PacketAddrStream<S>,
        payload: &[u8],
        source: &SocketAddr,
    ) -> std::io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *stream).poll_write_sourced_message(cx, payload, source))
            .await?;
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await
    }

    fn encode_packet(
        write_addr: fn(&mut [u8], &NetLocation) -> std::io::Result<usize>,
        addr: &SocketAddr,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 64 + payload.len()];
        let addr_len = write_addr(
            &mut frame,
            &NetLocation::from_ip_addr(addr.ip(), addr.port()),
        )
        .unwrap();
        frame[addr_len..addr_len + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        frame[addr_len + 2..addr_len + 2 + payload.len()].copy_from_slice(payload);
        frame.truncate(addr_len + 2 + payload.len());
        frame
    }

    #[test]
    fn vless_packetaddr_codec_matches_v2fly_ip_wire() {
        let ipv4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 5353));
        let ipv4_wire = encode_packet(VLESS_PACKET_ADDR_CODEC.write, &ipv4, b"v4");
        assert_eq!(ipv4_wire, [1, 192, 0, 2, 1, 0x14, 0xe9, 0, 2, b'v', b'4']);
        let (ipv4_location, ipv4_len) = parse_vless_packet_address(&ipv4_wire).unwrap().unwrap();
        assert_eq!(ipv4_location.to_socket_addr_nonblocking(), Some(ipv4));
        assert_eq!(ipv4_len, 7);

        let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let ipv6_wire = encode_packet(VLESS_PACKET_ADDR_CODEC.write, &ipv6, b"v6");
        assert_eq!(ipv6_wire[0], 2);
        let (ipv6_location, ipv6_len) = parse_vless_packet_address(&ipv6_wire).unwrap().unwrap();
        assert_eq!(ipv6_location.to_socket_addr_nonblocking(), Some(ipv6));
        assert_eq!(ipv6_len, 19);
    }

    #[tokio::test]
    async fn packetaddr_client_preserves_empty_frames_and_distinguishes_eof() {
        let (client, mut peer) = tcp_pair().await.unwrap();
        let target: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut stream = VlessPacketAddrClientStream::new(Box::new(client), target);
        for payload in [b"".as_slice(), b"after-empty", b""] {
            poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, payload))
                .await
                .unwrap();
            poll_fn(|cx| Pin::new(&mut stream).poll_flush_message(cx))
                .await
                .unwrap();
            let expected = encode_packet(VLESS_PACKET_ADDR_CODEC.write, &target, payload);
            let mut wire = vec![0; expected.len()];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, expected);
            peer.write_all(&wire).await.unwrap();
            let mut storage = [0; 64];
            let mut buf = ReadBuf::new(&mut storage);
            assert_eq!(
                poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
                    .await
                    .unwrap(),
                MessageReadStatus::Message
            );
            assert_eq!(buf.filled(), payload);
        }
        peer.shutdown().await.unwrap();
        let mut storage = [0; 64];
        let mut buf = ReadBuf::new(&mut storage);
        assert_eq!(
            poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
                .await
                .unwrap(),
            MessageReadStatus::Eof
        );
    }

    #[tokio::test]
    async fn test_new_uot_reads_uot_packets() {
        let source = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 10), 4444));
        let payload = b"uot payload";
        let frame = encode_packet(write_uot_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let (location, read_payload) = read_packet(&mut stream).await.unwrap();
        writer.await.unwrap();

        assert_eq!(location.to_socket_addr_nonblocking(), Some(source));
        assert_eq!(read_payload, payload);
    }

    #[tokio::test]
    async fn test_new_socks_reads_socks_packets() {
        let source = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 20), 5353));
        let payload = b"socks payload";
        let frame = encode_packet(write_socks_packet_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let (location, read_payload) = read_packet(&mut stream).await.unwrap();
        writer.await.unwrap();

        assert_eq!(location.to_socket_addr_nonblocking(), Some(source));
        assert_eq!(read_payload, payload);
    }

    #[tokio::test]
    async fn test_new_uot_rejects_socks_packets() {
        let payload = b"wrong codec";
        let hostname = b"example.com";
        let mut frame = vec![0x03, hostname.len() as u8];
        frame.extend_from_slice(hostname);
        frame.extend_from_slice(&7000u16.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let err = read_packet(&mut stream).await.unwrap_err();
        writer.await.unwrap();

        assert!(err.to_string().contains("unknown UoT ATYP: 3"));
    }

    #[tokio::test]
    async fn test_new_socks_rejects_uot_packets() {
        let source = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 11), 7001));
        let frame = encode_packet(write_uot_address, &source, b"wrong codec");

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        let writer = tokio::spawn(async move {
            server.write_all(&frame).await.unwrap();
        });

        let err = read_packet(&mut stream).await.unwrap_err();
        writer.await.unwrap();

        assert!(err.to_string().contains("unknown SOCKS packet ATYP: 0"));
    }

    #[tokio::test]
    async fn test_new_socks_writes_socks_packets() {
        let source = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 22), 9000));
        let payload = b"write socks";
        let expected = encode_packet(write_socks_packet_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_socks(client);

        write_packet(&mut stream, payload, &source).await.unwrap();

        let mut actual = vec![0u8; expected.len()];
        server.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_new_uot_writes_uot_packets() {
        let source = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 12), 9001));
        let payload = b"write uot";
        let expected = encode_packet(write_uot_address, &source, payload);

        let (client, mut server) = tcp_pair().await.unwrap();
        let mut stream = PacketAddrStream::new_uot(client);

        write_packet(&mut stream, payload, &source).await.unwrap();

        let mut actual = vec![0u8; expected.len()];
        server.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }
}
