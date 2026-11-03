use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncWriteExt, task::JoinSet};

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::client_proxy_selector::ConnectDecision;
use crate::resolver::Resolver;
use crate::resources::Budget;

use super::stream::H2MultiStream;

pub(crate) async fn serve(
    stream: Box<dyn AsyncStream>,
    auth_token: Option<String>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    authentication: crate::tcp::tcp_handler::DeferredAuthenticationSignal,
    retirement: Option<tokio_util::sync::CancellationToken>,
) -> io::Result<()> {
    let peer = stream.peer_addr();
    let limit = crate::resources::limits()
        .max_streams_per_connection
        .or(Some(256));
    let budget = Arc::new(Budget::new(limit));
    let mut connection = crate::util::timeout_stream_setup(async {
        h2::server::Builder::new()
            .initial_window_size(super::STREAM_WINDOW)
            .initial_connection_window_size(super::CONNECTION_WINDOW)
            .max_frame_size(16 * 1024)
            .max_header_list_size(16 * 1024)
            .max_concurrent_streams(limit.unwrap_or(1024).min(u32::MAX as usize) as u32)
            .handshake(stream)
            .await
            .map_err(io::Error::other)
    })
    .await?;
    let mut tasks = JoinSet::new();
    let mut idle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut shutdown_deadline = None;
    let mut auth_failed = false;
    let retirement = retirement.unwrap_or_default();
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(shutdown_deadline.unwrap_or(idle_deadline)),
                if tasks.is_empty() => {
                if shutdown_deadline.is_some() {
                    return Ok(());
                }
                connection.graceful_shutdown();
                shutdown_deadline = Some(tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT);
            }
            _ = retirement.cancelled(), if !auth_failed => {
                auth_failed = true;
                connection.graceful_shutdown();
                shutdown_deadline = Some(tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT);
            }
            accepted = connection.accept() => {
                let Some(accepted) = accepted else { break };
                let (mut request, mut respond) = accepted.map_err(io::Error::other)?;
                if let Some(peer) = peer { request.extensions_mut().insert(peer); }
                if auth_failed {
                    let _ = reject(&mut respond, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                    continue;
                }
                let target = match validate(&request, auth_token.as_deref()) {
                    Ok(target) => target,
                    Err(status) => {
                        let _ = reject(&mut respond, status);
                        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                            && request.headers().contains_key(header::PROXY_AUTHORIZATION)
                        {
                            auth_failed = true;
                            connection.graceful_shutdown();
                            shutdown_deadline = Some(tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT);
                        }
                        continue;
                    }
                };
                authentication.complete();
                let (Some(local), Some(global)) = (budget.acquire(1), crate::resources::try_stream()) else {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                let selector = selector.clone();
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    let _permit = (local, global);
                    if let Err(error) = tunnel(request, respond, target, selector, resolver).await {
                        log::debug!("HTTP/2 CONNECT stream ended: {error}");
                    }
                });
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {
                if tasks.is_empty() {
                    idle_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                    if shutdown_deadline.is_some() {
                        shutdown_deadline = Some(tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT);
                    }
                }
            }
        }
    }
    // Clean H2 completion may precede consumption of the final buffered DATA.
    let deadline = tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT;
    let _ = tokio::time::timeout_at(deadline, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

fn validate<B>(request: &Request<B>, auth_token: Option<&str>) -> Result<NetLocation, StatusCode> {
    if let Some(token) = auth_token {
        let mut values = request
            .headers()
            .get_all(header::PROXY_AUTHORIZATION)
            .iter();
        let valid = values.next().is_some_and(|value| {
            let bytes = value.as_bytes();
            bytes.len() >= 6
                && bytes[..6].eq_ignore_ascii_case(b"Basic ")
                && bool::from(bytes[6..].ct_eq(token.as_bytes()))
        });
        if !valid || values.next().is_some() {
            return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
    }
    if request.method() != Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.extensions().get::<h2::ext::Protocol>().is_some()
        || request.uri().scheme().is_some()
        || request.uri().path_and_query().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
    if authority.as_str().contains('@')
        || authority
            .port()
            .is_none_or(|port| !port.as_str().bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let target = NetLocation::from_authority(authority.as_str(), None)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if target.port() == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(target)
}

fn reject(respond: &mut h2::server::SendResponse<Bytes>, status: StatusCode) -> io::Result<()> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response = response.header(header::PROXY_AUTHENTICATE, "Basic realm=\"proxy\"");
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        response = response.header(header::ALLOW, "CONNECT");
    }
    respond
        .send_response(response.body(()).unwrap(), true)
        .map_err(io::Error::other)?;
    Ok(())
}

async fn tunnel(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    target: NetLocation,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let mut prefix = Vec::new();
    let stream;
    let route = if selector.needs_tcp_sniff() {
        let send = respond
            .send_response(Response::new(()), false)
            .map_err(io::Error::other)?;
        let mut carrier: Box<dyn AsyncStream> =
            Box::new(H2MultiStream::new(send, request.into_body()));
        let metadata = crate::util::timeout_stream_setup(crate::routing::protocol::sniff_tcp(
            &mut carrier,
            &mut prefix,
        ))
        .await?;
        stream = carrier;
        match metadata {
            Some(meta) => {
                selector
                    .judge_sniffed_tcp(target.into(), &resolver, meta.protocol, meta.domain)
                    .await?
            }
            None => selector.judge_tcp(target.into(), &resolver).await?,
        }
    } else {
        let route = selector.judge_tcp(target.into(), &resolver).await?;
        let ConnectDecision::Allow {
            chain_group,
            remote_location,
        } = route
        else {
            return reject(&mut respond, StatusCode::FORBIDDEN);
        };
        let upstream = match crate::util::timeout_stream_setup(
            chain_group.connect_tcp(remote_location, &resolver),
        )
        .await
        {
            Ok(upstream) => upstream,
            Err(e) => {
                return reject(
                    &mut respond,
                    if e.kind() == io::ErrorKind::TimedOut {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::BAD_GATEWAY
                    },
                );
            }
        };
        let send = respond
            .send_response(Response::new(()), false)
            .map_err(io::Error::other)?;
        return relay(
            Box::new(H2MultiStream::new(send, request.into_body())),
            upstream,
            prefix,
        )
        .await;
    };
    if let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = route
    {
        let upstream =
            crate::util::timeout_stream_setup(chain_group.connect_tcp(remote_location, &resolver))
                .await?;
        relay(stream, upstream, prefix).await?;
    }
    Ok(())
}

async fn relay(
    mut stream: Box<dyn AsyncStream>,
    mut upstream: crate::tcp::tcp_handler::TcpClientSetupResult,
    prefix: Vec<u8>,
) -> io::Result<()> {
    if let Some(data) = upstream.early_data.take() {
        stream.write_all(&data).await?;
        stream.flush().await?;
    }
    if !prefix.is_empty() {
        upstream.client_stream.write_all(&prefix).await?;
        upstream.client_stream.flush().await?;
    }
    crate::copy_bidirectional::copy_bidirectional(
        &mut stream,
        &mut upstream.client_stream,
        false,
        false,
    )
    .await
    .map(|_| ())
}
