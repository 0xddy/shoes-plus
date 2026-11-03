//! TUN device support for shoes.
//!
//! This module provides VPN functionality by accepting IP packets from a TUN
//! device and routing TCP/UDP traffic through configured proxy chains.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
//! │   TUN Device    │ ←→  │  shoes/smoltcp  │ ←→  │  Proxy Chain    │
//! │ (IP packets)    │     │ (our TCP stack) │     │ (VLESS, etc.)   │
//! └─────────────────┘     └─────────────────┘     └─────────────────┘
//! ```
//!
//! The smoltcp stack runs in a dedicated OS thread with direct fd access,
//! using `select()` for efficient event-driven I/O.
//!
//! # Platform Support
//!
//! - **Linux**: Creates TUN device with specified name/address. Requires root
//!   privileges or `CAP_NET_ADMIN` capability.
//!
//! - **Android**: Accepts raw FD from `VpnService.Builder.establish()`. The
//!   VPN configuration (routes, DNS, etc.) is handled by the Android VpnService.
//!   You must pass the FD via `TunServerConfig::raw_fd()`.
//!
//! - **iOS/macOS**: Accepts raw FD from `NEPacketTunnelProvider.packetFlow`.
//!   Use `TunServerConfig::packet_information(true)` if using the socket FD
//!   directly, or `false` if using the readPackets/writePackets API.

mod offload;
#[cfg(test)]
use crate::ip_stack::test_gate;
use crate::ip_stack::{packet, tcp_conn, udp_handler, udp_manager, wake};
mod tcp_stack_direct;
#[cfg(test)]
mod tcp_tests;
mod tun_server;
#[cfg(test)]
mod udp_tests;
// Platform module only needed for mobile FFI targets
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
mod platform;
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
pub use platform::{
    FnSocketProtector, NoOpPlatformCallbacks, NoOpSocketProtector, PlatformCallbacks,
    PlatformInterface, SocketProtector, get_global_socket_protector, protect_socket,
    set_global_socket_protector,
};

pub use tun_server::TunServerConfig;

use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::{BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Arc;

use log::{debug, info, warn};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::{ClientProxySelector, ConnectDecision};
use crate::config::TunConfig;
use crate::config::selection::ConfigSelection;
use crate::resolver::{NativeResolver, Resolver};
use crate::routing::protocol::sniff_tcp;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector_with_sniff_policy;
use tokio::io::AsyncWriteExt;

use packet::PacketBuffer;
use tcp_stack_direct::{PACKET_QUEUE_CAPACITY, TcpStackDirect};
use udp_manager::TunUdpManager;

/// Run the TUN server with the given configuration.
///
/// This function:
/// 1. Creates/wraps a TUN device
/// 2. Sets up our smoltcp-based TCP/IP stack with direct fd access
/// 3. The stack thread reads packets directly from TUN using poll()
/// 4. Handles TCP connections through the proxy chain
/// 5. Handles UDP packets through tokio (forwarded from stack thread)
#[allow(dead_code)]
pub async fn run_tun_server(
    config: TunServerConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    run_tun_server_inner(config, proxy_selector, resolver, shutdown_rx, &mut None).await
}

async fn run_tun_server_inner(
    config: TunServerConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    mut shutdown_rx: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    config.resource_limits.validate()?;
    let offload = config.offload_enabled()?;
    info!(
        "Starting TUN server (direct mode): mtu={}, tcp={}, udp={}, icmp={}",
        config.mtu, config.tcp_enabled, config.udp_enabled, config.icmp_enabled
    );

    let (fd, offload) = if let Some(fd) = config.raw_fd {
        info!("Using provided raw FD: {}", fd);
        // Raw descriptors must be validated before constructing an IO-safety wrapper.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = if config.close_fd_on_drop {
            unsafe { OwnedFd::from_raw_fd(fd) }
        } else {
            unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?
        };
        (fd, false)
    } else {
        let create = |offload| -> std::io::Result<OwnedFd> {
            let device = config.create_device(offload)?;
            #[cfg(target_os = "linux")]
            if offload {
                offload::configure(device.as_raw_fd())?;
            }
            Ok(unsafe { OwnedFd::from_raw_fd(device.into_raw_fd()) })
        };
        match create(offload) {
            Ok(fd) => (fd, offload),
            Err(error) if offload && config.segmentation_offload.is_none() => {
                log::warn!("TUN transmit offload unavailable: {error}; using ordinary packets");
                (create(false)?, false)
            }
            Err(error) => return Err(error),
        }
    };

    // Creates the direct TCP stack in a dedicated thread.
    let mut stack_config = config.clone();
    if config.raw_fd.is_none() && cfg!(any(target_os = "macos", target_os = "ios")) {
        stack_config.packet_information = true;
    }
    let mut tcp_stack = TcpStackDirect::with_offload(fd, stack_config, offload)?;

    // Get UDP receiver (stack thread filters UDP and sends here)
    let udp_from_stack_rx = tcp_stack.take_udp_rx().expect("udp_rx already taken");

    // Channel for sending UDP responses back (stack thread will write to TUN)
    let (udp_to_stack_tx, udp_to_stack_rx) = mpsc::channel::<PacketBuffer>(PACKET_QUEUE_CAPACITY);
    tcp_stack.set_udp_response_tx(udp_to_stack_rx);

    let mut tcp_conn_rx = tcp_stack.take_tcp_rx().expect("tcp_rx already taken");
    tcp_stack.ready().await?;

    let mut tasks = JoinSet::new();
    if config.tcp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();

        tasks.spawn(async move {
            info!("Starting TCP connection handler");
            let mut connections = JoinSet::new();
            loop {
                let new_conn = tokio::select! {
                    conn = tcp_conn_rx.recv() => match conn {
                        Some(conn) => conn,
                        None => break,
                    },
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                };
                let proxy_selector = proxy_selector.clone();
                let resolver = resolver.clone();

                connections.spawn(async move {
                    let remote_addr = new_conn.remote_addr;
                    let target = socket_addr_to_net_location(remote_addr);

                    debug!("Handling TCP connection to {:?}", target);

                    if let Err(e) =
                        handle_tcp_connection(new_conn.connection, target, proxy_selector, resolver)
                            .await
                    {
                        debug!("TCP connection to {} failed: {}", remote_addr, e);
                    }
                });
            }

            debug!("TCP connection handler ended");
        });
    }

    if config.udp_enabled {
        let proxy_selector = proxy_selector.clone();
        let resolver = resolver.clone();
        let limits = config.resource_limits.clone();
        let wake = tcp_stack.wake_handle();

        tasks.spawn(async move {
            handle_udp_packets(
                udp_from_stack_rx,
                udp_to_stack_tx,
                proxy_selector,
                resolver,
                limits,
                wake,
            )
            .await;
        });
    }

    info!("TUN server started successfully");
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }

    // Wait for shutdown signal or stack thread exit
    let result = tokio::select! {
        _ = &mut shutdown_rx => {
            info!("TUN server shutdown requested");
            Ok(())
        }
        result = tcp_stack.finished() => result.and_then(|()| {
            Err(std::io::Error::other("TUN stack stopped unexpectedly"))
        }),
    };

    tasks.shutdown().await;

    // tcp_stack is dropped here, which stops the stack thread

    info!("TUN server stopped");
    result
}

/// Convert a SocketAddr to a NetLocation.
fn socket_addr_to_net_location(addr: SocketAddr) -> NetLocation {
    let address = match addr.ip() {
        std::net::IpAddr::V4(v4) => Address::Ipv4(v4),
        std::net::IpAddr::V6(v6) => Address::Ipv6(v6),
    };
    NetLocation::new(address, addr.port())
}

/// Handle a TCP connection by forwarding it through the proxy chain.
pub(crate) async fn handle_tcp_connection(
    connection: impl AsyncStream + 'static,
    target: NetLocation,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<()> {
    let mut connection: Box<dyn AsyncStream> = Box::new(connection);
    let target = if let Some(context) = resolver.fake_dns_context() {
        if target.port() == 53 {
            let mut dns = context.tcp_stream();
            return tokio::io::copy_bidirectional(&mut connection, &mut dns)
                .await
                .map(|_| ());
        }
        context.restore_location(&target)?
    } else {
        target
    };
    let mut replay = Vec::new();
    let sniffed = if proxy_selector.needs_tcp_sniff() {
        sniff_tcp(&mut connection, &mut replay).await?
    } else {
        None
    };

    let decision = match sniffed {
        Some(metadata) => {
            proxy_selector
                .judge_sniffed_tcp(target.into(), &resolver, metadata.protocol, metadata.domain)
                .await?
        }
        None => proxy_selector.judge_tcp(target.into(), &resolver).await?,
    };
    let (chain_group, remote_location) = match decision {
        ConnectDecision::Allow {
            chain_group,
            remote_location,
        } => (chain_group, remote_location),
        ConnectDecision::Block => {
            debug!("TCP connection blocked by rules");
            return Ok(());
        }
    };

    debug!(
        "TCP: connecting to {} via chain",
        remote_location.location()
    );
    let setup_result = chain_group
        .connect_tcp(remote_location.clone(), &resolver)
        .await
        .inspect_err(|error| {
            warn!(
                "Failed to connect to {}: {error}",
                remote_location.location()
            );
        })?;
    let mut remote = setup_result.client_stream;
    if let Some(early_data) = setup_result.early_data {
        connection.write_all(&early_data).await?;
        connection.flush().await?;
    }

    // Every byte consumed by the bounded sniffer is replayed before the normal
    // relay starts, exactly as it is for socket and QUIC inbounds.
    if !replay.is_empty() {
        remote.write_all(&replay).await?;
        remote.flush().await?;
    }

    debug!(
        "TCP: connected to {}, starting bidirectional copy",
        remote_location.location()
    );
    match tokio::io::copy_bidirectional(&mut connection, &mut remote).await {
        Ok((client_to_remote, remote_to_client)) => {
            debug!(
                "TCP connection to {} completed: {client_to_remote} bytes sent, \
                 {remote_to_client} bytes received",
                remote_location.location()
            );
        }
        Err(error) => {
            debug!(
                "TCP connection to {} error: {error}",
                remote_location.location()
            );
        }
    }

    Ok(())
}

/// Handle UDP packets from the stack thread.
///
/// Uses the session-based TunUdpManager which:
/// - Keys sessions by local (app) address, not by destination
/// - Stores the return address in each session
/// - Routes responses using the stored address (no NAT table lookup)
async fn handle_udp_packets(
    from_stack_rx: mpsc::Receiver<PacketBuffer>,
    to_stack_tx: mpsc::Sender<PacketBuffer>,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::tun::TunResourceLimits,
    wake: wake::Wake,
) {
    info!("Starting UDP handler (session-based)");

    let udp_handler = udp_handler::UdpHandler::new(from_stack_rx, to_stack_tx, wake);
    let (reader, writer) = udp_handler.split();

    let manager = TunUdpManager::new(reader, writer, proxy_selector, resolver, limits);

    if let Err(e) = manager.run().await {
        warn!("UDP handler error: {}", e);
    }

    info!("UDP handler stopped");
}

/// Start TUN server based on the provided configuration.
pub async fn start_tun_server(
    mut config: TunConfig,
    resolver: std::sync::Arc<dyn crate::resolver::Resolver>,
) -> std::io::Result<JoinHandle<()>> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    // Build the selector before spawning: Tokio task-local embedder state is not
    // inherited by child tasks, and logical URLTest outbounds must join the same
    // generation-scoped registry as ordinary listeners and DNS detours.
    let client_proxy_selector = take_client_proxy_selector(&mut config, resolver.clone());

    let handle = tokio::spawn(async move {
        let _keep_alive = shutdown_tx;
        let mut ready = Some(ready_tx);
        let result = run_tun_from_config_with_selector(
            config,
            client_proxy_selector,
            resolver,
            shutdown_rx,
            true,
            &mut ready,
        )
        .await;
        if let Some(ready) = ready {
            let _ = ready.send(result);
        } else if let Err(error) = result {
            warn!("TUN server stopped: {error}");
        }
    });
    let handle = tokio_util::task::AbortOnDropHandle::new(handle);
    ready_rx
        .await
        .map_err(|_| std::io::Error::other("TUN task exited before startup"))??;
    Ok(handle.detach())
}

/// Run TUN server from config with external shutdown control.
pub async fn run_tun_from_config(
    mut config: TunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    close_fd_on_drop: bool,
) -> std::io::Result<()> {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let client_proxy_selector = take_client_proxy_selector(&mut config, resolver.clone());
    run_tun_from_config_with_selector(
        config,
        client_proxy_selector,
        resolver,
        shutdown_rx,
        close_fd_on_drop,
        &mut None,
    )
    .await
}

fn take_client_proxy_selector(
    config: &mut TunConfig,
    resolver: Arc<dyn Resolver>,
) -> Arc<ClientProxySelector> {
    let rules = std::mem::take(&mut config.rules)
        .map(ConfigSelection::unwrap_config)
        .into_vec();
    Arc::new(create_tcp_client_proxy_selector_with_sniff_policy(
        rules,
        resolver,
        config.sniff,
    ))
}

async fn run_tun_from_config_with_selector(
    config: TunConfig,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    close_fd_on_drop: bool,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    let mut tun_server_config = TunServerConfig::new()
        .mtu(config.mtu)
        .tcp_enabled(config.tcp_enabled)
        .udp_enabled(config.udp_enabled)
        .icmp_enabled(config.icmp_enabled)
        .close_fd_on_drop(close_fd_on_drop);

    tun_server_config.segmentation_offload = config.segmentation_offload;
    tun_server_config.resource_limits = config.resource_limits;
    if let Some(ref name) = config.device_name {
        tun_server_config = tun_server_config.tun_name(name.clone());
        println!("Starting TUN server on device {}", name);
    }
    if let Some(fd) = config.device_fd {
        tun_server_config = tun_server_config.raw_fd(fd);
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            tun_server_config = tun_server_config.packet_information(true);
        }
        println!("Starting TUN server from device FD {}", fd);
    }
    if let Some(addr) = config.address {
        tun_server_config = tun_server_config.address(addr);
    }
    if let Some(mask) = config.netmask {
        tun_server_config = tun_server_config.netmask(mask);
    }
    if let Some(dest) = config.destination {
        tun_server_config = tun_server_config.destination(dest);
    }

    run_tun_server_inner(
        tun_server_config,
        client_proxy_selector,
        resolver,
        shutdown_rx,
        ready,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_proxy_chain::{ClientChainGroupRegistry, with_client_chain_group_registry};

    #[tokio::test]
    async fn tun_selector_joins_the_embedder_urltest_registry_before_spawn() {
        let mut config: TunConfig = serde_yaml::from_str("{}").unwrap();
        let mut rule = crate::config::RuleConfig::default();
        let crate::config::RuleActionConfig::Allow {
            client_chain_selection,
            ..
        } = &mut rule.action
        else {
            unreachable!("the default rule allows direct traffic")
        };
        *client_chain_selection = crate::config::ClientChainSelectionConfig::UrlTest {
            shared_id: Some("node-agent-urltest-v1:tun-shared".to_string()),
            history_keys: Vec::new(),
            failure_history_keys: Vec::new(),
            url: "http://127.0.0.1:9/generate_204".to_string(),
            use_native_roots: false,
            reselect_on_connection_failure: false,
            interval_millis: 60_000,
            tolerance_millis: 0,
            idle_timeout_millis: 1_800_000,
        };
        config.rules = crate::option_util::NoneOrSome::One(ConfigSelection::Config(rule));
        let registry = ClientChainGroupRegistry::default();
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        registry
            .bind_probe_resolver([4; 32], resolver.clone())
            .unwrap();

        let selector = with_client_chain_group_registry(registry.clone(), async {
            take_client_proxy_selector(&mut config, resolver)
        })
        .await;

        assert_eq!(registry.active_group_count(), 1);
        assert!(config.rules.is_empty());
        registry.start_pending();
        drop(selector);
        assert_eq!(registry.active_group_count(), 1);
    }
}
