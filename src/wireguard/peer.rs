use super::*;
use crate::ip_stack::{
    driver::PacketStack, packet::PacketBuffer, udp_handler::UdpHandler, udp_manager::TunUdpManager,
};
use gotatun::tun::MtuWatcher;
use std::net::IpAddr;

/// A peer owns its flow table. Reassigning a tunnel address cannot continue
/// a TCP stream or UDP association opened by its previous owner.
struct PeerStack {
    stack: PacketStack,
    _flows: JoinSet<()>,
}

impl PeerStack {
    fn new(listener: &Listener) -> io::Result<Self> {
        let mut limits = listener.limits.clone();
        limits.max_tcp_connections.get_or_insert(256);
        limits.max_udp_sessions.get_or_insert(1024);
        limits.max_udp_destinations.get_or_insert(4096);
        limits.max_udp_destinations_per_session.get_or_insert(64);
        limits.max_udp_queued_bytes.get_or_insert(8 << 20);
        let mut stack = PacketStack::new(
            listener.addresses.clone(),
            listener.mtu,
            true,
            limits.clone(),
        )?;
        let mut tasks = JoinSet::new();
        let (selector, resolver) = listener.slot.load();
        let (reader, writer) = UdpHandler::new(
            stack.udp.take().unwrap(),
            stack.replies.clone(),
            stack.handle.wake.clone(),
        )
        .split();
        let manager =
            TunUdpManager::new(reader, writer, selector.clone(), resolver.clone(), limits);
        tasks.spawn(async move {
            if let Err(e) = manager.run().await {
                log::debug!("WireGuard UDP forwarding ended: {e}");
            }
        });
        let mut tcp = stack.tcp.take().unwrap();
        tasks.spawn(async move {
            let mut flows = JoinSet::new();
            loop {
                tokio::select! {
                    Some(flow) = tcp.recv() => {
                        let target = crate::address::NetLocation::from_ip_addr(flow.target.ip(), flow.target.port());
                        let selector = selector.clone();
                        let resolver = resolver.clone();
                        flows.spawn(async move { let _ = crate::tun::handle_tcp_connection(flow.connection, target, selector, resolver).await; });
                    }
                    _ = flows.join_next(), if !flows.is_empty() => {},
                    else => break,
                }
            }
        });
        Ok(Self {
            stack,
            _flows: tasks,
        })
    }
}

pub(super) async fn run(
    listener: &Listener,
    identity: &WireguardIdentity,
    conn: &ConnContext,
    mut packets: mpsc::Receiver<(WgKind, SocketAddr)>,
) -> io::Result<()> {
    let key = identity.peer.public_key.0;
    let mut tunnel = Tunn::new(
        listener.secret.clone(),
        PublicKey::from(key),
        identity.peer.pre_shared_key.as_ref().map(|key| key.0),
        None,
        listener.indices.clone(),
        listener.limiter.clone(),
    );
    let mut mtu = MtuWatcher::new(listener.mtu);
    let mut stack: Option<PeerStack> = None;
    let mut endpoint = None;
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_received = tokio::time::Instant::now();
    loop {
        tokio::select! {
            incoming = packets.recv() => {
                let Some((packet, addr)) = incoming else { break };
                let cookie = matches!(packet, WgKind::CookieReply(_));
                let result = tunnel.handle_incoming_packet(packet);
                if matches!(result, TunnResult::Err(_)) || cookie {
                    if conn.user().is_none() { break; }
                    continue;
                }
                if conn.user().is_none() && !conn.bind_authenticated(identity.user.clone()) { break; }
                endpoint = Some(addr);
                last_received = tokio::time::Instant::now();
                match result {
                    TunnResult::WriteToNetwork(reply) => {
                        listener.send(key, reply, addr).await?;
                        for pending in tunnel.get_queued_packets(&mut mtu) {
                            listener.send(key, pending, addr).await?;
                        }
                    }
                    TunnResult::WriteToTunnel(packet) if !packet.is_empty() => {
                        let Ok(packet) = packet.try_into_ipvx() else { continue };
                        let (source, packet): (IpAddr, Packet) = packet.either(
                            |v4| (v4.header.source().into(), v4.into_bytes()),
                            |v6| (v6.header.source().into(), v6.into_bytes()),
                        );
                        if packet.len() > listener.mtu as usize ||
                            !identity.peer.allowed_ips.iter().any(|prefix| prefix.contains(&source)) { continue; }
                        if stack.is_none() { stack = Some(PeerStack::new(listener)?); }
                        let permit = conn.admit_datagram_rx(packet.len()).await;
                        let stack = &stack.as_ref().unwrap().stack;
                        stack.input.send(PacketBuffer::copy_from_slice(&packet)).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                        stack.handle.wake.notify();
                        permit.commit();
                    }
                    _ => {}
                }
            }
            packet = async { stack.as_mut().unwrap().stack.output.as_mut().unwrap().recv().await }, if stack.is_some() => {
                let Some(buf) = packet else { break };
                let size = buf.len();
                if size == 0 || size > listener.mtu as usize { continue; }
                let permit = conn.admit_datagram_tx(size).await;
                if let Some(packet) = tunnel.handle_outgoing_packet(Packet::copy_from(&buf[..size]), Some(&mut mtu)) {
                    listener.send(key, packet, endpoint.unwrap()).await?;
                    permit.commit();
                }
            }
            _ = timer.tick() => {
                if last_received.elapsed() > Duration::from_secs(180) { break; }
                match tunnel.update_timers() {
                    Ok(Some(packet)) => if let Some(addr) = endpoint { listener.send(key, packet, addr).await?; },
                    Ok(None) => {},
                    Err(_) => break,
                }
            }
        }
    }
    Ok(())
}
