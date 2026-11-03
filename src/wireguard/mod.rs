//! Managed WireGuard inbound. The Noise tunnel, IP stack and meter belong to
//! the same credential generation, including during roaming and key rotation.
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use gotatun::{
    noise::{
        Tunn, TunnResult, handshake::parse_handshake_anon, index_table::IndexTable,
        rate_limiter::RateLimiter,
    },
    packet::{Packet, WgKind},
    x25519::{PublicKey, StaticSecret},
};
use parking_lot::Mutex;
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{ConfigSelection, ServerConfig, ServerProxyConfig, Transport},
    dynamic::{
        ConnContext, InboundReplayScope, SelectorSlot, ServerHandle, UserContext, UserRegistry,
        WireguardIdentity,
    },
    resolver::Resolver,
    tcp::{
        tcp_client_handler_factory::create_tcp_client_proxy_selector_with_sniff_policy,
        tcp_server::ResolvedBind,
    },
};

pub(crate) mod client;
mod detour;
mod device_io;
mod peer;

#[derive(Debug)]
struct StaticPeers(HashMap<[u8; 32], Arc<WireguardIdentity>>);
impl UserRegistry for StaticPeers {
    fn user_count(&self) -> usize {
        self.0.len()
    }
    fn find_wireguard_peer(&self, key: &[u8; 32]) -> Option<Arc<WireguardIdentity>> {
        self.0.get(key).cloned()
    }
}

pub(crate) async fn start(
    config: ServerConfig,
    resolver: Arc<dyn Resolver>,
    users: Option<Arc<dyn UserRegistry>>,
    replay: InboundReplayScope,
    binds: ResolvedBind,
) -> io::Result<ServerHandle> {
    let ServerProxyConfig::Wireguard(wg) = &config.protocol else {
        return Err(io::Error::other("UDP listener requires WireGuard"));
    };
    wg.validate()?;
    if users.is_some() && !wg.peers.is_empty() {
        return Err(io::Error::other(
            "static peers cannot be combined with managed WireGuard users",
        ));
    }
    let managed = users.is_some();
    let users = users.unwrap_or_else(|| {
        Arc::new(StaticPeers(
            wg.peers
                .iter()
                .map(|p| {
                    let id = UserContext::new_untracked(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        p.public_key.0,
                    ));
                    (p.public_key.0, WireguardIdentity::new(p.clone(), id))
                })
                .collect(),
        ))
    });
    let ResolvedBind::Addresses(addresses) = binds else {
        return Err(io::Error::other("WireGuard requires an IP socket"));
    };
    let mut sockets = Vec::new();
    for address in addresses {
        sockets.push(UdpSocket::bind(address).await?);
    }
    let mut handle =
        ServerHandle::new_with_replay_scope(Transport::Udp, CancellationToken::new(), replay);
    handle.record_listener_settings(&config);
    let rules = config
        .rules
        .clone()
        .map(ConfigSelection::unwrap_config)
        .into_vec();
    let selector = Arc::new(create_tcp_client_proxy_selector_with_sniff_policy(
        rules,
        resolver.clone(),
        config.sniff,
    ));
    for socket in sockets {
        handle.push_address(socket.local_addr()?);
        let slot = handle.push_selector(selector.clone(), &resolver, &config.protocol, managed);
        let secret = StaticSecret::from(wg.private_key.0);
        let public = PublicKey::from(&secret);
        let listener = Arc::new(Listener {
            socket: Arc::new(socket),
            secret,
            public,
            limiter: Arc::new(RateLimiter::new(&public, 100)),
            indices: IndexTable::from_os_rng(),
            receivers: Mutex::new(HashMap::new()),
            users: users.clone(),
            slot,
            mtu: wg.mtu,
            addresses: wg.addresses.iter().map(|ip| ip.addr()).collect(),
            limits: wg.resource_limits.clone(),
        });
        let shutdown = handle.cancel_token();
        handle.push_listener(tokio::spawn(async move {
            if let Err(e) = listener.run(shutdown).await {
                log::warn!("WireGuard listener stopped: {e}");
            }
        }));
    }
    Ok(handle)
}

struct Listener {
    socket: Arc<UdpSocket>,
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    indices: IndexTable,
    receivers: Mutex<HashMap<u32, [u8; 32]>>,
    users: Arc<dyn UserRegistry>,
    slot: Arc<SelectorSlot>,
    mtu: u16,
    addresses: Vec<std::net::IpAddr>,
    limits: crate::config::tun::TunResourceLimits,
}

struct Session {
    identity: Arc<WireguardIdentity>,
    input: mpsc::Sender<(WgKind, SocketAddr)>,
}

impl Listener {
    async fn run(self: Arc<Self>, shutdown: CancellationToken) -> io::Result<()> {
        let mut sessions: HashMap<[u8; 32], Session> = HashMap::new();
        let mut tasks = JoinSet::new();
        let mut buffer = vec![0; 65535];
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        loop {
            let (len, addr) = tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
                _ = cleanup.tick() => {
                    self.receivers.lock().retain(|i, _| self.indices.in_use(*i));
                    sessions.retain(|_, s| !s.input.is_closed());
                    self.limiter.try_reset_count();
                    continue;
                }
                packet = self.socket.recv_from(&mut buffer) => packet?,
            };
            let packet = match self
                .limiter
                .verify_packet(addr, Packet::copy_from(&buffer[..len]))
            {
                Ok(packet) => packet,
                Err(TunnResult::WriteToNetwork(cookie)) => {
                    let packet: Packet = cookie.into();
                    let _ = self.socket.send_to(&packet, addr).await;
                    continue;
                }
                Err(_) => continue,
            };
            let init = matches!(packet, WgKind::HandshakeInit(_));
            let key = match &packet {
                WgKind::HandshakeInit(p) => parse_handshake_anon(&self.secret, &self.public, p)
                    .ok()
                    .map(|h| h.peer_static_public),
                WgKind::HandshakeResp(p) => {
                    self.receivers.lock().get(&p.receiver_idx.get()).copied()
                }
                WgKind::CookieReply(p) => self.receivers.lock().get(&p.receiver_idx.get()).copied(),
                WgKind::Data(p) => self
                    .receivers
                    .lock()
                    .get(&p.header.receiver_idx.get())
                    .copied(),
            };
            let Some(key) = key else { continue };
            let Some(identity) = self.users.find_wireguard_peer(&key) else {
                continue;
            };
            if !sessions
                .get(&key)
                .is_some_and(|s| Arc::ptr_eq(&s.identity, &identity) && !s.input.is_closed())
            {
                if !init {
                    continue;
                }
                let (input, packets) = mpsc::channel(64);
                let Ok(conn) = ConnContext::for_accepted(&shutdown, Some(addr.ip())) else {
                    continue;
                };
                let listener = self.clone();
                let active = identity.clone();
                tasks.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = conn.cancelled() => {},
                        _ = active.retired() => {},
                        result = peer::run(&listener, &active, &conn, packets) => {
                            if let Err(e) = result { log::debug!("WireGuard peer closed: {e}"); }
                        }
                    }
                });
                sessions.insert(key, Session { identity, input });
            }
            let _ = sessions[&key].input.try_send((packet, addr));
        }
        tasks.shutdown().await;
        Ok(())
    }

    async fn send(&self, key: [u8; 32], packet: WgKind, addr: SocketAddr) -> io::Result<()> {
        let index = match &packet {
            WgKind::HandshakeInit(p) => Some(p.sender_idx.get()),
            WgKind::HandshakeResp(p) => Some(p.sender_idx.get()),
            _ => None,
        };
        if let Some(index) = index {
            self.receivers.lock().insert(index, key);
        }
        let packet: Packet = packet.into();
        self.socket.send_to(&packet, addr).await.map(|_| ())
    }
}
