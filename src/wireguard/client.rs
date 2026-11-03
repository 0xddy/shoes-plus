use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use async_trait::async_trait;
use gotatun::{
    device::{DeviceBuilder, Peer},
    x25519::{PublicKey, StaticSecret},
};
use tokio::sync::Mutex;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    config::{ClientConfig, wireguard::WireguardClientConfig},
    ip_stack::driver::{PacketStack, StackHandle},
    resolver::{Resolver, resolve_addresses_via},
    socket_util::{OutboundSocketOptions, new_outbound_udp_socket},
    tcp::socket_connector::SocketConnector,
};

type DeviceHandle = Mutex<Option<Active>>;
type DeviceEntry = (Option<Weak<dyn Resolver>>, Weak<DeviceHandle>);

#[derive(Clone, Default)]
pub(crate) struct Devices(Arc<parking_lot::Mutex<Vec<DeviceEntry>>>);

type WeakDevices = Weak<parking_lot::Mutex<Vec<DeviceEntry>>>;

/// The embedding topology compiles inbounds separately within the same registry.
#[derive(Default, Clone)]
pub(crate) struct DeviceRegistry(
    Arc<parking_lot::Mutex<std::collections::HashMap<blake3::Hash, WeakDevices>>>,
);

impl DeviceRegistry {
    fn for_client(&self, client: &ClientConfig, fallback: &Devices) -> Devices {
        let key = blake3::hash(&serde_json::to_vec(client).expect("serializable client settings"));
        let mut entries = self.0.lock();
        entries.retain(|_, devices| devices.strong_count() != 0);
        if let Some(pool) = entries.get(&key).and_then(Weak::upgrade) {
            return Devices(pool);
        }
        entries.insert(key, Arc::downgrade(&fallback.0));
        fallback.clone()
    }
}

impl std::fmt::Debug for Devices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireguardDevices")
    }
}

impl Devices {
    fn for_resolver(&self, resolver: Option<&Arc<dyn Resolver>>) -> Arc<DeviceHandle> {
        let resolver = resolver.map(Arc::downgrade);
        let mut devices = self.0.lock();
        devices.retain(|(_, active)| active.strong_count() != 0);
        if let Some(device) = devices.iter().find_map(|(bound, device)| {
            let matches = match (bound, &resolver) {
                (None, None) => true,
                (Some(a), Some(b)) => Weak::ptr_eq(a, b),
                _ => false,
            };
            matches.then(|| device.upgrade()).flatten()
        }) {
            return device;
        }
        let device = Arc::new(Mutex::new(None));
        devices.push((resolver, Arc::downgrade(&device)));
        device
    }
}

pub(crate) struct Connector {
    config: WireguardClientConfig,
    endpoint: NetLocation,
    options: OutboundSocketOptions,
    carrier: Option<Arc<crate::client_proxy_chain::ClientProxyChain>>,
    timeout: Duration,
    active: Arc<DeviceHandle>,
    resolver: Arc<dyn Resolver>,
    dns_resolver: Option<String>,
}

struct Active {
    stack: StackHandle,
    worker: AbortOnDropHandle<()>,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardConnector")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl Connector {
    pub fn new(
        client: &ClientConfig,
        config: &WireguardClientConfig,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        let mut config = config.clone();
        if let Some(scope) = crate::client_proxy_chain::current_client_chain_group_registry() {
            config.devices = scope.wireguard.for_client(client, &config.devices);
        }
        let needs_resolver = client.address.to_socket_addr_nonblocking().is_none()
            || config.peer_client_chain.is_some();
        let active = config
            .devices
            .for_resolver(needs_resolver.then_some(&resolver));
        Self {
            resolver: resolver.clone(),
            dns_resolver: client.dns_resolver.clone(),
            carrier: config.peer_client_chain.as_ref().map(|chain| {
                Arc::new(crate::tcp::chain_builder::build_client_proxy_chain(
                    chain.hops.clone(),
                    resolver,
                ))
            }),
            config,
            endpoint: client.address.clone(),
            options: OutboundSocketOptions {
                bind_interface: client.bind_interface.clone().into_option(),
                inet4_bind_address: client.inet4_bind_address,
                inet6_bind_address: client.inet6_bind_address,
                routing_mark: client.routing_mark,
                bind_address_no_port: false,
            },
            timeout: client.connect_timeout.unwrap_or(Duration::from_secs(30)),
            active,
        }
    }

    async fn handle(&self) -> io::Result<StackHandle> {
        let mut active = self.active.lock().await;
        if let Some(active) = &*active
            && !active.worker.is_finished()
        {
            return Ok(active.stack.clone());
        }
        let config = &self.config;
        let endpoints = tokio::time::timeout(
            self.timeout,
            resolve_addresses_via(&self.resolver, self.dns_resolver.as_deref(), &self.endpoint),
        )
        .await??;
        let mut stack = PacketStack::new(
            config.addresses.iter().map(|ip| ip.addr()).collect(),
            config.mtu,
            false,
            config.resource_limits.clone(),
        )?;
        let (endpoint, udp) = if let Some(carrier) = &self.carrier {
            let endpoint = endpoints
                .first()
                .copied()
                .ok_or(io::ErrorKind::AddrNotAvailable)?;
            let (send, recv, _) = super::detour::start(
                self.endpoint.to_string(),
                carrier.clone(),
                self.resolver.clone(),
                std::iter::once(endpoint),
                stack.drops.clone(),
            );
            (endpoint, super::device_io::Factory::detour(send, recv))
        } else {
            let mut last =
                io::Error::other("WireGuard endpoint DNS returned no reachable addresses");
            let (endpoint, socket) = endpoints
                .into_iter()
                .find_map(|endpoint| {
                    match new_outbound_udp_socket(endpoint.is_ipv6(), &self.options) {
                        Ok(socket) => Some((endpoint, socket)),
                        Err(error) => {
                            last = error;
                            None
                        }
                    }
                })
                .ok_or(last)?;
            (endpoint, super::device_io::Factory::direct(socket))
        };
        let mut peer = Peer::new(PublicKey::from(config.public_key.0));
        peer.endpoint = Some(endpoint);
        peer.preshared_key = config.pre_shared_key.as_ref().map(|k| k.0);
        peer.keepalive = (config.persistent_keepalive != 0).then_some(config.persistent_keepalive);
        peer.allowed_ips = config
            .allowed_ips
            .iter()
            .map(|net| net.to_string().parse().map_err(io::Error::other))
            .collect::<io::Result<_>>()?;
        let mut device = DeviceBuilder::new()
            .with_udp(udp)
            .with_private_key(StaticSecret::from(config.private_key.0))
            .with_peers(vec![peer])
            .with_ip_pair(
                super::device_io::IpSink {
                    sender: stack.input.clone(),
                    wake: stack.handle.wake.clone(),
                    mtu: config.mtu,
                    drops: stack.drops.clone(),
                },
                super::device_io::IpSource {
                    receiver: stack.output.take().unwrap(),
                    mtu: config.mtu,
                },
            )
            .build()
            .await
            .map_err(io::Error::other)?;
        let handle = stack.handle.clone();
        let worker = tokio::spawn(async move {
            tokio::select! { _ = device.wait() => {}, _ = &mut stack.done => {} }
            device.stop().await;
            drop(stack);
        });
        *active = Some(Active {
            stack: handle.clone(),
            worker: AbortOnDropHandle::new(worker),
        });
        Ok(handle)
    }

    async fn destinations(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Vec<SocketAddr>> {
        let candidates = if let Some(addrs) = target.resolved_addrs() {
            addrs.to_vec()
        } else {
            resolve_addresses_via(resolver, self.dns_resolver.as_deref(), target.location()).await?
        };
        let allowed = candidates
            .into_iter()
            .filter(|addr| {
                self.config
                    .addresses
                    .iter()
                    .any(|local| local.addr().is_ipv4() == addr.is_ipv4())
                    && self
                        .config
                        .allowed_ips
                        .iter()
                        .any(|net| net.contains(&addr.ip()))
            })
            .collect::<Vec<_>>();
        if allowed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard target has no allowed route",
            ));
        }
        Ok(allowed)
    }
}

#[async_trait]
impl SocketConnector for Connector {
    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let addresses = self.destinations(resolver, target).await?;
        let handle = self.handle().await?;
        let mut last = io::Error::other("WireGuard TCP connection failed");
        for address in addresses {
            match tokio::time::timeout(self.timeout, handle.connect(address)).await {
                Ok(Ok(stream)) => return Ok(Box::new(stream)),
                Ok(Err(e)) => last = e,
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let address = self.destinations(resolver, &target).await?[0];
        Ok(Box::new(self.handle().await?.open_udp(address).await?))
    }
    fn bind_interface(&self) -> Option<&str> {
        self.options.bind_interface.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientProxyConfig, Config, create_server_configs};

    #[test]
    fn repeated_wireguard_endpoints_share_the_device_and_conflicting_routes_fail_validation() {
        let wg = serde_json::json!({"address":"127.0.0.1:51820", "protocol":{
            "type":"wireguard", "private_key":"ERERERERERERERERERERERERERERERERERERERERERE=",
            "public_key":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=", "addresses":["10.0.0.2/32"]
        }});
        let compile = |second: serde_json::Value| {
            let configs: Vec<Config> = serde_json::from_value(serde_json::json!([{
                "address":"127.0.0.1:1234", "protocol":{"type":"socks"}, "rules":[
                    {"masks":"0.0.0.0/1", "action":"allow", "client_chain":wg},
                    {"masks":"128.0.0.0/1", "action":"allow", "client_chain":second}
                ]
            }]))
            .unwrap();
            create_server_configs(configs)
        };
        let mut validated = compile(wg.clone()).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut devices = Vec::new();
        validated
            .visit_clients(&mut |client| {
                if let ClientProxyConfig::Wireguard(wg) = &client.protocol {
                    devices.push(Connector::new(client, wg, resolver.clone()).active);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(devices.len(), 2);
        assert!(Arc::ptr_eq(&devices[0], &devices[1]));
        let mut conflicting = wg.clone();
        conflicting["protocol"]["mtu"] = 1300.into();
        assert!(
            compile(conflicting)
                .err()
                .unwrap()
                .to_string()
                .contains("conflicting settings")
        );
    }
}
