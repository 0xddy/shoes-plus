//! ProxyConnectorImpl - Implementation of ProxyConnector trait.
//!
//! Handles protocol setup for proxy connections on existing streams.
//! Created from the protocol-related fields of a ClientConfig.

use std::sync::Arc;

use async_trait::async_trait;
use log::debug;

use super::proxy_connector::ProxyConnector;
use super::tcp_client_handler_factory::create_tcp_client_handler;
use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::config::ClientConfig;
use crate::resolver::Resolver;
use crate::tcp::tcp_handler::{TcpClientHandler, TcpClientSetupResult};

/// Implementation of ProxyConnector for proxy protocol setup.
///
/// Created from the protocol-related fields of a ClientConfig:
/// - `protocol`
/// - `address`
///
/// This connector only wraps protocols on existing streams - it does not
/// create socket connections. Socket creation is handled by SocketConnector.
#[derive(Debug)]
pub struct ProxyConnectorImpl {
    xhttp: Option<Arc<crate::xhttp::client::Client>>,
    location: NetLocation,
    dns_resolver: Option<String>,
    requires_literal_udp_target: bool,
    client_handler: Box<dyn TcpClientHandler>,
}

impl ProxyConnectorImpl {
    /// Create a ProxyConnector from a ClientConfig's protocol-related fields.
    ///
    /// Returns None for direct protocol (direct has no ProxyConnector).
    pub fn from_config(config: ClientConfig, resolver: Arc<dyn Resolver>) -> Option<Self> {
        if config.protocol.is_direct() {
            return None;
        }

        let default_sni_hostname = config.address.address().hostname().map(ToString::to_string);

        let requires_literal_udp_target = config.protocol.requires_literal_udp_target();
        let (xhttp, client_handler) =
            match crate::xhttp::connector::build(&config, resolver.clone())
                .expect("validated XHTTP transport")
            {
                Some((client, handler)) => (Some(client), handler),
                None => (
                    None,
                    create_tcp_client_handler(config.protocol, default_sni_hostname, resolver),
                ),
            };
        Some(Self {
            xhttp,
            location: config.address,
            dns_resolver: config.dns_resolver,
            requires_literal_udp_target,
            client_handler,
        })
    }

    /// Create a ProxyConnector directly from components.
    #[cfg(test)]
    pub fn new(location: NetLocation, handler: Box<dyn TcpClientHandler>) -> Self {
        Self {
            xhttp: None,
            location,
            dns_resolver: None,
            requires_literal_udp_target: false,
            client_handler: handler,
        }
    }
}

#[async_trait]
impl ProxyConnector for ProxyConnectorImpl {
    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        self.client_handler.prepare_target(target, resolver).await
    }
    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        if self.xhttp.is_some() {
            return Ok(None);
        }
        self.client_handler.try_reuse_tcp_stream(target).await
    }
    fn xhttp_client(&self) -> Option<&Arc<crate::xhttp::client::Client>> {
        self.xhttp.as_ref()
    }
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn dns_resolver(&self) -> Option<&str> {
        self.dns_resolver.as_deref()
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.client_handler.supports_udp_over_tcp()
    }

    fn supports_native_udp(&self) -> bool {
        self.client_handler.supports_native_udp()
    }

    fn requires_literal_udp_target(&self) -> bool {
        self.requires_literal_udp_target
    }

    fn needs_handshake_for_write(&self) -> bool {
        self.client_handler.needs_handshake_for_write()
    }

    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        debug!(
            "[ProxyConnector] setup_tcp_stream: {} -> {}",
            self.location, target
        );
        self.client_handler
            .setup_client_tcp_stream(stream, target.clone())
            .await
    }

    async fn setup_udp_bidirectional(
        &self,
        stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        debug!(
            "[ProxyConnector] setup_udp_bidirectional: {} -> {}",
            self.location, target
        );
        self.client_handler
            .setup_client_udp_bidirectional(stream, target)
            .await
    }

    async fn setup_native_udp(
        &self,
        stream: Box<dyn AsyncMessageStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        debug!(
            "[ProxyConnector] setup_native_udp: {} -> {}",
            self.location, target
        );
        self.client_handler
            .setup_client_native_udp(stream, target)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientProxyConfig;
    use crate::resolver::NativeResolver;
    use std::net::{IpAddr, Ipv4Addr};

    fn mock_resolver() -> Arc<dyn Resolver> {
        Arc::new(NativeResolver::new())
    }

    #[test]
    fn test_from_direct_config_returns_none() {
        let config = ClientConfig::default();
        assert!(config.protocol.is_direct());
        assert!(ProxyConnectorImpl::from_config(config, mock_resolver()).is_none());
    }

    #[test]
    fn test_from_proxy_config_returns_some() {
        let config = ClientConfig {
            address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1080),
            protocol: ClientProxyConfig::Socks {
                username: None,
                password: None,
            },
            ..Default::default()
        };
        let connector = ProxyConnectorImpl::from_config(config, mock_resolver());
        assert!(connector.is_some());
        let connector = connector.unwrap();
        assert_eq!(connector.proxy_location().port(), 1080);
    }
}
