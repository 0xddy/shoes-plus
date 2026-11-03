//! Scoped synthetic DNS identities. Real outbound resolution remains separate.

mod context;
mod options;
mod pool;
mod responder;
mod stream;

#[cfg(test)]
mod tests;

pub use context::{FakeDnsContext, FakeDnsResolver};
pub use options::{FakeIpConfig, FakeIpOptions, HttpsRecords, MissingFamily};
pub use pool::FakeIpPool;
pub(crate) use responder::response;
pub use responder::{DnsDecision, FakeDnsResponder};

/// DNS interception uses a terminal chain so all ingress protocols keep their
/// normal connection, accounting and cancellation paths.
pub(crate) fn dns_chain() -> &'static crate::client_proxy_chain::ClientChainGroup {
    use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
    static GROUP: std::sync::LazyLock<ClientChainGroup> = std::sync::LazyLock::new(|| {
        ClientChainGroup::new(vec![ClientProxyChain::new(
            vec![InitialHopEntry::Direct(Box::new(DnsConnector))],
            vec![],
        )])
    });
    &GROUP
}

#[derive(Debug)]
struct DnsConnector;

#[async_trait::async_trait]
impl crate::tcp::socket_connector::SocketConnector for DnsConnector {
    async fn connect(
        &self,
        resolver: &std::sync::Arc<dyn crate::resolver::Resolver>,
        _: &crate::address::ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        resolver
            .fake_dns_context()
            .map(|context| context.tcp_stream())
            .ok_or_else(|| std::io::Error::other("missing fake DNS context"))
    }
    async fn connect_udp_bidirectional(
        &self,
        resolver: &std::sync::Arc<dyn crate::resolver::Resolver>,
        _: crate::address::ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        resolver
            .fake_dns_context()
            .map(|context| context.udp_stream())
            .ok_or_else(|| std::io::Error::other("missing fake DNS context"))
    }
}
