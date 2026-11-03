//! DNS resolver module with configurable DNS servers.
//!
//! Supports:
//! - System resolver (NativeResolver)
//! - UDP DNS
//! - TCP DNS
//! - DNS-over-TLS (DoT) - requires `hickory-tls` feature
//! - DNS-over-HTTPS (DoH) - requires `hickory-https` feature
//!
//! TCP-based protocols (tcp://, tls://, https://) support routing through
//! proxy chains via the ProxyRuntimeProvider.

mod builder;
mod client_subnet;
mod composite_resolver;
mod exchange;
pub mod fake_ip;
pub(crate) mod guard;
mod hickory_resolver;
mod message;
pub(crate) mod no_addresses;
mod parsed;
mod policy;
mod predefined;
mod proxy_runtime;
mod query_cache;
mod system_config;
mod system_resolver;

#[allow(unused_imports)]
pub use builder::{DnsRegistry, build_dns_registry, build_dns_registry_with_policy_state};
pub use client_subnet::DnsClientSubnet;
pub use parsed::{IpStrategy, ParsedDnsUrl};
#[allow(unused_imports)]
pub use policy::{
    DnsPolicyError, DnsPolicyFailure, DnsPredefinedResponse, DnsRcode, DnsRejectMethod,
    PolicyAction, PolicyLimits, PolicyResolver, PolicyRuleSpec, PolicyStateRegistry,
};
pub use predefined::parse_predefined_lookup_addresses;
// The Shoes binary mirrors the library modules directly, so embedding-only public
// exports appear unused in that duplicate crate even though shoes-engine consumes them.
#[allow(unused_imports)]
pub use query_cache::{
    DNS_QUERY_CACHE_CAPACITY, DnsCachePolicy, DnsCachedOutcome, DnsExchangeResponse, DnsQueryCache,
    DnsQuestion, DnsQuestionType, is_dns_nx_domain_error,
};

#[cfg(test)]
pub(crate) async fn bind_tcp_and_udp() -> (tokio::net::TcpListener, tokio::net::UdpSocket) {
    let ip = std::net::Ipv4Addr::LOCALHOST;
    // Windows can reserve UDP ports independently of TCP. Let UDP choose first
    // and keep a short window of rejected ports while retrying the TCP bind.
    let mut rejected = std::collections::VecDeque::new();
    for _ in 0..1024 {
        let udp = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
        let address = udp.local_addr().unwrap();
        match tokio::net::TcpListener::bind(address).await {
            Ok(tcp) => return (tcp, udp),
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse
                    || (cfg!(windows) && error.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                if rejected.len() == 64 {
                    rejected.pop_front();
                }
                rejected.push_back(udp);
            }
            Err(error) => panic!("binding TCP {address}: {error}"),
        }
    }
    panic!("could not bind a shared ephemeral TCP/UDP port")
}
