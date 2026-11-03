//! Resolver that tries multiple DNS servers in order until one succeeds.

use hickory_resolver::proto::op::ResponseCode;
use std::fmt::Debug;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use crate::address::NetLocation;
use crate::dns::no_addresses::no_addresses_error;
use crate::resolver::Resolver;

/// Resolver that tries multiple DNS servers in order until one succeeds.
pub struct CompositeResolver {
    resolvers: Vec<Arc<dyn Resolver>>,
}

impl Debug for CompositeResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeResolver")
            .field("count", &self.resolvers.len())
            .finish()
    }
}

impl CompositeResolver {
    fn exchange_inner(
        &self,
        request: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> crate::resolver::DnsExchangeFuture {
        let resolvers = self.resolvers.clone();
        Box::pin(async move {
            let mut last =
                std::io::Error::new(std::io::ErrorKind::NotFound, "no DNS resolvers configured");
            let mut retained_setup = false;
            let mut truncated = None;
            for resolver in resolvers {
                if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                    last =
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS exchange timed out");
                    break;
                }
                let exchange = match deadline {
                    Some(deadline) => resolver.exchange_with_deadline(request.clone(), deadline),
                    None => resolver.exchange(request.clone()),
                };
                match exchange.await {
                    Ok(response) => {
                        let message = super::message::decode(&response);
                        if message
                            .as_ref()
                            .is_ok_and(|message| message.metadata.truncation)
                        {
                            truncated.get_or_insert(response);
                        } else if truncated.is_none()
                            || message.is_ok_and(|message| {
                                matches!(
                                    message.metadata.response_code,
                                    ResponseCode::NoError | ResponseCode::NXDomain
                                )
                            })
                        {
                            return Ok(response);
                        }
                    }
                    Err(error) => {
                        retained_setup |= crate::resolver::dns_setup_pending(&error);
                        last = error;
                    }
                }
            }
            if let Some(response) = truncated {
                Ok(response)
            } else if retained_setup {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    crate::resolver::DnsSetupPending,
                ))
            } else {
                Err(last)
            }
        })
    }
    pub fn new(resolvers: Vec<Arc<dyn Resolver>>) -> Self {
        Self { resolvers }
    }
}

impl Resolver for CompositeResolver {
    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        self.exchange_inner(request, None)
    }
    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> crate::resolver::DnsExchangeFuture {
        self.exchange_inner(request, Some(deadline))
    }
    fn resolve_location(
        &self,
        location: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        let resolvers = self.resolvers.clone();
        let location = location.clone();

        Box::pin(async move {
            let mut last_error = None;

            for (i, resolver) in resolvers.iter().enumerate() {
                match resolver.resolve_location(&location).await {
                    Ok(addrs) if !addrs.is_empty() => {
                        if i > 0 {
                            log::debug!(
                                "CompositeResolver: resolved {} via resolver #{} ({:?}) after {} failures",
                                location,
                                i,
                                resolver,
                                i
                            );
                        }
                        return Ok(addrs);
                    }
                    Ok(_) => {
                        log::debug!(
                            "CompositeResolver: resolver #{} ({:?}) returned empty for {}, trying next",
                            i,
                            resolver,
                            location
                        );
                        last_error = Some(no_addresses_error("empty response".to_owned()));
                    }
                    Err(e) => {
                        log::debug!(
                            "CompositeResolver: resolver #{} ({:?}) failed for {}: {}, trying next",
                            i,
                            resolver,
                            location,
                            e
                        );
                        last_error = Some(e);
                    }
                }
            }

            Err(last_error.unwrap_or_else(|| std::io::Error::other("no DNS resolvers configured")))
        })
    }

    fn result_cache_ttl(&self) -> Option<Duration> {
        let mut effective = None;
        for resolver in &self.resolvers {
            let ttl = resolver.result_cache_ttl()?;
            effective = Some(effective.map_or(ttl, |current: Duration| current.min(ttl)));
        }
        effective.or(Some(Duration::from_secs(60 * 60)))
    }
}
