use std::{
    collections::{BTreeMap, HashSet},
    io,
};

use serde::{Deserialize, Serialize};

use super::{ClientProxyConfig, ServerProxyConfig};
use crate::option_util::OneOrSome;

pub(crate) const MAX_PADDING_BYTES: u32 = 65536;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpVersion {
    #[default]
    Auto,
    H1,
    H2,
    H3,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum XhttpRange {
    Number(i64),
    Range(String),
}

impl Default for XhttpRange {
    fn default() -> Self {
        Self::Number(0)
    }
}

impl XhttpRange {
    pub fn bounds(&self, default: (u32, u32), allow_disable: bool) -> io::Result<(u32, u32)> {
        let (min, max) = match self {
            Self::Number(n) => (*n, *n),
            Self::Range(value) => {
                if let Ok(n) = value.parse::<i64>() {
                    (n, n)
                } else {
                    let (min, max) = value
                        .split_once('-')
                        .ok_or_else(|| invalid("expected integer or min-max range"))?;
                    (
                        min.parse().map_err(|_| invalid("invalid range minimum"))?,
                        max.parse().map_err(|_| invalid("invalid range maximum"))?,
                    )
                }
            }
        };
        if min == 0 && max == 0 {
            return Ok(default);
        }
        if allow_disable && min == -1 && max == -1 {
            return Ok((0, 0));
        }
        if min < 0 || max < min || max > u32::MAX as i64 {
            return Err(invalid("invalid XHTTP range"));
        }
        Ok((min as u32, max as u32))
    }
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate_path_and_host(path: &str, host: Option<&str>) -> io::Result<()> {
    crate::xhttp::wire::Path::new(path)?;
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        host.parse::<http::uri::Authority>()
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn conflicts_with_framing(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "keep-alive"
            | "proxy-connection"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "referer"
    )
}

fn validate_header_names<'a>(
    field: &str,
    names: impl IntoIterator<Item = &'a String>,
) -> io::Result<()> {
    let mut seen = HashSet::new();
    for name in names {
        let name = http::HeaderName::try_from(name).map_err(io::Error::other)?;
        if name == http::header::HOST {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include Host; use host instead"
            )));
        }
        if conflicts_with_framing(&name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include transport framing headers"
            )));
        }
        if !seen.insert(name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot repeat a header name"
            )));
        }
    }
    Ok(())
}

fn validate_header_values<'a>(
    field: &str,
    values: impl IntoIterator<Item = &'a String>,
) -> io::Result<()> {
    for value in values {
        http::HeaderValue::try_from(value).map_err(io::Error::other)?;
        // HTTP/1 receivers strip edge whitespace and HTTP/2 and HTTP/3 forbid it,
        // so such a value never arrives as configured.
        if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
            return Err(invalid(&format!(
                "XHTTP {field} values cannot start or end with whitespace"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpLimits {
    pub max_sessions: Option<usize>,
    pub max_pending_sessions: Option<usize>,
    pub max_buffered_bytes: Option<usize>,
    pub max_session_buffered_bytes: Option<usize>,
    pub max_requests_per_connection: usize,
    pub max_requests_per_session: Option<usize>,
    pub max_requests: Option<usize>,
    pub h2_stream_window_bytes: usize,
    pub h2_connection_window_bytes: usize,
    pub setup_timeout_secs: u64,
    pub packet_timeout_secs: u64,
    pub response_header_timeout_secs: u64,
}

impl Default for XhttpLimits {
    fn default() -> Self {
        Self {
            max_sessions: None,
            max_pending_sessions: None,
            max_buffered_bytes: None,
            max_session_buffered_bytes: None,
            max_requests_per_connection: 250,
            max_requests_per_session: None,
            max_requests: None,
            h2_stream_window_bytes: 4 * 1024 * 1024,
            h2_connection_window_bytes: 8 * 1024 * 1024,
            setup_timeout_secs: 60,
            packet_timeout_secs: 300,
            response_header_timeout_secs: 60,
        }
    }
}

impl XhttpLimits {
    pub(crate) fn session_byte_limit(&self) -> Option<usize> {
        // Packet admission needs bounded predecessor headroom when bytes are capped globally.
        self.max_session_buffered_bytes.or_else(|| {
            self.max_buffered_bytes
                .map(|limit| limit.min(4 * 1024 * 1024))
        })
    }

    pub(crate) fn session_request_limit(&self) -> Option<usize> {
        self.max_requests_per_session
            .or(self.max_requests.map(|_| 128))
    }

    pub(crate) fn h2_windows(&self) -> (u32, u32) {
        let stream_window = self
            .h2_stream_window_bytes
            .min(self.session_byte_limit().unwrap_or(usize::MAX))
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX)) as u32;
        // HTTP/2 starts every connection with at least 65535 bytes of credit.
        let connection_window = self
            .h2_connection_window_bytes
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX))
            .max(65535) as u32;
        (stream_window, connection_window)
    }

    pub(crate) fn request_limit(&self) -> usize {
        self.max_requests_per_connection
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.max_requests_per_session.is_some_and(|limit| limit < 2) {
            return Err(invalid("XHTTP session request limit must be at least 2"));
        }
        for (name, limit) in [
            ("max_sessions", self.max_sessions),
            ("max_pending_sessions", self.max_pending_sessions),
            ("max_buffered_bytes", self.max_buffered_bytes),
            (
                "max_session_buffered_bytes",
                self.max_session_buffered_bytes,
            ),
            ("max_requests", self.max_requests),
        ] {
            if limit == Some(0) {
                return Err(invalid(&format!(
                    "XHTTP limits.{name} must be positive; omit it for unlimited"
                )));
            }
        }
        if [
            self.max_requests_per_connection,
            self.h2_stream_window_bytes,
            self.h2_connection_window_bytes,
        ]
        .contains(&0)
            || [
                self.setup_timeout_secs,
                self.packet_timeout_secs,
                self.response_header_timeout_secs,
            ]
            .contains(&0)
            || self.max_requests_per_connection > u32::MAX as usize
            || self.max_requests_per_connection > tokio::sync::Semaphore::MAX_PERMITS
            || self.h2_stream_window_bytes > i32::MAX as usize
            || self.h2_connection_window_bytes > i32::MAX as usize
            || self.h2_connection_window_bytes < 65535
        {
            return Err(invalid(
                "XHTTP limits must be positive and request count must fit u32",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpPool {
    pub max_connections: usize,
    pub max_h1_connections: usize,
    pub idle_timeout_secs: u64,
}

impl Default for XhttpPool {
    fn default() -> Self {
        Self {
            max_connections: 3,
            max_h1_connections: 64,
            idle_timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpClientConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default)]
    pub http_version: XhttpVersion,
    #[serde(default)]
    pub x_padding_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_each_post_bytes: XhttpRange,
    #[serde(default)]
    pub sc_min_posts_interval_ms: XhttpRange,
    #[serde(default)]
    pub no_grpc_header: bool,
    #[serde(default = "default_download_idle_timeout_secs")]
    pub download_idle_timeout_secs: u64,
    #[serde(default = "default_packet_pipeline_depth")]
    pub packet_pipeline_depth: usize,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: XhttpLimits,
    #[serde(default)]
    pub pool: XhttpPool,
    pub protocol: Box<ClientProxyConfig>,
}

fn default_download_idle_timeout_secs() -> u64 {
    15 * 60
}

fn default_packet_pipeline_depth() -> usize {
    30
}

impl XhttpClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref())?;
        self.limits.validate()?;
        if self.download_idle_timeout_secs == 0 {
            return Err(invalid("XHTTP download idle timeout must be positive"));
        }
        if self.packet_pipeline_depth == 0 {
            return Err(invalid("XHTTP packet pipeline depth must be positive"));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        let (min, _) = self
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)?;
        self.sc_min_posts_interval_ms.bounds((30, 30), false)?;
        if min == 0
            || self.pool.max_connections == 0
            || self.pool.max_h1_connections == 0
            || self.pool.max_h1_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.pool.idle_timeout_secs == 0
        {
            return Err(invalid(
                "XHTTP packet size and pool limits must be positive",
            ));
        }
        if self.protocol.is_direct() {
            return Err(invalid("direct cannot be an XHTTP inner protocol"));
        }
        validate_header_names("headers", self.headers.keys())?;
        validate_header_values("headers", self.headers.values())?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpServerConfig {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub matching_headers: BTreeMap<String, OneOrSome<String>>,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default)]
    pub http_version: XhttpVersion,
    #[serde(default)]
    pub x_padding_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_each_post_bytes: XhttpRange,
    #[serde(default)]
    pub sc_max_buffered_posts: usize,
    #[serde(default)]
    pub sc_stream_up_server_secs: XhttpRange,
    #[serde(default)]
    pub server_max_header_bytes: usize,
    #[serde(default)]
    pub no_sse_header: bool,
    #[serde(default)]
    pub limits: XhttpLimits,
    pub protocol: Box<ServerProxyConfig>,
}

impl XhttpServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref())?;
        validate_header_names("matching_headers", self.matching_headers.keys())?;
        validate_header_values(
            "matching_headers",
            self.matching_headers.values().flat_map(OneOrSome::iter),
        )?;
        if contains_server(&self.protocol) {
            return Err(invalid("nested XHTTP is not supported"));
        }
        self.limits.validate()?;
        if self.mode != XhttpMode::StreamOne
            && self.limits.max_requests.is_some_and(|limit| limit < 2)
        {
            return Err(invalid(
                "XHTTP split server modes require at least two aggregate requests",
            ));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        let (min, max) = self
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)?;
        if min == 0 {
            return Err(invalid("XHTTP packet size must be positive"));
        }
        if matches!(self.mode, XhttpMode::Auto | XhttpMode::PacketUp) {
            if self
                .limits
                .session_byte_limit()
                .is_some_and(|limit| max as usize > limit)
            {
                return Err(invalid(
                    "XHTTP maximum packet size exceeds the session byte budget",
                ));
            }
            if self
                .limits
                .max_buffered_bytes
                .is_some_and(|limit| max as usize > limit)
            {
                return Err(invalid(
                    "XHTTP maximum packet size exceeds the global byte budget",
                ));
            }
        }
        self.sc_stream_up_server_secs.bounds((20, 80), true)?;
        Ok(())
    }

    pub(crate) fn tls_alpn(
        &self,
        protocols: &crate::option_util::NoneOrSome<String>,
    ) -> io::Result<Vec<String>> {
        let allowed: &[&str] = match self.http_version {
            XhttpVersion::Auto => &["h2", "http/1.1"],
            XhttpVersion::H1 => &["http/1.1"],
            XhttpVersion::H2 => &["h2"],
            XhttpVersion::H3 => return Err(invalid("H3 requires QUIC transport")),
        };
        if protocols.is_unspecified() {
            return Ok(allowed
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect());
        }
        let protocols = protocols.clone().into_vec();
        if protocols
            .iter()
            .any(|protocol| !allowed.contains(&protocol.as_str()))
            || (protocols.is_empty() && self.http_version == XhttpVersion::H2)
        {
            return Err(invalid("XHTTP TLS ALPN conflicts with HTTP version"));
        }
        Ok(protocols)
    }
    pub fn header_limit(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            8192
        } else {
            self.server_max_header_bytes
        }
    }
    pub fn buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts == 0 {
            30
        } else {
            self.sc_max_buffered_posts
        }
    }
}

pub(crate) fn contains_server(protocol: &ServerProxyConfig) -> bool {
    match protocol {
        ServerProxyConfig::Xhttp(_) => true,
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            tls_targets.values().any(|t| contains_server(&t.protocol))
                || default_tls_target
                    .as_ref()
                    .is_some_and(|t| contains_server(&t.protocol))
                || shadowtls_targets
                    .values()
                    .any(|t| contains_server(&t.protocol))
                || reality_targets
                    .values()
                    .any(|t| contains_server(&t.protocol))
        }
        ServerProxyConfig::Websocket { targets } => {
            targets.iter().any(|t| contains_server(&t.protocol))
        }
        _ => false,
    }
}

pub(crate) fn validate_server_transport(
    protocol: &ServerProxyConfig,
    transport: &super::Transport,
) -> io::Result<()> {
    match protocol {
        ServerProxyConfig::Xhttp(config) => {
            let quic = *transport == super::Transport::Quic;
            if (quic && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3))
                || (!quic && config.http_version == XhttpVersion::H3)
            {
                return Err(invalid(
                    "XHTTP HTTP version does not match listener transport",
                ));
            }
        }
        ServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            if *transport == super::Transport::Quic && contains_server(protocol) {
                return Err(invalid("QUIC XHTTP must be a top-level protocol"));
            }
            for target in tls_targets.values() {
                if let ServerProxyConfig::Xhttp(config) = &target.protocol {
                    config.tls_alpn(&target.alpn_protocols)?;
                }
                validate_server_transport(&target.protocol, transport)?;
            }
            if let Some(target) = default_tls_target {
                if let ServerProxyConfig::Xhttp(config) = &target.protocol {
                    config.tls_alpn(&target.alpn_protocols)?;
                }
                validate_server_transport(&target.protocol, transport)?;
            }
            for target in shadowtls_targets.values() {
                if contains_server(&target.protocol) {
                    return Err(invalid("ShadowTLS cannot wrap XHTTP"));
                }
                validate_server_transport(&target.protocol, transport)?;
            }
            for target in reality_targets.values() {
                if let ServerProxyConfig::Xhttp(config) = &target.protocol
                    && !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H2)
                {
                    return Err(invalid("REALITY XHTTP requires H2"));
                }
                validate_server_transport(&target.protocol, transport)?;
            }
        }
        ServerProxyConfig::Websocket { targets } => {
            if contains_server(protocol) {
                return Err(invalid("WebSocket cannot wrap XHTTP"));
            }
            for target in targets.iter() {
                validate_server_transport(&target.protocol, transport)?;
            }
        }
        _ => {}
    }
    Ok(())
}
