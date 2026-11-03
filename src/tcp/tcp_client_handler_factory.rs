//! Factory functions for creating TCP client handlers from config.

use std::sync::Arc;

use log::debug;

use crate::anytls::{AnyTlsClientHandler, PaddingFactory};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::config::{
    ClientProxyConfig, RuleActionConfig, RuleConfig, ShadowsocksConfig, TlsClientConfig,
    WebsocketClientConfig,
};
use crate::h2mux::H2MuxClientHandler;
use crate::http_handler::HttpTcpClientHandler;
use crate::hysteria2_client::Hysteria2TcpClientHandler;
use crate::naiveproxy::NaiveProxyTcpClientHandler;
use crate::port_forward_handler::PortForwardClientHandler;
use crate::resolver::Resolver;
use crate::rustls_config_util::create_client_config;
use crate::shadow_tls::ShadowTlsClientHandler;
use crate::shadowsocks::ShadowsocksTcpHandler;
use crate::snell::snell_handler::SnellClientHandler;
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::tcp_handler::TcpClientHandler;
use crate::tls_client_handler::TlsClientHandler;
use crate::trojan_handler::TrojanTcpHandler;
use crate::uuid_util::parse_uuid;
use crate::vless::vless_client_handler::VlessTcpClientHandler;
use crate::vmess::VmessTcpClientHandler;
use crate::websocket::WebsocketTcpClientHandler;

fn create_auth_credentials(
    username: Option<String>,
    password: Option<String>,
) -> Option<(String, String)> {
    match (&username, &password) {
        (None, None) => None,
        _ => Some((username.unwrap_or_default(), password.unwrap_or_default())),
    }
}

pub fn create_tcp_client_handler(
    client_proxy_config: ClientProxyConfig,
    default_sni_hostname: Option<String>,
    resolver: Arc<dyn Resolver>,
) -> Box<dyn TcpClientHandler> {
    match client_proxy_config {
        ClientProxyConfig::Xhttp(_) => unreachable!("XHTTP is constructed with its carrier dialer"),
        ClientProxyConfig::Wireguard(_) | ClientProxyConfig::Direct => {
            panic!("Tried to create a direct tcp client handler");
        }
        ClientProxyConfig::Http {
            username,
            password,
            resolve_hostname,
            http_version,
        } => {
            let http_resolver = if resolve_hostname {
                Some(resolver.clone())
            } else {
                None
            };
            Box::new(
                HttpTcpClientHandler::new(
                    create_auth_credentials(username, password),
                    http_resolver,
                )
                .with_version(http_version),
            )
        }
        ClientProxyConfig::Socks { username, password } => Box::new(SocksTcpClientHandler::new(
            create_auth_credentials(username, password),
        )),
        ClientProxyConfig::Shadowsocks { config, udp_mode } => match config {
            ShadowsocksConfig::Legacy { cipher, password } => Box::new(
                ShadowsocksTcpHandler::new_client(cipher, &password, udp_mode),
            ),
            ShadowsocksConfig::Aead2022 {
                cipher,
                key_bytes,
                identity_keys,
            } => Box::new(
                ShadowsocksTcpHandler::new_aead2022_client_with_identity(
                    cipher,
                    &identity_keys,
                    &key_bytes,
                    udp_mode,
                )
                .expect("Invalid shadowsocks 2022 client keys"),
            ),
        },
        ClientProxyConfig::Snell {
            config: ShadowsocksConfig::Legacy { cipher, password },
            udp_enabled,
        } => Box::new(SnellClientHandler::new(cipher, &password, udp_enabled)),
        ClientProxyConfig::Snell {
            config: ShadowsocksConfig::Aead2022 { .. },
            ..
        } => {
            panic!(
                "Snell does not support shadowsocks 2022 ciphers (checked during config validation)"
            )
        }
        ClientProxyConfig::Vless {
            user_id,
            encryption,
            vision,
            udp_enabled,
            packet_encoding,
            h2mux,
            ..
        } => {
            let handler: Box<dyn TcpClientHandler> = Box::new(
                VlessTcpClientHandler::new(&user_id, udp_enabled, packet_encoding).with_encryption(
                    (!encryption.is_disabled()).then(|| {
                        Arc::new(
                            crate::vless::encryption::ClientEncryption::new(encryption.as_str())
                                .expect("validated VLESS encryption"),
                        )
                    }),
                    vision,
                ),
            );
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ClientProxyConfig::Trojan {
            password,
            shadowsocks,
            udp_enabled,
            h2mux,
        } => {
            let handler: Box<dyn TcpClientHandler> = Box::new(
                TrojanTcpHandler::new_client_with_udp(&password, &shadowsocks, udp_enabled),
            );
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ClientProxyConfig::Hysteria2 { udp_enabled, .. } => {
            Box::new(Hysteria2TcpClientHandler::new(udp_enabled))
        }
        ClientProxyConfig::Tls(tls_client_config) => {
            let TlsClientConfig {
                key_exchange_groups,
                verify,
                use_native_roots,
                server_fingerprints,
                sni_hostname,
                alpn_protocols,
                tls_buffer_size,
                protocol,
                key,
                cert,
                vision,
            } = tls_client_config;

            let sni_hostname = if sni_hostname.is_unspecified() {
                if let Some(ref hostname) = default_sni_hostname {
                    debug!(
                        "Using default sni hostname for TLS client connection: {}",
                        hostname
                    );
                }
                default_sni_hostname
            } else {
                sni_hostname.into_option()
            };

            let key_and_cert_bytes = key.zip(cert).map(|(key, cert)| {
                // Certificates are already embedded as PEM data during config validation
                let cert_bytes = cert.as_bytes().to_vec();
                let key_bytes = key.as_bytes().to_vec();

                (key_bytes, cert_bytes)
            });

            let client_config = Arc::new(
                crate::rustls_config_util::try_client_config_with_groups(
                    verify,
                    server_fingerprints.into_vec(),
                    if matches!(
                        &*protocol,
                        ClientProxyConfig::Http {
                            http_version: crate::config::HttpVersion::H2,
                            ..
                        }
                    ) && alpn_protocols.is_unspecified()
                    {
                        vec!["h2".to_string()]
                    } else {
                        alpn_protocols.into_vec()
                    },
                    sni_hostname.is_some(),
                    key_and_cert_bytes,
                    false, // tls13_only
                    use_native_roots,
                    &key_exchange_groups,
                )
                .expect("validated TLS client config"),
            );

            let server_name = match sni_hostname {
                Some(s) => rustls::pki_types::ServerName::try_from(s).unwrap(),
                // This is unused, since enable_sni is false, but connect_with still requires a
                // parameter.
                None => "example.com".try_into().unwrap(),
            };

            if vision {
                let ClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    packet_encoding,
                    h2mux: _, // h2mux not supported with vision
                    ..
                } = protocol.as_ref()
                else {
                    // Validated when loading config
                    unreachable!();
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(TlsClientHandler::new_vision_vless(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    user_id_bytes,
                    *udp_enabled,
                    *packet_encoding,
                ))
            } else {
                let handler = create_tcp_client_handler(*protocol, None, resolver.clone());

                Box::new(TlsClientHandler::new(
                    client_config,
                    tls_buffer_size,
                    server_name,
                    handler,
                ))
            }
        }
        ClientProxyConfig::Reality {
            public_key,
            mldsa65_verify,
            short_id,
            sni_hostname,
            cipher_suites,
            vision,
            protocol,
        } => {
            let mldsa65_verify = mldsa65_verify
                .as_deref()
                .map(crate::reality::decode_mldsa65_verify)
                .transpose()
                .expect("validated REALITY verify key");
            // Decode public key from base64url
            let public_key_bytes =
                crate::reality::decode_public_key(&public_key).expect("Invalid REALITY public key");

            // Decode short ID from hex string
            let short_id_bytes =
                crate::reality::decode_short_id(&short_id).expect("Invalid REALITY short_id");

            // Determine SNI hostname
            let sni_hostname = sni_hostname.or(default_sni_hostname.clone());
            let server_name = match sni_hostname {
                Some(s) => rustls::pki_types::ServerName::try_from(s)
                    .unwrap()
                    .to_owned(),
                None => {
                    panic!("REALITY client requires sni_hostname to be specified");
                }
            };

            let cipher_suites = cipher_suites.into_vec();

            if vision {
                let ClientProxyConfig::Vless {
                    user_id,
                    udp_enabled,
                    packet_encoding,
                    h2mux: _, // h2mux not supported with vision
                    ..
                } = protocol.as_ref()
                else {
                    unreachable!("Vision requires VLESS (should be validated during config load)")
                };
                let user_id_bytes = parse_uuid(user_id)
                    .expect("Invalid user_id UUID")
                    .into_boxed_slice();
                Box::new(
                    crate::reality_client_handler::RealityClientHandler::new_vision_vless(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        user_id_bytes,
                        *udp_enabled,
                        *packet_encoding,
                    )
                    .with_mldsa65_verify(mldsa65_verify),
                )
            } else {
                let inner_handler = create_tcp_client_handler(*protocol, None, resolver.clone());
                Box::new(
                    crate::reality_client_handler::RealityClientHandler::new(
                        public_key_bytes,
                        short_id_bytes,
                        server_name,
                        cipher_suites,
                        inner_handler,
                    )
                    .with_mldsa65_verify(mldsa65_verify),
                )
            }
        }
        ClientProxyConfig::ShadowTls {
            password,
            sni_hostname,
            protocol,
        } => {
            let sni_hostname = sni_hostname.or(default_sni_hostname);
            let enable_sni = sni_hostname.is_some();

            let server_name = match sni_hostname {
                Some(s) => rustls::pki_types::ServerName::try_from(s).unwrap(),
                None => "example.com".try_into().unwrap(), // Fallback
            };

            // Create TLS config for ShadowTLS - must be TLS 1.3 only.
            // ShadowTLS v3 requires TLS 1.3: we modify the ClientHello session_id to embed
            // an HMAC tag, and rustls doesn't validate session_id echo for TLS 1.3 ServerHello.
            // TLS 1.2 would fail anyway (no supported_versions extension), but restricting
            // here provides defense in depth and fails fast at the TLS level.
            let client_config = Arc::new(create_client_config(
                false,      // No WebPKI verification needed for ShadowTLS
                Vec::new(), // No fingerprints
                Vec::new(), // No ALPN
                enable_sni, // Enable SNI if hostname provided
                None,       // No client cert
                true,       // tls13_only - required for ShadowTLS v3
                false,      // ShadowTLS deliberately skips PKI verification
            ));

            let handler = create_tcp_client_handler(*protocol, None, resolver.clone());

            Box::new(ShadowTlsClientHandler::new(
                password,
                client_config,
                server_name,
                handler,
            ))
        }
        ClientProxyConfig::Vmess {
            cipher,
            user_id,
            udp_enabled,
            h2mux,
        } => {
            let handler: Box<dyn TcpClientHandler> =
                Box::new(VmessTcpClientHandler::new(&cipher, &user_id, udp_enabled));
            if let Some(h2mux_config) = h2mux {
                Box::new(H2MuxClientHandler::new(
                    Arc::from(handler),
                    h2mux_config.to_options(),
                ))
            } else {
                handler
            }
        }
        ClientProxyConfig::Websocket(websocket_client_config) => {
            let WebsocketClientConfig {
                matching_path,
                matching_headers,
                ping_type,
                protocol,
            } = websocket_client_config;

            let handler = create_tcp_client_handler(*protocol, None, resolver.clone());

            Box::new(WebsocketTcpClientHandler::new(
                matching_path,
                matching_headers.map(|h| h.into_iter().collect()),
                ping_type,
                handler,
            ))
        }
        ClientProxyConfig::PortForward => Box::new(PortForwardClientHandler),
        ClientProxyConfig::Anytls {
            password,
            udp_enabled,
            padding_scheme,
        } => {
            let padding = match padding_scheme {
                Some(lines) => {
                    let scheme = lines.join("\n");
                    Arc::new(
                        PaddingFactory::new(scheme.as_bytes())
                            .expect("Invalid padding scheme in AnyTLS config"),
                    )
                }
                None => PaddingFactory::default_factory(),
            };
            Box::new(AnyTlsClientHandler::new(password, padding, udp_enabled))
        }
        ClientProxyConfig::Naiveproxy {
            username,
            password,
            padding,
        } => Box::new(NaiveProxyTcpClientHandler::new(
            &username, &password, padding,
        )),
    }
}

pub fn create_tcp_client_proxy_selector(
    rules: Vec<RuleConfig>,
    resolver: Arc<dyn Resolver>,
) -> ClientProxySelector {
    create_tcp_client_proxy_selector_with_sniff_policy(rules, resolver, None)
}

pub fn create_tcp_client_proxy_selector_with_sniff_policy(
    rules: Vec<RuleConfig>,
    resolver: Arc<dyn Resolver>,
    sniff_policy: Option<bool>,
) -> ClientProxySelector {
    let rules = rules
        .into_iter()
        .map(|rule_config| {
            let RuleConfig {
                masks,
                match_config,
                action,
            } = rule_config;
            let connect_action = match action {
                RuleActionConfig::Allow {
                    override_address,
                    client_chains,
                    client_chain_selection,
                } => {
                    let chain_group =
                        crate::tcp::chain_builder::build_client_chain_group_with_selection(
                            client_chains,
                            client_chain_selection,
                            resolver.clone(),
                        );
                    ConnectAction::new_allow(override_address, chain_group)
                }
                RuleActionConfig::Block => ConnectAction::new_block(),
            };
            match match_config {
                Some(match_config) => ConnectRule::try_with_match_config(
                    masks.into_vec(),
                    match_config,
                    connect_action,
                )
                .expect("route match config was validated while loading configuration"),
                None => ConnectRule::new(masks.into_vec(), connect_action),
            }
        })
        .collect::<Vec<_>>();
    ClientProxySelector::with_sniff_policy(rules, sniff_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::NativeResolver;

    #[test]
    fn selector_factory_preserves_explicit_sniff_policy() {
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());

        let legacy =
            create_tcp_client_proxy_selector(vec![RuleConfig::default()], Arc::clone(&resolver));
        assert_eq!(legacy.sniff_policy(), None);
        assert!(!legacy.needs_tcp_sniff());

        for enabled in [true, false] {
            let selector = create_tcp_client_proxy_selector_with_sniff_policy(
                vec![RuleConfig::default()],
                Arc::clone(&resolver),
                Some(enabled),
            );
            assert_eq!(selector.sniff_policy(), Some(enabled));
            assert_eq!(selector.needs_tcp_sniff(), enabled);
        }
    }
}
