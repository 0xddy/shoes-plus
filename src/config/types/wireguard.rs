use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{fmt, io};

#[derive(Clone, PartialEq, Eq)]
pub struct WireguardKey(pub [u8; 32]);

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for WireguardKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for WireguardKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Parses through Value to keep rejected key material out of deserialization errors.
        let value = serde_yaml::Value::deserialize(deserializer)?;
        let bytes = value.as_str().and_then(|text| STANDARD.decode(text).ok());
        bytes
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or_else(|| {
                serde::de::Error::custom("WireGuard key must be a base64-encoded 32-byte value")
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    pub public_key: WireguardKey,
    pub allowed_ips: Vec<IpNet>,
}

impl WireguardPeer {
    pub fn validate(&self) -> io::Result<()> {
        if self.allowed_ips.is_empty() {
            return Err(io::Error::other("WireGuard peer requires allowed_ips"));
        }
        // Reject low-order points independently of the endpoint's private key.
        if x25519_dalek::x25519([42; 32], self.public_key.0) == [0; 32] {
            return Err(io::Error::other("non-contributory WireGuard public key"));
        }
        Ok(())
    }

    pub fn conflicts(&self, other: &Self) -> bool {
        self.public_key == other.public_key
            || self.allowed_ips.iter().any(|a| {
                other
                    .allowed_ips
                    .iter()
                    .any(|b| a.contains(&b.network()) || b.contains(&a.network()))
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardServerConfig {
    pub private_key: WireguardKey,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub peers: Vec<WireguardPeer>,
    #[serde(default = "default_addresses")]
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub resource_limits: super::tun::TunResourceLimits,
}

pub fn default_addresses() -> Vec<IpNet> {
    ["192.0.2.1/32", "2001:db8::1/128"]
        .map(|address| address.parse().unwrap())
        .into()
}

pub(crate) fn validate_addresses(addresses: &[IpNet]) -> io::Result<()> {
    if addresses.is_empty()
        || addresses.iter().any(|address| {
            let ip = address.addr();
            ip.is_unspecified()
                || ip.is_multicast()
                || ip.to_canonical() != ip
                || matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())
                || addresses
                    .iter()
                    .filter(|other| other.addr().is_ipv4() == ip.is_ipv4())
                    .count()
                    > 1
        })
    {
        return Err(io::Error::other(
            "WireGuard requires at most one unicast local address per family",
        ));
    }
    Ok(())
}

fn default_mtu() -> u16 {
    1420
}

impl WireguardServerConfig {
    pub fn public_key(&self) -> [u8; 32] {
        x25519_dalek::x25519(self.private_key.0, x25519_dalek::X25519_BASEPOINT_BYTES)
    }
    pub fn validate(&self) -> io::Result<()> {
        validate_addresses(&self.addresses)?;
        self.resource_limits.validate()?;
        if self.private_key.0 == [0; 32] || !(1280..=1420).contains(&self.mtu) {
            return Err(io::Error::other(
                "WireGuard requires a private key and MTU 1280..1420",
            ));
        }
        for (i, peer) in self.peers.iter().enumerate() {
            peer.validate()?;
            if peer.public_key.0 == self.public_key()
                || self.peers[..i].iter().any(|p| p.conflicts(peer))
            {
                return Err(io::Error::other(
                    "WireGuard peers have conflicting public keys or allowed IPs",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardClientConfig {
    #[cfg(unix)]
    #[serde(skip)]
    pub(crate) devices: crate::wireguard::client::Devices,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<Box<super::ClientChain>>,
    pub private_key: WireguardKey,
    pub public_key: WireguardKey,
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub pre_shared_key: Option<WireguardKey>,
    #[serde(default = "default_routes")]
    pub allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub persistent_keepalive: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub resource_limits: super::tun::TunResourceLimits,
}

fn default_routes() -> Vec<IpNet> {
    ["0.0.0.0/0", "::/0"]
        .map(|address| address.parse().unwrap())
        .into()
}

impl WireguardClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        validate_addresses(&self.addresses)?;
        self.resource_limits.validate()?;
        WireguardPeer {
            pre_shared_key: self.pre_shared_key.clone(),
            public_key: self.public_key.clone(),
            allowed_ips: self.allowed_ips.clone(),
        }
        .validate()?;
        if self.private_key.0 == [0; 32]
            || self.public_key.0
                == x25519_dalek::x25519(self.private_key.0, x25519_dalek::X25519_BASEPOINT_BYTES)
            || !(1280..=1420).contains(&self.mtu)
        {
            return Err(io::Error::other("invalid WireGuard key pair or MTU"));
        }
        Ok(())
    }
}

/// Repeated references to the same endpoint must use one Noise device. Independent
/// sockets for the same keys would cause the remote peer to roam between rules.
#[cfg(unix)]
pub(crate) fn share_clients(
    mut configs: crate::config::ValidatedConfigs,
) -> io::Result<crate::config::ValidatedConfigs> {
    use crate::config::ClientProxyConfig;
    use std::collections::{HashMap, hash_map::Entry};

    let mut devices = HashMap::new();
    configs.visit_clients(&mut |client| {
        let ClientProxyConfig::Wireguard(wg) = &client.protocol else {
            return Ok(());
        };
        let identity = (client.address.clone(), wg.private_key.0, wg.public_key.0);
        // Keep only the digest of the serialized dialer, carrier and route settings.
        let settings = blake3::hash(&serde_json::to_vec(client).map_err(io::Error::other)?);
        let ClientProxyConfig::Wireguard(wg) = &mut client.protocol else {
            unreachable!()
        };
        match devices.entry(identity) {
            Entry::Vacant(entry) => {
                entry.insert((settings, wg.devices.clone()));
            }
            Entry::Occupied(entry) => {
                let (existing, pool) = entry.get();
                if settings != *existing {
                    return Err(io::Error::other(
                        "conflicting settings for the same WireGuard endpoint and keys",
                    ));
                }
                wg.devices = pool.clone();
            }
        }
        Ok(())
    })?;
    Ok(configs)
}
