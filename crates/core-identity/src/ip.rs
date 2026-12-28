use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::keys::{NetworkId, NodeId};

const IP_DERIVE_DOMAIN: &[u8] = b"veilmesh-ip-v1";

/// IPv4 CIDR block validated to `8 <= prefix_len <= 24` with host bits masked to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub const CGNAT: Self = Self {
        network: Ipv4Addr::new(100, 64, 0, 0),
        prefix_len: 10,
    };

    pub const VEILMESH_DEFAULT: Self = Self {
        network: Ipv4Addr::new(10, 196, 0, 0),
        prefix_len: 16,
    };

    /// Parse an IPv4 CIDR string such as `"10.196.0.0/16"`, validating `8 <= prefix_len <= 24`
    /// and masking host bits to zero.
    pub fn parse_cidr(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (addr_str, prefix_str) = trimmed
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{trimmed}': missing '/'"))?;
        if prefix_str.contains('/') {
            return Err(format!("invalid CIDR '{trimmed}': multiple '/'"));
        }
        let ip: Ipv4Addr = addr_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid IPv4 address in CIDR '{trimmed}': {e}"))?;
        let prefix_len: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|e| format!("invalid prefix length in CIDR '{trimmed}': {e}"))?;
        if !(8..=24).contains(&prefix_len) {
            return Err(format!(
                "invalid CIDR '{trimmed}': prefix_len must be between 8 and 24 (got {prefix_len})"
            ));
        }
        let mask = u32::MAX << (32 - prefix_len);
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix_len.min(32))
        };
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    pub fn to_string_repr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Deterministic dual-stack virtual addresses derived from `(NetworkId, NodeId)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtualAddrs {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl VirtualAddrs {
    /// Derive stable IPv4 (`100.64.0.0/10`) and IPv6 (`fd00::/8`) addresses.
    pub fn derive(network_id: &NetworkId, node_id: &NodeId) -> Self {
        Self::derive_in_cidr(network_id, node_id, Ipv4Cidr::CGNAT)
    }

    /// Derive stable IPv4 (within `cidr`) and IPv6 (`fd00::/8`) addresses.
    pub fn derive_in_cidr(network_id: &NetworkId, node_id: &NodeId, cidr: Ipv4Cidr) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(IP_DERIVE_DOMAIN);
        hasher.update(network_id.as_bytes());
        hasher.update(node_id.as_bytes());
        let digest = hasher.finalize();
        let b = digest.as_bytes();

        let prefix = cidr.prefix_len.clamp(8, 24);
        let net_mask = u32::MAX << (32 - prefix);
        let host_mask = !net_mask;
        let net_u32 = u32::from(cidr.network) & net_mask;

        // Avoid .0 and .255 in the final octet for maximum OS/gateway compatibility.
        // With 8 <= prefix <= 24 and final octet in 1..=254, host bits are never all-0 or all-1.
        let last_octet = (b[2] % 254) + 1;
        let mut host = u32::from_be_bytes([0, b[0], b[1], last_octet]) & host_mask;
        if host == 0 || host == host_mask {
            host = 1;
        }
        let ipv4 = Ipv4Addr::from(net_u32 | host);

        // fd00::/8 ULA: fd + 40-bit global ID from network_id + 16-bit subnet + 64-bit IID from digest.
        let net = network_id.as_bytes();
        let mut v6 = [0u8; 16];
        v6[0] = 0xFD;
        v6[1..6].copy_from_slice(&net[0..5]);
        v6[6..16].copy_from_slice(&b[4..14]);
        let ipv6 = Ipv6Addr::from(v6);

        Self { ipv4, ipv6 }
    }
}
