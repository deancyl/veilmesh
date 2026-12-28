use std::net::{Ipv4Addr, Ipv6Addr};

use crate::keys::{NetworkId, NodeId};

const IP_DERIVE_DOMAIN: &[u8] = b"veilmesh-ip-v1";

/// Deterministic dual-stack virtual addresses derived from `(NetworkId, NodeId)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VirtualAddrs {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl VirtualAddrs {
    /// Derive stable IPv4 (`100.64.0.0/10`) and IPv6 (`fd00::/8`) addresses.
    pub fn derive(network_id: &NetworkId, node_id: &NodeId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(IP_DERIVE_DOMAIN);
        hasher.update(network_id.as_bytes());
        hasher.update(node_id.as_bytes());
        let digest = hasher.finalize();
        let b = digest.as_bytes();

        // 100.64.0.0/10 => first octet 100, second octet 64..=127.
        let b1 = 64u8 | (b[0] & 0x3F);
        let b2 = b[1];
        // Avoid .0 and .255 in the final octet for maximum OS/gateway compatibility.
        let b3 = (b[2] % 254) + 1;
        let ipv4 = Ipv4Addr::new(100, b1, b2, b3);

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
