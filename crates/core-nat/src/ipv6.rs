use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Classification of a local or remote transport candidate endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    Ipv6Global,
    Ipv4Public,
    Ipv4Private,
    Ipv6Ula,
    Relay,
}

impl CandidateKind {
    /// Higher value means preferred connection path. IPv6 direct is always top priority.
    pub fn base_priority(self) -> u32 {
        match self {
            CandidateKind::Ipv6Global => 1000,
            CandidateKind::Ipv4Public => 800,
            CandidateKind::Ipv4Private => 500,
            CandidateKind::Ipv6Ula => 300,
            CandidateKind::Relay => 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointCandidate {
    pub addr: SocketAddr,
    pub kind: CandidateKind,
    pub priority: u32,
}

/// Returns true if `ip` is a globally routable unicast IPv6 address (2000::/3),
/// excluding documentation (2001:db8::/32), loopback, link-local, ULA, multicast,
/// unspecified, and IPv4-mapped addresses.
pub fn is_global_ipv6(ip: &Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Must be in 2000::/3 global unicast range.
    if (segs[0] & 0xE000) != 0x2000 {
        return false;
    }
    // Exclude documentation prefix 2001:0db8::/32.
    if segs[0] == 0x2001 && segs[1] == 0x0DB8 {
        return false;
    }
    true
}

fn is_public_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return false;
    }
    true
}

/// Returns true if at least one address in `addrs` is a globally routable IPv6 address.
pub fn has_global_ipv6(addrs: &[IpAddr]) -> bool {
    addrs.iter().any(|ip| match ip {
        IpAddr::V6(v6) => is_global_ipv6(v6),
        IpAddr::V4(_) => false,
    })
}

pub fn classify_ip(ip: &IpAddr) -> CandidateKind {
    match ip {
        IpAddr::V6(v6) => {
            if is_global_ipv6(v6) {
                CandidateKind::Ipv6Global
            } else {
                CandidateKind::Ipv6Ula
            }
        }
        IpAddr::V4(v4) => {
            if is_public_ipv4(v4) {
                CandidateKind::Ipv4Public
            } else {
                CandidateKind::Ipv4Private
            }
        }
    }
}

/// Classifies candidate socket addresses and returns them sorted by descending priority
/// (IPv6 global direct candidates first).
pub fn classify_candidates<F>(addrs: &[SocketAddr], is_relay: F) -> Vec<EndpointCandidate>
where
    F: Fn(&SocketAddr) -> bool,
{
    let mut out: Vec<EndpointCandidate> = addrs
        .iter()
        .copied()
        .map(|addr| {
            let kind = if is_relay(&addr) {
                CandidateKind::Relay
            } else {
                classify_ip(&addr.ip())
            };
            EndpointCandidate {
                addr,
                kind,
                priority: kind.base_priority(),
            }
        })
        .collect();

    out.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.addr.cmp(&b.addr)));
    out
}

/// Returns the first pair of globally routable IPv6 endpoints if both peers have one.
pub fn prefer_ipv6_direct(
    local: &[SocketAddr],
    remote: &[SocketAddr],
) -> Option<(SocketAddr, SocketAddr)> {
    let local_v6 = local.iter().copied().find(|a| match a.ip() {
        IpAddr::V6(v6) => is_global_ipv6(&v6),
        IpAddr::V4(_) => false,
    })?;
    let remote_v6 = remote.iter().copied().find(|a| match a.ip() {
        IpAddr::V6(v6) => is_global_ipv6(&v6),
        IpAddr::V4(_) => false,
    })?;
    Some((local_v6, remote_v6))
}
