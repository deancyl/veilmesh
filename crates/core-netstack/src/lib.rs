pub mod dns;
pub mod fakeip;
pub mod mux;
pub mod packet;
pub mod rules;
pub mod tcp_stack;

pub use dns::{
    build_dns_aaaa_response, build_fakeip_a_response, handle_combined_dns_query,
    handle_fakeip_dns_query, handle_magic_dns_query, parse_dns_question, DnsQuestion,
    MagicDnsRegistry, DEFAULT_FAKEIP_DNS_TTL, DEFAULT_MAGIC_DNS_SUFFIX, DEFAULT_MAGIC_DNS_TTL,
    DNS_CLASS_IN, DNS_HEADER_LEN, DNS_TYPE_A, DNS_TYPE_AAAA,
};
pub use fakeip::{FakeIpPool, DEFAULT_FAKEIP_CAPACITY, FAKEIP_BASE, FAKEIP_MASK};
pub use mux::{
    MuxFrame, MuxFrameKind, MuxProto, OutboundMux, StealthOutboundBridge, StealthRecordReader,
    StealthRecordWriter, MAX_MUX_PAYLOAD, MUX_HEADER_LEN,
};
pub use packet::{
    inspect_ip, inspect_ipv4, inspect_ipv6, is_ipv4_packet, is_ipv6_packet, IpPacketInfo,
    Ipv4PacketInfo, L4Protocol,
};
pub use rules::{Ipv4Cidr, Ipv6Cidr, RouteAction, RuleKind, SplitRule, SplitRuleSet};
pub use tcp_stack::{L4Event, UserNetstack, UserNetstackConfig};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NetstackError {
    #[error("invalid FakeIP capacity: {0}")]
    InvalidCapacity(usize),
    #[error("invalid CIDR prefix: {0}")]
    InvalidCidr(String),
    #[error("packet too short: got {len} bytes, need at least {min}")]
    PacketTooShort { len: usize, min: usize },
    #[error("invalid IP version: {0}")]
    InvalidIpVersion(u8),
    #[error("invalid header length: {0} bytes")]
    InvalidHeaderLength(usize),
    #[error("truncated IP/L4 packet: declared {declared} bytes, available {available}")]
    TruncatedPacket { declared: usize, available: usize },
    #[error("invalid DNS packet: {0}")]
    InvalidDnsPacket(&'static str),
    #[error("invalid mux frame: {0}")]
    InvalidMuxFrame(&'static str),
    #[error("mux frame payload too large: {len} > {max}")]
    MuxPayloadTooLarge { len: usize, max: usize },
    #[error("mux stream limit reached: max {0}")]
    MuxStreamLimitReached(usize),
    #[error("mux stream {0} not found or closed")]
    MuxStreamClosed(u32),
    #[error("netstack queue full: max {0} packets")]
    QueueFull(usize),
    #[error("transport I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for NetstackError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn build_ipv4_packet(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        proto: u8,
        ihl_words: u8,
        l4_payload: &[u8],
    ) -> Vec<u8> {
        let ihl_bytes = (ihl_words as usize) * 4;
        let total_len = ihl_bytes + l4_payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = (4 << 4) | (ihl_words & 0x0f);
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[ihl_bytes..].copy_from_slice(l4_payload);
        pkt
    }

    #[test]
    fn end_to_end_fakeip_rule_and_packet_classification() {
        let mut fakeip = FakeIpPool::new(8).unwrap();
        let ip_google = fakeip.allocate("www.google.com.");
        let ip_cn = fakeip.allocate("www.baidu.com");
        assert!(FakeIpPool::contains_ip(ip_google));
        assert!(FakeIpPool::contains_ip(ip_cn));

        let mut rules = SplitRuleSet::new(RouteAction::Direct);
        rules.add_domain_suffix("google.com", RouteAction::StealthOutbound);
        rules.add_exact_domain("www.baidu.com", RouteAction::Direct);
        rules.add_cidr("10.0.0.0/8", RouteAction::OpenWrtExit).unwrap();
        rules.add_keyword("doubleclick", RouteAction::Block);

        // Build UDP DNS-like packet destined to FakeIP for www.google.com
        let mut udp = Vec::new();
        udp.extend_from_slice(&53000u16.to_be_bytes());
        udp.extend_from_slice(&443u16.to_be_bytes());
        udp.extend_from_slice(&((8 + 4) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(b"quic");

        let pkt = build_ipv4_packet(Ipv4Addr::new(100, 64, 0, 10), ip_google, 17, 5, &udp);
        let info = inspect_ipv4(&pkt).unwrap();
        assert_eq!(info.protocol, L4Protocol::Udp);
        assert_eq!(info.dst_port, Some(443));
        assert_eq!(info.payload, b"quic");

        let domain = fakeip.lookup_domain(info.dst_ip);
        assert_eq!(domain.as_deref(), Some("www.google.com"));
        let action = rules.classify(domain.as_deref(), Some(IpAddr::V4(info.dst_ip)));
        assert_eq!(action, RouteAction::StealthOutbound);
    }
}
