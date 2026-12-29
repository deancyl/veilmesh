use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::fakeip::FakeIpPool;
use crate::rules::{RouteAction, SplitRuleSet};
use crate::NetstackError;

/// Fixed DNS header size (RFC 1035 Section 4.1.1).
pub const DNS_HEADER_LEN: usize = 12;
/// DNS record type `A` (IPv4 host address).
pub const DNS_TYPE_A: u16 = 1;
/// DNS record type `AAAA` (IPv6 host address).
pub const DNS_TYPE_AAAA: u16 = 28;
/// DNS class `IN` (Internet).
pub const DNS_CLASS_IN: u16 = 1;
/// Default short TTL for FakeIP answers so stale mappings expire promptly.
pub const DEFAULT_FAKEIP_DNS_TTL: u32 = 60;
/// Default domain suffix for lightweight MagicDNS entries.
pub const DEFAULT_MAGIC_DNS_SUFFIX: &str = "vm.local";
/// Default TTL for MagicDNS records (seconds).
pub const DEFAULT_MAGIC_DNS_TTL: u32 = 30;

const MAX_DNS_NAME_LEN: usize = 255;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Parsed first question from a DNS query wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset immediately after the question section in the query buffer.
    pub end_offset: usize,
}

/// Decodes a DNS domain name starting at `start` with compression pointer bounds checks.
///
/// Returns `(decoded_name, next_offset_after_qname)`.
fn decode_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), NetstackError> {
    if start >= packet.len() {
        return Err(NetstackError::InvalidDnsPacket("qname start out of bounds"));
    }

    let mut labels = Vec::new();
    let mut offset = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        if offset >= packet.len() {
            return Err(NetstackError::InvalidDnsPacket("unterminated qname"));
        }
        let len = packet[offset];
        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(offset + 1);
            }
            break;
        }
        // RFC 1035 compression pointer: top two bits are `11`.
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(NetstackError::InvalidDnsPacket(
                    "truncated compression pointer",
                ));
            }
            let target = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if target >= packet.len() {
                return Err(NetstackError::InvalidDnsPacket(
                    "compression pointer out of bounds",
                ));
            }
            if next_offset.is_none() {
                next_offset = Some(offset + 2);
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(NetstackError::InvalidDnsPacket(
                    "too many compression jumps",
                ));
            }
            offset = target;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(NetstackError::InvalidDnsPacket("reserved label flags"));
        }

        let label_len = len as usize;
        let label_start = offset + 1;
        let label_end = label_start
            .checked_add(label_len)
            .ok_or(NetstackError::InvalidDnsPacket("label length overflow"))?;
        if label_end > packet.len() {
            return Err(NetstackError::InvalidDnsPacket("label extends past packet"));
        }
        total_len += label_len + 1;
        if total_len > MAX_DNS_NAME_LEN {
            return Err(NetstackError::InvalidDnsPacket("domain name too long"));
        }

        let label_bytes = &packet[label_start..label_end];
        let label = std::str::from_utf8(label_bytes)
            .map_err(|_| NetstackError::InvalidDnsPacket("non-utf8 dns label"))?;
        labels.push(label.to_ascii_lowercase());
        offset = label_end;
    }

    Ok((labels.join("."), next_offset.unwrap_or(offset + 1)))
}

/// Parses the first question of a DNS query packet.
pub fn parse_dns_question(packet: &[u8]) -> Result<DnsQuestion, NetstackError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(NetstackError::InvalidDnsPacket("packet shorter than header"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return Err(NetstackError::InvalidDnsPacket("packet is a response, not query"));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(NetstackError::InvalidDnsPacket("query has zero questions"));
    }

    let (name, after_name) = decode_dns_name(packet, DNS_HEADER_LEN)?;
    if after_name + 4 > packet.len() {
        return Err(NetstackError::InvalidDnsPacket("truncated question trailer"));
    }
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);

    Ok(DnsQuestion {
        name,
        qtype,
        qclass,
        end_offset: after_name + 4,
    })
}

/// Builds a minimal RFC 1035 DNS A-record response pointing to `ip`.
pub fn build_fakeip_a_response(
    query: &[u8],
    question: &DnsQuestion,
    ip: Ipv4Addr,
    ttl: u32,
) -> Vec<u8> {
    let qsection = &query[DNS_HEADER_LEN..question.end_offset];
    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + qsection.len() + 16);

    // Transaction ID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1, preserve OPCODE and RD, set RA=1, RCODE=0 (NOERROR).
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let resp_flags = 0x8000 | (req_flags & 0x7900) | 0x0080;
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Original question section
    resp.extend_from_slice(qsection);
    // Answer: compression pointer to offset 12, TYPE A, CLASS IN, TTL, RDLENGTH=4, IPv4
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());

    resp
}

/// Builds a minimal RFC 1035 DNS AAAA-record response pointing to `ip`.
pub fn build_dns_aaaa_response(
    query: &[u8],
    question: &DnsQuestion,
    ip: Ipv6Addr,
    ttl: u32,
) -> Vec<u8> {
    let qsection = &query[DNS_HEADER_LEN..question.end_offset];
    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + qsection.len() + 28);

    // Transaction ID
    resp.extend_from_slice(&query[0..2]);
    // Flags: QR=1, preserve OPCODE and RD, set RA=1, RCODE=0 (NOERROR).
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let resp_flags = 0x8000 | (req_flags & 0x7900) | 0x0080;
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Original question section
    resp.extend_from_slice(qsection);
    // Answer: compression pointer to offset 12, TYPE AAAA, CLASS IN, TTL, RDLENGTH=16, IPv6
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
    resp.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&16u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());

    resp
}

/// Lightweight in-memory MagicDNS registry for mesh hostnames (default suffix `vm.local`).
#[derive(Debug, Clone)]
pub struct MagicDnsRegistry {
    suffix: String,
    entries: BTreeMap<String, IpAddr>,
}

impl Default for MagicDnsRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_MAGIC_DNS_SUFFIX)
    }
}

impl MagicDnsRegistry {
    pub fn new(suffix: impl Into<String>) -> Self {
        let raw = suffix.into();
        let normalized = raw.trim().trim_matches('.').to_ascii_lowercase();
        Self {
            suffix: if normalized.is_empty() {
                DEFAULT_MAGIC_DNS_SUFFIX.to_string()
            } else {
                normalized
            },
            entries: BTreeMap::new(),
        }
    }

    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    fn normalize_name(&self, name: &str) -> String {
        let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() {
            return trimmed;
        }
        if trimmed.contains('.') {
            trimmed
        } else {
            format!("{trimmed}.{}", self.suffix)
        }
    }

    pub fn register(&mut self, hostname: &str, ip: IpAddr) {
        let key = self.normalize_name(hostname);
        if !key.is_empty() {
            self.entries.insert(key, ip);
        }
    }

    pub fn lookup(&self, hostname: &str) -> Option<IpAddr> {
        let key = self.normalize_name(hostname);
        self.entries.get(&key).copied()
    }

    pub fn remove(&mut self, hostname: &str) -> Option<IpAddr> {
        let key = self.normalize_name(hostname);
        self.entries.remove(&key)
    }

    pub fn entries(&self) -> &BTreeMap<String, IpAddr> {
        &self.entries
    }
}

/// Handles a local DNS query against `MagicDnsRegistry`, supporting `A` and `AAAA` with TTL=30.
pub fn handle_magic_dns_query(
    registry: &MagicDnsRegistry,
    query_bytes: &[u8],
) -> Result<Option<Vec<u8>>, NetstackError> {
    let question = parse_dns_question(query_bytes)?;
    if question.qclass != DNS_CLASS_IN {
        return Ok(None);
    }
    let Some(ip) = registry.lookup(&question.name) else {
        return Ok(None);
    };
    match (question.qtype, ip) {
        (DNS_TYPE_A, IpAddr::V4(v4)) => Ok(Some(build_fakeip_a_response(
            query_bytes,
            &question,
            v4,
            DEFAULT_MAGIC_DNS_TTL,
        ))),
        (DNS_TYPE_AAAA, IpAddr::V6(v6)) => Ok(Some(build_dns_aaaa_response(
            query_bytes,
            &question,
            v6,
            DEFAULT_MAGIC_DNS_TTL,
        ))),
        _ => Ok(None),
    }
}

/// Handles a DNS query by consulting `MagicDnsRegistry` first and falling back to FakeIP.
pub fn handle_combined_dns_query(
    magic: &MagicDnsRegistry,
    pool: &mut FakeIpPool,
    rules: &SplitRuleSet,
    query_bytes: &[u8],
) -> Result<Option<Vec<u8>>, NetstackError> {
    if let Some(resp) = handle_magic_dns_query(magic, query_bytes)? {
        return Ok(Some(resp));
    }
    handle_fakeip_dns_query(pool, rules, query_bytes)
}

/// Handles a local DNS query wire packet against `rules` and `pool`.
///
/// - Returns `Ok(Some(response_bytes))` with a FakeIP `A` record (`198.18.x.x`) when the
///   queried domain matches [`RouteAction::StealthOutbound`] and `qtype == A` / `qclass == IN`.
/// - Returns `Ok(None)` as a clean pass-through signal for `Direct`, `OpenWrtExit`, `Block`,
///   or non-`A` queries.
pub fn handle_fakeip_dns_query(
    pool: &mut FakeIpPool,
    rules: &SplitRuleSet,
    query_bytes: &[u8],
) -> Result<Option<Vec<u8>>, NetstackError> {
    let question = parse_dns_question(query_bytes)?;
    let action = rules.classify(Some(&question.name), None);
    if action != RouteAction::StealthOutbound {
        return Ok(None);
    }
    if question.qtype != DNS_TYPE_A || question.qclass != DNS_CLASS_IN {
        return Ok(None);
    }
    let ip = pool.allocate(&question.name);
    Ok(Some(build_fakeip_a_response(
        query_bytes,
        &question,
        ip,
        DEFAULT_FAKEIP_DNS_TTL,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_query(tx_id: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&tx_id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        for label in domain.trim_end_matches('.').split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        pkt
    }

    #[test]
    fn responds_with_fakeip_for_stealth_domain_and_passes_through_direct() {
        let mut pool = FakeIpPool::new(16).unwrap();
        let mut rules = SplitRuleSet::new(RouteAction::Direct);
        rules.add_domain_suffix("google.com", RouteAction::StealthOutbound);
        rules.add_exact_domain("www.baidu.com", RouteAction::Direct);
        rules.add_domain_suffix("corp.lan", RouteAction::OpenWrtExit);

        let q_stealth = build_dns_query(0x1234, "WWW.Google.COM", DNS_TYPE_A, DNS_CLASS_IN);
        let resp = handle_fakeip_dns_query(&mut pool, &rules, &q_stealth)
            .unwrap()
            .expect("expected FakeIP A response");

        // Verify header & answer wire layout.
        assert_eq!(&resp[0..2], &0x1234u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0x800F, 0x8000); // QR=1, NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT=1
        let answer = &resp[q_stealth.len()..];
        assert_eq!(&answer[0..2], &[0xC0, 0x0C]);
        assert_eq!(u16::from_be_bytes([answer[2], answer[3]]), DNS_TYPE_A);
        assert_eq!(u16::from_be_bytes([answer[4], answer[5]]), DNS_CLASS_IN);
        assert_eq!(u16::from_be_bytes([answer[10], answer[11]]), 4);
        let assigned_ip = Ipv4Addr::new(answer[12], answer[13], answer[14], answer[15]);
        assert!(FakeIpPool::contains_ip(assigned_ip));
        assert_eq!(pool.peek_domain(assigned_ip), Some("www.google.com"));

        // Direct and OpenWrtExit return Ok(None).
        let q_direct = build_dns_query(0x2222, "www.baidu.com", DNS_TYPE_A, DNS_CLASS_IN);
        assert_eq!(
            handle_fakeip_dns_query(&mut pool, &rules, &q_direct).unwrap(),
            None
        );
        let q_exit = build_dns_query(0x3333, "router.corp.lan", DNS_TYPE_A, DNS_CLASS_IN);
        assert_eq!(
            handle_fakeip_dns_query(&mut pool, &rules, &q_exit).unwrap(),
            None
        );
        // Non-A query (AAAA) returns Ok(None).
        let q_aaaa = build_dns_query(0x4444, "www.google.com", DNS_TYPE_AAAA, DNS_CLASS_IN);
        assert_eq!(
            handle_fakeip_dns_query(&mut pool, &rules, &q_aaaa).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_compression_loop_and_truncated_packets() {
        // Self-referencing compression pointer at offset 12 -> 12
        let mut loop_pkt = vec![0u8; 18];
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 0x0C;
        assert!(matches!(
            parse_dns_question(&loop_pkt),
            Err(NetstackError::InvalidDnsPacket(_))
        ));

        // Out-of-bounds compression pointer
        let mut oob_pkt = vec![0u8; 18];
        oob_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        oob_pkt[12] = 0xC0;
        oob_pkt[13] = 0xFF;
        assert!(matches!(
            parse_dns_question(&oob_pkt),
            Err(NetstackError::InvalidDnsPacket(_))
        ));

        // Truncated header
        assert!(matches!(
            parse_dns_question(&[0u8; 6]),
            Err(NetstackError::InvalidDnsPacket(_))
        ));
    }

    #[test]
    fn magic_dns_registry_a_aaaa_and_combined_priority() {
        let mut magic = MagicDnsRegistry::default();
        assert_eq!(magic.suffix(), "vm.local");

        let nas_v4: IpAddr = "100.64.0.10".parse().unwrap();
        let node_v6: IpAddr = "fd50::42".parse().unwrap();
        magic.register("NAS", nas_v4);
        magic.register("Gateway.VM.LOCAL.", node_v6);

        assert_eq!(magic.lookup("nas.vm.local"), Some(nas_v4));
        assert_eq!(magic.lookup("gateway"), Some(node_v6));
        assert_eq!(magic.entries().len(), 2);

        // Query A record for MagicDNS host
        let q_a = build_dns_query(0x5555, "nas.vm.local", DNS_TYPE_A, DNS_CLASS_IN);
        let resp_a = handle_magic_dns_query(&magic, &q_a)
            .unwrap()
            .expect("expected MagicDNS A response");
        let ans_a = &resp_a[q_a.len()..];
        assert_eq!(u16::from_be_bytes([ans_a[2], ans_a[3]]), DNS_TYPE_A);
        assert_eq!(
            u32::from_be_bytes([ans_a[6], ans_a[7], ans_a[8], ans_a[9]]),
            DEFAULT_MAGIC_DNS_TTL
        );
        assert_eq!(u16::from_be_bytes([ans_a[10], ans_a[11]]), 4);
        assert_eq!(
            Ipv4Addr::new(ans_a[12], ans_a[13], ans_a[14], ans_a[15]),
            Ipv4Addr::new(100, 64, 0, 10)
        );

        // Query AAAA record for MagicDNS host
        let q_aaaa = build_dns_query(0x6666, "GATEWAY.VM.LOCAL", DNS_TYPE_AAAA, DNS_CLASS_IN);
        let resp_aaaa = handle_magic_dns_query(&magic, &q_aaaa)
            .unwrap()
            .expect("expected MagicDNS AAAA response");
        let ans_aaaa = &resp_aaaa[q_aaaa.len()..];
        assert_eq!(u16::from_be_bytes([ans_aaaa[2], ans_aaaa[3]]), DNS_TYPE_AAAA);
        assert_eq!(
            u32::from_be_bytes([ans_aaaa[6], ans_aaaa[7], ans_aaaa[8], ans_aaaa[9]]),
            DEFAULT_MAGIC_DNS_TTL
        );
        assert_eq!(u16::from_be_bytes([ans_aaaa[10], ans_aaaa[11]]), 16);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&ans_aaaa[12..28]);
        assert_eq!(IpAddr::V6(Ipv6Addr::from(octets)), node_v6);

        // Combined query prefers MagicDNS even when FakeIP rule also matches suffix
        let mut pool = FakeIpPool::new(16).unwrap();
        let mut rules = SplitRuleSet::new(RouteAction::Direct);
        rules.add_domain_suffix("vm.local", RouteAction::StealthOutbound);
        rules.add_domain_suffix("example.com", RouteAction::StealthOutbound);

        let combined_magic = handle_combined_dns_query(&magic, &mut pool, &rules, &q_a)
            .unwrap()
            .expect("expected MagicDNS hit");
        let cm_ans = &combined_magic[q_a.len()..];
        assert_eq!(
            Ipv4Addr::new(cm_ans[12], cm_ans[13], cm_ans[14], cm_ans[15]),
            Ipv4Addr::new(100, 64, 0, 10)
        );
        assert_eq!(pool.len(), 0);

        // Miss in MagicDNS falls back to FakeIP
        let q_fake = build_dns_query(0x7777, "app.example.com", DNS_TYPE_A, DNS_CLASS_IN);
        let combined_fake = handle_combined_dns_query(&magic, &mut pool, &rules, &q_fake)
            .unwrap()
            .expect("expected FakeIP fallback");
        let cf_ans = &combined_fake[q_fake.len()..];
        let assigned = Ipv4Addr::new(cf_ans[12], cf_ans[13], cf_ans[14], cf_ans[15]);
        assert!(FakeIpPool::contains_ip(assigned));

        // Remove entry
        assert_eq!(magic.remove("NAS"), Some(nas_v4));
        assert_eq!(magic.lookup("nas.vm.local"), None);
    }
}
