use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::fakeip::FakeIpPool;
use crate::NetstackError;

/// Routing decision returned by [`SplitRuleSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteAction {
    Direct,
    OpenWrtExit,
    StealthOutbound,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn parse(input: &str) -> Result<Self, NetstackError> {
        let (addr_str, prefix_str) = input
            .trim()
            .split_once('/')
            .ok_or_else(|| NetstackError::InvalidCidr(input.to_string()))?;
        let ip: Ipv4Addr = addr_str
            .parse()
            .map_err(|_| NetstackError::InvalidCidr(input.to_string()))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| NetstackError::InvalidCidr(input.to_string()))?;
        if prefix_len > 32 {
            return Err(NetstackError::InvalidCidr(input.to_string()));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            mask,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    mask: u128,
    prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn parse(input: &str) -> Result<Self, NetstackError> {
        let (addr_str, prefix_str) = input
            .trim()
            .split_once('/')
            .ok_or_else(|| NetstackError::InvalidCidr(input.to_string()))?;
        let ip: Ipv6Addr = addr_str
            .parse()
            .map_err(|_| NetstackError::InvalidCidr(input.to_string()))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| NetstackError::InvalidCidr(input.to_string()))?;
        if prefix_len > 128 {
            return Err(NetstackError::InvalidCidr(input.to_string()));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        };
        Ok(Self {
            network: u128::from(ip) & mask,
            mask,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from(ip) & self.mask) == self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    ExactDomain(String),
    DomainSuffix(String),
    Keyword(String),
    CidrV4(Ipv4Cidr),
    CidrV6(Ipv6Cidr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRule {
    pub kind: RuleKind,
    pub action: RouteAction,
}

/// Lightweight split-routing rule engine.
///
/// Precedence (highest to lowest):
/// 1. Exact domain match
/// 2. Domain suffix match (longest suffix wins)
/// 3. Domain keyword match (first insertion wins)
/// 4. IPv4/IPv6 CIDR match (longest prefix wins)
/// 5. `default_action`
#[derive(Debug, Clone)]
pub struct SplitRuleSet {
    default_action: RouteAction,
    exact_domains: Vec<(String, RouteAction)>,
    domain_suffixes: Vec<(String, RouteAction)>,
    keywords: Vec<(String, RouteAction)>,
    cidrs_v4: Vec<(Ipv4Cidr, RouteAction)>,
    cidrs_v6: Vec<(Ipv6Cidr, RouteAction)>,
}

impl SplitRuleSet {
    pub fn new(default_action: RouteAction) -> Self {
        Self {
            default_action,
            exact_domains: Vec::new(),
            domain_suffixes: Vec::new(),
            keywords: Vec::new(),
            cidrs_v4: Vec::new(),
            cidrs_v6: Vec::new(),
        }
    }

    pub fn default_action(&self) -> RouteAction {
        self.default_action
    }

    pub fn rule_count(&self) -> usize {
        self.exact_domains.len()
            + self.domain_suffixes.len()
            + self.keywords.len()
            + self.cidrs_v4.len()
            + self.cidrs_v6.len()
    }

    pub fn add_exact_domain(&mut self, domain: &str, action: RouteAction) {
        let norm = FakeIpPool::normalize_domain(domain);
        if !norm.is_empty() {
            self.exact_domains.push((norm, action));
        }
    }

    pub fn add_domain_suffix(&mut self, suffix: &str, action: RouteAction) {
        let norm = FakeIpPool::normalize_domain(suffix)
            .trim_start_matches('.')
            .to_string();
        if !norm.is_empty() {
            self.domain_suffixes.push((norm, action));
        }
    }

    pub fn add_keyword(&mut self, keyword: &str, action: RouteAction) {
        let norm = keyword.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.keywords.push((norm, action));
        }
    }

    pub fn add_cidr(&mut self, cidr: &str, action: RouteAction) -> Result<(), NetstackError> {
        if cidr.contains(':') {
            self.cidrs_v6.push((Ipv6Cidr::parse(cidr)?, action));
        } else {
            self.cidrs_v4.push((Ipv4Cidr::parse(cidr)?, action));
        }
        Ok(())
    }

    pub fn add_rule(&mut self, rule: SplitRule) {
        match rule.kind {
            RuleKind::ExactDomain(d) => self.add_exact_domain(&d, rule.action),
            RuleKind::DomainSuffix(s) => self.add_domain_suffix(&s, rule.action),
            RuleKind::Keyword(k) => self.add_keyword(&k, rule.action),
            RuleKind::CidrV4(c) => self.cidrs_v4.push((c, rule.action)),
            RuleKind::CidrV6(c) => self.cidrs_v6.push((c, rule.action)),
        }
    }

    pub fn classify_domain(&self, domain: &str) -> Option<RouteAction> {
        let norm = FakeIpPool::normalize_domain(domain);
        if norm.is_empty() {
            return None;
        }

        // 1. Exact domain
        if let Some((_, action)) = self.exact_domains.iter().find(|(d, _)| d == &norm) {
            return Some(*action);
        }

        // 2. Domain suffix (longest suffix wins)
        let mut best_suffix: Option<(usize, RouteAction)> = None;
        for (suffix, action) in &self.domain_suffixes {
            let matched = norm == *suffix
                || (norm.len() > suffix.len()
                    && norm.ends_with(suffix.as_str())
                    && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.');
            if matched {
                let len = suffix.len();
                if best_suffix.map_or(true, |(best_len, _)| len > best_len) {
                    best_suffix = Some((len, *action));
                }
            }
        }
        if let Some((_, action)) = best_suffix {
            return Some(action);
        }

        // 3. Keyword substring
        if let Some((_, action)) = self
            .keywords
            .iter()
            .find(|(kw, _)| norm.contains(kw.as_str()))
        {
            return Some(*action);
        }

        None
    }

    pub fn classify_ip(&self, ip: IpAddr) -> Option<RouteAction> {
        match ip {
            IpAddr::V4(v4) => {
                let mut best: Option<(u8, RouteAction)> = None;
                for (cidr, action) in &self.cidrs_v4 {
                    if cidr.contains(v4)
                        && best.map_or(true, |(best_p, _)| cidr.prefix_len() > best_p)
                    {
                        best = Some((cidr.prefix_len(), *action));
                    }
                }
                best.map(|(_, a)| a)
            }
            IpAddr::V6(v6) => {
                let mut best: Option<(u8, RouteAction)> = None;
                for (cidr, action) in &self.cidrs_v6 {
                    if cidr.contains(v6)
                        && best.map_or(true, |(best_p, _)| cidr.prefix_len() > best_p)
                    {
                        best = Some((cidr.prefix_len(), *action));
                    }
                }
                best.map(|(_, a)| a)
            }
        }
    }

    pub fn classify(&self, domain: Option<&str>, dst_ip: Option<IpAddr>) -> RouteAction {
        if let Some(d) = domain {
            if let Some(action) = self.classify_domain(d) {
                return action;
            }
        }
        if let Some(ip) = dst_ip {
            if let Some(action) = self.classify_ip(ip) {
                return action;
            }
        }
        self.default_action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_precedence_exact_over_suffix_over_keyword_over_cidr() {
        let mut set = SplitRuleSet::new(RouteAction::Direct);
        set.add_keyword("example", RouteAction::Block);
        set.add_domain_suffix("example.com", RouteAction::StealthOutbound);
        set.add_domain_suffix("internal.example.com", RouteAction::OpenWrtExit);
        set.add_exact_domain("direct.internal.example.com", RouteAction::Direct);
        set.add_cidr("192.168.0.0/16", RouteAction::OpenWrtExit)
            .unwrap();
        set.add_cidr("192.168.10.0/24", RouteAction::Block).unwrap();
        set.add_cidr("fd00:1234::/32", RouteAction::OpenWrtExit)
            .unwrap();
        set.add_cidr("fd00:1234:5678::/48", RouteAction::StealthOutbound)
            .unwrap();

        assert_eq!(
            set.classify(Some("direct.internal.example.com"), None),
            RouteAction::Direct
        );
        assert_eq!(
            set.classify(Some("app.internal.example.com"), None),
            RouteAction::OpenWrtExit
        );
        assert_eq!(
            set.classify(Some("www.example.com"), None),
            RouteAction::StealthOutbound
        );
        // Must not falsely match `myexample.com` as suffix `.example.com`.
        assert_eq!(
            set.classify(Some("myexample.com"), None),
            RouteAction::Block
        );
        // Longest prefix match for IPv4 & IPv6 CIDR.
        assert_eq!(
            set.classify(None, Some("192.168.10.5".parse().unwrap())),
            RouteAction::Block
        );
        assert_eq!(
            set.classify(None, Some("192.168.1.5".parse().unwrap())),
            RouteAction::OpenWrtExit
        );
        assert_eq!(
            set.classify(None, Some("fd00:1234:5678::1".parse().unwrap())),
            RouteAction::StealthOutbound
        );
        assert_eq!(
            set.classify(None, Some("fd00:1234:9999::1".parse().unwrap())),
            RouteAction::OpenWrtExit
        );
    }

    #[test]
    fn invalid_cidr_rejected() {
        assert!(Ipv4Cidr::parse("10.0.0.1").is_err());
        assert!(Ipv4Cidr::parse("10.0.0.1/33").is_err());
        assert!(Ipv6Cidr::parse("fd00::1/129").is_err());
    }
}
