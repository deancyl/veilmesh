use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_identity::{ExitMode, ExitPolicy, NodeId};

use crate::MeshError;

/// IPv4 or IPv6 CIDR prefix for subnet route resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubnetPrefix {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl SubnetPrefix {
    pub fn parse(cidr: &str) -> Result<Self, MeshError> {
        let (ip_str, len_str) = cidr
            .split_once('/')
            .ok_or_else(|| MeshError::InvalidPrefix(cidr.into()))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| MeshError::InvalidPrefix(cidr.into()))?;
        let prefix_len: u8 = len_str
            .parse()
            .map_err(|_| MeshError::InvalidPrefix(cidr.into()))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_bits {
            return Err(MeshError::InvalidPrefix(cidr.into()));
        }
        Ok(Self {
            network: mask_ip(ip, prefix_len),
            prefix_len,
        })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.network, *ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            if prefix_len == 0 {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                let mask = u32::MAX << (32 - prefix_len);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
        }
        IpAddr::V6(v6) => {
            if prefix_len == 0 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                let mask = u128::MAX << (128 - prefix_len);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubnetRoute {
    pub prefix: SubnetPrefix,
    pub via_node: NodeId,
}

/// Maps a non-overlapping virtual CIDR prefix to a peer's conflicting target CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetRemapRule {
    pub virtual_prefix: SubnetPrefix,
    pub target_prefix: SubnetPrefix,
    pub via_node: NodeId,
}

impl SubnetRemapRule {
    pub fn new(
        virtual_prefix: SubnetPrefix,
        target_prefix: SubnetPrefix,
        via_node: NodeId,
    ) -> Result<Self, MeshError> {
        validate_remap_prefixes(&virtual_prefix, &target_prefix)?;
        Ok(Self {
            virtual_prefix: SubnetPrefix {
                network: mask_ip(virtual_prefix.network, virtual_prefix.prefix_len),
                prefix_len: virtual_prefix.prefix_len,
            },
            target_prefix: SubnetPrefix {
                network: mask_ip(target_prefix.network, target_prefix.prefix_len),
                prefix_len: target_prefix.prefix_len,
            },
            via_node,
        })
    }
}

fn validate_remap_prefixes(
    virtual_prefix: &SubnetPrefix,
    target_prefix: &SubnetPrefix,
) -> Result<(), MeshError> {
    let same_family = matches!(
        (virtual_prefix.network, target_prefix.network),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    );
    if !same_family {
        return Err(MeshError::InvalidPrefix(
            "subnet remap requires matching address families".into(),
        ));
    }
    if virtual_prefix.prefix_len != target_prefix.prefix_len {
        return Err(MeshError::InvalidPrefix(format!(
            "subnet remap prefix length mismatch: /{} vs /{}",
            virtual_prefix.prefix_len, target_prefix.prefix_len
        )));
    }
    Ok(())
}

fn translate_prefix_ip(ip: IpAddr, from: &SubnetPrefix, to: &SubnetPrefix) -> Option<IpAddr> {
    if from.prefix_len != to.prefix_len {
        return None;
    }
    match (ip, from.network, to.network) {
        (IpAddr::V4(addr), IpAddr::V4(_), IpAddr::V4(dst_net)) => {
            let masked_net = match mask_ip(IpAddr::V4(dst_net), to.prefix_len) {
                IpAddr::V4(v4) => u32::from(v4),
                _ => unreachable!(),
            };
            let host_mask = if from.prefix_len == 32 {
                0u32
            } else if from.prefix_len == 0 {
                u32::MAX
            } else {
                !0u32 >> from.prefix_len
            };
            let host = u32::from(addr) & host_mask;
            Some(IpAddr::V4(Ipv4Addr::from(masked_net | host)))
        }
        (IpAddr::V6(addr), IpAddr::V6(_), IpAddr::V6(dst_net)) => {
            let masked_net = match mask_ip(IpAddr::V6(dst_net), to.prefix_len) {
                IpAddr::V6(v6) => u128::from(v6),
                _ => unreachable!(),
            };
            let host_mask = if from.prefix_len == 128 {
                0u128
            } else if from.prefix_len == 0 {
                u128::MAX
            } else {
                !0u128 >> from.prefix_len
            };
            let host = u128::from(addr) & host_mask;
            Some(IpAddr::V6(Ipv6Addr::from(masked_net | host)))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExit {
    pub exit_node: NodeId,
    pub mode: ExitMode,
    pub matched_subnet: Option<SubnetPrefix>,
    pub is_per_node_override: bool,
}

/// Resolves active exit node and subnet routes honoring `core_identity::ExitPolicy`.
pub struct ExitResolver {
    policy: ExitPolicy,
    subnet_routes: Vec<SubnetRoute>,
    subnet_remaps: Vec<SubnetRemapRule>,
}

impl ExitResolver {
    pub fn new(policy: ExitPolicy) -> Self {
        Self {
            policy,
            subnet_routes: Vec::new(),
            subnet_remaps: Vec::new(),
        }
    }

    pub fn policy(&self) -> &ExitPolicy {
        &self.policy
    }

    pub fn update_policy(&mut self, policy: ExitPolicy) {
        self.policy = policy;
    }

    pub fn add_subnet_route(&mut self, prefix: SubnetPrefix, via_node: NodeId) {
        self.subnet_routes.push(SubnetRoute { prefix, via_node });
    }

    /// Registers a CIDR conflict remap rule after verifying matching family and prefix length.
    pub fn add_subnet_remap(&mut self, rule: SubnetRemapRule) -> Result<(), MeshError> {
        let normalized =
            SubnetRemapRule::new(rule.virtual_prefix, rule.target_prefix, rule.via_node)?;
        self.subnet_remaps.push(normalized);
        Ok(())
    }

    pub fn subnet_remaps(&self) -> &[SubnetRemapRule] {
        &self.subnet_remaps
    }

    /// Translates an outbound virtual destination IP (e.g. `10.50.1.20`) into the peer's
    /// target subnet IP (e.g. `192.168.1.20`) along with the `via_node`, using longest-prefix match.
    pub fn remap_outbound(&self, dst_ip: &IpAddr) -> Option<(IpAddr, NodeId)> {
        let rule = self
            .subnet_remaps
            .iter()
            .filter(|r| r.virtual_prefix.contains(dst_ip))
            .max_by_key(|r| r.virtual_prefix.prefix_len)?;
        let translated = translate_prefix_ip(*dst_ip, &rule.virtual_prefix, &rule.target_prefix)?;
        Some((translated, rule.via_node))
    }

    /// Translates an inbound source IP (e.g. `192.168.1.20`) from `from_node` back into the
    /// local virtual subnet IP (e.g. `10.50.1.20`), using longest-prefix match.
    pub fn remap_inbound(&self, src_ip: &IpAddr, from_node: &NodeId) -> Option<IpAddr> {
        let rule = self
            .subnet_remaps
            .iter()
            .filter(|r| &r.via_node == from_node && r.target_prefix.contains(src_ip))
            .max_by_key(|r| r.target_prefix.prefix_len)?;
        translate_prefix_ip(*src_ip, &rule.target_prefix, &rule.virtual_prefix)
    }

    pub fn resolve_for_node(&self, client: &NodeId) -> Option<ResolvedExit> {
        let key = client.to_hex();
        if let Some(&override_exit) = self.policy.per_node_exit.get(&key) {
            return Some(ResolvedExit {
                exit_node: override_exit,
                mode: self.policy.exit_mode,
                matched_subnet: None,
                is_per_node_override: true,
            });
        }
        self.policy.default_exit_node.map(|exit_node| ResolvedExit {
            exit_node,
            mode: self.policy.exit_mode,
            matched_subnet: None,
            is_per_node_override: false,
        })
    }

    /// Resolves the best exit/subnet node using longest-prefix-match over `subnet_routes`
    /// first, then falling back to `ExitPolicy` (`per_node_exit` -> `default_exit_node`).
    pub fn resolve_for_destination(
        &self,
        client: &NodeId,
        dst_ip: &IpAddr,
        revoked_nodes: &BTreeSet<String>,
    ) -> Option<ResolvedExit> {
        let best_subnet = self
            .subnet_routes
            .iter()
            .filter(|r| {
                r.prefix.contains(dst_ip) && !revoked_nodes.contains(&r.via_node.to_hex())
            })
            .max_by_key(|r| r.prefix.prefix_len);

        if let Some(route) = best_subnet {
            return Some(ResolvedExit {
                exit_node: route.via_node,
                mode: self.policy.exit_mode,
                matched_subnet: Some(route.prefix),
                is_per_node_override: false,
            });
        }

        let resolved = self.resolve_for_node(client)?;
        if revoked_nodes.contains(&resolved.exit_node.to_hex()) {
            return None;
        }
        Some(resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    #[test]
    fn subnet_remap_ipv4_and_ipv6_bidirectional() {
        let mut resolver = ExitResolver::new(ExitPolicy::default());
        let node_a = test_node(0xAA);
        let node_b = test_node(0xBB);

        let v4_rule = SubnetRemapRule::new(
            SubnetPrefix::parse("10.50.1.0/24").unwrap(),
            SubnetPrefix::parse("192.168.1.0/24").unwrap(),
            node_a,
        )
        .unwrap();
        resolver.add_subnet_remap(v4_rule).unwrap();

        let v6_rule = SubnetRemapRule::new(
            SubnetPrefix::parse("fd50:1::/64").unwrap(),
            SubnetPrefix::parse("fd00:abcd::/64").unwrap(),
            node_b,
        )
        .unwrap();
        resolver.add_subnet_remap(v6_rule).unwrap();
        assert_eq!(resolver.subnet_remaps().len(), 2);

        // IPv4 outbound & inbound
        let dst_v4: IpAddr = "10.50.1.20".parse().unwrap();
        let expected_v4: IpAddr = "192.168.1.20".parse().unwrap();
        assert_eq!(resolver.remap_outbound(&dst_v4), Some((expected_v4, node_a)));
        assert_eq!(resolver.remap_inbound(&expected_v4, &node_a), Some(dst_v4));
        // Wrong source node must not match inbound remap.
        assert_eq!(resolver.remap_inbound(&expected_v4, &node_b), None);

        // IPv6 outbound & inbound
        let dst_v6: IpAddr = "fd50:1::cafe:42".parse().unwrap();
        let expected_v6: IpAddr = "fd00:abcd::cafe:42".parse().unwrap();
        assert_eq!(resolver.remap_outbound(&dst_v6), Some((expected_v6, node_b)));
        assert_eq!(resolver.remap_inbound(&expected_v6, &node_b), Some(dst_v6));
        assert_eq!(resolver.remap_inbound(&expected_v6, &node_a), None);

        // Unmatched IP returns None.
        let other: IpAddr = "172.16.0.10".parse().unwrap();
        assert_eq!(resolver.remap_outbound(&other), None);
    }

    #[test]
    fn subnet_remap_rejects_family_and_prefix_length_mismatch() {
        let mut resolver = ExitResolver::new(ExitPolicy::default());
        let node = test_node(0x11);

        let mismatch_len = SubnetRemapRule {
            virtual_prefix: SubnetPrefix::parse("10.50.0.0/16").unwrap(),
            target_prefix: SubnetPrefix::parse("192.168.1.0/24").unwrap(),
            via_node: node,
        };
        assert!(matches!(
            resolver.add_subnet_remap(mismatch_len),
            Err(MeshError::InvalidPrefix(_))
        ));

        let mismatch_family = SubnetRemapRule {
            virtual_prefix: SubnetPrefix::parse("10.50.1.0/24").unwrap(),
            target_prefix: SubnetPrefix::parse("fd00::/24").unwrap(),
            via_node: node,
        };
        assert!(matches!(
            resolver.add_subnet_remap(mismatch_family),
            Err(MeshError::InvalidPrefix(_))
        ));
        assert!(resolver.subnet_remaps().is_empty());
    }
}
