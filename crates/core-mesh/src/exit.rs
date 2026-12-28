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
}

impl ExitResolver {
    pub fn new(policy: ExitPolicy) -> Self {
        Self {
            policy,
            subnet_routes: Vec::new(),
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
