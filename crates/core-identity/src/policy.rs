use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::keys::{hex32, hex64, verify_ed25519, NetworkId, NodeId, RootKeyPair};
use crate::IdentityError;

const POLICY_DOMAIN: &[u8] = b"veilmesh-policy-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Client,
    ExitNode,
    Relay,
    Panel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeEntry {
    pub node_id: NodeId,
    #[serde(with = "hex32")]
    pub x25519_pub: [u8; 32],
    pub name: String,
    pub roles: Vec<NodeRole>,
}

/// Controls how traffic routed to an exit node leaves the Mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitMode {
    /// Decrypted exit traffic enters OpenWrt's normal LAN/FORWARD pipeline so
    /// OpenClash / PassWall / HomeProxy transparently handle overseas proxying.
    #[default]
    OpenwrtPassthrough,
    /// Exit node uses VeilMesh's built-in L4/L5 StealthTLS split outbound.
    BuiltinSplit,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExitPolicy {
    /// Optional global default exit node (e.g. an OpenWrt router).
    pub default_exit_node: Option<NodeId>,
    /// Per-node exit override (`node_id -> exit_node_id`). Using BTreeMap for canonical JSON.
    pub per_node_exit: BTreeMap<String, NodeId>,
    /// Operating mode of the exit node.
    pub exit_mode: ExitMode,
}

impl ExitPolicy {
    pub fn resolve_exit_for(&self, node_id: &NodeId) -> Option<NodeId> {
        let key = node_id.to_hex();
        if let Some(override_exit) = self.per_node_exit.get(&key) {
            return Some(*override_exit);
        }
        self.default_exit_node
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsPolicy {
    /// Optional Mesh DNS server address (e.g. OpenWrt dnsmasq / OpenClash Fake-IP DNS).
    pub upstream_dns: Option<String>,
    /// Whether clients should hand DNS queries to the active exit node.
    pub follow_exit_dns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetRouteRule {
    pub cidr: String,
    pub via_node_id: NodeId,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitRouteRule {
    pub match_type: String,
    pub pattern: String,
    pub action: String,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAclRule {
    pub name: String,
    pub src_group: String,
    pub dst_group: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub action: String,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDocument {
    pub network_id: NetworkId,
    pub epoch: u64,
    pub issued_at: u64,
    pub nodes: Vec<NodeEntry>,
    pub revoked_nodes: BTreeSet<String>,
    pub exit_policy: ExitPolicy,
    pub dns_policy: DnsPolicy,
    #[serde(default)]
    pub subnet_routes: Vec<SubnetRouteRule>,
    #[serde(default)]
    pub split_rules: Vec<SplitRouteRule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_groups: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_acls: Vec<GroupAclRule>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_sub_cas: BTreeSet<String>,
}

impl PolicyDocument {
    pub fn new(network_id: NetworkId, epoch: u64, issued_at: u64) -> Self {
        Self {
            network_id,
            epoch,
            issued_at,
            nodes: Vec::new(),
            revoked_nodes: BTreeSet::new(),
            exit_policy: ExitPolicy::default(),
            dns_policy: DnsPolicy::default(),
            subnet_routes: Vec::new(),
            split_rules: Vec::new(),
            node_groups: BTreeMap::new(),
            group_acls: Vec::new(),
            revoked_sub_cas: BTreeSet::new(),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        serde_json::to_vec(self).map_err(|e| IdentityError::Serialization(e.to_string()))
    }

    pub fn signing_digest(&self) -> Result<[u8; 32], IdentityError> {
        let bytes = self.canonical_bytes()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(POLICY_DOMAIN);
        hasher.update(&bytes);
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn sign(&self, root: &RootKeyPair) -> Result<SignedPolicyDocument, IdentityError> {
        if self.network_id != root.network_id() {
            return Err(IdentityError::NetworkMismatch);
        }
        let digest = self.signing_digest()?;
        let signature = root.sign(&digest);
        Ok(SignedPolicyDocument {
            document: self.clone(),
            signature,
        })
    }

    pub fn is_node_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked_nodes.contains(&node_id.to_hex())
    }

    pub fn is_node_authorized(&self, node_id: &NodeId) -> bool {
        if self.is_node_revoked(node_id) {
            return false;
        }
        self.nodes.iter().any(|n| &n.node_id == node_id)
    }

    pub fn find_node(&self, node_id: &NodeId) -> Option<&NodeEntry> {
        if self.is_node_revoked(node_id) {
            return None;
        }
        self.nodes.iter().find(|n| &n.node_id == node_id)
    }

    pub fn evaluate_group_acl(&self, src: &NodeId, dst: &NodeId, dst_port: u16) -> &'static str {
        if self.group_acls.is_empty() {
            return "allow";
        }
        let src_groups = self.node_groups.get(&src.to_hex());
        let dst_groups = self.node_groups.get(&dst.to_hex());
        let mut ordered: Vec<&GroupAclRule> = self.group_acls.iter().collect();
        ordered.sort_by_key(|r| r.priority);

        let group_matches = |rule_group: &str, groups: Option<&Vec<String>>| -> bool {
            rule_group == "*" || groups.is_some_and(|gs| gs.iter().any(|g| g == rule_group))
        };

        for rule in ordered {
            let port_ok = rule.ports.is_empty() || rule.ports.contains(&dst_port);
            if group_matches(&rule.src_group, src_groups)
                && group_matches(&rule.dst_group, dst_groups)
                && port_ok
            {
                match rule.action.as_str() {
                    "deny" => return "deny",
                    "allow" => return "allow",
                    _ => {}
                }
            }
        }
        "allow"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyDocument {
    pub document: PolicyDocument,
    #[serde(with = "hex64")]
    pub signature: [u8; 64],
}

impl SignedPolicyDocument {
    /// Verify Ed25519 signature, network ID binding, and strict monotonic epoch anti-rollback.
    pub fn verify(&self, root_pub: &[u8; 32], min_epoch_exclusive: u64) -> Result<(), IdentityError> {
        let expected_net = NetworkId::from_root_public_key(root_pub);
        if self.document.network_id != expected_net {
            return Err(IdentityError::NetworkMismatch);
        }
        if self.document.epoch <= min_epoch_exclusive {
            return Err(IdentityError::StaleEpoch {
                got: self.document.epoch,
                min_exclusive: min_epoch_exclusive,
            });
        }
        let digest = self.document.signing_digest()?;
        verify_ed25519(root_pub, &digest, &self.signature)
    }
}
