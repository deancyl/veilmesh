use std::collections::BTreeSet;

use core_identity::{NetworkId, NodeId, SignedPolicyDocument};
use serde::{Deserialize, Serialize};

use crate::MeshError;

/// Envelope exchanged over P2P gossip or rendezvous snapshot sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGossipEnvelope {
    pub network_id: NetworkId,
    pub epoch: u64,
    pub sender: NodeId,
    pub signed_policy: SignedPolicyDocument,
}

/// Summary of state changes produced when a strictly newer policy epoch is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaPolicyUpdate {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub added_nodes: Vec<NodeId>,
    pub removed_nodes: Vec<NodeId>,
    pub newly_revoked: Vec<NodeId>,
}

/// Tracks the highest verified `SignedPolicyDocument` and revoked node set for gossip sync.
#[derive(Debug, Clone)]
pub struct PolicySyncState {
    root_public_key: [u8; 32],
    network_id: NetworkId,
    local_epoch: u64,
    current_policy: Option<SignedPolicyDocument>,
    revoked_nodes: BTreeSet<String>,
}

impl PolicySyncState {
    pub fn new(root_public_key: [u8; 32]) -> Self {
        Self {
            root_public_key,
            network_id: NetworkId::from_root_public_key(&root_public_key),
            local_epoch: 0,
            current_policy: None,
            revoked_nodes: BTreeSet::new(),
        }
    }

    pub fn from_signed(
        root_public_key: [u8; 32],
        initial: SignedPolicyDocument,
    ) -> Result<Self, MeshError> {
        let mut state = Self::new(root_public_key);
        state.apply_signed(initial)?;
        Ok(state)
    }

    pub fn network_id(&self) -> NetworkId {
        self.network_id
    }

    pub fn local_epoch(&self) -> u64 {
        self.local_epoch
    }

    pub fn current_policy(&self) -> Option<&SignedPolicyDocument> {
        self.current_policy.as_ref()
    }

    pub fn revoked_nodes(&self) -> &BTreeSet<String> {
        &self.revoked_nodes
    }

    pub fn revoked_node_ids(&self) -> BTreeSet<NodeId> {
        self.revoked_nodes
            .iter()
            .filter_map(|hex_id| NodeId::from_hex(hex_id).ok())
            .collect()
    }

    pub fn is_node_revoked(&self, node_id: &NodeId) -> bool {
        self.revoked_nodes.contains(&node_id.to_hex())
    }

    pub fn is_node_authorized(&self, node_id: &NodeId) -> bool {
        if self.is_node_revoked(node_id) {
            return false;
        }
        self.current_policy
            .as_ref()
            .map(|p| p.document.is_node_authorized(node_id))
            .unwrap_or(false)
    }

    /// Applies `signed` only if its Ed25519 signature is valid under `root_public_key`,
    /// its `network_id` matches, and its `epoch` is strictly greater than `local_epoch`.
    pub fn apply_signed(
        &mut self,
        signed: SignedPolicyDocument,
    ) -> Result<DeltaPolicyUpdate, MeshError> {
        signed.verify(&self.root_public_key, self.local_epoch)?;

        let old_nodes: BTreeSet<NodeId> = self
            .current_policy
            .as_ref()
            .map(|p| p.document.nodes.iter().map(|n| n.node_id).collect())
            .unwrap_or_default();
        let new_nodes: BTreeSet<NodeId> =
            signed.document.nodes.iter().map(|n| n.node_id).collect();

        let added_nodes: Vec<NodeId> = new_nodes.difference(&old_nodes).copied().collect();
        let removed_nodes: Vec<NodeId> = old_nodes.difference(&new_nodes).copied().collect();

        let newly_revoked: Vec<NodeId> = signed
            .document
            .revoked_nodes
            .difference(&self.revoked_nodes)
            .filter_map(|h| NodeId::from_hex(h).ok())
            .collect();

        let from_epoch = self.local_epoch;
        let to_epoch = signed.document.epoch;

        self.revoked_nodes = signed.document.revoked_nodes.clone();
        self.local_epoch = to_epoch;
        self.current_policy = Some(signed);

        Ok(DeltaPolicyUpdate {
            from_epoch,
            to_epoch,
            added_nodes,
            removed_nodes,
            newly_revoked,
        })
    }

    /// Applies an incoming gossip envelope after checking metadata consistency and sender revocation.
    pub fn apply_envelope(
        &mut self,
        env: &PolicyGossipEnvelope,
    ) -> Result<DeltaPolicyUpdate, MeshError> {
        if env.network_id != self.network_id
            || env.epoch != env.signed_policy.document.epoch
            || env.network_id != env.signed_policy.document.network_id
        {
            return Err(MeshError::EnvelopeMismatch);
        }
        if self.is_node_revoked(&env.sender) {
            return Err(MeshError::RevokedSender(env.sender));
        }
        self.apply_signed(env.signed_policy.clone())
    }

    /// Produces a gossip envelope for the currently active signed policy.
    pub fn produce_envelope(&self, sender: NodeId) -> Option<PolicyGossipEnvelope> {
        let policy = self.current_policy.as_ref()?;
        Some(PolicyGossipEnvelope {
            network_id: self.network_id,
            epoch: self.local_epoch,
            sender,
            signed_policy: policy.clone(),
        })
    }

    /// Emits a gossip envelope only when our local epoch is strictly newer than `peer_epoch`.
    pub fn produce_delta_if_newer(
        &self,
        peer_epoch: u64,
        sender: NodeId,
    ) -> Option<PolicyGossipEnvelope> {
        if self.local_epoch > peer_epoch {
            self.produce_envelope(sender)
        } else {
            None
        }
    }
}
