pub mod exit;
pub mod gossip;
pub mod router;

pub use exit::{ExitResolver, ResolvedExit, SubnetPrefix, SubnetRemapRule, SubnetRoute};
pub use gossip::{DeltaPolicyUpdate, PolicyGossipEnvelope, PolicySyncState};
pub use router::{
    LinkEdge, LinkMetrics, LinkStats, MeshRouter, NeighborLink, NodeClass, RouteNextHop,
    TopologyLsa,
};

#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    #[error("identity/policy verification failed: {0}")]
    Identity(#[from] core_identity::IdentityError),
    #[error("gossip envelope sender {0} is revoked")]
    RevokedSender(core_identity::NodeId),
    #[error("gossip envelope metadata mismatch")]
    EnvelopeMismatch,
    #[error("invalid CIDR prefix: {0}")]
    InvalidPrefix(String),
}
