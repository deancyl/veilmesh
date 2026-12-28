use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use core_identity::{
    ExitMode, ExitPolicy, IdentityError, NetworkId, NodeKeyPair, RootKeyPair, SignedPolicyDocument,
    VirtualAddrs,
};
use core_mesh::{ExitResolver, MeshRouter, PolicySyncState};
use core_netstack::{FakeIpPool, RouteAction, SplitRuleSet, DEFAULT_FAKEIP_CAPACITY};
use serde::Serialize;
use tokio::sync::RwLock;

use crate::config::DaemonConfig;
use crate::openwrt_fw4::{generate_fw4_ruleset, generate_fw4_teardown, Fw4Config};

#[derive(Debug, Clone, Serialize)]
pub struct PeerStatusEntry {
    pub node_id: String,
    pub name: String,
    pub roles: Vec<core_identity::NodeRole>,
    pub ipv4: String,
    pub ipv6: String,
    pub nat: String,
    pub rtt_ms: u32,
    pub hops: u32,
    pub online: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthResponse {
    pub app: &'static str,
    pub status: &'static str,
    pub version: &'static str,
    pub epoch: u64,
    pub exit_mode: ExitMode,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub app: &'static str,
    pub version: &'static str,
    pub network_id: String,
    pub node_id: String,
    pub virtual_ipv4: String,
    pub virtual_ipv6: String,
    pub epoch: u64,
    pub exit_mode: ExitMode,
    pub default_exit_node: Option<String>,
    pub follow_exit_dns: bool,
    pub upstream_dns: Option<String>,
    pub so_mark: String,
    pub listen_udp: String,
    pub dry_run_fw4: bool,
    pub peers: Vec<PeerStatusEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyApplyResponse {
    pub status: &'static str,
    pub epoch: u64,
    pub exit_mode: ExitMode,
    pub default_exit_node: Option<String>,
    pub follow_exit_dns: bool,
    pub upstream_dns: Option<String>,
}

#[derive(Debug)]
pub enum ApplyPolicyError {
    InvalidJson(String),
    StaleEpoch { got: u64, min_exclusive: u64 },
    VerificationFailed(String),
}

pub struct DaemonInner {
    pub node_keys: NodeKeyPair,
    pub root_pubkey: [u8; 32],
    pub network_id: NetworkId,
    pub virtual_addrs: VirtualAddrs,
    pub policy_sync: PolicySyncState,
    pub exit_resolver: ExitResolver,
    pub router: MeshRouter,
    pub fakeip_pool: FakeIpPool,
    pub split_rules: SplitRuleSet,
    pub exit_mode: ExitMode,
    pub so_mark: u32,
    pub listen_udp: SocketAddr,
    pub dry_run_fw4: bool,
    pub panel_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub struct DaemonState {
    inner: Arc<RwLock<DaemonInner>>,
}

impl DaemonState {
    pub fn from_config(cfg: &DaemonConfig) -> Result<Self, String> {
        let root_pubkey = match &cfg.root_pubkey_hex {
            Some(hex_str) => {
                let bytes = hex::decode(hex_str.trim())
                    .map_err(|e| format!("invalid --root-pubkey-hex: {e}"))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| "--root-pubkey-hex must decode to 32 bytes".to_string())?;
                arr
            }
            None => RootKeyPair::generate().public_key(),
        };
        Ok(Self::new_with_root(cfg, root_pubkey))
    }

    pub fn new_with_root(cfg: &DaemonConfig, root_pubkey: [u8; 32]) -> Self {
        let node_keys = NodeKeyPair::generate();
        let network_id = NetworkId::from_root_public_key(&root_pubkey);
        let virtual_addrs = VirtualAddrs::derive(&network_id, &node_keys.node_id());
        let policy_sync = PolicySyncState::new(root_pubkey);
        let router = MeshRouter::new(node_keys.node_id());
        let exit_resolver = ExitResolver::new(ExitPolicy::default());
        let fakeip_pool = FakeIpPool::new(DEFAULT_FAKEIP_CAPACITY).expect("valid default fakeip");
        let split_rules = SplitRuleSet::new(RouteAction::Direct);

        let inner = DaemonInner {
            node_keys,
            root_pubkey,
            network_id,
            virtual_addrs,
            policy_sync,
            exit_resolver,
            router,
            fakeip_pool,
            split_rules,
            exit_mode: ExitMode::from(cfg.exit_mode),
            so_mark: cfg.so_mark,
            listen_udp: cfg.listen_udp,
            dry_run_fw4: cfg.dry_run_fw4,
            panel_dir: cfg.panel_dir.clone(),
        };
        Self {
            inner: Arc::new(RwLock::new(inner)),
        }
    }

    pub async fn panel_dir(&self) -> Option<PathBuf> {
        self.inner.read().await.panel_dir.clone()
    }

    pub async fn health(&self) -> HealthResponse {
        let inner = self.inner.read().await;
        HealthResponse {
            app: "veilmesh",
            status: "ok",
            version: env!("CARGO_PKG_VERSION"),
            epoch: inner.policy_sync.local_epoch(),
            exit_mode: inner.exit_mode,
        }
    }

    pub async fn status(&self) -> StatusResponse {
        let inner = self.inner.read().await;
        let epoch = inner.policy_sync.local_epoch();
        let (default_exit_node, follow_exit_dns, upstream_dns, peers) =
            if let Some(signed) = inner.policy_sync.current_policy() {
                let doc = &signed.document;
                let peers = doc
                    .nodes
                    .iter()
                    .map(|n| {
                        let addrs = VirtualAddrs::derive(&inner.network_id, &n.node_id);
                        let revoked = doc.is_node_revoked(&n.node_id);
                        PeerStatusEntry {
                            node_id: n.node_id.to_hex(),
                            name: n.name.clone(),
                            roles: n.roles.clone(),
                            ipv4: addrs.ipv4.to_string(),
                            ipv6: addrs.ipv6.to_string(),
                            nat: if n.roles.contains(&core_identity::NodeRole::Relay) {
                                "Domestic Relay".to_string()
                            } else {
                                "Unknown".to_string()
                            },
                            rtt_ms: 0,
                            hops: 0,
                            online: !revoked,
                            revoked,
                        }
                    })
                    .collect();
                (
                    doc.exit_policy.default_exit_node.map(|id| id.to_hex()),
                    doc.dns_policy.follow_exit_dns,
                    doc.dns_policy.upstream_dns.clone(),
                    peers,
                )
            } else {
                (None, false, None, Vec::new())
            };

        StatusResponse {
            app: "veilmesh",
            version: env!("CARGO_PKG_VERSION"),
            network_id: inner.network_id.to_hex(),
            node_id: inner.node_keys.node_id().to_hex(),
            virtual_ipv4: inner.virtual_addrs.ipv4.to_string(),
            virtual_ipv6: inner.virtual_addrs.ipv6.to_string(),
            epoch,
            exit_mode: inner.exit_mode,
            default_exit_node,
            follow_exit_dns,
            upstream_dns,
            so_mark: format!("0x{:x}", inner.so_mark),
            listen_udp: inner.listen_udp.to_string(),
            dry_run_fw4: inner.dry_run_fw4,
            peers,
        }
    }

    pub async fn current_policy(&self) -> Option<SignedPolicyDocument> {
        self.inner.read().await.policy_sync.current_policy().cloned()
    }

    pub async fn apply_policy_json(&self, body: &[u8]) -> Result<PolicyApplyResponse, ApplyPolicyError> {
        let signed: SignedPolicyDocument = serde_json::from_slice(body)
            .map_err(|e| ApplyPolicyError::InvalidJson(format!("invalid policy JSON: {e}")))?;

        let mut inner = self.inner.write().await;
        match inner.policy_sync.apply_signed(signed.clone()) {
            Ok(_applied) => {
                inner.exit_mode = signed.document.exit_policy.exit_mode;
                inner
                    .exit_resolver
                    .update_policy(signed.document.exit_policy.clone());
                let revoked = inner.policy_sync.revoked_node_ids();
                inner.router.set_revoked_nodes(revoked);
                Ok(PolicyApplyResponse {
                    status: "applied",
                    epoch: signed.document.epoch,
                    exit_mode: signed.document.exit_policy.exit_mode,
                    default_exit_node: signed.document.exit_policy.default_exit_node.map(|id| id.to_hex()),
                    follow_exit_dns: signed.document.dns_policy.follow_exit_dns,
                    upstream_dns: signed.document.dns_policy.upstream_dns.clone(),
                })
            }
            Err(core_mesh::MeshError::Identity(IdentityError::StaleEpoch { got, min_exclusive })) => {
                Err(ApplyPolicyError::StaleEpoch { got, min_exclusive })
            }
            Err(e) => Err(ApplyPolicyError::VerificationFailed(e.to_string())),
        }
    }

    pub async fn fw4_preview(&self) -> (String, String) {
        let inner = self.inner.read().await;
        let fw4_cfg = Fw4Config::openwrt_default(inner.so_mark, inner.exit_mode);
        (generate_fw4_ruleset(&fw4_cfg), generate_fw4_teardown(&fw4_cfg))
    }
}
