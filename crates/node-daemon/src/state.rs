use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_identity::{
    DnsPolicy, ExitMode, ExitPolicy, IdentityError, InviteUri, NetworkId, NodeId, NodeKeyPair,
    RootKeyPair, SignedPolicyDocument, SplitRouteRule, SubnetRouteRule, VirtualAddrs,
};
use core_mesh::{ExitResolver, MeshRouter, PolicySyncState};
use core_netstack::{FakeIpPool, RouteAction, SplitRuleSet, DEFAULT_FAKEIP_CAPACITY};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::config::DaemonConfig;
use crate::openwrt_fw4::{generate_fw4_ruleset, generate_fw4_teardown, Fw4Config};
use crate::runtime::RuntimeMetrics;

const IDENTITY_FILE: &str = "identity.json";
const CONFIG_FILE: &str = "config.json";
const POLICY_FILE: &str = "policy.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIdentity {
    ed25519_secret_hex: String,
    x25519_secret_hex: String,
    root_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedConfig {
    exit_mode: ExitMode,
    so_mark: u32,
    listen_udp: String,
    tun_name: String,
    #[serde(default)]
    join_network_id: Option<String>,
    #[serde(default)]
    join_rendezvous_addr: Option<String>,
    #[serde(default)]
    join_expiry_sec: Option<u64>,
    #[serde(default)]
    join_network_name: Option<String>,
    #[serde(default)]
    join_root_pubkey_hex: Option<String>,
}

/// Atomically write JSON to `path` by writing to `<path>.tmp`, calling `sync_all`, and renaming.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("failed to serialize {}: {e}", path.display()))?;

    let tmp_name = format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json")
    );
    let tmp_path = path.with_file_name(tmp_name);

    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
        file.write_all(&bytes)
            .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp file {}: {e}", tmp_path.display()))?;
    }

    // On Windows, `std::fs::rename` fails if destination exists on older filesystems; remove first only if needed?
    // Rust std on Windows uses `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`, so rename is atomic!
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

/// Read JSON from `path`. If the file exists but cannot be parsed, rename it to `<path>.corrupted`
/// (never silently overwrite!) and emit an explicit warning.
pub fn read_json_or_quarantine<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    match serde_json::from_str::<T>(&raw) {
        Ok(val) => Ok(Some(val)),
        Err(err) => {
            let corrupt_name = format!(
                "{}.corrupted",
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("state.json")
            );
            let corrupt_path = path.with_file_name(corrupt_name);
            match std::fs::rename(path, &corrupt_path) {
                Ok(()) => warn!(
                    path = %path.display(),
                    backup = %corrupt_path.display(),
                    error = %err,
                    "Corrupt JSON file quarantined to .corrupted; will not silently overwrite"
                ),
                Err(rename_err) => warn!(
                    path = %path.display(),
                    error = %err,
                    rename_error = %rename_err,
                    "Corrupt JSON file detected and could not be renamed to .corrupted"
                ),
            }
            Ok(None)
        }
    }
}

fn decode_hex32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid hex in {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must decode to exactly 32 bytes"))
}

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
    pub tun_mode: String,
    pub tun_active: bool,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub relayed_packets: u64,
    pub roamed_events: u64,
    pub active_sessions: usize,
    pub rtt_ewma_ms: u32,
    pub peers: Vec<PeerStatusEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutesResponse {
    pub epoch: u64,
    pub default_exit_node: Option<String>,
    pub per_node_exit: BTreeMap<String, String>,
    pub exit_mode: ExitMode,
    pub dns_policy: DnsPolicy,
    pub subnet_routes: Vec<SubnetRouteRule>,
    pub split_rules: Vec<SplitRouteRule>,
}

#[derive(Debug, Clone, Deserialize)]
struct ClientJoinRequest {
    join_uri: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientJoinResponse {
    pub ok: bool,
    pub network_id: String,
    pub rendezvous_addr: String,
    pub expiry_sec: u64,
    pub network_name: Option<String>,
}

#[derive(Debug)]
pub enum ClientJoinError {
    InvalidJson(String),
    InvalidInvite(String),
    ExpiredInvite(String),
    PersistenceFailed(String),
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
    PersistenceFailed(String),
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
    pub tun_name: String,
    pub tun_mode: String,
    pub tun_active: bool,
    pub dry_run_fw4: bool,
    pub panel_dir: Option<PathBuf>,
    pub client_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub api_token: Option<String>,
    pub runtime_metrics: Arc<RuntimeMetrics>,
    pub join_network_id: Option<String>,
    pub join_rendezvous_addr: Option<String>,
    pub join_expiry_sec: Option<u64>,
    pub join_network_name: Option<String>,
    pub join_root_pubkey_hex: Option<String>,
}

#[derive(Clone)]
pub struct DaemonState {
    inner: Arc<RwLock<DaemonInner>>,
}

impl DaemonState {
    pub fn from_config(cfg: &DaemonConfig) -> Result<Self, String> {
        let cli_root_pubkey = match &cfg.root_pubkey_hex {
            Some(hex_str) => Some(decode_hex32(hex_str, "--root-pubkey-hex")?),
            None => None,
        };

        if let Some(dir) = &cfg.data_dir {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("failed to create --data-dir {}: {e}", dir.display()))?;

            let identity_path = dir.join(IDENTITY_FILE);
            let config_path = dir.join(CONFIG_FILE);
            let policy_path = dir.join(POLICY_FILE);

            let loaded_identity: Option<PersistedIdentity> =
                read_json_or_quarantine(&identity_path)?;

            let (node_keys, root_pubkey) = if let Some(id) = loaded_identity {
                let ed_sk = decode_hex32(&id.ed25519_secret_hex, "identity.ed25519_secret_hex")?;
                let x_sk = decode_hex32(&id.x25519_secret_hex, "identity.x25519_secret_hex")?;
                let persisted_root = decode_hex32(&id.root_pubkey_hex, "identity.root_pubkey_hex")?;
                let root = cli_root_pubkey.unwrap_or(persisted_root);
                info!(
                    node_id = %NodeKeyPair::from_secrets(ed_sk, x_sk).node_id(),
                    path = %identity_path.display(),
                    "Loaded persisted node identity"
                );
                (NodeKeyPair::from_secrets(ed_sk, x_sk), root)
            } else {
                let keys = NodeKeyPair::generate();
                let root = cli_root_pubkey.unwrap_or_else(|| RootKeyPair::generate().public_key());
                let persisted = PersistedIdentity {
                    ed25519_secret_hex: hex::encode(keys.ed25519_secret_bytes()),
                    x25519_secret_hex: hex::encode(keys.x25519_secret_bytes()),
                    root_pubkey_hex: hex::encode(root),
                };
                atomic_write_json(&identity_path, &persisted)?;
                (keys, root)
            };

            // If a corrupted config.json exists, quarantine it without silently overwriting before backup.
            let existing_cfg: Option<PersistedConfig> = read_json_or_quarantine(&config_path)?;
            let persisted_cfg = PersistedConfig {
                exit_mode: ExitMode::from(cfg.exit_mode),
                so_mark: cfg.so_mark,
                listen_udp: cfg.listen_udp.to_string(),
                tun_name: cfg.tun_name.clone(),
                join_network_id: existing_cfg.as_ref().and_then(|c| c.join_network_id.clone()),
                join_rendezvous_addr: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_rendezvous_addr.clone()),
                join_expiry_sec: existing_cfg.as_ref().and_then(|c| c.join_expiry_sec),
                join_network_name: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_network_name.clone()),
                join_root_pubkey_hex: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_root_pubkey_hex.clone()),
            };
            atomic_write_json(&config_path, &persisted_cfg)?;

            let loaded_policy: Option<SignedPolicyDocument> =
                read_json_or_quarantine(&policy_path)?;

            let mut inner = Self::build_inner_struct(cfg, node_keys, root_pubkey);
            inner.join_network_id = persisted_cfg.join_network_id;
            inner.join_rendezvous_addr = persisted_cfg.join_rendezvous_addr;
            inner.join_expiry_sec = persisted_cfg.join_expiry_sec;
            inner.join_network_name = persisted_cfg.join_network_name;
            inner.join_root_pubkey_hex = persisted_cfg.join_root_pubkey_hex;
            if let Some(signed) = loaded_policy {
                match inner.policy_sync.apply_signed(signed.clone()) {
                    Ok(_) => {
                        inner.exit_mode = signed.document.exit_policy.exit_mode;
                        inner
                            .exit_resolver
                            .update_policy(signed.document.exit_policy.clone());
                        let revoked = inner.policy_sync.revoked_node_ids();
                        inner.router.set_revoked_nodes(revoked);
                        info!(
                            epoch = signed.document.epoch,
                            path = %policy_path.display(),
                            "Loaded persisted signed policy"
                        );
                    }
                    Err(e) => {
                        warn!(
                            path = %policy_path.display(),
                            error = %e,
                            "Persisted policy failed verification against current root key; ignoring"
                        );
                    }
                }
            }
            return Ok(Self {
                inner: Arc::new(RwLock::new(inner)),
            });
        }

        let root_pubkey = cli_root_pubkey.unwrap_or_else(|| RootKeyPair::generate().public_key());
        Ok(Self::new_with_root(cfg, root_pubkey))
    }

    pub fn new_with_root(cfg: &DaemonConfig, root_pubkey: [u8; 32]) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Self::build_inner_struct(
                cfg,
                NodeKeyPair::generate(),
                root_pubkey,
            ))),
        }
    }

    fn build_inner_struct(cfg: &DaemonConfig, node_keys: NodeKeyPair, root_pubkey: [u8; 32]) -> DaemonInner {
        let network_id = NetworkId::from_root_public_key(&root_pubkey);
        let virtual_addrs = VirtualAddrs::derive(&network_id, &node_keys.node_id());
        let policy_sync = PolicySyncState::new(root_pubkey);
        let router = MeshRouter::new(node_keys.node_id());
        let exit_resolver = ExitResolver::new(ExitPolicy::default());
        let fakeip_pool = FakeIpPool::new(DEFAULT_FAKEIP_CAPACITY).expect("valid default fakeip");
        let split_rules = SplitRuleSet::new(RouteAction::Direct);

        DaemonInner {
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
            tun_name: cfg.tun_name.clone(),
            tun_mode: cfg.tun_mode.as_str().to_string(),
            tun_active: false,
            dry_run_fw4: cfg.dry_run_fw4,
            panel_dir: cfg.panel_dir.clone(),
            client_dir: cfg.client_dir.clone(),
            data_dir: cfg.data_dir.clone(),
            api_token: cfg.api_token.clone(),
            runtime_metrics: Arc::new(RuntimeMetrics::new()),
            join_network_id: None,
            join_rendezvous_addr: None,
            join_expiry_sec: None,
            join_network_name: None,
            join_root_pubkey_hex: None,
        }
    }

    pub async fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
        Arc::clone(&self.inner.read().await.runtime_metrics)
    }

    pub async fn set_runtime_metrics(&self, metrics: Arc<RuntimeMetrics>) {
        self.inner.write().await.runtime_metrics = metrics;
    }

    pub async fn set_tun_status(&self, tun_mode: String, tun_active: bool) {
        let mut inner = self.inner.write().await;
        inner.tun_mode = tun_mode;
        inner.tun_active = tun_active;
    }

    pub async fn runtime_bootstrap_info(&self) -> (NodeId, NetworkId, VirtualAddrs) {
        let inner = self.inner.read().await;
        (inner.node_keys.node_id(), inner.network_id, inner.virtual_addrs)
    }

    pub async fn panel_dir(&self) -> Option<PathBuf> {
        self.inner.read().await.panel_dir.clone()
    }

    pub async fn client_dir(&self) -> Option<PathBuf> {
        self.inner.read().await.client_dir.clone()
    }

    pub async fn api_token(&self) -> Option<String> {
        self.inner.read().await.api_token.clone()
    }

    pub async fn doctor_params(&self) -> (String, u32, bool) {
        let inner = self.inner.read().await;
        (inner.tun_name.clone(), inner.so_mark, inner.dry_run_fw4)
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
        let m = inner.runtime_metrics.snapshot();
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
            tun_mode: inner.tun_mode.clone(),
            tun_active: inner.tun_active,
            tx_packets: m.tx_packets,
            rx_packets: m.rx_packets,
            relayed_packets: m.relayed_packets,
            roamed_events: m.roamed_events,
            active_sessions: m.active_sessions,
            rtt_ewma_ms: m.rtt_ewma_ms,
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

                if let Some(dir) = &inner.data_dir {
                    atomic_write_json(&dir.join(POLICY_FILE), &signed)
                        .map_err(ApplyPolicyError::PersistenceFailed)?;
                    let persisted_cfg = PersistedConfig {
                        exit_mode: inner.exit_mode,
                        so_mark: inner.so_mark,
                        listen_udp: inner.listen_udp.to_string(),
                        tun_name: inner.tun_name.clone(),
                        join_network_id: inner.join_network_id.clone(),
                        join_rendezvous_addr: inner.join_rendezvous_addr.clone(),
                        join_expiry_sec: inner.join_expiry_sec,
                        join_network_name: inner.join_network_name.clone(),
                        join_root_pubkey_hex: inner.join_root_pubkey_hex.clone(),
                    };
                    atomic_write_json(&dir.join(CONFIG_FILE), &persisted_cfg)
                        .map_err(ApplyPolicyError::PersistenceFailed)?;
                }

                Ok(PolicyApplyResponse {
                    status: "applied",
                    epoch: signed.document.epoch,
                    exit_mode: signed.document.exit_policy.exit_mode,
                    default_exit_node: signed
                        .document
                        .exit_policy
                        .default_exit_node
                        .map(|id| id.to_hex()),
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

    pub async fn routes(&self) -> RoutesResponse {
        let inner = self.inner.read().await;
        if let Some(signed) = inner.policy_sync.current_policy() {
            let doc = &signed.document;
            let per_node_exit = doc
                .exit_policy
                .per_node_exit
                .iter()
                .map(|(k, v)| (k.clone(), v.to_hex()))
                .collect();
            RoutesResponse {
                epoch: doc.epoch,
                default_exit_node: doc.exit_policy.default_exit_node.map(|id| id.to_hex()),
                per_node_exit,
                exit_mode: doc.exit_policy.exit_mode,
                dns_policy: doc.dns_policy.clone(),
                subnet_routes: doc.subnet_routes.clone(),
                split_rules: doc.split_rules.clone(),
            }
        } else {
            RoutesResponse {
                epoch: 0,
                default_exit_node: None,
                per_node_exit: BTreeMap::new(),
                exit_mode: inner.exit_mode,
                dns_policy: DnsPolicy::default(),
                subnet_routes: Vec::new(),
                split_rules: Vec::new(),
            }
        }
    }

    pub async fn join_client_json(&self, body: &[u8]) -> Result<ClientJoinResponse, ClientJoinError> {
        let req: ClientJoinRequest = serde_json::from_slice(body)
            .map_err(|e| ClientJoinError::InvalidJson(format!("invalid join request JSON: {e}")))?;

        let invite = InviteUri::from_uri(&req.join_uri)
            .map_err(|e| ClientJoinError::InvalidInvite(e.to_string()))?;

        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        invite.verify_invite(now_sec).map_err(|e| match e {
            IdentityError::InviteExpired { .. } => ClientJoinError::ExpiredInvite(e.to_string()),
            other => ClientJoinError::InvalidInvite(other.to_string()),
        })?;

        let network_id_hex = invite.network_id.to_hex();
        let root_pubkey_hex = hex::encode(invite.root_pubkey);

        let mut inner = self.inner.write().await;
        inner.join_network_id = Some(network_id_hex.clone());
        inner.join_rendezvous_addr = Some(invite.rendezvous_addr.clone());
        inner.join_expiry_sec = Some(invite.expiry_sec);
        inner.join_network_name = invite.network_name.clone();
        inner.join_root_pubkey_hex = Some(root_pubkey_hex.clone());

        if let Some(dir) = &inner.data_dir {
            let persisted_cfg = PersistedConfig {
                exit_mode: inner.exit_mode,
                so_mark: inner.so_mark,
                listen_udp: inner.listen_udp.to_string(),
                tun_name: inner.tun_name.clone(),
                join_network_id: inner.join_network_id.clone(),
                join_rendezvous_addr: inner.join_rendezvous_addr.clone(),
                join_expiry_sec: inner.join_expiry_sec,
                join_network_name: inner.join_network_name.clone(),
                join_root_pubkey_hex: inner.join_root_pubkey_hex.clone(),
            };
            atomic_write_json(&dir.join(CONFIG_FILE), &persisted_cfg)
                .map_err(ClientJoinError::PersistenceFailed)?;
        }

        Ok(ClientJoinResponse {
            ok: true,
            network_id: network_id_hex,
            rendezvous_addr: invite.rendezvous_addr,
            expiry_sec: invite.expiry_sec,
            network_name: invite.network_name,
        })
    }

    pub async fn fw4_preview(&self) -> (String, String) {
        let inner = self.inner.read().await;
        let fw4_cfg = Fw4Config::openwrt_default(inner.so_mark, inner.exit_mode);
        (generate_fw4_ruleset(&fw4_cfg), generate_fw4_teardown(&fw4_cfg))
    }
}
