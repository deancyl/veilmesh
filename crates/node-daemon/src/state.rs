use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_identity::{
    DnsPolicy, ExitMode, ExitPolicy, IdentityError, InviteUri, Ipv4Cidr, NetworkId, NodeId,
    NodeKeyPair, NodeRole, PolicyDocument, RootKeyPair, SignedPolicyDocument, SplitRouteRule,
    SubnetRouteRule, VirtualAddrs,
};
use core_mesh::{ExitResolver, NodeClass, PolicySyncState, SubnetPrefix};
use core_nat::portmap::PortMapping;
use core_netstack::{FakeIpPool, RouteAction, SplitRuleSet, DEFAULT_FAKEIP_CAPACITY};
use core_obfudp::ObfConfig;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::config::{DaemonConfig, StaticPeerSpec, DEFAULT_MESH_CIDR_V4};
use crate::openwrt_fw4::{generate_fw4_ruleset, generate_fw4_teardown, Fw4Config};
use crate::runtime::{peer_magic_dns_name, PolicySyncEvent, RuntimeMetrics, SharedDataPlane};

const IDENTITY_FILE: &str = "identity.json";
const CONFIG_FILE: &str = "config.json";
const POLICY_FILE: &str = "policy.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIdentity {
    ed25519_secret_hex: String,
    x25519_secret_hex: String,
    #[serde(default)]
    x25519_pubkey_hex: Option<String>,
    root_pubkey_hex: String,
}

fn default_mesh_cidr_v4() -> String {
    DEFAULT_MESH_CIDR_V4.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedConfig {
    exit_mode: ExitMode,
    so_mark: u32,
    listen_udp: String,
    tun_name: String,
    #[serde(default = "default_mesh_cidr_v4")]
    mesh_cidr_v4: String,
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
    #[serde(default)]
    join_short_id_hex: Option<String>,
    #[serde(default)]
    join_server_pubkey_hex: Option<String>,
    #[serde(default)]
    join_sni: Option<String>,
    #[serde(default)]
    join_network_key_hex: Option<String>,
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
pub struct PeerEndpointStatus {
    pub node_id: String,
    pub endpoint: String,
    pub path_tier: String,
    pub fitness_score: i64,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObfGenomeStatus {
    pub generation: u32,
    pub summary: String,
    pub preamble_mode: String,
    pub burst_count: u8,
    pub iat_jitter_ms: u16,
    pub junk_count: u8,
    pub action_tree: String,
    pub pareto_front_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UdpHopStatus {
    pub enabled: bool,
    pub port_start: u16,
    pub port_end: u16,
    pub interval_secs: u64,
    pub current_port: u16,
    pub next_hop_in_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubnetRemapStatus {
    pub virtual_prefix: String,
    pub target_prefix: String,
    pub via_node: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerRelayStatus {
    pub enabled: bool,
    pub max_rtt_ms: u32,
    pub active_relays: Vec<String>,
    pub relayed_packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub app: &'static str,
    pub version: &'static str,
    pub network_id: String,
    pub node_id: String,
    pub x25519_pubkey_hex: String,
    pub mesh_cidr_v4: String,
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
    pub relay_refused: u64,
    pub acl_denied_packets: u64,
    pub lan_discovered_peers: u64,
    pub node_class: NodeClass,
    pub port_mapping: Option<PortMapping>,
    pub active_sessions: usize,
    pub rtt_ewma_ms: u32,
    pub rendezvous_connected: bool,
    pub exit_routes_active: bool,
    pub competing_tun_detected: bool,
    pub competing_tun_hint: Option<String>,
    pub competing_tun_routes: Vec<String>,
    pub coexistence_mode: String,
    pub policy_sync_source: Option<String>,
    pub policy_synced_epoch: u64,
    pub active_peer_endpoints: Vec<PeerEndpointStatus>,
    pub obf_genome: ObfGenomeStatus,
    pub udp_hop: UdpHopStatus,
    pub peer_relay: PeerRelayStatus,
    pub magic_dns_entries: BTreeMap<String, String>,
    pub subnet_remaps: Vec<SubnetRemapStatus>,
    pub peers: Vec<PeerStatusEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerRouteStatus {
    pub node_id: String,
    pub next_hop: String,
    pub hops: usize,
    pub via_relay: bool,
    pub rtt_ms: Option<u32>,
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
    pub peer_routes: Vec<PeerRouteStatus>,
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

#[derive(Debug, Clone, Deserialize)]
struct ClientExitRequest {
    #[serde(default)]
    exit_node_id: Option<String>,
    #[serde(default)]
    apply_system_routes: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientExitResponse {
    pub ok: bool,
    pub exit_node_id: Option<String>,
    pub routes_applied: bool,
    pub exit_routes_active: bool,
    pub competing_tun_detected: bool,
    pub competing_tun_hint: Option<String>,
    pub competing_tun_routes: Vec<String>,
    pub coexistence_mode: String,
    pub message: String,
}

#[derive(Debug)]
pub enum ClientExitError {
    InvalidJson(String),
    InvalidNodeId(String),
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
    pub has_cli_root_override: bool,
    pub network_id: NetworkId,
    pub mesh_cidr_v4: Ipv4Cidr,
    pub virtual_addrs: VirtualAddrs,
    pub policy_sync: PolicySyncState,
    pub plane: SharedDataPlane,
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
    pub join_network_id: Option<String>,
    pub join_rendezvous_addr: Option<String>,
    pub join_expiry_sec: Option<u64>,
    pub join_network_name: Option<String>,
    pub join_root_pubkey_hex: Option<String>,
    pub join_short_id_hex: Option<String>,
    pub join_server_pubkey_hex: Option<String>,
    pub join_sni: Option<String>,
    pub join_network_key_hex: Option<String>,
    pub policy_sync_source: Option<String>,
    pub policy_synced_epoch: u64,
}

fn compute_coexistence_mode(competing_detected: bool, exit_routes_active: bool) -> String {
    if !competing_detected {
        "clean".to_string()
    } else if exit_routes_active {
        "exit_conflict".to_string()
    } else {
        "mesh_coexist_ok".to_string()
    }
}

fn build_exit_resolver(doc: &PolicyDocument) -> ExitResolver {
    let mut resolver = ExitResolver::new(doc.exit_policy.clone());
    for rule in &doc.subnet_routes {
        match SubnetPrefix::parse(&rule.cidr) {
            Ok(prefix) => resolver.add_subnet_route(prefix, rule.via_node_id),
            Err(err) => warn!(cidr = %rule.cidr, error = %err, "Ignoring invalid subnet route CIDR in policy"),
        }
    }
    resolver
}

fn sync_policy_to_plane_sync(
    plane: &SharedDataPlane,
    network_id: &NetworkId,
    mesh_cidr_v4: Ipv4Cidr,
    local_node_id: NodeId,
    local_addrs: VirtualAddrs,
    doc: &PolicyDocument,
    revoked_ids: BTreeSet<NodeId>,
) {
    if let Ok(mut pol) = plane.current_policy.try_write() {
        *pol = Some(doc.clone());
    }
    if let Ok(mut resolver) = plane.exit_resolver.try_write() {
        *resolver = build_exit_resolver(doc);
    }
    if let Ok(mut revoked) = plane.revoked_nodes.try_write() {
        *revoked = doc.revoked_nodes.clone();
    }
    if let Ok(mut router) = plane.router.try_write() {
        router.set_revoked_nodes(revoked_ids);
        for n in &doc.nodes {
            let class = if n.roles.contains(&NodeRole::Relay) {
                NodeClass::DomesticRelay
            } else {
                NodeClass::DomesticPeer
            };
            router.set_node_class(n.node_id, class);
        }
    }
    if let Ok(mut ip_map) = plane.ip_to_node.try_write() {
        ip_map.clear();
        ip_map.insert(IpAddr::V4(local_addrs.ipv4), local_node_id);
        ip_map.insert(IpAddr::V6(local_addrs.ipv6), local_node_id);
        for n in &doc.nodes {
            if !doc.is_node_revoked(&n.node_id) {
                let addrs = VirtualAddrs::derive_in_cidr(network_id, &n.node_id, mesh_cidr_v4);
                ip_map.insert(IpAddr::V4(addrs.ipv4), n.node_id);
                ip_map.insert(IpAddr::V6(addrs.ipv6), n.node_id);
            }
        }
    }
    if let Ok(mut dns) = plane.magic_dns.try_write() {
        dns.register(&peer_magic_dns_name(&local_node_id), IpAddr::V4(local_addrs.ipv4));
        for n in &doc.nodes {
            if !doc.is_node_revoked(&n.node_id) {
                let addrs = VirtualAddrs::derive_in_cidr(network_id, &n.node_id, mesh_cidr_v4);
                dns.register(&peer_magic_dns_name(&n.node_id), IpAddr::V4(addrs.ipv4));
            }
        }
    }
}

async fn sync_policy_to_plane(
    plane: &SharedDataPlane,
    network_id: &NetworkId,
    mesh_cidr_v4: Ipv4Cidr,
    local_node_id: NodeId,
    local_addrs: VirtualAddrs,
    doc: &PolicyDocument,
    revoked_ids: BTreeSet<NodeId>,
) {
    {
        let mut pol = plane.current_policy.write().await;
        *pol = Some(doc.clone());
    }
    {
        let mut resolver = plane.exit_resolver.write().await;
        *resolver = build_exit_resolver(doc);
    }
    {
        let mut revoked = plane.revoked_nodes.write().await;
        *revoked = doc.revoked_nodes.clone();
    }
    {
        let mut router = plane.router.write().await;
        router.set_revoked_nodes(revoked_ids);
        for n in &doc.nodes {
            let class = if n.roles.contains(&NodeRole::Relay) {
                NodeClass::DomesticRelay
            } else {
                NodeClass::DomesticPeer
            };
            router.set_node_class(n.node_id, class);
        }
    }
    {
        let mut ip_map = plane.ip_to_node.write().await;
        ip_map.clear();
        ip_map.insert(IpAddr::V4(local_addrs.ipv4), local_node_id);
        ip_map.insert(IpAddr::V6(local_addrs.ipv6), local_node_id);
        for n in &doc.nodes {
            if !doc.is_node_revoked(&n.node_id) {
                let addrs = VirtualAddrs::derive_in_cidr(network_id, &n.node_id, mesh_cidr_v4);
                ip_map.insert(IpAddr::V4(addrs.ipv4), n.node_id);
                ip_map.insert(IpAddr::V6(addrs.ipv6), n.node_id);
            }
        }
    }
    {
        let mut dns = plane.magic_dns.write().await;
        dns.register(&peer_magic_dns_name(&local_node_id), IpAddr::V4(local_addrs.ipv4));
        for n in &doc.nodes {
            if !doc.is_node_revoked(&n.node_id) {
                let addrs = VirtualAddrs::derive_in_cidr(network_id, &n.node_id, mesh_cidr_v4);
                dns.register(&peer_magic_dns_name(&n.node_id), IpAddr::V4(addrs.ipv4));
            }
        }
    }
}

pub struct RendezvousBootstrapInfo {
    pub node_keys: NodeKeyPair,
    pub network_id: NetworkId,
    pub rendezvous_addr: SocketAddr,
    pub server_pubkey: [u8; 32],
    pub sni: String,
    pub short_id: [u8; 8],
    pub reflector_ports: (u16, u16),
    pub network_key: Option<[u8; 32]>,
    pub so_mark: u32,
}

fn parse_and_verify_join_uri(raw: &str) -> Result<InviteUri, String> {
    let invite =
        InviteUri::from_uri(raw.trim()).map_err(|e| format!("invalid --join-uri: {e}"))?;
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    invite
        .verify_invite(now_sec)
        .map_err(|e| format!("--join-uri verification failed: {e}"))?;
    Ok(invite)
}

fn apply_invite_to_inner_sync(inner: &mut DaemonInner, invite: &InviteUri) {
    let network_id_hex = invite.network_id.to_hex();
    let root_pubkey_hex = hex::encode(invite.root_pubkey);
    inner.join_network_id = Some(network_id_hex);
    inner.join_rendezvous_addr = Some(invite.rendezvous_addr.clone());
    inner.join_expiry_sec = Some(invite.expiry_sec);
    inner.join_network_name = invite.network_name.clone();
    inner.join_root_pubkey_hex = Some(root_pubkey_hex);
    inner.join_short_id_hex = Some(hex::encode(invite.short_id));
    inner.join_server_pubkey_hex = invite.server_pubkey.map(hex::encode);
    inner.join_sni = invite.sni.clone();
    inner.join_network_key_hex = invite.network_key.map(hex::encode);
    if let Ok(mut nk_guard) = inner.plane.punch_network_key.try_write() {
        *nk_guard = invite.network_key;
    }

    if !inner.has_cli_root_override {
        let local_node_id = inner.node_keys.node_id();
        let new_addrs =
            VirtualAddrs::derive_in_cidr(&invite.network_id, &local_node_id, inner.mesh_cidr_v4);
        inner.root_pubkey = invite.root_pubkey;
        inner.network_id = invite.network_id;
        inner.virtual_addrs = new_addrs;
        inner.policy_sync = PolicySyncState::new(invite.root_pubkey);

        let new_psk = *invite.network_id.as_bytes();
        if let Ok(mut psk_guard) = inner.plane.network_psk.try_write() {
            *psk_guard = new_psk;
        }
        if let Ok(mut sessions) = inner.plane.sessions.try_lock() {
            sessions.set_config(ObfConfig::derive_from_psk(&new_psk));
            inner
                .plane
                .metrics
                .active_sessions
                .store(0, std::sync::atomic::Ordering::Relaxed);
        }
        if let Ok(mut pending) = inner.plane.pending_handshakes.try_lock() {
            pending.clear();
        }
        if let Ok(mut ip_map) = inner.plane.ip_to_node.try_write() {
            ip_map.insert(IpAddr::V4(new_addrs.ipv4), local_node_id);
            ip_map.insert(IpAddr::V6(new_addrs.ipv6), local_node_id);
        }
    }
}

fn apply_static_peers_and_exit_sync(
    plane: &SharedDataPlane,
    peers: &[StaticPeerSpec],
    exit_peer: Option<NodeId>,
    exit_mode: ExitMode,
    has_persisted_policy: bool,
) {
    if !peers.is_empty() {
        if let Ok(mut map) = plane.static_peers.try_write() {
            for p in peers {
                map.insert(p.x25519_pub, p.clone());
            }
        }
        if let Ok(mut map) = plane.known_peers.try_write() {
            for p in peers {
                map.insert(p.x25519_pub, p.clone());
            }
        }
    }
    if !has_persisted_policy {
        if let Some(exit_id) = exit_peer {
            if let Ok(mut resolver) = plane.exit_resolver.try_write() {
                let mut pol = ExitPolicy::default();
                pol.default_exit_node = Some(exit_id);
                pol.exit_mode = exit_mode;
                *resolver = ExitResolver::new(pol);
            }
        }
    }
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
        let has_cli_root_override = cli_root_pubkey.is_some();
        let mesh_cidr_v4 = Ipv4Cidr::parse_cidr(&cfg.mesh_cidr_v4)
            .map_err(|e| format!("invalid --mesh-cidr-v4 '{}': {e}", cfg.mesh_cidr_v4))?;
        let parsed_peers: Vec<StaticPeerSpec> = cfg
            .peers
            .iter()
            .map(|raw| StaticPeerSpec::parse(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let cli_exit_peer = match &cfg.exit_peer {
            Some(raw) => Some(
                NodeId::from_hex(raw.trim())
                    .map_err(|e| format!("invalid --exit-peer '{raw}': {e}"))?,
            ),
            None => None,
        };
        let cli_join_invite = match &cfg.join_uri {
            Some(raw) => Some(parse_and_verify_join_uri(raw)?),
            None => None,
        };

        if let Some(dir) = &cfg.data_dir {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("failed to create --data-dir {}: {e}", dir.display()))?;

            let identity_path = dir.join(IDENTITY_FILE);
            let config_path = dir.join(CONFIG_FILE);
            let policy_path = dir.join(POLICY_FILE);

            // If a corrupted config.json exists, quarantine it without silently overwriting before backup.
            let existing_cfg: Option<PersistedConfig> = read_json_or_quarantine(&config_path)?;
            let joined_root_pubkey = match existing_cfg
                .as_ref()
                .and_then(|c| c.join_root_pubkey_hex.as_deref())
            {
                Some(hex_str) => Some(decode_hex32(hex_str, "config.join_root_pubkey_hex")?),
                None => None,
            };

            let loaded_identity: Option<PersistedIdentity> =
                read_json_or_quarantine(&identity_path)?;

            let (node_keys, root_pubkey) = if let Some(id) = loaded_identity {
                let ed_sk = decode_hex32(&id.ed25519_secret_hex, "identity.ed25519_secret_hex")?;
                let x_sk = decode_hex32(&id.x25519_secret_hex, "identity.x25519_secret_hex")?;
                let persisted_root = decode_hex32(&id.root_pubkey_hex, "identity.root_pubkey_hex")?;
                let invite_root = cli_join_invite.as_ref().map(|inv| inv.root_pubkey);
                let root = cli_root_pubkey
                    .or(invite_root)
                    .or(joined_root_pubkey)
                    .unwrap_or(persisted_root);
                let keys = NodeKeyPair::from_secrets(ed_sk, x_sk);
                if id.x25519_pubkey_hex.is_none() {
                    let updated = PersistedIdentity {
                        ed25519_secret_hex: id.ed25519_secret_hex,
                        x25519_secret_hex: id.x25519_secret_hex,
                        x25519_pubkey_hex: Some(hex::encode(keys.x25519_public())),
                        root_pubkey_hex: id.root_pubkey_hex,
                    };
                    atomic_write_json(&identity_path, &updated)?;
                }
                info!(
                    node_id = %keys.node_id(),
                    path = %identity_path.display(),
                    "Loaded persisted node identity"
                );
                (keys, root)
            } else {
                let keys = NodeKeyPair::generate();
                let invite_root = cli_join_invite.as_ref().map(|inv| inv.root_pubkey);
                let root = cli_root_pubkey
                    .or(invite_root)
                    .or(joined_root_pubkey)
                    .unwrap_or_else(|| RootKeyPair::generate().public_key());
                let persisted = PersistedIdentity {
                    ed25519_secret_hex: hex::encode(keys.ed25519_secret_bytes()),
                    x25519_secret_hex: hex::encode(keys.x25519_secret_bytes()),
                    x25519_pubkey_hex: Some(hex::encode(keys.x25519_public())),
                    root_pubkey_hex: hex::encode(root),
                };
                atomic_write_json(&identity_path, &persisted)?;
                (keys, root)
            };

            let persisted_cfg = PersistedConfig {
                exit_mode: ExitMode::from(cfg.exit_mode),
                so_mark: cfg.so_mark,
                listen_udp: cfg.listen_udp.to_string(),
                tun_name: cfg.tun_name.clone(),
                mesh_cidr_v4: cfg.mesh_cidr_v4.clone(),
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
                join_short_id_hex: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_short_id_hex.clone()),
                join_server_pubkey_hex: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_server_pubkey_hex.clone()),
                join_sni: existing_cfg.as_ref().and_then(|c| c.join_sni.clone()),
                join_network_key_hex: existing_cfg
                    .as_ref()
                    .and_then(|c| c.join_network_key_hex.clone()),
            };
            atomic_write_json(&config_path, &persisted_cfg)?;

            let loaded_policy: Option<SignedPolicyDocument> =
                read_json_or_quarantine(&policy_path)?;

            let mut inner = Self::build_inner_struct(
                cfg,
                node_keys,
                root_pubkey,
                has_cli_root_override,
                mesh_cidr_v4,
            );
            inner.join_network_id = persisted_cfg.join_network_id;
            inner.join_rendezvous_addr = persisted_cfg.join_rendezvous_addr;
            inner.join_expiry_sec = persisted_cfg.join_expiry_sec;
            inner.join_network_name = persisted_cfg.join_network_name;
            inner.join_root_pubkey_hex = persisted_cfg.join_root_pubkey_hex;
            inner.join_short_id_hex = persisted_cfg.join_short_id_hex;
            inner.join_server_pubkey_hex = persisted_cfg.join_server_pubkey_hex;
            inner.join_sni = persisted_cfg.join_sni;
            inner.join_network_key_hex = persisted_cfg.join_network_key_hex;
            if let Some(ref nk_hex) = inner.join_network_key_hex {
                if let Ok(nk) = decode_hex32(nk_hex, "config.join_network_key_hex") {
                    if let Ok(mut nk_guard) = inner.plane.punch_network_key.try_write() {
                        *nk_guard = Some(nk);
                    }
                }
            }
            if let Some(invite) = &cli_join_invite {
                apply_invite_to_inner_sync(&mut inner, invite);
                let updated_cfg = PersistedConfig {
                    exit_mode: inner.exit_mode,
                    so_mark: inner.so_mark,
                    listen_udp: inner.listen_udp.to_string(),
                    tun_name: inner.tun_name.clone(),
                    mesh_cidr_v4: format!(
                        "{}/{}",
                        inner.mesh_cidr_v4.network, inner.mesh_cidr_v4.prefix_len
                    ),
                    join_network_id: inner.join_network_id.clone(),
                    join_rendezvous_addr: inner.join_rendezvous_addr.clone(),
                    join_expiry_sec: inner.join_expiry_sec,
                    join_network_name: inner.join_network_name.clone(),
                    join_root_pubkey_hex: inner.join_root_pubkey_hex.clone(),
                    join_short_id_hex: inner.join_short_id_hex.clone(),
                    join_server_pubkey_hex: inner.join_server_pubkey_hex.clone(),
                    join_sni: inner.join_sni.clone(),
                    join_network_key_hex: inner.join_network_key_hex.clone(),
                };
                atomic_write_json(&config_path, &updated_cfg)?;
            }
            let mut has_persisted_policy = false;
            if let Some(signed) = loaded_policy {
                match inner.policy_sync.apply_signed(signed.clone()) {
                    Ok(_) => {
                        has_persisted_policy = true;
                        inner.exit_mode = signed.document.exit_policy.exit_mode;
                        inner.policy_sync_source = Some("disk".to_string());
                        inner.policy_synced_epoch = signed.document.epoch;
                        inner
                            .plane
                            .local_policy_epoch
                            .store(signed.document.epoch, std::sync::atomic::Ordering::Relaxed);
                        let revoked = inner.policy_sync.revoked_node_ids();
                        sync_policy_to_plane_sync(
                            &inner.plane,
                            &inner.network_id,
                            inner.mesh_cidr_v4,
                            inner.node_keys.node_id(),
                            inner.virtual_addrs,
                            &signed.document,
                            revoked,
                        );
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
            apply_static_peers_and_exit_sync(
                &inner.plane,
                &parsed_peers,
                cli_exit_peer,
                inner.exit_mode,
                has_persisted_policy,
            );
            return Ok(Self {
                inner: Arc::new(RwLock::new(inner)),
            });
        }

        let root_pubkey = cli_root_pubkey
            .or_else(|| cli_join_invite.as_ref().map(|inv| inv.root_pubkey))
            .unwrap_or_else(|| RootKeyPair::generate().public_key());
        let mut inner = Self::build_inner_struct(
            cfg,
            NodeKeyPair::generate(),
            root_pubkey,
            has_cli_root_override,
            mesh_cidr_v4,
        );
        if let Some(invite) = &cli_join_invite {
            apply_invite_to_inner_sync(&mut inner, invite);
        }
        apply_static_peers_and_exit_sync(
            &inner.plane,
            &parsed_peers,
            cli_exit_peer,
            inner.exit_mode,
            false,
        );
        Ok(Self {
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    pub fn new_with_root(cfg: &DaemonConfig, root_pubkey: [u8; 32]) -> Self {
        let mesh_cidr_v4 =
            Ipv4Cidr::parse_cidr(&cfg.mesh_cidr_v4).unwrap_or(Ipv4Cidr::CGNAT);
        let inner = Self::build_inner_struct(
            cfg,
            NodeKeyPair::generate(),
            root_pubkey,
            cfg.root_pubkey_hex.is_some(),
            mesh_cidr_v4,
        );
        let parsed_peers: Vec<StaticPeerSpec> = cfg
            .peers
            .iter()
            .filter_map(|raw| StaticPeerSpec::parse(raw).ok())
            .collect();
        let cli_exit_peer = cfg
            .exit_peer
            .as_deref()
            .and_then(|raw| NodeId::from_hex(raw.trim()).ok());
        apply_static_peers_and_exit_sync(
            &inner.plane,
            &parsed_peers,
            cli_exit_peer,
            inner.exit_mode,
            false,
        );
        Self {
            inner: Arc::new(RwLock::new(inner)),
        }
    }

    fn build_inner_struct(
        cfg: &DaemonConfig,
        node_keys: NodeKeyPair,
        root_pubkey: [u8; 32],
        has_cli_root_override: bool,
        mesh_cidr_v4: Ipv4Cidr,
    ) -> DaemonInner {
        let network_id = NetworkId::from_root_public_key(&root_pubkey);
        let virtual_addrs =
            VirtualAddrs::derive_in_cidr(&network_id, &node_keys.node_id(), mesh_cidr_v4);
        let policy_sync = PolicySyncState::new(root_pubkey);
        let plane = SharedDataPlane::new_with_config(
            node_keys.node_id(),
            network_id,
            virtual_addrs,
            *node_keys.x25519_secret_bytes(),
            mesh_cidr_v4,
        );
        plane
            .peer_relay_max_rtt_ms
            .store(cfg.peer_relay_max_rtt_ms, std::sync::atomic::Ordering::Relaxed);
        let node_class: NodeClass = cfg.node_class.into();
        plane
            .disable_peer_relay
            .store(cfg.disable_peer_relay, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut nc) = plane.node_class.try_write() {
            *nc = node_class;
        }
        if let Ok(mut pk) = plane.local_x25519_pub.try_write() {
            *pk = node_keys.x25519_public();
        }
        if let Ok(mut r) = plane.router.try_write() {
            r.set_dynamic_peer_relay(!cfg.disable_peer_relay);
            r.set_node_class(node_keys.node_id(), node_class);
            r.set_relay_opt_out(
                node_keys.node_id(),
                node_class == NodeClass::OverseasRendezvous
                    || (node_class == NodeClass::DomesticPeer && cfg.disable_peer_relay),
            );
        }
        match cfg.udp_hop_config() {
            Ok(Some(hop_cfg)) => {
                let psk = *network_id.as_bytes();
                match core_obfudp::UdpHopSchedule::new(psk, hop_cfg) {
                    Ok(sched) => {
                        if let Ok(mut slot) = plane.udp_hop.try_write() {
                            *slot = Some(sched);
                        }
                    }
                    Err(err) => warn!(error = %err, "Failed to initialize UdpHopSchedule"),
                }
            }
            Ok(None) => {}
            Err(err) => warn!(error = %err, "Invalid --udp-hop-range/--udp-hop-interval config"),
        }
        let fakeip_pool = FakeIpPool::new(DEFAULT_FAKEIP_CAPACITY).expect("valid default fakeip");
        let split_rules = SplitRuleSet::new(RouteAction::Direct);

        DaemonInner {
            node_keys,
            root_pubkey,
            has_cli_root_override,
            network_id,
            mesh_cidr_v4,
            virtual_addrs,
            policy_sync,
            plane,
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
            join_network_id: None,
            join_rendezvous_addr: None,
            join_expiry_sec: None,
            join_network_name: None,
            join_root_pubkey_hex: None,
            join_short_id_hex: None,
            join_server_pubkey_hex: None,
            join_sni: None,
            join_network_key_hex: None,
            policy_sync_source: None,
            policy_synced_epoch: 0,
        }
    }

    pub async fn mesh_cidr_v4(&self) -> Ipv4Cidr {
        self.inner.read().await.mesh_cidr_v4
    }

    pub async fn data_plane(&self) -> SharedDataPlane {
        self.inner.read().await.plane.clone()
    }

    pub async fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
        Arc::clone(&self.inner.read().await.plane.metrics)
    }

    pub async fn set_runtime_metrics(&self, metrics: Arc<RuntimeMetrics>) {
        self.inner.write().await.plane.metrics = metrics;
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

    pub async fn rendezvous_bootstrap(
        &self,
        cfg: &DaemonConfig,
    ) -> Result<Option<RendezvousBootstrapInfo>, String> {
        let inner = self.inner.read().await;
        let rdv_addr = match cfg.rendezvous {
            Some(addr) => Some(addr),
            None => match inner.join_rendezvous_addr.as_deref() {
                Some(raw) => Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid rendezvous addr '{raw}': {e}"))?,
                ),
                None => None,
            },
        };
        let Some(rendezvous_addr) = rdv_addr else {
            return Ok(None);
        };

        let server_pubkey_hex = cfg
            .rendezvous_pubkey
            .as_deref()
            .or(inner.join_server_pubkey_hex.as_deref());
        let Some(server_pubkey_hex) = server_pubkey_hex else {
            warn!(
                rendezvous = %rendezvous_addr,
                "Rendezvous address configured without server X25519 pubkey (--rendezvous-pubkey or invite spk=); skipping auto-discovery"
            );
            return Ok(None);
        };
        let server_pubkey = decode_hex32(server_pubkey_hex, "rendezvous_pubkey")?;

        let short_id_hex = inner
            .join_short_id_hex
            .as_deref()
            .unwrap_or(cfg.rendezvous_short_id.as_str());
        let short_id_bytes = hex::decode(short_id_hex.trim())
            .map_err(|e| format!("invalid rendezvous short_id hex '{short_id_hex}': {e}"))?;
        let short_id: [u8; 8] = short_id_bytes
            .try_into()
            .map_err(|_| format!("rendezvous short_id '{short_id_hex}' must decode to 8 bytes"))?;

        let sni = inner
            .join_sni
            .clone()
            .unwrap_or_else(|| cfg.rendezvous_sni.clone());

        let reflector_ports = crate::rendezvous_client::parse_reflector_ports(&cfg.reflector_ports)?;

        let network_key = match inner.join_network_key_hex.as_deref() {
            Some(hex_str) => Some(decode_hex32(hex_str, "join_network_key_hex")?),
            None => None,
        };

        let node_keys = NodeKeyPair::from_secrets(
            *inner.node_keys.ed25519_secret_bytes(),
            *inner.node_keys.x25519_secret_bytes(),
        );
        Ok(Some(RendezvousBootstrapInfo {
            node_keys,
            network_id: inner.network_id,
            rendezvous_addr,
            server_pubkey,
            sni,
            short_id,
            reflector_ports,
            network_key,
            so_mark: inner.so_mark,
        }))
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
        let (
            plane,
            network_id,
            mesh_cidr_v4,
            local_node_id,
            x25519_pubkey_hex,
            virtual_addrs,
            epoch,
            exit_mode,
            so_mark,
            listen_udp,
            dry_run_fw4,
            tun_mode,
            tun_active,
            policy_doc,
            policy_sync_source,
            policy_synced_epoch,
        ) = {
            let inner = self.inner.read().await;
            (
                inner.plane.clone(),
                inner.network_id,
                inner.mesh_cidr_v4,
                inner.node_keys.node_id(),
                hex::encode(inner.node_keys.x25519_public()),
                inner.virtual_addrs,
                inner.policy_sync.local_epoch(),
                inner.exit_mode,
                inner.so_mark,
                inner.listen_udp,
                inner.dry_run_fw4,
                inner.tun_mode.clone(),
                inner.tun_active,
                inner.policy_sync.current_policy().map(|s| s.document.clone()),
                inner.policy_sync_source.clone(),
                inner.policy_synced_epoch,
            )
        };

        let m = plane.metrics.snapshot();
        let node_class = *plane.node_class.read().await;
        let port_mapping = plane.port_mapping.read().await.clone();
        let pr = plane.peer_relay_status().await;
        let peer_relay = PeerRelayStatus {
            enabled: pr.enabled,
            max_rtt_ms: pr.max_rtt_ms,
            active_relays: pr.active_relays,
            relayed_packets: pr.relayed_packets,
        };
        let sessions = plane.sessions.lock().await;
        let router = plane.router.read().await;
        let active_sessions = m.active_sessions.max(sessions.active_session_count());
        let rendezvous_connected = plane
            .rendezvous_connected
            .load(std::sync::atomic::Ordering::Relaxed);
        let exit_routes_active = plane.exit_route_guard.lock().await.is_some();
        let competing = core_tun::detect_competing_tun_proxy();
        let competing_tun_detected = competing.detected;
        let competing_tun_routes = competing.competing_routes;
        let coexistence_mode = compute_coexistence_mode(competing_tun_detected, exit_routes_active);
        let competing_tun_hint = if competing.detected && !competing.hint_zh.is_empty() {
            Some(competing.hint_zh)
        } else {
            None
        };

        let mut active_peer_endpoints: Vec<PeerEndpointStatus> = {
            let ep_map = plane.peer_endpoints.read().await;
            ep_map
                .iter()
                .map(|(node_id, pf)| PeerEndpointStatus {
                    node_id: node_id.to_hex(),
                    endpoint: pf.endpoint.to_string(),
                    path_tier: pf.tier.as_str().to_string(),
                    fitness_score: pf.score,
                    rtt_ms: pf.rtt_ms,
                })
                .collect()
        };
        active_peer_endpoints.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        let (generation, active_genome) = plane.obf_genome_snapshot().await;
        let (_pareto_gen, action_tree, pareto_front_size) = plane.action_tree_snapshot().await;
        let obf_genome = ObfGenomeStatus {
            generation,
            summary: active_genome.summary(),
            preamble_mode: active_genome.preamble_mode.as_str().to_string(),
            burst_count: active_genome.burst_count,
            iat_jitter_ms: active_genome.iat_jitter_ms,
            junk_count: active_genome.junk_count,
            action_tree,
            pareto_front_size,
        };
        let hop = plane.udp_hop_status();
        let udp_hop = UdpHopStatus {
            enabled: hop.enabled,
            port_start: hop.port_start,
            port_end: hop.port_end,
            interval_secs: hop.interval_secs,
            current_port: hop.current_port,
            next_hop_in_secs: hop.next_hop_in_secs,
        };
        let magic_dns_entries: BTreeMap<String, String> = plane
            .magic_dns
            .read()
            .await
            .entries()
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        let subnet_remaps: Vec<SubnetRemapStatus> = plane
            .exit_resolver
            .read()
            .await
            .subnet_remaps()
            .iter()
            .map(|r| SubnetRemapStatus {
                virtual_prefix: format!("{}/{}", r.virtual_prefix.network, r.virtual_prefix.prefix_len),
                target_prefix: format!("{}/{}", r.target_prefix.network, r.target_prefix.prefix_len),
                via_node: r.via_node.to_hex(),
            })
            .collect();

        let resolved_exit_node = {
            let resolver = plane.exit_resolver.read().await;
            resolver
                .resolve_for_node(&local_node_id)
                .map(|r| r.exit_node.to_hex())
        };

        let (follow_exit_dns, upstream_dns, peers) =
            if let Some(doc) = policy_doc {
                let peers = doc
                    .nodes
                    .iter()
                    .map(|n| {
                        let addrs = VirtualAddrs::derive_in_cidr(&network_id, &n.node_id, mesh_cidr_v4);
                        let revoked = doc.is_node_revoked(&n.node_id);
                        let online = !revoked
                            && sessions.active_receiver_index(n.node_id.as_bytes()).is_some();
                        let (rtt_ms, hops) = if online {
                            let route = router.select_domestic_path(&n.node_id, false);
                            let hops = route.as_ref().map(|r| r.hops as u32).unwrap_or(0);
                            let rtt_ms = router
                                .link_stats(&local_node_id, &n.node_id)
                                .or_else(|| router.link_stats(&n.node_id, &local_node_id))
                                .map(|s| s.rtt_ewma_ms())
                                .unwrap_or_else(|| {
                                    route
                                        .as_ref()
                                        .map(|r| {
                                            r.path
                                                .windows(2)
                                                .filter_map(|w| {
                                                    router
                                                        .link_stats(&w[0], &w[1])
                                                        .or_else(|| router.link_stats(&w[1], &w[0]))
                                                        .map(|s| s.rtt_ewma_ms())
                                                })
                                                .sum()
                                        })
                                        .unwrap_or(0)
                                });
                            (rtt_ms, hops)
                        } else {
                            (0, 0)
                        };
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
                            rtt_ms,
                            hops,
                            online,
                            revoked,
                        }
                    })
                    .collect();
                (
                    doc.dns_policy.follow_exit_dns,
                    doc.dns_policy.upstream_dns.clone(),
                    peers,
                )
            } else {
                (false, None, Vec::new())
            };

        StatusResponse {
            app: "veilmesh",
            version: env!("CARGO_PKG_VERSION"),
            network_id: network_id.to_hex(),
            node_id: local_node_id.to_hex(),
            x25519_pubkey_hex,
            mesh_cidr_v4: format!("{}/{}", mesh_cidr_v4.network, mesh_cidr_v4.prefix_len),
            virtual_ipv4: virtual_addrs.ipv4.to_string(),
            virtual_ipv6: virtual_addrs.ipv6.to_string(),
            epoch,
            exit_mode,
            default_exit_node: resolved_exit_node,
            follow_exit_dns,
            upstream_dns,
            so_mark: format!("0x{:x}", so_mark),
            listen_udp: listen_udp.to_string(),
            dry_run_fw4,
            tun_mode,
            tun_active,
            tx_packets: m.tx_packets,
            rx_packets: m.rx_packets,
            relayed_packets: m.relayed_packets,
            roamed_events: m.roamed_events,
            relay_refused: m.relay_refused,
            acl_denied_packets: m.acl_denied_packets,
            lan_discovered_peers: m.lan_discovered_peers,
            node_class,
            port_mapping,
            active_sessions,
            rtt_ewma_ms: m.rtt_ewma_ms,
            rendezvous_connected,
            exit_routes_active,
            competing_tun_detected,
            competing_tun_hint,
            competing_tun_routes,
            coexistence_mode,
            policy_sync_source,
            policy_synced_epoch,
            active_peer_endpoints,
            obf_genome,
            udp_hop,
            peer_relay,
            magic_dns_entries,
            subnet_remaps,
            peers,
        }
    }

    pub async fn current_policy(&self) -> Option<SignedPolicyDocument> {
        self.inner.read().await.policy_sync.current_policy().cloned()
    }

    pub async fn apply_policy_json(&self, body: &[u8]) -> Result<PolicyApplyResponse, ApplyPolicyError> {
        let rdv_sig = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("rdv_signature_hex")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            });
        let signed: SignedPolicyDocument = serde_json::from_slice(body)
            .map_err(|e| ApplyPolicyError::InvalidJson(format!("invalid policy JSON: {e}")))?;
        self.apply_policy_doc_with_rdv_sig(signed, "api", rdv_sig)
            .await
    }

    pub async fn apply_policy_doc(
        &self,
        signed: SignedPolicyDocument,
        source: &str,
    ) -> Result<PolicyApplyResponse, ApplyPolicyError> {
        self.apply_policy_doc_with_rdv_sig(signed, source, None)
            .await
    }

    pub async fn apply_policy_doc_with_rdv_sig(
        &self,
        signed: SignedPolicyDocument,
        source: &str,
        rdv_signature_hex: Option<String>,
    ) -> Result<PolicyApplyResponse, ApplyPolicyError> {
        let (
            plane,
            network_id,
            mesh_cidr_v4,
            local_node_id,
            local_addrs,
            root_pubkey,
            revoked,
            response,
        ) = {
            let mut inner = self.inner.write().await;
            match inner.policy_sync.apply_signed(signed.clone()) {
                Ok(_applied) => {
                    inner.exit_mode = signed.document.exit_policy.exit_mode;
                    inner.policy_sync_source = Some(source.to_string());
                    inner.policy_synced_epoch = signed.document.epoch;
                    inner
                        .plane
                        .local_policy_epoch
                        .store(signed.document.epoch, std::sync::atomic::Ordering::Relaxed);
                    let revoked = inner.policy_sync.revoked_node_ids();

                    if let Some(dir) = &inner.data_dir {
                        atomic_write_json(&dir.join(POLICY_FILE), &signed)
                            .map_err(ApplyPolicyError::PersistenceFailed)?;
                        let persisted_cfg = PersistedConfig {
                            exit_mode: inner.exit_mode,
                            so_mark: inner.so_mark,
                            listen_udp: inner.listen_udp.to_string(),
                            tun_name: inner.tun_name.clone(),
                            mesh_cidr_v4: format!(
                                "{}/{}",
                                inner.mesh_cidr_v4.network, inner.mesh_cidr_v4.prefix_len
                            ),
                            join_network_id: inner.join_network_id.clone(),
                            join_rendezvous_addr: inner.join_rendezvous_addr.clone(),
                            join_expiry_sec: inner.join_expiry_sec,
                            join_network_name: inner.join_network_name.clone(),
                            join_root_pubkey_hex: inner.join_root_pubkey_hex.clone(),
                            join_short_id_hex: inner.join_short_id_hex.clone(),
                            join_server_pubkey_hex: inner.join_server_pubkey_hex.clone(),
                            join_sni: inner.join_sni.clone(),
                            join_network_key_hex: inner.join_network_key_hex.clone(),
                        };
                        atomic_write_json(&dir.join(CONFIG_FILE), &persisted_cfg)
                            .map_err(ApplyPolicyError::PersistenceFailed)?;
                    }

                    let resp = PolicyApplyResponse {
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
                    };
                    (
                        inner.plane.clone(),
                        inner.network_id,
                        inner.mesh_cidr_v4,
                        inner.node_keys.node_id(),
                        inner.virtual_addrs,
                        inner.root_pubkey,
                        revoked,
                        resp,
                    )
                }
                Err(core_mesh::MeshError::Identity(IdentityError::StaleEpoch { got, min_exclusive })) => {
                    return Err(ApplyPolicyError::StaleEpoch { got, min_exclusive });
                }
                Err(e) => return Err(ApplyPolicyError::VerificationFailed(e.to_string())),
            }
        };

        sync_policy_to_plane(
            &plane,
            &network_id,
            mesh_cidr_v4,
            local_node_id,
            local_addrs,
            &signed.document,
            revoked,
        )
        .await;

        let _ = plane.policy_broadcast_tx.send(PolicySyncEvent {
            signed,
            source: source.to_string(),
            root_pubkey,
            rdv_signature_hex,
        });

        Ok(response)
    }

    /// Spawn a background task bridging inbound policy updates (`p2p_gossip` / `rendezvous`)
    /// into `apply_policy_doc`, enforcing signature verification and strict monotonic epochs.
    pub async fn spawn_policy_sync_bridge(
        &self,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let mut rx = {
            let inner = self.inner.read().await;
            inner.plane.inbound_policy_tx.subscribe()
        };
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    ev = rx.recv() => {
                        match ev {
                            Ok((doc, source)) => {
                                let epoch = doc.document.epoch;
                                match state.apply_policy_doc(doc, &source).await {
                                    Ok(_) => info!(epoch, source = %source, "Auto-synced signed policy document"),
                                    Err(ApplyPolicyError::StaleEpoch { .. }) => {}
                                    Err(err) => warn!(epoch, source = %source, error = ?err, "Rejected inbound policy document"),
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        })
    }

    pub async fn routes(&self) -> RoutesResponse {
        let (local_node_id, plane, epoch, default_exit_node, per_node_exit, exit_mode, dns_policy, subnet_routes, split_rules) = {
            let inner = self.inner.read().await;
            if let Some(signed) = inner.policy_sync.current_policy() {
                let doc = &signed.document;
                let per_node_exit = doc
                    .exit_policy
                    .per_node_exit
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_hex()))
                    .collect();
                (
                    inner.node_keys.node_id(),
                    inner.plane.clone(),
                    doc.epoch,
                    doc.exit_policy.default_exit_node.map(|id| id.to_hex()),
                    per_node_exit,
                    doc.exit_policy.exit_mode,
                    doc.dns_policy.clone(),
                    doc.subnet_routes.clone(),
                    doc.split_rules.clone(),
                )
            } else {
                (
                    inner.node_keys.node_id(),
                    inner.plane.clone(),
                    0,
                    None,
                    BTreeMap::new(),
                    inner.exit_mode,
                    DnsPolicy::default(),
                    Vec::new(),
                    Vec::new(),
                )
            }
        };

        let mut peer_ids = BTreeSet::new();
        for p in plane.known_peers.read().await.values() {
            if p.node_id != local_node_id {
                peer_ids.insert(p.node_id);
            }
        }
        for p in plane.discovered_pubkeys.read().await.values() {
            if p.node_id != local_node_id {
                peer_ids.insert(p.node_id);
            }
        }
        let router = plane.router.read().await;
        let mut peer_routes = Vec::new();
        for pid in peer_ids {
            if let Some(route) = router.select_domestic_path(&pid, false) {
                let rtt_ms = router
                    .link_stats(&local_node_id, &pid)
                    .or_else(|| router.link_stats(&pid, &local_node_id))
                    .filter(|s| s.has_rtt_sample())
                    .map(|s| s.rtt_ewma_ms());
                peer_routes.push(PeerRouteStatus {
                    node_id: pid.to_hex(),
                    next_hop: route.next_hop.to_hex(),
                    hops: route.hops,
                    via_relay: route.via_relay,
                    rtt_ms,
                });
            }
        }

        RoutesResponse {
            epoch,
            default_exit_node,
            per_node_exit,
            exit_mode,
            dns_policy,
            subnet_routes,
            split_rules,
            peer_routes,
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
        let short_id_hex = hex::encode(invite.short_id);
        let server_pubkey_hex = invite.server_pubkey.map(hex::encode);
        let sni = invite.sni.clone();
        let network_key_hex = invite.network_key.map(hex::encode);

        let (plane_to_reip, local_node_id, new_addrs) = {
            let mut inner = self.inner.write().await;
            inner.join_network_id = Some(network_id_hex.clone());
            inner.join_rendezvous_addr = Some(invite.rendezvous_addr.clone());
            inner.join_expiry_sec = Some(invite.expiry_sec);
            inner.join_network_name = invite.network_name.clone();
            inner.join_root_pubkey_hex = Some(root_pubkey_hex.clone());
            inner.join_short_id_hex = Some(short_id_hex.clone());
            inner.join_server_pubkey_hex = server_pubkey_hex.clone();
            inner.join_sni = sni.clone();
            inner.join_network_key_hex = network_key_hex.clone();
            if let Ok(mut nk_guard) = inner.plane.punch_network_key.try_write() {
                *nk_guard = invite.network_key;
            }

            let reip = if !inner.has_cli_root_override {
                let local_node_id = inner.node_keys.node_id();
                let new_addrs =
                    VirtualAddrs::derive_in_cidr(&invite.network_id, &local_node_id, inner.mesh_cidr_v4);
                inner.root_pubkey = invite.root_pubkey;
                inner.network_id = invite.network_id;
                inner.virtual_addrs = new_addrs;
                inner.policy_sync = PolicySyncState::new(invite.root_pubkey);
                (Some(inner.plane.clone()), local_node_id, new_addrs)
            } else {
                (None, inner.node_keys.node_id(), inner.virtual_addrs)
            };

            if let Some(dir) = &inner.data_dir {
                let persisted_cfg = PersistedConfig {
                    exit_mode: inner.exit_mode,
                    so_mark: inner.so_mark,
                    listen_udp: inner.listen_udp.to_string(),
                    tun_name: inner.tun_name.clone(),
                    mesh_cidr_v4: format!(
                        "{}/{}",
                        inner.mesh_cidr_v4.network, inner.mesh_cidr_v4.prefix_len
                    ),
                    join_network_id: inner.join_network_id.clone(),
                    join_rendezvous_addr: inner.join_rendezvous_addr.clone(),
                    join_expiry_sec: inner.join_expiry_sec,
                    join_network_name: inner.join_network_name.clone(),
                    join_root_pubkey_hex: inner.join_root_pubkey_hex.clone(),
                    join_short_id_hex: inner.join_short_id_hex.clone(),
                    join_server_pubkey_hex: inner.join_server_pubkey_hex.clone(),
                    join_sni: inner.join_sni.clone(),
                    join_network_key_hex: inner.join_network_key_hex.clone(),
                };
                atomic_write_json(&dir.join(CONFIG_FILE), &persisted_cfg)
                    .map_err(ClientJoinError::PersistenceFailed)?;
            }
            reip
        };

        if let Some(plane) = plane_to_reip {
            let new_psk = *invite.network_id.as_bytes();
            {
                let mut psk_guard = plane.network_psk.write().await;
                *psk_guard = new_psk;
            }
            {
                let mut nk_guard = plane.punch_network_key.write().await;
                *nk_guard = invite.network_key;
            }
            {
                let mut sessions = plane.sessions.lock().await;
                sessions.set_config(ObfConfig::derive_from_psk(&new_psk));
                plane
                    .metrics
                    .active_sessions
                    .store(0, std::sync::atomic::Ordering::Relaxed);
            }
            {
                let mut pending = plane.pending_handshakes.lock().await;
                pending.clear();
            }
            {
                let mut ip_map = plane.ip_to_node.write().await;
                ip_map.clear();
                ip_map.insert(IpAddr::V4(new_addrs.ipv4), local_node_id);
                ip_map.insert(IpAddr::V6(new_addrs.ipv6), local_node_id);
            }
        }

        Ok(ClientJoinResponse {
            ok: true,
            network_id: network_id_hex,
            rendezvous_addr: invite.rendezvous_addr,
            expiry_sec: invite.expiry_sec,
            network_name: invite.network_name,
        })
    }

    pub async fn set_client_exit_json(
        &self,
        body: &[u8],
    ) -> Result<ClientExitResponse, ClientExitError> {
        let req: ClientExitRequest = serde_json::from_slice(body).map_err(|e| {
            ClientExitError::InvalidJson(format!("invalid exit control JSON: {e}"))
        })?;

        let target_exit: Option<NodeId> = match req.exit_node_id.as_deref() {
            None => None,
            Some(raw) => {
                let id = NodeId::from_hex(raw.trim()).map_err(|e| {
                    ClientExitError::InvalidNodeId(format!(
                        "exit_node_id 必须是 64 位十六进制节点 ID: {e}"
                    ))
                })?;
                Some(id)
            }
        };

        let (plane, local_node_id, tun_name, tun_mode, tun_active, join_rdv_addr) = {
            let inner = self.inner.read().await;
            (
                inner.plane.clone(),
                inner.node_keys.node_id(),
                inner.tun_name.clone(),
                inner.tun_mode.clone(),
                inner.tun_active,
                inner.join_rendezvous_addr.clone(),
            )
        };

        {
            let mut resolver = plane.exit_resolver.write().await;
            let mut pol = resolver.policy().clone();
            pol.per_node_exit.remove(&local_node_id.to_hex());
            pol.default_exit_node = target_exit;
            resolver.update_policy(pol);
        }

        let competing = core_tun::detect_competing_tun_proxy();
        let competing_tun_detected = competing.detected;
        let competing_tun_routes = competing.competing_routes;
        let competing_tun_hint = if competing.detected && !competing.hint_zh.is_empty() {
            Some(competing.hint_zh)
        } else {
            None
        };

        let (routes_applied, message) = if target_exit.is_none()
            || req.apply_system_routes == Some(false)
        {
            let had_guard = {
                let mut guard_slot = plane.exit_route_guard.lock().await;
                if let Some(mut guard) = guard_slot.take() {
                    guard.teardown();
                    true
                } else {
                    false
                }
            };
            let msg = if target_exit.is_none() {
                if had_guard {
                    "已恢复直连模式，并已自动清理系统全流量出口路由。".to_string()
                } else {
                    "已恢复直连模式（当前不走出口节点）。".to_string()
                }
            } else if had_guard {
                "已更新出口节点偏好，并已撤除系统全流量出口路由。".to_string()
            } else {
                "已更新本机出口节点偏好（未写入系统全流量路由）。".to_string()
            };
            (false, msg)
        } else if req.apply_system_routes == Some(true) {
            #[cfg(target_os = "windows")]
            {
                if tun_active && tun_mode == "auto" {
                    let mut bypass_ips = Vec::new();
                    if let Some(ref raw_rdv) = join_rdv_addr {
                        if let Ok(sock) = raw_rdv.parse::<SocketAddr>() {
                            if let IpAddr::V4(v4) = sock.ip() {
                                bypass_ips.push(v4);
                            }
                        }
                    }
                    {
                        let known = plane.known_peers.read().await;
                        for peer in known.values() {
                            if let IpAddr::V4(v4) = peer.addr.ip() {
                                if !bypass_ips.contains(&v4) {
                                    bypass_ips.push(v4);
                                }
                            }
                        }
                    }
                    {
                        let eps = plane.peer_endpoints.read().await;
                        for pf in eps.values() {
                            if let IpAddr::V4(v4) = pf.endpoint.ip() {
                                if !bypass_ips.contains(&v4) {
                                    bypass_ips.push(v4);
                                }
                            }
                        }
                    }

                    let mut guard_slot = plane.exit_route_guard.lock().await;
                    if let Some(ref mut guard) = *guard_slot {
                        for ip in bypass_ips {
                            let _ = guard.add_bypass_ip(ip);
                        }
                        let msg = if competing_tun_detected {
                            "已切换出口节点并保持系统全流量路由；注意检测到本机存在其他代理 TUN，可能会抢占默认流量。".to_string()
                        } else {
                            "已切换出口节点，系统全流量路由保持生效（切回直连或退出客户端会自动还原）。".to_string()
                        };
                        (true, msg)
                    } else {
                        match core_tun::WindowsExitRouteGuard::enable_exit_routes(
                            &tun_name,
                            None,
                            &bypass_ips,
                        ) {
                            Ok(guard) => {
                                *guard_slot = Some(guard);
                                let msg = if competing_tun_detected {
                                    "已切换出口节点并写入系统全流量路由；注意检测到本机存在其他代理 TUN，可能会覆盖 VeilMesh 路由。".to_string()
                                } else {
                                    "已切换出口节点并启用系统全流量路由（切回直连或退出客户端会自动还原）。".to_string()
                                };
                                (true, msg)
                            }
                            Err(err) => (
                                false,
                                format!(
                                    "已切换出口节点，但安装系统全流量路由失败（请确认以管理员身份运行）：{err}"
                                ),
                            ),
                        }
                    }
                } else {
                    (
                        false,
                        format!(
                            "已切换本机出口节点，但当前未处于系统虚拟网卡模式（tun_mode={tun_mode}, tun_active={tun_active}），未写入系统默认路由。"
                        ),
                    )
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (&tun_name, &tun_mode, tun_active, &join_rdv_addr);
                (
                    false,
                    "已切换本机出口节点（非 Windows 平台请通过路由器 fw4 或系统路由表管理全局出口）。".to_string(),
                )
            }
        } else {
            let active = plane.exit_route_guard.lock().await.is_some();
            let msg = if active {
                "已切换本机出口节点，现有系统全流量路由保持生效。".to_string()
            } else {
                "已更新本机出口节点偏好（未改动系统路由表；如需全局接管系统流量，请以管理员身份加 --apply-exit-routes 或传 apply_system_routes=true）。".to_string()
            };
            (active, msg)
        };

        let exit_routes_active = plane.exit_route_guard.lock().await.is_some();
        let coexistence_mode = compute_coexistence_mode(competing_tun_detected, exit_routes_active);
        Ok(ClientExitResponse {
            ok: true,
            exit_node_id: target_exit.map(|id| id.to_hex()),
            routes_applied,
            exit_routes_active,
            competing_tun_detected,
            competing_tun_hint,
            competing_tun_routes,
            coexistence_mode,
            message,
        })
    }

    pub async fn fw4_preview(&self) -> (String, String) {
        let inner = self.inner.read().await;
        let fw4_cfg = Fw4Config::openwrt_default(inner.so_mark, inner.exit_mode);
        (generate_fw4_ruleset(&fw4_cfg), generate_fw4_teardown(&fw4_cfg))
    }
}

#[cfg(test)]
mod coexistence_tests {
    use super::*;

    #[test]
    fn compute_coexistence_mode_distinguishes_clean_mesh_and_exit_conflict() {
        assert_eq!(compute_coexistence_mode(false, false), "clean");
        assert_eq!(compute_coexistence_mode(false, true), "clean");
        assert_eq!(compute_coexistence_mode(true, false), "mesh_coexist_ok");
        assert_eq!(compute_coexistence_mode(true, true), "exit_conflict");
    }

    #[tokio::test]
    async fn status_and_client_exit_expose_coexistence_fields_backward_compatibly() {
        let cfg = DaemonConfig::default();
        let state = DaemonState::from_config(&cfg).expect("daemon state");

        let status = state.status().await;
        let status_json = serde_json::to_value(&status).expect("serialize status");
        assert!(status_json.get("competing_tun_detected").is_some());
        assert!(status_json.get("competing_tun_hint").is_some());
        assert!(status_json
            .get("competing_tun_routes")
            .and_then(|v| v.as_array())
            .is_some());
        let mode = status_json
            .get("coexistence_mode")
            .and_then(|v| v.as_str())
            .expect("coexistence_mode string");
        assert!(matches!(mode, "clean" | "mesh_coexist_ok" | "exit_conflict"));

        let exit_resp = state
            .set_client_exit_json(br#"{"exit_node_id":null,"apply_system_routes":false}"#)
            .await
            .expect("direct exit response");
        let exit_json = serde_json::to_value(&exit_resp).expect("serialize exit response");
        assert_eq!(exit_json.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert!(exit_json.get("competing_tun_detected").is_some());
        assert!(exit_json.get("competing_tun_hint").is_some());
        assert!(exit_json
            .get("competing_tun_routes")
            .and_then(|v| v.as_array())
            .is_some());
        let exit_mode = exit_json
            .get("coexistence_mode")
            .and_then(|v| v.as_str())
            .expect("exit coexistence_mode string");
        assert!(matches!(exit_mode, "clean" | "mesh_coexist_ok"));
    }
}
