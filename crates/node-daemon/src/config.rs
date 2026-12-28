use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use core_identity::{ExitMode, NodeId};

pub const DEFAULT_API_LISTEN: &str = "127.0.0.1:18920";
pub const DEFAULT_UDP_LISTEN: &str = "0.0.0.0:0";
pub const DEFAULT_SO_MARK: u32 = 0x564D;
pub const DEFAULT_MESH_CIDR_V4: &str = "100.64.0.0/10";
pub const DEFAULT_RENDEZVOUS_SNI: &str = "www.microsoft.com";
pub const DEFAULT_RENDEZVOUS_SHORT_ID: &str = "766d73686f727431";
pub const DEFAULT_REFLECTOR_PORTS: &str = "3478,3479";

/// Parsed `--peer <node_id_hex>@<x25519_pub_hex>@<ip:port>` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticPeerSpec {
    pub node_id: NodeId,
    pub x25519_pub: [u8; 32],
    pub addr: SocketAddr,
}

impl StaticPeerSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let parts: Vec<&str> = raw.trim().split('@').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid --peer '{raw}': expected <node_id_hex>@<x25519_pub_hex>@<ip:port>"
            ));
        }
        let node_id = NodeId::from_hex(parts[0].trim())
            .map_err(|e| format!("invalid node_id_hex in --peer '{raw}': {e}"))?;
        let x_bytes = hex::decode(parts[1].trim())
            .map_err(|e| format!("invalid x25519_pub_hex in --peer '{raw}': {e}"))?;
        let x25519_pub: [u8; 32] = x_bytes
            .try_into()
            .map_err(|_| format!("x25519_pub_hex in --peer '{raw}' must decode to 32 bytes"))?;
        let addr: SocketAddr = parts[2]
            .trim()
            .parse()
            .map_err(|e| format!("invalid socket addr in --peer '{raw}': {e}"))?;
        Ok(Self {
            node_id,
            x25519_pub,
            addr,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTunMode {
    /// Run HTTP API & control plane only without spawning DaemonRuntime.
    ApiOnly,
    /// Spawn DaemonRuntime wired to a local MockTun pair and marked UDP socket.
    Mock,
    /// Attempt real OS TUN (Wintun / Linux TUN); honestly fall back to api-only if unavailable.
    Auto,
}

impl CliTunMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            CliTunMode::ApiOnly => "api-only",
            CliTunMode::Mock => "mock",
            CliTunMode::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliExitMode {
    /// Decrypted exit traffic enters OpenWrt's normal LAN/FORWARD pipeline
    /// so OpenClash / PassWall / HomeProxy handle overseas proxying transparently.
    OpenwrtPassthrough,
    /// Exit node uses VeilMesh's built-in L4/L5 StealthTLS split outbound.
    BuiltinSplit,
}

impl From<CliExitMode> for ExitMode {
    fn from(value: CliExitMode) -> Self {
        match value {
            CliExitMode::OpenwrtPassthrough => ExitMode::OpenwrtPassthrough,
            CliExitMode::BuiltinSplit => ExitMode::BuiltinSplit,
        }
    }
}

pub fn parse_so_mark(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex so-mark '{raw}': {e}"))
    } else {
        s.parse::<u32>()
            .map_err(|e| format!("invalid decimal so-mark '{raw}': {e}"))
    }
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "veilmesh-daemon",
    version,
    about = "VeilMesh Mesh node daemon, Panel Web HTTP API, and OpenWrt fw4 ruleset generator"
)]
pub struct DaemonConfig {
    /// UDP listen address for ObfUDP peer transport.
    #[arg(long, default_value = DEFAULT_UDP_LISTEN)]
    pub listen_udp: SocketAddr,

    /// HTTP/1.1 API & Panel Web listen address.
    #[arg(long, default_value = DEFAULT_API_LISTEN)]
    pub api_listen: SocketAddr,

    /// Optional directory containing static apps/panel-web assets.
    #[arg(long)]
    pub panel_dir: Option<PathBuf>,

    /// Optional directory containing static client web assets served under /client/.
    #[arg(long)]
    pub client_dir: Option<PathBuf>,

    /// Optional persistent state directory storing identity.json, config.json, and policy.json.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// Virtual TUN interface name (used by OpenWrt fw4 doctor and adapter setup).
    #[arg(long, default_value = "vm0")]
    pub tun_name: String,

    /// Data-plane TUN runtime mode: api-only (default), mock, or auto.
    #[arg(long, value_enum, default_value_t = CliTunMode::ApiOnly)]
    pub tun_mode: CliTunMode,

    /// Exit routing mode.
    #[arg(long, value_enum, default_value_t = CliExitMode::OpenwrtPassthrough)]
    pub exit_mode: CliExitMode,

    /// Linux SO_MARK value (hex like 0x564D or decimal) used to bypass OpenClash/PassWall loops.
    #[arg(long, default_value = "0x564D", value_parser = parse_so_mark)]
    pub so_mark: u32,

    /// Generate and print OpenWrt fw4 nftables ruleset without mutating system firewall.
    #[arg(long, default_value_t = false)]
    pub dry_run_fw4: bool,

    /// Run OpenWrt fw4 + OpenClash coexistence diagnostic checks, print JSON report, and exit.
    #[arg(long, default_value_t = false)]
    pub doctor_openwrt: bool,

    /// Optional shared bearer token required on mutating HTTP API endpoints via X-VeilMesh-Token.
    #[arg(long)]
    pub api_token: Option<String>,

    /// Optional hex-encoded 32-byte Ed25519 network root public key for policy verification.
    #[arg(long)]
    pub root_pubkey_hex: Option<String>,

    /// IPv4 CIDR block for deterministic virtual mesh address derivation (e.g. 10.196.0.0/16).
    #[arg(long, default_value = DEFAULT_MESH_CIDR_V4)]
    pub mesh_cidr_v4: String,

    /// Repeatable static direct peer spec: <node_id_hex>@<x25519_pub_hex>@<ip:port>.
    #[arg(long = "peer")]
    pub peers: Vec<String>,

    /// Optional initial default exit node ID (64-char hex) for Tier-3 outbound routing.
    #[arg(long)]
    pub exit_peer: Option<String>,

    /// Optional VeilMesh invite URI (`veilmesh://join?...`) to join on startup.
    #[arg(long)]
    pub join_uri: Option<String>,

    /// Optional rendezvous server address (overrides invite URI if provided).
    #[arg(long)]
    pub rendezvous: Option<SocketAddr>,

    /// Optional 64-char hex X25519 public key of the rendezvous server.
    #[arg(long)]
    pub rendezvous_pubkey: Option<String>,

    /// TLS SNI hostname used when connecting to the rendezvous server.
    #[arg(long, default_value = DEFAULT_RENDEZVOUS_SNI)]
    pub rendezvous_sni: String,

    /// 16-char hex short ID used when authenticating to the rendezvous server.
    #[arg(long, default_value = DEFAULT_RENDEZVOUS_SHORT_ID)]
    pub rendezvous_short_id: String,

    /// Comma-separated dual-port STUN/reflector UDP ports on the rendezvous host (e.g. 3478,3479).
    #[arg(long, default_value = DEFAULT_REFLECTOR_PORTS)]
    pub reflector_ports: String,

    /// On Windows with --tun-mode auto and --exit-peer, install split default routes (0.0.0.0/1, 128.0.0.0/1).
    #[arg(long, default_value_t = false)]
    pub apply_exit_routes: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen_udp: DEFAULT_UDP_LISTEN.parse().expect("valid default udp"),
            api_listen: DEFAULT_API_LISTEN.parse().expect("valid default api"),
            panel_dir: None,
            client_dir: None,
            data_dir: None,
            tun_name: "vm0".to_string(),
            tun_mode: CliTunMode::ApiOnly,
            exit_mode: CliExitMode::OpenwrtPassthrough,
            so_mark: DEFAULT_SO_MARK,
            dry_run_fw4: false,
            doctor_openwrt: false,
            api_token: None,
            root_pubkey_hex: None,
            mesh_cidr_v4: DEFAULT_MESH_CIDR_V4.to_string(),
            peers: Vec::new(),
            exit_peer: None,
            join_uri: None,
            rendezvous: None,
            rendezvous_pubkey: None,
            rendezvous_sni: DEFAULT_RENDEZVOUS_SNI.to_string(),
            rendezvous_short_id: DEFAULT_RENDEZVOUS_SHORT_ID.to_string(),
            reflector_ports: DEFAULT_REFLECTOR_PORTS.to_string(),
            apply_exit_routes: false,
        }
    }
}
