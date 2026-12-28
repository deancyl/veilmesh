use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use core_identity::ExitMode;

pub const DEFAULT_API_LISTEN: &str = "127.0.0.1:18920";
pub const DEFAULT_UDP_LISTEN: &str = "0.0.0.0:0";
pub const DEFAULT_SO_MARK: u32 = 0x564D;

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
        }
    }
}
