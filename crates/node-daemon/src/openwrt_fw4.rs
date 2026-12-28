//! OpenWrt `fw4` (`nftables`) + OpenClash / PassWall / HomeProxy coexistence generator.
//!
//! # Cross-table `nftables` Semantics Warning
//!
//! In `nftables`, verdict semantics are strictly scoped to the current base-chain table:
//! - `return` exits only the current chain;
//! - `accept` accepts the packet **only within the current table** — other tables registered
//!   on the same hook (such as `table inet openclash` or `fw4`) **still evaluate the packet**.
//!
//! Therefore, a standalone `table inet veilmesh` **cannot** bypass OpenClash TPROXY/REDIRECT
//! chains by itself. True anti-loop bypass requires one of:
//! 1. Injecting `meta mark <so_mark> return` at the top of OpenClash's own base chains via
//!    [`generate_openclash_bypass_hook`] (`/etc/openclash/custom/openclash_custom_firewall_rules.sh`);
//! 2. Aligning VeilMesh's `so_mark` directly with OpenClash's configured `routing_mark`.
//!
//! This module generates:
//! 1. An atomic `table inet veilmesh` ruleset ([`generate_fw4_ruleset`]) handling `vm0` inbound
//!    forwarding, TCP MSS clamping (`rt mtu`, placed **before** `accept`), `masquerade`, and
//!    private/local return rules.
//! 2. An atomic teardown snippet ([`generate_fw4_teardown`]).
//! 3. An OpenClash custom firewall bypass hook ([`generate_openclash_bypass_hook`]).
//! 4. An honest, cross-platform OpenWrt coexistence diagnostic ([`run_openwrt_doctor`]).

use core_identity::ExitMode;
use serde::{Deserialize, Serialize};

pub const DEFAULT_SO_MARK_HEX: &str = "0x564d";
pub const BYPASS_RULE_COMMENT: &str = "veilmesh-so-mark-bypass";

#[derive(Debug, Clone)]
pub struct Fw4Config {
    pub table_name: String,
    pub tun_iface: String,
    pub wan_iface: String,
    pub so_mark: u32,
    pub mesh_cidr_v4: String,
    pub mesh_cidr_v6: String,
    pub exit_mode: ExitMode,
}

impl Fw4Config {
    pub fn openwrt_default(so_mark: u32, exit_mode: ExitMode) -> Self {
        Self {
            table_name: "veilmesh".to_string(),
            tun_iface: "vm0".to_string(),
            wan_iface: "wan".to_string(),
            so_mark,
            mesh_cidr_v4: "100.64.0.0/10".to_string(),
            mesh_cidr_v6: "fd00::/8".to_string(),
            exit_mode,
        }
    }
}

/// Result severity for a single [`OpenWrtDoctorReport`] check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Ok,
    Warn,
    Fail,
    Skipped,
}

/// Single diagnostic check item reported by [`run_openwrt_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorStatus,
    pub detail: String,
    pub remediation: Option<String>,
}

/// Structured OpenWrt fw4 + OpenClash coexistence diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenWrtDoctorReport {
    pub platform: String,
    pub dry_run: bool,
    pub openclash_installed: bool,
    /// Detected OpenClash mode: `"Fake-IP"`, `"Redir-Host"`, `"TUN"`, or `"unknown"`.
    pub openclash_mode: String,
    pub openclash_routing_mark: Option<String>,
    pub so_mark: String,
    pub tun_name: String,
    pub checks: Vec<DoctorCheck>,
}

/// Generate an atomic `nftables` ruleset for `table inet veilmesh`.
///
/// Important: a separate `table inet veilmesh` cannot bypass `table inet openclash` base chains.
/// Install [`generate_openclash_bypass_hook`] into OpenClash's custom firewall rules or align
/// `so_mark` with OpenClash's `routing_mark` to guarantee zero routing loops.
pub fn generate_fw4_ruleset(cfg: &Fw4Config) -> String {
    let mark_hex = format!("0x{:x}", cfg.so_mark);
    let mode_comment = match cfg.exit_mode {
        ExitMode::OpenwrtPassthrough => {
            "openwrt_passthrough (compatible with OpenClash/PassWall/HomeProxy)"
        }
        ExitMode::BuiltinSplit => "builtin_split (VeilMesh L4/L5 StealthTLS split outbound)",
    };

    format!(
        r#"#!/usr/sbin/nft -f
# VeilMesh OpenWrt fw4 (nftables) coexistence ruleset
# exit_mode: {mode_comment}
# so_mark:   {mark_hex}
#
# IMPORTANT (cross-table nftables semantics):
#   In nftables, `accept`/`return` inside `table inet {table}` CANNOT bypass base chains in
#   `table inet openclash` (or PassWall/HomeProxy). To prevent routing loops, either:
#     (a) install `openclash-bypass-hook.sh` into
#         /etc/openclash/custom/openclash_custom_firewall_rules.sh so OpenClash chains run
#         `meta mark {mark_hex} return` at the top; OR
#     (b) pass OpenClash's `routing_mark` as VeilMesh's `--so-mark`.
#
# Apply atomically:    nft -f /tmp/veilmesh.nft
# Teardown atomically: nft delete table inet {table}

table inet {table} {{
    chain prerouting_bypass {{
        type filter hook prerouting priority mangle - 10; policy accept;
        # Return local, broadcast, multicast, private LAN, and marked VeilMesh transport traffic
        # within this table.
        meta mark {mark_hex} return
        meta pkttype {{ host, broadcast, multicast }} return
        ip daddr {{ 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} return
        ip6 daddr {{ ::1/128, fe80::/10, fc00::/7 }} return
    }}

    chain output_bypass {{
        type route hook output priority mangle - 10; policy accept;
        # Within this table, skip marked VeilMesh outbound sockets.
        # (OpenClash bypass still requires openclash-bypass-hook.sh or routing_mark alignment.)
        meta mark {mark_hex} return
    }}

    chain forward {{
        type filter hook forward priority filter - 5; policy accept;
        # Clamp TCP MSS to path MTU BEFORE accepting so SYN packets are actually rewritten.
        iifname "{tun}" tcp flags syn tcp option maxseg size set rt mtu
        oifname "{tun}" tcp flags syn tcp option maxseg size set rt mtu
        # Allow decrypted Mesh peer traffic entering via {tun} into OpenWrt forward pipeline.
        iifname "{tun}" accept
        oifname "{tun}" ct state established,related accept
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat - 5; policy accept;
        # Return local, broadcast, multicast, and marked VeilMesh transport traffic untouched.
        meta pkttype {{ host, broadcast, multicast }} return
        meta mark {mark_hex} return
        # Masquerade only decrypted Mesh peer exit traffic entering via {tun} (never hijack tailscale0).
        iifname "{tun}" ip saddr {cidr_v4} oifname != "{tun}" masquerade
        iifname "{tun}" ip6 saddr {cidr_v6} oifname != "{tun}" masquerade
    }}
}}
"#,
        mode_comment = mode_comment,
        mark_hex = mark_hex,
        table = cfg.table_name,
        tun = cfg.tun_iface,
        cidr_v4 = cfg.mesh_cidr_v4,
        cidr_v6 = cfg.mesh_cidr_v6,
    )
}

/// Generate an atomic `nftables` ruleset for `table inet veilmesh`, overriding `mesh_cidr_v4`.
pub fn generate_fw4_ruleset_with_cidr(cfg: &Fw4Config, mesh_cidr_v4: &str) -> String {
    let mut overridden = cfg.clone();
    overridden.mesh_cidr_v4 = mesh_cidr_v4.to_string();
    generate_fw4_ruleset(&overridden)
}

/// Generate the atomic teardown command/ruleset snippet for `table inet veilmesh`.
pub fn generate_fw4_teardown(cfg: &Fw4Config) -> String {
    format!("delete table inet {}\n", cfg.table_name)
}

/// Generate a POSIX `/bin/sh` snippet for OpenClash's custom firewall hook:
/// `/etc/openclash/custom/openclash_custom_firewall_rules.sh`.
///
/// Injects `meta mark <so_mark> return` at the top of OpenClash prerouting/output chains
/// (because a separate `table inet veilmesh` cannot bypass `table inet openclash`), enables
/// `rp_filter=2` on `tun_name`, and reports whether `so_mark` matches OpenClash `routing_mark`.
pub fn generate_openclash_bypass_hook(so_mark: u32, tun_name: &str) -> String {
    let mark_hex = format!("0x{:x}", so_mark);
    format!(
        r#"#!/bin/sh
# VeilMesh OpenClash custom firewall bypass hook
# Install or source from: /etc/openclash/custom/openclash_custom_firewall_rules.sh
#
# In nftables, `accept`/`return` in `table inet veilmesh` CANNOT bypass OpenClash base chains.
# This hook injects `meta mark {mark_hex} return` at the top of OpenClash's own chains so
# VeilMesh's encrypted transport sockets never enter TPROXY/REDIRECT/TUN loops.

set -eu

SO_MARK="{mark_hex}"
TUN_IFACE="{tun_name}"
COMMENT="{comment}"
DRY_RUN=0

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
    esac
done

run_cmd() {{
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}}

# Relax reverse-path filtering on the TUN interface only (do NOT tighten all.rp_filter=0 hosts).
if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] sysctl -w net.ipv4.ip_forward=1\n'
    printf '[dry-run] sysctl -w net.ipv4.conf.%s.rp_filter=2\n' "$TUN_IFACE"
elif command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    if [ -e "/proc/sys/net/ipv4/conf/$TUN_IFACE/rp_filter" ]; then
        sysctl -w "net.ipv4.conf.$TUN_IFACE.rp_filter=2" >/dev/null 2>&1 || true
    fi
fi

# Check OpenClash routing_mark alignment.
if command -v uci >/dev/null 2>&1; then
    OC_MARK="$(uci -q get openclash.config.routing_mark || true)"
    if [ -n "$OC_MARK" ] && [ "$OC_MARK" != "$SO_MARK" ] && [ "$OC_MARK" != "{so_mark}" ]; then
        echo "note: OpenClash routing_mark=$OC_MARK differs from VeilMesh so_mark=$SO_MARK; injecting explicit return rules."
    fi
fi

inject_top_return() {{
    family="$1"
    table="$2"
    chain="$3"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] nft insert rule %s %s %s meta mark %s return comment "%s"\n' "$family" "$table" "$chain" "$SO_MARK" "$COMMENT"
        return 0
    fi
    nft list chain "$family" "$table" "$chain" >/dev/null 2>&1 || return 0
    if nft list chain "$family" "$table" "$chain" 2>/dev/null | grep -q "$COMMENT"; then
        return 0
    fi
    nft insert rule "$family" "$table" "$chain" meta mark "$SO_MARK" return comment "$COMMENT" || true
}}

if [ "$DRY_RUN" -eq 1 ] || command -v nft >/dev/null 2>&1; then
    # OpenClash chains inside inet fw4 (OpenWrt 23.05/24.10 default)
    for chain in openclash openclash_mangle openclash_output openclash_mangle_output openclash_output_v6 openclash_mangle_output_v6 openclash_divert openclash_upnp; do
        inject_top_return "inet" "fw4" "$chain"
    done
    # Standalone OpenClash nftables table (some OpenClash builds/modes)
    for chain in prerouting output mangle_prerouting mangle_output nat_output; do
        inject_top_return "inet" "openclash" "$chain"
    done
else
    echo "warn: nft command not found; OpenClash bypass hook skipped." >&2
fi
"#,
        mark_hex = mark_hex,
        tun_name = tun_name,
        comment = BYPASS_RULE_COMMENT,
        so_mark = so_mark,
    )
}

/// Parse OpenClash `en_mode` UCI value into a canonical mode label.
pub fn parse_openclash_mode(en_mode: &str) -> String {
    let lower = en_mode.trim().to_ascii_lowercase();
    if lower.is_empty() {
        "unknown".to_string()
    } else if lower.contains("tun") {
        "TUN".to_string()
    } else if lower.contains("fake-ip") || lower.contains("fake_ip") || lower.contains("fakeip") {
        "Fake-IP".to_string()
    } else if lower.contains("redir-host")
        || lower.contains("redir_host")
        || lower.contains("redirhost")
    {
        "Redir-Host".to_string()
    } else {
        "unknown".to_string()
    }
}

/// Parse a decimal or `0x`-prefixed hexadecimal `routing_mark` / `so_mark` value.
pub fn parse_mark_value(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Evaluate `net.ipv4.conf.<tun>.rp_filter`: `2` (loose) or `0` (disabled) is healthy.
pub fn evaluate_rp_filter(val: &str) -> DoctorStatus {
    match val.trim() {
        "0" | "2" => DoctorStatus::Ok,
        "1" => DoctorStatus::Warn,
        _ => DoctorStatus::Warn,
    }
}

/// Evaluate `net.ipv4.ip_forward`: must be `1`.
pub fn evaluate_ip_forward(val: &str) -> DoctorStatus {
    if val.trim() == "1" {
        DoctorStatus::Ok
    } else {
        DoctorStatus::Fail
    }
}

/// Evaluate `dhcp.@dnsmasq[0].localservice`: `1` may drop DNS queries from `100.64.0.0/10`.
pub fn evaluate_dnsmasq_localservice(val: &str) -> DoctorStatus {
    match val.trim() {
        "0" => DoctorStatus::Ok,
        "1" => DoctorStatus::Warn,
        _ => DoctorStatus::Warn,
    }
}

/// Check whether `tun_name` appears in a whitespace-separated UCI `device`/`network` list.
pub fn is_iface_in_zone(zone_devices: &str, tun_name: &str) -> bool {
    zone_devices
        .split_whitespace()
        .any(|tok| tok == tun_name)
}

/// Run OpenWrt `fw4` + OpenClash coexistence checks.
///
/// On non-Linux hosts or when `dry_run` is `true`, system probes are honestly marked
/// [`DoctorStatus::Skipped`] rather than fabricating `Ok`.
pub fn run_openwrt_doctor(tun_name: &str, so_mark: u32, dry_run: bool) -> OpenWrtDoctorReport {
    let mark_hex = format!("0x{:x}", so_mark);
    let platform = std::env::consts::OS.to_string();

    if dry_run || !cfg!(target_os = "linux") {
        let reason = if dry_run {
            "dry_run requested; host commands not executed"
        } else {
            "non-Linux host; OpenWrt fw4/OpenClash checks skipped"
        };
        let names = [
            "fw4_nft",
            "openclash",
            "openclash_routing_mark",
            "firewall_zone_lan",
            "rp_filter",
            "ip_forward",
            "dnsmasq_localservice",
        ];
        let checks = names
            .iter()
            .map(|name| DoctorCheck {
                name: (*name).to_string(),
                status: DoctorStatus::Skipped,
                detail: reason.to_string(),
                remediation: None,
            })
            .collect();
        return OpenWrtDoctorReport {
            platform,
            dry_run,
            openclash_installed: false,
            openclash_mode: "unknown".to_string(),
            openclash_routing_mark: None,
            so_mark: mark_hex,
            tun_name: tun_name.to_string(),
            checks,
        };
    }

    #[cfg(target_os = "linux")]
    {
        return run_linux_doctor(tun_name, so_mark, &mark_hex, platform);
    }

    #[cfg(not(target_os = "linux"))]
    {
        unreachable!("non-Linux branch already returned above")
    }
}

#[cfg(target_os = "linux")]
fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn run_linux_doctor(
    tun_name: &str,
    so_mark: u32,
    mark_hex: &str,
    platform: String,
) -> OpenWrtDoctorReport {
    let mut checks = Vec::new();

    // 1. fw4 / nft availability
    let nft_ok = run_cmd_stdout("nft", &["--version"]);
    match nft_ok {
        Some(ver) => checks.push(DoctorCheck {
            name: "fw4_nft".to_string(),
            status: DoctorStatus::Ok,
            detail: format!("nft available: {ver}"),
            remediation: None,
        }),
        None => checks.push(DoctorCheck {
            name: "fw4_nft".to_string(),
            status: DoctorStatus::Fail,
            detail: "nft binary not found or not executable".to_string(),
            remediation: Some("Install OpenWrt 23.05/24.10 firewall4 (nftables)".to_string()),
        }),
    }

    // 2. OpenClash installation & mode
    let oc_config_exists = std::path::Path::new("/etc/config/openclash").exists();
    let oc_en_mode = if oc_config_exists {
        run_cmd_stdout("uci", &["-q", "get", "openclash.config.en_mode"]).unwrap_or_default()
    } else {
        String::new()
    };
    let oc_mode = parse_openclash_mode(&oc_en_mode);
    if oc_config_exists {
        checks.push(DoctorCheck {
            name: "openclash".to_string(),
            status: DoctorStatus::Ok,
            detail: format!("OpenClash detected (mode={oc_mode}, raw='{oc_en_mode}')"),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "openclash".to_string(),
            status: DoctorStatus::Skipped,
            detail: "OpenClash (/etc/config/openclash) not installed".to_string(),
            remediation: None,
        });
    }

    // 3. OpenClash routing_mark alignment
    let oc_mark_raw = if oc_config_exists {
        run_cmd_stdout("uci", &["-q", "get", "openclash.config.routing_mark"])
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    if !oc_config_exists {
        checks.push(DoctorCheck {
            name: "openclash_routing_mark".to_string(),
            status: DoctorStatus::Skipped,
            detail: "OpenClash not installed".to_string(),
            remediation: None,
        });
    } else if let Some(ref raw) = oc_mark_raw {
        match parse_mark_value(raw) {
            Some(m) if m == so_mark => checks.push(DoctorCheck {
                name: "openclash_routing_mark".to_string(),
                status: DoctorStatus::Ok,
                detail: format!("routing_mark ({raw}) matches VeilMesh so_mark ({mark_hex})"),
                remediation: None,
            }),
            _ => checks.push(DoctorCheck {
                name: "openclash_routing_mark".to_string(),
                status: DoctorStatus::Warn,
                detail: format!(
                    "OpenClash routing_mark ({raw}) differs from VeilMesh so_mark ({mark_hex})"
                ),
                remediation: Some(format!(
                    "Install openclash-bypass-hook.sh into /etc/openclash/custom/openclash_custom_firewall_rules.sh or set --so-mark {raw}"
                )),
            }),
        }
    } else {
        checks.push(DoctorCheck {
            name: "openclash_routing_mark".to_string(),
            status: DoctorStatus::Warn,
            detail: "OpenClash routing_mark is unset".to_string(),
            remediation: Some(
                "Install openclash-bypass-hook.sh into /etc/openclash/custom/openclash_custom_firewall_rules.sh"
                    .to_string(),
            ),
        });
    }

    // 4. vm0 membership in lan firewall zone
    let zone_hit = run_cmd_stdout("uci", &["show", "firewall"])
        .map(|dump| {
            dump.lines()
                .filter(|l| l.contains(".device=") || l.contains(".network="))
                .any(|l| {
                    l.split_once('=')
                        .map(|(_, v)| is_iface_in_zone(&v.replace('\'', " "), tun_name))
                        .unwrap_or(false)
                })
        })
        .unwrap_or(false);
    if zone_hit {
        checks.push(DoctorCheck {
            name: "firewall_zone_lan".to_string(),
            status: DoctorStatus::Ok,
            detail: format!("{tun_name} is referenced in UCI firewall zone config"),
            remediation: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "firewall_zone_lan".to_string(),
            status: DoctorStatus::Warn,
            detail: format!("{tun_name} not found in UCI firewall lan zone"),
            remediation: Some(format!(
                "Add device to lan zone: uci add_list firewall.@zone[0].device='{tun_name}' && uci commit firewall && /etc/init.d/firewall reload"
            )),
        });
    }

    // 5. net.ipv4.conf.<tun>.rp_filter
    let rp_path = format!("/proc/sys/net/ipv4/conf/{tun_name}/rp_filter");
    match std::fs::read_to_string(&rp_path) {
        Ok(val) => {
            let status = evaluate_rp_filter(&val);
            checks.push(DoctorCheck {
                name: "rp_filter".to_string(),
                status,
                detail: format!("net.ipv4.conf.{tun_name}.rp_filter={}", val.trim()),
                remediation: (status != DoctorStatus::Ok).then(|| {
                    format!("Run: sysctl -w net.ipv4.conf.{tun_name}.rp_filter=2")
                }),
            });
        }
        Err(_) => checks.push(DoctorCheck {
            name: "rp_filter".to_string(),
            status: DoctorStatus::Skipped,
            detail: format!("{rp_path} not present (interface {tun_name} not up yet)"),
            remediation: Some(format!(
                "Once {tun_name} is up, set sysctl -w net.ipv4.conf.{tun_name}.rp_filter=2"
            )),
        }),
    }

    // 6. net.ipv4.ip_forward
    match std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
        Ok(val) => {
            let status = evaluate_ip_forward(&val);
            checks.push(DoctorCheck {
                name: "ip_forward".to_string(),
                status,
                detail: format!("net.ipv4.ip_forward={}", val.trim()),
                remediation: (status != DoctorStatus::Ok)
                    .then(|| "Run: sysctl -w net.ipv4.ip_forward=1".to_string()),
            });
        }
        Err(e) => checks.push(DoctorCheck {
            name: "ip_forward".to_string(),
            status: DoctorStatus::Warn,
            detail: format!("unable to read /proc/sys/net/ipv4/ip_forward: {e}"),
            remediation: None,
        }),
    }

    // 7. dnsmasq localservice
    match run_cmd_stdout("uci", &["-q", "get", "dhcp.@dnsmasq[0].localservice"]) {
        Some(val) => {
            let status = evaluate_dnsmasq_localservice(&val);
            checks.push(DoctorCheck {
                name: "dnsmasq_localservice".to_string(),
                status,
                detail: format!("dhcp.@dnsmasq[0].localservice={val}"),
                remediation: (status != DoctorStatus::Ok).then(|| {
                    "dnsmasq localservice=1 may drop DNS queries from mesh subnets (e.g. 10.196.0.0/16); consider uci set dhcp.@dnsmasq[0].localservice='0' && uci commit dhcp && /etc/init.d/dnsmasq reload".to_string()
                }),
            });
        }
        None => checks.push(DoctorCheck {
            name: "dnsmasq_localservice".to_string(),
            status: DoctorStatus::Skipped,
            detail: "dhcp.@dnsmasq[0].localservice not configured or uci unavailable".to_string(),
            remediation: None,
        }),
    }

    OpenWrtDoctorReport {
        platform,
        dry_run: false,
        openclash_installed: oc_config_exists,
        openclash_mode: oc_mode,
        openclash_routing_mark: oc_mark_raw,
        so_mark: mark_hex.to_string(),
        tun_name: tun_name.to_string(),
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_documents_cross_table_semantics_and_clamps_mss_before_accept() {
        let cfg = Fw4Config::openwrt_default(0x564D, ExitMode::OpenwrtPassthrough);
        let rules = generate_fw4_ruleset(&cfg);

        assert!(rules.contains("table inet veilmesh"));
        assert!(rules.contains("meta mark 0x564d return"));
        assert!(rules.contains("meta pkttype { host, broadcast, multicast } return"));
        assert!(!rules.contains("fib daddr type"));
        assert!(rules.contains("iifname \"vm0\" ip saddr 100.64.0.0/10 oifname != \"vm0\" masquerade"));
        assert!(rules.contains("iifname \"vm0\" ip6 saddr fd00::/8 oifname != \"vm0\" masquerade"));
        assert!(rules.contains("CANNOT bypass base chains"));
        assert!(rules.contains("maxseg size set rt mtu"));

        let mss_pos = rules
            .find("iifname \"vm0\" tcp flags syn tcp option maxseg size set rt mtu")
            .expect("mss clamp rule present");
        let accept_pos = rules
            .find("iifname \"vm0\" accept")
            .expect("vm0 accept rule present");
        assert!(
            mss_pos < accept_pos,
            "TCP MSS clamp must appear BEFORE accept rule so SYN packets are rewritten"
        );
    }

    #[test]
    fn ruleset_supports_custom_mesh_cidr_v4() {
        let cfg = Fw4Config::openwrt_default(0x564D, ExitMode::OpenwrtPassthrough);
        let rules = generate_fw4_ruleset_with_cidr(&cfg, "10.196.0.0/16");
        assert!(rules.contains("iifname \"vm0\" ip saddr 10.196.0.0/16 oifname != \"vm0\" masquerade"));
        assert!(!rules.contains("100.64.0.0/10"));
    }

    #[test]
    fn teardown_deletes_configured_table() {
        let mut cfg = Fw4Config::openwrt_default(0x564D, ExitMode::BuiltinSplit);
        cfg.table_name = "veilmesh_test".to_string();
        assert_eq!(generate_fw4_teardown(&cfg), "delete table inet veilmesh_test\n");
    }

    #[test]
    fn openclash_bypass_hook_contains_mark_rp_filter_and_idempotent_guard() {
        let hook = generate_openclash_bypass_hook(0x564D, "vm0");
        assert!(hook.starts_with("#!/bin/sh\n"));
        assert!(hook.contains("SO_MARK=\"0x564d\""));
        assert!(hook.contains("TUN_IFACE=\"vm0\""));
        assert!(hook.contains("veilmesh-so-mark-bypass"));
        assert!(hook.contains("net.ipv4.conf.$TUN_IFACE.rp_filter=2"));
        assert!(!hook.contains("net.ipv4.conf.all.rp_filter"));
        assert!(hook.contains("ip_forward=1"));
        assert!(hook.contains("nft insert rule \"$family\" \"$table\" \"$chain\""));
        assert!(hook.contains("openclash_output_v6"));
        assert!(hook.contains("openclash_mangle_output_v6"));
        assert!(hook.contains("inject_top_return \"inet\" \"fw4\""));
        assert!(hook.contains("inject_top_return \"inet\" \"openclash\""));
    }

    #[test]
    fn doctor_dry_run_is_honest_and_serializable() {
        let report = run_openwrt_doctor("vm0", 0x564D, true);
        assert!(report.dry_run);
        assert_eq!(report.so_mark, "0x564d");
        assert_eq!(report.tun_name, "vm0");
        assert_eq!(report.openclash_mode, "unknown");
        assert!(report.checks.len() >= 7);
        assert!(report
            .checks
            .iter()
            .all(|c| c.status == DoctorStatus::Skipped));

        let json = serde_json::to_string(&report).expect("serialize doctor report");
        let roundtrip: OpenWrtDoctorReport =
            serde_json::from_str(&json).expect("deserialize doctor report");
        assert_eq!(roundtrip, report);
    }

    #[test]
    fn pure_evaluators_handle_openclash_modes_and_sysctl_values() {
        assert_eq!(parse_openclash_mode("fake-ip"), "Fake-IP");
        assert_eq!(parse_openclash_mode("fake-ip-tun"), "TUN");
        assert_eq!(parse_openclash_mode("redir-host"), "Redir-Host");
        assert_eq!(parse_openclash_mode(""), "unknown");

        assert_eq!(parse_mark_value("0x564D"), Some(0x564D));
        assert_eq!(parse_mark_value("6666"), Some(6666));
        assert_eq!(parse_mark_value(""), None);

        assert_eq!(evaluate_rp_filter("2"), DoctorStatus::Ok);
        assert_eq!(evaluate_rp_filter("0"), DoctorStatus::Ok);
        assert_eq!(evaluate_rp_filter("1"), DoctorStatus::Warn);

        assert_eq!(evaluate_ip_forward("1"), DoctorStatus::Ok);
        assert_eq!(evaluate_ip_forward("0"), DoctorStatus::Fail);

        assert_eq!(evaluate_dnsmasq_localservice("0"), DoctorStatus::Ok);
        assert_eq!(evaluate_dnsmasq_localservice("1"), DoctorStatus::Warn);

        assert!(is_iface_in_zone("br-lan vm0", "vm0"));
        assert!(!is_iface_in_zone("br-lan vm01", "vm0"));
    }
}
