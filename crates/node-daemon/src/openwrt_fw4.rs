//! OpenWrt `fw4` (`nftables`) + OpenClash / PassWall / HomeProxy coexistence generator.
//!
//! Generates a self-contained, atomic `table inet veilmesh` ruleset that:
//! 1. Marks VeilMesh's own encrypted outbound transport sockets with `so_mark` (default `0x564D`)
//!    so OpenClash / PassWall / HomeProxy TPROXY/REDIRECT chains skip them (zero routing loops).
//! 2. Returns local, broadcast, and multicast destinations untouched.
//! 3. Allows decrypted remote Mesh peer traffic entering via the `veilmesh` TUN device to flow
//!    into OpenWrt's normal LAN/FORWARD pipeline with `masquerade` and TCP MSS clamping (`rt mtu`).
//! 4. Tears down cleanly with a single atomic `delete table inet veilmesh`.

use core_identity::ExitMode;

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

/// Generate an atomic `nftables` ruleset for `table inet veilmesh`.
pub fn generate_fw4_ruleset(cfg: &Fw4Config) -> String {
    let mark_hex = format!("0x{:x}", cfg.so_mark);
    let mode_comment = match cfg.exit_mode {
        ExitMode::OpenwrtPassthrough => "openwrt_passthrough (compatible with OpenClash/PassWall/HomeProxy)",
        ExitMode::BuiltinSplit => "builtin_split (VeilMesh L4/L5 StealthTLS split outbound)",
    };

    format!(
        r#"#!/usr/sbin/nft -f
# VeilMesh OpenWrt fw4 (nftables) coexistence ruleset
# exit_mode: {mode_comment}
# so_mark:   {mark_hex}
#
# Apply atomically:   nft -f /tmp/veilmesh.nft
# Teardown atomically: nft delete table inet {table}

table inet {table} {{
    chain prerouting_bypass {{
        type filter hook prerouting priority mangle - 10; policy accept;
        # Return local, broadcast, multicast, and already-marked VeilMesh transport traffic.
        meta mark {mark_hex} return
        fib daddr type {{ local, broadcast, multicast }} return
    }}

    chain output_bypass {{
        type route hook output priority mangle - 10; policy accept;
        # Ensure VeilMesh's own encrypted UDP/TCP sockets bypass TPROXY/REDIRECT loops.
        meta mark {mark_hex} return
    }}

    chain forward {{
        type filter hook forward priority filter - 5; policy accept;
        iifname "{tun}" accept
        oifname "{tun}" ct state established,related accept
        # Clamp TCP MSS to path MTU for dual-stack Mesh exit traffic.
        iifname "{tun}" tcp flags syn tcp option maxseg size set rt mtu
        oifname "{tun}" tcp flags syn tcp option maxseg size set rt mtu
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat - 5; policy accept;
        # Return local, broadcast, and multicast destinations untouched.
        fib daddr type {{ local, broadcast, multicast }} return
        meta mark {mark_hex} return
        # Masquerade decrypted Mesh peer exit traffic entering WAN / OpenClash pipeline.
        ip saddr {cidr_v4} oifname != "{tun}" masquerade
        ip6 saddr {cidr_v6} oifname != "{tun}" masquerade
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

/// Generate the atomic teardown command/ruleset snippet for `table inet veilmesh`.
pub fn generate_fw4_teardown(cfg: &Fw4Config) -> String {
    format!("delete table inet {}\n", cfg.table_name)
}
