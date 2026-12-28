use std::net::{IpAddr, Ipv4Addr};

use crate::{TunConfig, TunError};

/// Builds safe, argument-array `netsh` commands to configure a Wintun adapter's IPv4/IPv6
/// addresses, MTU, and optional host bypass routes (anti-loop). Never invokes a shell.
pub fn configure_windows_adapter_plan(
    config: &TunConfig,
    bypass_ips: &[IpAddr],
) -> Vec<Vec<String>> {
    configure_windows_adapter_plan_with_gw(config, bypass_ips, None)
}

/// Like [`configure_windows_adapter_plan`], with an optional physical default gateway `(gw, iface)`.
///
/// Bypass routes are only emitted when `default_gw` is `Some((gw, iface))` and always point to
/// the physical interface and gateway — never back into the Wintun adapter itself.
pub fn configure_windows_adapter_plan_with_gw(
    config: &TunConfig,
    bypass_ips: &[IpAddr],
    default_gw: Option<(Ipv4Addr, &str)>,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let name = config.name.as_str();

    if let Some(ipv4) = config.ipv4 {
        let mask = ipv4_prefix_to_mask(config.ipv4_prefix);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "address".into(),
            format!("name={name}"),
            "source=static".into(),
            format!("address={ipv4}"),
            format!("mask={mask}"),
            "store=active".into(),
        ]);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={}", config.mtu),
            "store=active".into(),
        ]);
    }

    if let Some(ipv6) = config.ipv6 {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "set".into(),
            "address".into(),
            format!("interface={name}"),
            format!("address={ipv6}/{}", config.ipv6_prefix),
            "store=active".into(),
        ]);
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={}", config.mtu),
            "store=active".into(),
        ]);
    }

    if let Some((gw, iface)) = default_gw {
        for ip in bypass_ips {
            if let IpAddr::V4(v4) = ip {
                cmds.push(vec![
                    "netsh".into(),
                    "interface".into(),
                    "ipv4".into(),
                    "add".into(),
                    "route".into(),
                    format!("{v4}/32"),
                    iface.into(),
                    gw.to_string(),
                    "metric=1".into(),
                    "store=active".into(),
                ]);
            }
        }
    }

    cmds
}

/// Apply Windows Wintun adapter IP/MTU settings using `netsh` directly (no `cmd /c`).
pub fn apply_windows_adapter_config(cfg: &TunConfig) -> Result<(), TunError> {
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        let cmds = configure_windows_adapter_plan(cfg, &[]);
        for cmd in cmds {
            let output = Command::new(&cmd[0])
                .args(&cmd[1..])
                .output()
                .map_err(|e| TunError::Io(format!("failed to execute '{}': {e}", cmd.join(" "))))?;
            if !output.status.success() {
                let stderr = decode_windows_console(&output.stderr);
                let stdout = decode_windows_console(&output.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    stdout.trim().to_string()
                };
                return Err(TunError::Io(format!(
                    "'{}' failed ({}): {detail}",
                    cmd.join(" "),
                    output.status
                )));
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = cfg;
        Err(TunError::UnsupportedPlatform { adapter: "wintun" })
    }
}

#[cfg(target_os = "windows")]
fn decode_windows_console(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }
    const CP_ACP: u32 = 0;
    if bytes.is_empty() {
        return String::new();
    }
    let Ok(len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).into_owned();
    };
    unsafe {
        let needed = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed);
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

fn ipv4_prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let shift = prefix.min(32);
    let bits = if shift == 0 {
        0u32
    } else {
        u32::MAX << (32 - shift)
    };
    Ipv4Addr::from(bits)
}

/// Report describing whether another local proxy/overlay TUN holds competing routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompetingTunReport {
    pub detected: bool,
    pub gateway: Option<Ipv4Addr>,
    pub competing_routes: Vec<String>,
    pub coexistence_mode: String,
    pub hint_zh: String,
}

/// Returns `true` when `ip` falls in `198.18.0.0/15` (Clash Verge / Mihomo / sing-box FakeIP TUN)
/// or `100.64.0.0/10` (RFC 6598 CGNAT / competing overlay TUN).
pub fn is_competing_tun_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    let is_fakeip = a == 198 && (b == 18 || b == 19);
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    is_fakeip || is_cgnat
}

#[cfg(any(target_os = "windows", test))]
fn ipv4_mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    let valid = if ones == 32 {
        bits == u32::MAX
    } else if ones == 0 {
        bits == 0
    } else {
        bits == (u32::MAX << (32 - ones))
    };
    if valid {
        Some(ones as u8)
    } else {
        None
    }
}

#[cfg(any(target_os = "windows", test))]
fn collect_competing_tun_routes(entries: &[ForwardRouteEntry]) -> Vec<String> {
    let mut routes: Vec<String> = Vec::new();
    for e in entries {
        let Some(prefix) = ipv4_mask_to_prefix(e.mask) else {
            continue;
        };
        let [a, b, _, _] = e.dest.octets();
        let is_fakeip_dest = a == 198 && (b == 18 || b == 19);
        let is_covering_next_hop = is_competing_tun_ip(e.next_hop) && prefix <= 15;
        let is_fakeip_subnet = is_fakeip_dest && (8..=24).contains(&prefix);
        if is_covering_next_hop || is_fakeip_subnet {
            let label = if e.next_hop == Ipv4Addr::UNSPECIFIED {
                format!("{}/{}", e.dest, prefix)
            } else {
                format!("{}/{} via {}", e.dest, prefix, e.next_hop)
            };
            if !routes.contains(&label) {
                routes.push(label);
            }
        }
    }
    routes.sort();
    routes.truncate(8);
    routes
}

#[cfg(any(target_os = "windows", test))]
fn evaluate_competing_tun_entries(
    best_next_hop: Option<Ipv4Addr>,
    entries: &[ForwardRouteEntry],
) -> CompetingTunReport {
    let mut competing_routes = collect_competing_tun_routes(entries);
    let gateway = best_next_hop
        .filter(|gw| is_competing_tun_ip(*gw))
        .or_else(|| {
            entries
                .iter()
                .map(|e| e.next_hop)
                .find(|gw| is_competing_tun_ip(*gw))
        });

    if gateway.is_none() && competing_routes.is_empty() {
        return CompetingTunReport {
            detected: false,
            gateway: None,
            competing_routes: Vec::new(),
            coexistence_mode: "clean".to_string(),
            hint_zh: String::new(),
        };
    }

    if competing_routes.is_empty() {
        if let Some(gw) = gateway {
            competing_routes.push(format!("default via {gw}"));
        }
    }

    let route_summary = competing_routes.iter().take(4).cloned().collect::<Vec<_>>().join("、");
    let gw_note = gateway
        .map(|gw| format!("下一跳 {gw}，"))
        .unwrap_or_default();
    let hint_zh = format!(
        "检测到本机存在其他代理/虚拟网卡 TUN（{gw_note}冲突路由：{route_summary}）。① 仅组网和平共存：仅用虚拟内网互访时无需动原有代理；② 全流量走路由器出口：对方更精细的覆盖路由（/3~/10 或 198.18.0.x）会抢占 VeilMesh 的 /1 出口路由，需先暂停其他代理的 TUN 模式。"
    );

    CompetingTunReport {
        detected: true,
        gateway,
        competing_routes,
        coexistence_mode: "mesh_coexist_ok".to_string(),
        hint_zh,
    }
}

#[cfg(test)]
fn evaluate_competing_tun_gateway(next_hop: Option<Ipv4Addr>) -> CompetingTunReport {
    evaluate_competing_tun_entries(next_hop, &[])
}

/// Routing table row used for pure-logic physical default gateway selection.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ForwardRouteEntry {
    dest: Ipv4Addr,
    mask: Ipv4Addr,
    if_index: u32,
    next_hop: Ipv4Addr,
    metric1: i32,
}

/// Scans IPv4 forward entries for a real `0.0.0.0/0` physical default route whose next hop is
/// neither `0.0.0.0` nor inside competing TUN ranges (`198.18.0.0/15`, `100.64.0.0/10`).
#[cfg(any(target_os = "windows", test))]
fn select_physical_default_route(entries: &[ForwardRouteEntry]) -> Option<(u32, Ipv4Addr)> {
    entries
        .iter()
        .filter(|e| {
            e.dest == Ipv4Addr::UNSPECIFIED
                && e.mask == Ipv4Addr::UNSPECIFIED
                && e.next_hop != Ipv4Addr::UNSPECIFIED
                && !is_competing_tun_ip(e.next_hop)
        })
        .min_by_key(|e| if e.metric1 < 0 { i32::MAX } else { e.metric1 })
        .map(|e| (e.if_index, e.next_hop))
}

/// Returns `true` when `next_hop` indicates an off-link routed destination (not `0.0.0.0`).
pub fn should_add_bypass_route(next_hop: Ipv4Addr) -> bool {
    next_hop != Ipv4Addr::UNSPECIFIED
}

/// Builds a `netsh` command to add a `/32` bypass route via the physical interface index and gateway.
pub fn build_bypass_route_cmd(ip: Ipv4Addr, phys_ifindex: u32, phys_gw: Ipv4Addr) -> Vec<String> {
    vec![
        "netsh".into(),
        "interface".into(),
        "ipv4".into(),
        "add".into(),
        "route".into(),
        format!("{ip}/32"),
        phys_ifindex.to_string(),
        phys_gw.to_string(),
        "metric=1".into(),
        "store=active".into(),
    ]
}

/// Builds `netsh` commands to route all IPv4 traffic via split defaults (`0.0.0.0/1` and
/// `128.0.0.0/1`) into `tun_name`, leaving the system `0.0.0.0/0` intact, plus optional DNS.
pub fn build_exit_route_cmds(tun_name: &str, exit_dns: Option<Ipv4Addr>) -> Vec<Vec<String>> {
    let mut cmds = vec![
        vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "route".into(),
            "0.0.0.0/1".into(),
            tun_name.into(),
            "metric=5".into(),
            "store=active".into(),
        ],
        vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "route".into(),
            "128.0.0.0/1".into(),
            tun_name.into(),
            "metric=5".into(),
            "store=active".into(),
        ],
    ];
    if let Some(dns) = exit_dns {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "dnsservers".into(),
            format!("name={tun_name}"),
            "source=static".into(),
            format!("address={dns}"),
            "register=none".into(),
            "validate=no".into(),
        ]);
    }
    cmds
}

/// Builds symmetric teardown `netsh` commands reversing DNS, split routes, and bypass routes.
pub fn build_exit_teardown_cmds(
    tun_name: &str,
    phys_ifindex: u32,
    phys_gw: Ipv4Addr,
    bypass_ips: &[Ipv4Addr],
    had_dns: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if had_dns {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "delete".into(),
            "dnsservers".into(),
            format!("name={tun_name}"),
            "all".into(),
        ]);
    }
    cmds.push(vec![
        "netsh".into(),
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "route".into(),
        "0.0.0.0/1".into(),
        tun_name.into(),
        "store=active".into(),
    ]);
    cmds.push(vec![
        "netsh".into(),
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "route".into(),
        "128.0.0.0/1".into(),
        tun_name.into(),
        "store=active".into(),
    ]);
    for ip in bypass_ips.iter().rev() {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "delete".into(),
            "route".into(),
            format!("{ip}/32"),
            phys_ifindex.to_string(),
            phys_gw.to_string(),
            "store=active".into(),
        ]);
    }
    cmds
}

#[cfg(target_os = "windows")]
mod exit_guard {
    use std::net::Ipv4Addr;
    use std::process::Command;

    use super::{
        build_bypass_route_cmd, build_exit_route_cmds, build_exit_teardown_cmds,
        decode_windows_console, evaluate_competing_tun_entries, is_competing_tun_ip,
        select_physical_default_route, should_add_bypass_route, CompetingTunReport,
        ForwardRouteEntry,
    };
    use crate::TunError;

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: i32,
        dw_forward_metric2: i32,
        dw_forward_metric3: i32,
        dw_forward_metric4: i32,
        dw_forward_metric5: i32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpForwardRow,
        ) -> u32;

        fn GetIpForwardTable(
            p_ip_forward_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
        ) -> u32;
    }

    fn get_best_route(dest: Ipv4Addr) -> Result<(u32, Ipv4Addr), TunError> {
        let dest_addr = u32::from_ne_bytes(dest.octets());
        let mut row = MibIpForwardRow::default();
        let rc = unsafe { GetBestRoute(dest_addr, 0, &mut row) };
        if rc != 0 {
            return Err(TunError::Io(format!(
                "GetBestRoute({dest}) failed with Win32 error {rc}"
            )));
        }
        let next_hop = Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes());
        Ok((row.dw_forward_if_index, next_hop))
    }

    fn get_ip_forward_table() -> Result<Vec<ForwardRouteEntry>, TunError> {
        let mut size: u32 = 0;
        let mut rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 1) };
        if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
            return Err(TunError::Io(format!(
                "GetIpForwardTable size query failed with Win32 error {rc}"
            )));
        }
        if size < 4 {
            return Ok(Vec::new());
        }

        let mut buf: Vec<u32> = Vec::new();
        for _ in 0..3 {
            let words = (size as usize).div_ceil(4).max(1);
            buf.resize(words, 0);
            rc = unsafe { GetIpForwardTable(buf.as_mut_ptr().cast::<u8>(), &mut size, 1) };
            if rc == 0 {
                break;
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return Err(TunError::Io(format!(
                    "GetIpForwardTable failed with Win32 error {rc}"
                )));
            }
        }
        if rc != 0 {
            return Err(TunError::Io(format!(
                "GetIpForwardTable failed after retries with Win32 error {rc}"
            )));
        }

        let num_entries = buf[0] as usize;
        let row_size = std::mem::size_of::<MibIpForwardRow>();
        let byte_len = buf.len() * std::mem::size_of::<u32>();
        let needed = 4usize
            .checked_add(num_entries.saturating_mul(row_size))
            .unwrap_or(usize::MAX);
        if needed > byte_len {
            return Err(TunError::Io(format!(
                "GetIpForwardTable returned truncated buffer ({byte_len} < {needed})"
            )));
        }

        let rows_ptr = unsafe {
            buf.as_ptr()
                .cast::<u8>()
                .add(4)
                .cast::<MibIpForwardRow>()
        };
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries) };
        Ok(rows
            .iter()
            .map(|r| ForwardRouteEntry {
                dest: Ipv4Addr::from(r.dw_forward_dest.to_ne_bytes()),
                mask: Ipv4Addr::from(r.dw_forward_mask.to_ne_bytes()),
                if_index: r.dw_forward_if_index,
                next_hop: Ipv4Addr::from(r.dw_forward_next_hop.to_ne_bytes()),
                metric1: r.dw_forward_metric1,
            })
            .collect())
    }

    fn resolve_physical_default_route() -> Result<(u32, Ipv4Addr), TunError> {
        let best = get_best_route(Ipv4Addr::new(8, 8, 8, 8));
        if let Ok((ifindex, gw)) = best {
            if should_add_bypass_route(gw) && !is_competing_tun_ip(gw) {
                return Ok((ifindex, gw));
            }
            tracing::warn!(
                target: "wintun",
                ifindex,
                gateway = %gw,
                "GetBestRoute(8.8.8.8) pointed to competing TUN or on-link route; scanning GetIpForwardTable for real physical default route"
            );
        }
        let entries = get_ip_forward_table()?;
        select_physical_default_route(&entries).ok_or_else(|| {
            TunError::Io(
                "no physical 0.0.0.0/0 default route found in Windows routing table (excluding competing TUN ranges 198.18.0.0/15 and 100.64.0.0/10)".into(),
            )
        })
    }

    /// Detects whether another local proxy/overlay TUN currently holds the Windows default route
    /// or finer covering routes (e.g., `/3`..`/10` or `198.18.0.0/15` / `100.64.0.0/10`).
    pub fn detect_competing_tun_proxy() -> CompetingTunReport {
        let best_next_hop = get_best_route(Ipv4Addr::new(8, 8, 8, 8))
            .ok()
            .map(|(_, next_hop)| next_hop);
        let entries = get_ip_forward_table().unwrap_or_default();
        evaluate_competing_tun_entries(best_next_hop, &entries)
    }

    fn run_netsh(cmd: &[String]) -> Result<(), TunError> {
        let output = Command::new(&cmd[0])
            .args(&cmd[1..])
            .output()
            .map_err(|e| TunError::Io(format!("failed to execute '{}': {e}", cmd.join(" "))))?;
        if !output.status.success() {
            let stderr = decode_windows_console(&output.stderr);
            let stdout = decode_windows_console(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(TunError::Io(format!(
                "'{}' failed ({}): {detail}",
                cmd.join(" "),
                output.status
            )));
        }
        Ok(())
    }

    /// RAII guard for Windows split-default exit routes (`0.0.0.0/1` and `128.0.0.0/1`),
    /// physical bypass `/32` routes, and optional TUN DNS configuration.
    #[derive(Debug)]
    pub struct WindowsExitRouteGuard {
        tun_name: String,
        phys_ifindex: u32,
        phys_gw: Ipv4Addr,
        bypass_ips: Vec<Ipv4Addr>,
        had_dns: bool,
        split_installed: bool,
        torn_down: bool,
    }

    impl WindowsExitRouteGuard {
        pub fn enable_exit_routes(
            tun_name: &str,
            exit_dns: Option<Ipv4Addr>,
            bypass_ips: &[Ipv4Addr],
        ) -> Result<Self, TunError> {
            let (phys_ifindex, phys_gw) = resolve_physical_default_route()?;

            let mut guard = Self {
                tun_name: tun_name.to_string(),
                phys_ifindex,
                phys_gw,
                bypass_ips: Vec::new(),
                had_dns: false,
                split_installed: false,
                torn_down: false,
            };

            for &ip in bypass_ips {
                if let Err(err) = guard.add_bypass_ip(ip) {
                    guard.teardown();
                    return Err(err);
                }
            }

            for cmd in build_exit_route_cmds(tun_name, exit_dns) {
                if let Err(err) = run_netsh(&cmd) {
                    guard.teardown();
                    return Err(err);
                }
                if cmd.iter().any(|a| a == "dnsservers") {
                    guard.had_dns = true;
                } else {
                    guard.split_installed = true;
                }
            }

            Ok(guard)
        }

        pub fn add_bypass_ip(&mut self, ip: Ipv4Addr) -> Result<(), TunError> {
            if self.torn_down
                || self.bypass_ips.contains(&ip)
                || ip.is_loopback()
                || ip.is_unspecified()
            {
                return Ok(());
            }
            if let Ok((route_ifindex, next_hop)) = get_best_route(ip) {
                if route_ifindex == self.phys_ifindex && !should_add_bypass_route(next_hop) {
                    return Ok(());
                }
            }
            let cmd = build_bypass_route_cmd(ip, self.phys_ifindex, self.phys_gw);
            run_netsh(&cmd)?;
            self.bypass_ips.push(ip);
            Ok(())
        }

        pub fn teardown(&mut self) {
            if self.torn_down {
                return;
            }
            self.torn_down = true;
            let cmds = build_exit_teardown_cmds(
                &self.tun_name,
                self.phys_ifindex,
                self.phys_gw,
                &self.bypass_ips,
                self.had_dns,
            );
            for cmd in cmds {
                let is_split = cmd.iter().any(|a| a == "0.0.0.0/1" || a == "128.0.0.0/1");
                if is_split && !self.split_installed {
                    continue;
                }
                if let Err(err) = run_netsh(&cmd) {
                    tracing::warn!(target: "wintun", "exit route teardown command failed: {err}");
                }
            }
            self.bypass_ips.clear();
            self.had_dns = false;
            self.split_installed = false;
        }
    }

    impl Drop for WindowsExitRouteGuard {
        fn drop(&mut self) {
            self.teardown();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod exit_guard {
    use std::net::Ipv4Addr;

    use super::CompetingTunReport;
    use crate::TunError;

    /// Non-Windows stub for [`detect_competing_tun_proxy`].
    pub fn detect_competing_tun_proxy() -> CompetingTunReport {
        CompetingTunReport {
            detected: false,
            gateway: None,
            competing_routes: Vec::new(),
            coexistence_mode: "clean".to_string(),
            hint_zh: String::new(),
        }
    }

    /// Non-Windows stub for [`WindowsExitRouteGuard`].
    #[derive(Debug)]
    pub struct WindowsExitRouteGuard {
        _private: (),
    }

    impl WindowsExitRouteGuard {
        pub fn enable_exit_routes(
            _tun_name: &str,
            _exit_dns: Option<Ipv4Addr>,
            _bypass_ips: &[Ipv4Addr],
        ) -> Result<Self, TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "wintun-exit-routes",
            })
        }

        pub fn add_bypass_ip(&mut self, _ip: Ipv4Addr) -> Result<(), TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "wintun-exit-routes",
            })
        }

        pub fn teardown(&mut self) {}
    }

    impl Drop for WindowsExitRouteGuard {
        fn drop(&mut self) {
            self.teardown();
        }
    }
}

pub use exit_guard::{detect_competing_tun_proxy, WindowsExitRouteGuard};

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use libloading::Library;

    use crate::{TunConfig, TunDevice, TunError};

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;
    type WintunLoggerCallback =
        Option<unsafe extern "system" fn(level: u32, timestamp: u64, message: *const u16)>;

    type FnCreateAdapter = unsafe extern "system" fn(
        name: *const u16,
        tunnel_type: *const u16,
        requested_guid: *const [u8; 16],
    ) -> WintunAdapterHandle;
    type FnCloseAdapter = unsafe extern "system" fn(adapter: WintunAdapterHandle);
    type FnStartSession =
        unsafe extern "system" fn(adapter: WintunAdapterHandle, capacity: u32) -> WintunSessionHandle;
    type FnEndSession = unsafe extern "system" fn(session: WintunSessionHandle);
    type FnGetReadWaitEvent =
        unsafe extern "system" fn(session: WintunSessionHandle) -> *mut c_void;
    type FnReceivePacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet_size: *mut u32) -> *mut u8;
    type FnReleaseReceivePacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnAllocateSendPacket =
        unsafe extern "system" fn(session: WintunSessionHandle, packet_size: u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(session: WintunSessionHandle, packet: *const u8);
    type FnSetLogger = unsafe extern "system" fn(new_logger: WintunLoggerCallback);

    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut c_void, dw_milliseconds: u32) -> u32;
    }

    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const ERROR_NO_MORE_ITEMS: i32 = 259;
    /// Default Wintun ring buffer capacity (4 MiB; must be power of two in 128 KiB..=64 MiB).
    const WINTUN_RING_CAPACITY: u32 = 0x0040_0000;

    unsafe extern "system" fn wintun_logger(level: u32, _timestamp: u64, message: *const u16) {
        if message.is_null() {
            return;
        }
        let mut len = 0usize;
        while *message.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(message, len));
        match level {
            0 => tracing::info!(target: "wintun", "{text}"),
            1 => tracing::warn!(target: "wintun", "{text}"),
            _ => tracing::error!(target: "wintun", "{text}"),
        }
    }

    struct WintunApi {
        _lib: Library,
        create_adapter: FnCreateAdapter,
        close_adapter: FnCloseAdapter,
        start_session: FnStartSession,
        end_session: FnEndSession,
        get_read_wait_event: FnGetReadWaitEvent,
        receive_packet: FnReceivePacket,
        release_receive_packet: FnReleaseReceivePacket,
        allocate_send_packet: FnAllocateSendPacket,
        send_packet: FnSendPacket,
        set_logger: FnSetLogger,
    }

    impl WintunApi {
        unsafe fn load() -> Result<Self, TunError> {
            let lib = Library::new("wintun.dll").map_err(|e| TunError::DriverUnavailable {
                platform: "windows-wintun",
                reason: format!(
                    "failed to load wintun.dll (place it alongside the executable or in system PATH): {e}"
                ),
            })?;

            let load_sym = |name: &[u8]| -> Result<*const c_void, TunError> {
                lib.get::<*const c_void>(name)
                    .map(|s| *s)
                    .map_err(|e| TunError::DriverUnavailable {
                        platform: "windows-wintun",
                        reason: format!(
                            "wintun.dll missing symbol {}: {e}",
                            String::from_utf8_lossy(name).trim_end_matches('\0')
                        ),
                    })
            };

            let create_adapter: FnCreateAdapter =
                std::mem::transmute(load_sym(b"WintunCreateAdapter\0")?);
            let close_adapter: FnCloseAdapter =
                std::mem::transmute(load_sym(b"WintunCloseAdapter\0")?);
            let start_session: FnStartSession =
                std::mem::transmute(load_sym(b"WintunStartSession\0")?);
            let end_session: FnEndSession = std::mem::transmute(load_sym(b"WintunEndSession\0")?);
            let get_read_wait_event: FnGetReadWaitEvent =
                std::mem::transmute(load_sym(b"WintunGetReadWaitEvent\0")?);
            let receive_packet: FnReceivePacket =
                std::mem::transmute(load_sym(b"WintunReceivePacket\0")?);
            let release_receive_packet: FnReleaseReceivePacket =
                std::mem::transmute(load_sym(b"WintunReleaseReceivePacket\0")?);
            let allocate_send_packet: FnAllocateSendPacket =
                std::mem::transmute(load_sym(b"WintunAllocateSendPacket\0")?);
            let send_packet: FnSendPacket = std::mem::transmute(load_sym(b"WintunSendPacket\0")?);
            let set_logger: FnSetLogger = std::mem::transmute(load_sym(b"WintunSetLogger\0")?);

            Ok(Self {
                _lib: lib,
                create_adapter,
                close_adapter,
                start_session,
                end_session,
                get_read_wait_event,
                receive_packet,
                release_receive_packet,
                allocate_send_packet,
                send_packet,
                set_logger,
            })
        }
    }

    // Wintun DLL entrypoints are safe to call across threads once loaded.
    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    struct WintunHandles {
        api: WintunApi,
        adapter: WintunAdapterHandle,
        session: WintunSessionHandle,
        read_event: *mut c_void,
    }

    unsafe impl Send for WintunHandles {}
    unsafe impl Sync for WintunHandles {}

    impl Drop for WintunHandles {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    (self.api.end_session)(self.session);
                    self.session = ptr::null_mut();
                }
                if !self.adapter.is_null() {
                    (self.api.close_adapter)(self.adapter);
                    self.adapter = ptr::null_mut();
                }
            }
        }
    }

    /// Windows Wintun adapter backed by dynamically loaded `wintun.dll`.
    ///
    /// Requires `wintun.dll` in the application directory (or system search path) and
    /// Administrator privileges to create a virtual network adapter.
    pub struct WintunAdapter {
        pub config: TunConfig,
        handles: Arc<WintunHandles>,
        closed: Arc<AtomicBool>,
    }

    impl std::fmt::Debug for WintunAdapter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WintunAdapter")
                .field("config", &self.config)
                .field("closed", &self.closed.load(Ordering::Acquire))
                .finish()
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open_wintun(config: &TunConfig) -> Result<WintunAdapter, TunError> {
        config.validate()?;
        unsafe {
            let api = WintunApi::load()?;
            (api.set_logger)(Some(wintun_logger));

            let name_w = to_wide_null(&config.name);
            let tunnel_type_w = to_wide_null("VeilMesh");
            let adapter =
                (api.create_adapter)(name_w.as_ptr(), tunnel_type_w.as_ptr(), ptr::null());
            if adapter.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(TunError::DriverUnavailable {
                    platform: "windows-wintun",
                    reason: format!(
                        "WintunCreateAdapter failed (Administrator privilege required): {err}"
                    ),
                });
            }

            let session = (api.start_session)(adapter, WINTUN_RING_CAPACITY);
            if session.is_null() {
                let err = std::io::Error::last_os_error();
                (api.close_adapter)(adapter);
                return Err(TunError::DriverUnavailable {
                    platform: "windows-wintun",
                    reason: format!("WintunStartSession failed: {err}"),
                });
            }

            let read_event = (api.get_read_wait_event)(session);
            let handles = Arc::new(WintunHandles {
                api,
                adapter,
                session,
                read_event,
            });

            Ok(WintunAdapter {
                config: config.clone(),
                handles,
                closed: Arc::new(AtomicBool::new(false)),
            })
        }
    }

    impl TunDevice for WintunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(TunError::Closed);
                }

                let mut packet_size: u32 = 0;
                let pkt_ptr = unsafe {
                    (self.handles.api.receive_packet)(self.handles.session, &mut packet_size)
                };

                if !pkt_ptr.is_null() {
                    let needed = packet_size as usize;
                    if needed > buf.len() {
                        unsafe {
                            (self.handles.api.release_receive_packet)(
                                self.handles.session,
                                pkt_ptr,
                            );
                        }
                        return Err(TunError::BufferTooSmall {
                            needed,
                            available: buf.len(),
                        });
                    }
                    unsafe {
                        ptr::copy_nonoverlapping(pkt_ptr, buf.as_mut_ptr(), needed);
                        (self.handles.api.release_receive_packet)(self.handles.session, pkt_ptr);
                    }
                    return Ok(needed);
                }

                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_NO_MORE_ITEMS) {
                    return Err(TunError::Io(format!("WintunReceivePacket failed: {err}")));
                }

                let handles = Arc::clone(&self.handles);
                let wait_res = tokio::task::spawn_blocking(move || unsafe {
                    WaitForSingleObject(handles.read_event, 100)
                })
                .await
                .map_err(|e| TunError::Io(format!("wintun wait task failed: {e}")))?;

                if wait_res == WAIT_TIMEOUT {
                    continue;
                }
            }
        }

        async fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(TunError::Closed);
            }
            if packet.len() > self.config.mtu {
                return Err(TunError::PacketTooLarge {
                    len: packet.len(),
                    mtu: self.config.mtu,
                });
            }
            let len = u32::try_from(packet.len()).map_err(|_| TunError::PacketTooLarge {
                len: packet.len(),
                mtu: self.config.mtu,
            })?;
            unsafe {
                let dst = (self.handles.api.allocate_send_packet)(self.handles.session, len);
                if dst.is_null() {
                    let err = std::io::Error::last_os_error();
                    return Err(TunError::Io(format!(
                        "WintunAllocateSendPacket failed: {err}"
                    )));
                }
                ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                (self.handles.api.send_packet)(self.handles.session, dst);
            }
            Ok(())
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use crate::{TunConfig, TunDevice, TunError};

    /// Stub descriptor on non-Windows platforms.
    #[derive(Debug, Clone)]
    pub struct WintunAdapter {
        pub config: TunConfig,
    }

    pub fn open_wintun(_config: &TunConfig) -> Result<WintunAdapter, TunError> {
        Err(TunError::UnsupportedPlatform {
            adapter: "windows-wintun",
        })
    }

    impl TunDevice for WintunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, _buf: &mut [u8]) -> Result<usize, TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "windows-wintun",
            })
        }

        async fn write_packet(&mut self, _packet: &[u8]) -> Result<(), TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "windows-wintun",
            })
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            Ok(())
        }
    }
}

pub use imp::{open_wintun, WintunAdapter};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TunError;

    #[test]
    fn honest_error_without_wintun_driver() {
        let err = open_wintun(&TunConfig::default()).unwrap_err();
        #[cfg(target_os = "windows")]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(target_os = "windows"))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }

    #[test]
    fn configure_windows_adapter_plan_builds_safe_netsh_args() {
        let cfg = TunConfig::with_dual_stack(
            "veilmesh0",
            Ipv4Addr::new(10, 196, 0, 1),
            16,
            "fd00:564d::1".parse().unwrap(),
            64,
        );
        let bypass = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];

        // Without physical default_gw, never emit self-referencing Wintun bypass routes.
        let plan_no_gw = configure_windows_adapter_plan(&cfg, &bypass);
        assert_eq!(plan_no_gw.len(), 4);
        assert_eq!(plan_no_gw[0][0], "netsh");
        assert!(plan_no_gw[0].contains(&"mask=255.255.0.0".to_string()));
        assert!(plan_no_gw[1].contains(&format!("mtu={}", cfg.mtu)));
        assert!(plan_no_gw[2].contains(&"address=fd00:564d::1/64".to_string()));
        for cmd in &plan_no_gw {
            assert_ne!(cmd[0].to_ascii_lowercase(), "cmd.exe");
            assert_ne!(cmd[0].to_ascii_lowercase(), "cmd");
            assert!(!cmd.contains(&"route".to_string()));
        }

        // With physical default_gw, bypass route targets the physical iface + gw, not Wintun.
        let plan_gw = configure_windows_adapter_plan_with_gw(
            &cfg,
            &bypass,
            Some((Ipv4Addr::new(192, 168, 2, 1), "Ethernet")),
        );
        assert_eq!(plan_gw.len(), 5);
        assert_eq!(
            plan_gw[4],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "add",
                "route",
                "203.0.113.10/32",
                "Ethernet",
                "192.168.2.1",
                "metric=1",
                "store=active"
            ]
        );
    }

    #[test]
    fn exit_route_guard_plan_and_onlink_skip() {
        assert!(!should_add_bypass_route(Ipv4Addr::UNSPECIFIED));
        assert!(should_add_bypass_route(Ipv4Addr::new(192, 168, 1, 1)));

        let bypass_cmd = build_bypass_route_cmd(
            Ipv4Addr::new(198, 51, 100, 7),
            12,
            Ipv4Addr::new(192, 168, 1, 1),
        );
        assert_eq!(
            bypass_cmd,
            vec![
                "netsh",
                "interface",
                "ipv4",
                "add",
                "route",
                "198.51.100.7/32",
                "12",
                "192.168.1.1",
                "metric=1",
                "store=active"
            ]
        );

        let routes_no_dns = build_exit_route_cmds("vm0", None);
        assert_eq!(routes_no_dns.len(), 2);
        assert!(routes_no_dns[0].contains(&"0.0.0.0/1".to_string()));
        assert!(routes_no_dns[1].contains(&"128.0.0.0/1".to_string()));
        for cmd in &routes_no_dns {
            assert!(cmd.contains(&"vm0".to_string()));
            assert!(cmd.contains(&"metric=5".to_string()));
            assert!(cmd.contains(&"store=active".to_string()));
            assert!(!cmd.contains(&"0.0.0.0/0".to_string()));
        }

        let routes_with_dns = build_exit_route_cmds("vm0", Some(Ipv4Addr::new(10, 196, 0, 1)));
        assert_eq!(routes_with_dns.len(), 3);
        assert_eq!(
            routes_with_dns[2],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=vm0",
                "source=static",
                "address=10.196.0.1",
                "register=none",
                "validate=no"
            ]
        );
    }

    #[test]
    fn exit_route_guard_symmetric_teardown_list() {
        let bypass = vec![
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        ];
        let cmds = build_exit_teardown_cmds("vm0", 7, Ipv4Addr::new(10, 0, 0, 1), &bypass, true);
        assert_eq!(cmds.len(), 5);
        assert_eq!(
            cmds[0],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "dnsservers",
                "name=vm0",
                "all"
            ]
        );
        assert_eq!(
            cmds[1],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                "0.0.0.0/1",
                "vm0",
                "store=active"
            ]
        );
        assert_eq!(
            cmds[2],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                "128.0.0.0/1",
                "vm0",
                "store=active"
            ]
        );
        assert_eq!(
            cmds[3],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                "198.51.100.2/32",
                "7",
                "10.0.0.1",
                "store=active"
            ]
        );
        assert_eq!(
            cmds[4],
            vec![
                "netsh",
                "interface",
                "ipv4",
                "delete",
                "route",
                "203.0.113.1/32",
                "7",
                "10.0.0.1",
                "store=active"
            ]
        );

        let cmds_no_dns = build_exit_teardown_cmds("vm0", 7, Ipv4Addr::new(10, 0, 0, 1), &[], false);
        assert_eq!(cmds_no_dns.len(), 2);
    }

    #[test]
    fn competing_tun_ip_classification_and_report() {
        // 198.18.0.0/15 FakeIP TUN range boundaries
        assert!(!is_competing_tun_ip(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(is_competing_tun_ip(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_competing_tun_ip(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_competing_tun_ip(Ipv4Addr::new(198, 20, 0, 1)));

        // 100.64.0.0/10 CGNAT / overlay TUN range boundaries
        assert!(!is_competing_tun_ip(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(is_competing_tun_ip(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_competing_tun_ip(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_competing_tun_ip(Ipv4Addr::new(100, 128, 0, 1)));

        // Normal LAN / public gateways are not competing TUNs
        assert!(!is_competing_tun_ip(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(!is_competing_tun_ip(Ipv4Addr::new(10, 0, 0, 1)));

        let detected = evaluate_competing_tun_gateway(Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert!(detected.detected);
        assert_eq!(detected.gateway, Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(detected.coexistence_mode, "mesh_coexist_ok");
        assert_eq!(detected.competing_routes, vec!["default via 198.18.0.2"]);
        assert!(detected.hint_zh.contains("198.18.0.2"));
        assert!(detected.hint_zh.contains("仅组网和平共存"));
        assert!(detected.hint_zh.contains("/1"));

        let clean = evaluate_competing_tun_gateway(Some(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(!clean.detected);
        assert_eq!(clean.gateway, None);
        assert!(clean.competing_routes.is_empty());
        assert_eq!(clean.coexistence_mode, "clean");
        assert!(clean.hint_zh.is_empty());

        let none = evaluate_competing_tun_gateway(None);
        assert!(!none.detected);
        assert_eq!(none.gateway, None);
        assert!(none.competing_routes.is_empty());
        assert_eq!(none.coexistence_mode, "clean");
        assert!(none.hint_zh.is_empty());

        // Detailed route table detection (/3, /10, 198.18.0.0/15, ignoring /32 and normal LAN).
        let entries = vec![
            ForwardRouteEntry {
                dest: Ipv4Addr::new(0, 0, 0, 0),
                mask: Ipv4Addr::new(224, 0, 0, 0), // /3
                if_index: 40,
                next_hop: Ipv4Addr::new(198, 18, 0, 2),
                metric1: 1,
            },
            ForwardRouteEntry {
                dest: Ipv4Addr::new(100, 64, 0, 0),
                mask: Ipv4Addr::new(255, 192, 0, 0), // /10
                if_index: 41,
                next_hop: Ipv4Addr::new(100, 64, 0, 1),
                metric1: 1,
            },
            ForwardRouteEntry {
                dest: Ipv4Addr::new(198, 18, 0, 0),
                mask: Ipv4Addr::new(255, 254, 0, 0), // /15
                if_index: 40,
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric1: 1,
            },
            ForwardRouteEntry {
                dest: Ipv4Addr::new(198, 18, 0, 2),
                mask: Ipv4Addr::new(255, 255, 255, 255), // /32 should be ignored
                if_index: 40,
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric1: 1,
            },
            ForwardRouteEntry {
                dest: Ipv4Addr::new(0, 0, 0, 0),
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 12,
                next_hop: Ipv4Addr::new(192, 168, 2, 1),
                metric1: 25,
            },
        ];
        let detailed = evaluate_competing_tun_entries(Some(Ipv4Addr::new(192, 168, 2, 1)), &entries);
        assert!(detailed.detected);
        assert_eq!(detailed.gateway, Some(Ipv4Addr::new(198, 18, 0, 2)));
        assert_eq!(detailed.coexistence_mode, "mesh_coexist_ok");
        assert!(detailed.competing_routes.contains(&"0.0.0.0/3 via 198.18.0.2".to_string()));
        assert!(detailed.competing_routes.contains(&"100.64.0.0/10 via 100.64.0.1".to_string()));
        assert!(detailed.competing_routes.contains(&"198.18.0.0/15".to_string()));
        assert!(!detailed.competing_routes.iter().any(|r| r.contains("/32")));
        assert!(detailed.hint_zh.contains("0.0.0.0/3 via 198.18.0.2"));
        assert!(detailed.hint_zh.contains("无需动原有代理"));
        assert!(detailed.hint_zh.contains("需先暂停其他代理的 TUN 模式"));

        #[cfg(not(target_os = "windows"))]
        {
            let non_win = detect_competing_tun_proxy();
            assert!(!non_win.detected);
            assert_eq!(non_win.gateway, None);
            assert!(non_win.competing_routes.is_empty());
            assert_eq!(non_win.coexistence_mode, "clean");
            assert!(non_win.hint_zh.is_empty());
        }
    }

    #[test]
    fn physical_default_route_selection_skips_competing_tun_and_onlink() {
        let entries = vec![
            // Finer FakeIP TUN route (not 0.0.0.0/0)
            ForwardRouteEntry {
                dest: Ipv4Addr::new(0, 0, 0, 0),
                mask: Ipv4Addr::new(224, 0, 0, 0),
                if_index: 40,
                next_hop: Ipv4Addr::new(198, 18, 0, 2),
                metric1: 1,
            },
            // Competing FakeIP default route with lowest metric
            ForwardRouteEntry {
                dest: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 41,
                next_hop: Ipv4Addr::new(198, 18, 0, 1),
                metric1: 1,
            },
            // Competing CGNAT default route
            ForwardRouteEntry {
                dest: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 42,
                next_hop: Ipv4Addr::new(100, 64, 0, 1),
                metric1: 2,
            },
            // On-link default route (0.0.0.0 next hop)
            ForwardRouteEntry {
                dest: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 43,
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric1: 3,
            },
            // Backup physical Wi-Fi default route
            ForwardRouteEntry {
                dest: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 15,
                next_hop: Ipv4Addr::new(192, 168, 50, 1),
                metric1: 50,
            },
            // Primary physical Ethernet default route
            ForwardRouteEntry {
                dest: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                if_index: 12,
                next_hop: Ipv4Addr::new(192, 168, 2, 1),
                metric1: 25,
            },
        ];

        assert_eq!(
            select_physical_default_route(&entries),
            Some((12, Ipv4Addr::new(192, 168, 2, 1)))
        );

        // When only competing/on-link routes exist, returns None.
        assert_eq!(select_physical_default_route(&entries[..4]), None);
    }
}
