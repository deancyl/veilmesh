use std::net::{IpAddr, Ipv4Addr};

use crate::{TunConfig, TunError};

/// Builds safe, argument-array `ip` commands to configure a Linux TUN interface's IPv4/IPv6
/// addresses, MTU/link-up state, `SO_MARK` policy route exemption, and optional host bypass routes.
/// Never invokes a shell.
pub fn configure_linux_adapter_plan(
    config: &TunConfig,
    bypass_ips: &[IpAddr],
) -> Vec<Vec<String>> {
    configure_linux_adapter_plan_with_gw(config, bypass_ips, None)
}

/// Like [`configure_linux_adapter_plan`], with an optional physical default gateway `(gw, iface)`.
///
/// Address assignment uses idempotent `addr replace`. Bypass routes are only emitted when
/// `default_gw` is `Some((gw, iface))` so illegal gateway-less host routes are never generated.
pub fn configure_linux_adapter_plan_with_gw(
    config: &TunConfig,
    bypass_ips: &[IpAddr],
    default_gw: Option<(Ipv4Addr, &str)>,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let name = config.name.as_str();

    if let Some(ipv4) = config.ipv4 {
        cmds.push(vec![
            "ip".into(),
            "-4".into(),
            "addr".into(),
            "replace".into(),
            format!("{ipv4}/{}", config.ipv4_prefix),
            "dev".into(),
            name.into(),
        ]);
    }

    if let Some(ipv6) = config.ipv6 {
        cmds.push(vec![
            "ip".into(),
            "-6".into(),
            "addr".into(),
            "replace".into(),
            format!("{ipv6}/{}", config.ipv6_prefix),
            "dev".into(),
            name.into(),
        ]);
    }

    cmds.push(vec![
        "ip".into(),
        "link".into(),
        "set".into(),
        "dev".into(),
        name.into(),
        "mtu".into(),
        config.mtu.to_string(),
        "up".into(),
    ]);

    if let Some(mark) = config.so_mark {
        cmds.push(vec![
            "ip".into(),
            "rule".into(),
            "add".into(),
            "fwmark".into(),
            format!("{mark:#x}"),
            "table".into(),
            "main".into(),
            "priority".into(),
            "100".into(),
        ]);
    }

    if let Some((gw, iface)) = default_gw {
        for ip in bypass_ips {
            if let IpAddr::V4(v4) = ip {
                cmds.push(vec![
                    "ip".into(),
                    "-4".into(),
                    "route".into(),
                    "replace".into(),
                    format!("{v4}/32"),
                    "via".into(),
                    gw.to_string(),
                    "dev".into(),
                    iface.into(),
                    "table".into(),
                    "main".into(),
                ]);
            }
        }
    }

    cmds
}

/// Apply Linux TUN interface link/address settings using `ip` directly (no shell).
pub fn apply_linux_adapter_config(cfg: &TunConfig) -> Result<(), TunError> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let mut cmds = Vec::new();
        let name = cfg.name.as_str();
        cmds.push(vec![
            "ip".to_string(),
            "link".to_string(),
            "set".to_string(),
            "dev".to_string(),
            name.to_string(),
            "mtu".to_string(),
            cfg.mtu.to_string(),
            "up".to_string(),
        ]);
        if let Some(ipv4) = cfg.ipv4 {
            cmds.push(vec![
                "ip".to_string(),
                "-4".to_string(),
                "addr".to_string(),
                "replace".to_string(),
                format!("{ipv4}/{}", cfg.ipv4_prefix),
                "dev".to_string(),
                name.to_string(),
            ]);
        }
        if let Some(ipv6) = cfg.ipv6 {
            cmds.push(vec![
                "ip".to_string(),
                "-6".to_string(),
                "addr".to_string(),
                "replace".to_string(),
                format!("{ipv6}/{}", cfg.ipv6_prefix),
                "dev".to_string(),
                name.to_string(),
            ]);
        }

        for cmd in cmds {
            let output = Command::new(&cmd[0])
                .args(&cmd[1..])
                .output()
                .map_err(|e| TunError::Io(format!("failed to execute '{}': {e}", cmd.join(" "))))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else {
                    stdout.trim()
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
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        Err(TunError::UnsupportedPlatform {
            adapter: "linux-tun",
        })
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    use tokio::io::unix::AsyncFd;

    use crate::{TunConfig, TunDevice, TunError};

    // Linux TUN ioctl constants (linux/if_tun.h).
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFNAMSIZ: usize = 16;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    /// Linux `/dev/net/tun` adapter wrapped in Tokio's [`AsyncFd`].
    ///
    /// Honors [`TunConfig::so_mark`] (default `0x564D`) on outbound overlay sockets so OpenWrt
    /// `fw4`/OpenClash/PassWall TPROXY/REDIRECT rules skip encrypted VeilMesh packets.
    pub struct LinuxTunAdapter {
        pub config: TunConfig,
        inner: Option<AsyncFd<File>>,
    }

    impl std::fmt::Debug for LinuxTunAdapter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LinuxTunAdapter")
                .field("config", &self.config)
                .field("open", &self.inner.is_some())
                .finish()
        }
    }

    pub fn open_linux_tun(config: &TunConfig) -> Result<LinuxTunAdapter, TunError> {
        config.validate()?;

        let name_bytes = config.name.as_bytes();
        if name_bytes.len() >= IFNAMSIZ {
            return Err(TunError::InvalidConfig(format!(
                "Linux interface name '{}' exceeds IFNAMSIZ-1 (15 bytes)",
                config.name
            )));
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| TunError::DriverUnavailable {
                platform: "linux-tun",
                reason: format!("failed to open /dev/net/tun (requires CAP_NET_ADMIN): {e}"),
            })?;

        let mut ifr = IfReq {
            ifr_name: [0u8; IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);

        let ret = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            return Err(TunError::DriverUnavailable {
                platform: "linux-tun",
                reason: format!("ioctl(TUNSETIFF) failed (requires CAP_NET_ADMIN): {err}"),
            });
        }

        let async_fd = AsyncFd::new(file)
            .map_err(|e| TunError::Io(format!("failed to register /dev/net/tun with AsyncFd: {e}")))?;

        Ok(LinuxTunAdapter {
            config: config.clone(),
            inner: Some(async_fd),
        })
    }

    impl TunDevice for LinuxTunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
            let async_fd = self.inner.as_ref().ok_or(TunError::Closed)?;
            loop {
                let mut guard = async_fd.readable().await?;
                match guard.try_io(|inner| inner.get_ref().read(buf)) {
                    Ok(res) => return res.map_err(TunError::from),
                    Err(_would_block) => continue,
                }
            }
        }

        async fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            if packet.len() > self.config.mtu {
                return Err(TunError::PacketTooLarge {
                    len: packet.len(),
                    mtu: self.config.mtu,
                });
            }
            let async_fd = self.inner.as_ref().ok_or(TunError::Closed)?;
            loop {
                let mut guard = async_fd.writable().await?;
                match guard.try_io(|inner| inner.get_ref().write(packet)) {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(e)) => return Err(TunError::from(e)),
                    Err(_would_block) => continue,
                }
            }
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            self.inner.take();
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use crate::{TunConfig, TunDevice, TunError};

    /// Stub descriptor on non-Linux platforms.
    #[derive(Debug, Clone)]
    pub struct LinuxTunAdapter {
        pub config: TunConfig,
    }

    pub fn open_linux_tun(_config: &TunConfig) -> Result<LinuxTunAdapter, TunError> {
        Err(TunError::UnsupportedPlatform {
            adapter: "linux-tun",
        })
    }

    impl TunDevice for LinuxTunAdapter {
        fn name(&self) -> &str {
            &self.config.name
        }

        fn mtu(&self) -> usize {
            self.config.mtu
        }

        async fn read_packet(&mut self, _buf: &mut [u8]) -> Result<usize, TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "linux-tun",
            })
        }

        async fn write_packet(&mut self, _packet: &[u8]) -> Result<(), TunError> {
            Err(TunError::UnsupportedPlatform {
                adapter: "linux-tun",
            })
        }

        async fn shutdown(&mut self) -> Result<(), TunError> {
            Ok(())
        }
    }
}

pub use imp::{open_linux_tun, LinuxTunAdapter};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TunError;
    use std::net::Ipv4Addr;

    #[test]
    fn honest_error_on_non_linux_or_unprivileged() {
        let err = open_linux_tun(&TunConfig::default()).unwrap_err();
        #[cfg(target_os = "linux")]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }

    #[test]
    fn configure_linux_adapter_plan_builds_safe_ip_args() {
        let cfg = TunConfig::with_dual_stack(
            "vm0",
            Ipv4Addr::new(10, 196, 0, 1),
            16,
            "fd00:564d::1".parse().unwrap(),
            64,
        );
        let bypass = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];

        // Without default_gw, illegal gateway-less bypass routes must be omitted.
        let plan_no_gw = configure_linux_adapter_plan(&cfg, &bypass);
        assert_eq!(plan_no_gw.len(), 4);
        assert_eq!(
            plan_no_gw[0],
            vec!["ip", "-4", "addr", "replace", "10.196.0.1/16", "dev", "vm0"]
        );
        assert_eq!(
            plan_no_gw[1],
            vec!["ip", "-6", "addr", "replace", "fd00:564d::1/64", "dev", "vm0"]
        );
        assert_eq!(
            plan_no_gw[2],
            vec!["ip", "link", "set", "dev", "vm0", "mtu", "1420", "up"]
        );
        assert_eq!(
            plan_no_gw[3],
            vec!["ip", "rule", "add", "fwmark", "0x564d", "table", "main", "priority", "100"]
        );

        // With default_gw, IPv4 bypass route includes `via <gw> dev <iface>`.
        let plan_gw = configure_linux_adapter_plan_with_gw(
            &cfg,
            &bypass,
            Some((Ipv4Addr::new(192, 168, 2, 1), "eth0")),
        );
        assert_eq!(plan_gw.len(), 5);
        assert_eq!(
            plan_gw[4],
            vec![
                "ip",
                "-4",
                "route",
                "replace",
                "203.0.113.10/32",
                "via",
                "192.168.2.1",
                "dev",
                "eth0",
                "table",
                "main"
            ]
        );
    }
}
