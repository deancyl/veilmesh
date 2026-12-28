use crate::{TunConfig, TunError};

/// Linux `/dev/net/tun` adapter descriptor (OpenWrt / desktop Linux).
///
/// Honors [`TunConfig::so_mark`] (default `0x564D`) on outbound overlay sockets so OpenWrt
/// `fw4`/OpenClash/PassWall TPROXY/REDIRECT rules skip encrypted VeilMesh packets.
#[derive(Debug, Clone)]
pub struct LinuxTunAdapter {
    pub config: TunConfig,
}

#[cfg(target_os = "linux")]
pub fn open_linux_tun(config: &TunConfig) -> Result<LinuxTunAdapter, TunError> {
    config.validate()?;
    Err(TunError::DriverUnavailable {
        platform: "linux-tun",
        reason: "/dev/net/tun adapter requires CAP_NET_ADMIN and ioctl(TUNSETIFF) wiring; use MockTun for unprivileged tests".to_string(),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn open_linux_tun(_config: &TunConfig) -> Result<LinuxTunAdapter, TunError> {
    Err(TunError::UnsupportedPlatform {
        adapter: "linux-tun",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_error_on_non_linux_or_unprivileged() {
        let err = open_linux_tun(&TunConfig::default()).unwrap_err();
        #[cfg(target_os = "linux")]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }
}
