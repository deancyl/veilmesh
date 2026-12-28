use crate::{TunConfig, TunError};

/// Borrowed file-descriptor TUN adapter for Android `VpnService` and iOS `NEPacketTunnelProvider`.
#[derive(Debug, Clone)]
pub struct MobileFdAdapter {
    pub fd: i32,
    pub config: TunConfig,
}

/// Validates and prepares a mobile VPN file descriptor handed in from Kotlin/Swift.
///
/// Rejects negative descriptors immediately and returns an explicit error on non-mobile targets
/// or when OS packet-tunnel wiring is not yet attached (never fakes success).
pub fn attach_mobile_fd(fd: i32, config: &TunConfig) -> Result<MobileFdAdapter, TunError> {
    config.validate()?;
    if fd < 0 {
        return Err(TunError::InvalidFd(fd));
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        return Err(TunError::DriverUnavailable {
            platform: if cfg!(target_os = "android") {
                "android-vpnservice-fd"
            } else {
                "ios-nepackettunnel-fd"
            },
            reason: "async AsyncFd/utun packet pump is not attached in this build".to_string(),
        });
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        Err(TunError::UnsupportedPlatform {
            adapter: "mobile-fd",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_negative_fd_and_reports_unsupported_on_desktop() {
        assert_eq!(
            attach_mobile_fd(-1, &TunConfig::default()).unwrap_err(),
            TunError::InvalidFd(-1)
        );
        let err = attach_mobile_fd(42, &TunConfig::default()).unwrap_err();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }
}
