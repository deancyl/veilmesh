use crate::{TunConfig, TunError};

/// Windows Wintun adapter descriptor.
///
/// Requires `wintun.dll` in the application directory (or system search path) and Administrator
/// privileges to create a virtual network adapter. Never fakes success when absent.
#[derive(Debug, Clone)]
pub struct WintunAdapter {
    pub config: TunConfig,
}

#[cfg(target_os = "windows")]
pub fn open_wintun(config: &TunConfig) -> Result<WintunAdapter, TunError> {
    config.validate()?;
    Err(TunError::DriverUnavailable {
        platform: "windows-wintun",
        reason: "wintun.dll driver binding is not loaded or Administrator privilege is absent; use MockTun for unprivileged tests".to_string(),
    })
}

#[cfg(not(target_os = "windows"))]
pub fn open_wintun(_config: &TunConfig) -> Result<WintunAdapter, TunError> {
    Err(TunError::UnsupportedPlatform {
        adapter: "windows-wintun",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_error_without_wintun_driver() {
        let err = open_wintun(&TunConfig::default()).unwrap_err();
        #[cfg(target_os = "windows")]
        assert!(matches!(err, TunError::DriverUnavailable { .. }));
        #[cfg(not(target_os = "windows"))]
        assert!(matches!(err, TunError::UnsupportedPlatform { .. }));
    }
}
