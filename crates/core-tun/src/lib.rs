pub mod config;
pub mod device;
pub mod linux_tun;
pub mod mobile_fd;
pub mod mock;
pub mod socket;
pub mod windows_wintun;

pub use config::{TunConfig, DEFAULT_SO_MARK, DEFAULT_TUN_MTU, MAX_TUN_MTU, MIN_TUN_MTU};
pub use device::TunDevice;
pub use linux_tun::{
    apply_linux_adapter_config, configure_linux_adapter_plan,
    configure_linux_adapter_plan_with_gw, open_linux_tun, LinuxTunAdapter,
};
pub use mock::{mock_tun_pair, MockTun, DEFAULT_MOCK_QUEUE_CAPACITY};
pub use socket::{create_marked_tcp_socket, create_marked_udp_socket};
pub use windows_wintun::{
    apply_windows_adapter_config, configure_windows_adapter_plan,
    configure_windows_adapter_plan_with_gw, detect_competing_tun_proxy, is_competing_tun_ip,
    open_wintun, CompetingTunReport, WindowsExitRouteGuard, WintunAdapter,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TunError {
    #[error("invalid TUN config: {0}")]
    InvalidConfig(String),
    #[error("packet too large: {len} bytes exceeds MTU {mtu}")]
    PacketTooLarge { len: usize, mtu: usize },
    #[error("receive buffer too small: need {needed} bytes, got {available}")]
    BufferTooSmall { needed: usize, available: usize },
    #[error("TUN device is closed")]
    Closed,
    #[error("platform TUN driver unavailable on {platform}: {reason}")]
    DriverUnavailable {
        platform: &'static str,
        reason: String,
    },
    #[error("unsupported platform for adapter {adapter}")]
    UnsupportedPlatform { adapter: &'static str },
    #[error("invalid TUN file descriptor: {0}")]
    InvalidFd(i32),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for TunError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
