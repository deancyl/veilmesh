pub mod api;
pub mod config;
pub mod openwrt_fw4;
pub mod runtime;
pub mod state;

pub use api::serve_http;
pub use config::{
    parse_so_mark, CliExitMode, CliTunMode, DaemonConfig, StaticPeerSpec, DEFAULT_API_LISTEN,
    DEFAULT_MESH_CIDR_V4, DEFAULT_SO_MARK,
};
pub use openwrt_fw4::{
    generate_fw4_ruleset, generate_fw4_teardown, run_openwrt_doctor, DoctorCheck, DoctorStatus,
    Fw4Config, OpenWrtDoctorReport,
};
pub use runtime::{
    extract_destination_ip, DaemonRuntime, RuntimeMetrics, RuntimeMetricsSnapshot,
    SharedDataPlane, DEFAULT_RELAY_TTL,
};
pub use state::{
    ApplyPolicyError, ClientJoinError, ClientJoinResponse, DaemonState, HealthResponse,
    PolicyApplyResponse, RoutesResponse, StatusResponse,
};
