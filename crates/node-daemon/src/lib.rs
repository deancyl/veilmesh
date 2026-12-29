pub mod api;
pub mod config;
pub mod openwrt_fw4;
pub mod rendezvous_client;
pub mod runtime;
pub mod split_outbound;
pub mod state;

pub use api::serve_http;
pub use config::{
    parse_so_mark, parse_udp_hop_interval, parse_udp_hop_range, CliExitMode, CliTunMode,
    DaemonConfig, StaticPeerSpec, DEFAULT_API_LISTEN, DEFAULT_MESH_CIDR_V4,
    DEFAULT_REFLECTOR_PORTS, DEFAULT_RENDEZVOUS_SHORT_ID, DEFAULT_RENDEZVOUS_SNI, DEFAULT_SO_MARK,
    DEFAULT_UDP_HOP_INTERVAL_SECS,
};
pub use openwrt_fw4::{
    generate_fw4_ruleset, generate_fw4_teardown, run_openwrt_doctor, DoctorCheck, DoctorStatus,
    Fw4Config, OpenWrtDoctorReport,
};
pub use rendezvous_client::{
    collect_local_lan_addrs, decrypt_endpoint_blob, derive_endpoint_key, encrypt_endpoint_blob,
    filter_and_order_local_ips, parse_ip_addr_show, parse_linux_fib_trie, parse_reflector_ports,
    probe_stun_via_shared_socket, spawn_rendezvous_loop, EndpointDecision, EndpointPayload,
    EndpointSelector, EndpointTier, PathFitness, RendezvousClientConfig,
    HEALTHY_REEXPLORE_INTERVAL, PATH_HYSTERESIS_MARGIN,
};
pub use runtime::{
    extract_destination_ip, DaemonRuntime, RuntimeMetrics, RuntimeMetricsSnapshot,
    SharedDataPlane, UdpHopStatusSnapshot, DEFAULT_RELAY_TTL,
};
pub use state::{
    ApplyPolicyError, ClientExitError, ClientExitResponse, ClientJoinError, ClientJoinResponse,
    DaemonState, HealthResponse, PeerEndpointStatus, PolicyApplyResponse, RendezvousBootstrapInfo,
    RoutesResponse, StatusResponse, UdpHopStatus,
};
