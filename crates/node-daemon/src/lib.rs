pub mod api;
pub mod config;
pub mod openwrt_fw4;
pub mod rendezvous_client;
pub mod runtime;
pub mod split_outbound;
pub mod state;

pub use api::serve_http;
pub use config::{
    parse_so_mark, parse_udp_hop_interval, parse_udp_hop_range, CliExitMode, CliNodeClass,
    CliTunMode, DaemonConfig, StaticPeerSpec, DEFAULT_API_LISTEN, DEFAULT_MESH_CIDR_V4,
    DEFAULT_REFLECTOR_PORTS, DEFAULT_RENDEZVOUS_SHORT_ID, DEFAULT_RENDEZVOUS_SNI, DEFAULT_SO_MARK,
    DEFAULT_UDP_HOP_INTERVAL_SECS,
};
pub use openwrt_fw4::{
    generate_fw4_ruleset, generate_fw4_teardown, run_openwrt_doctor, DoctorCheck, DoctorStatus,
    Fw4Config, OpenWrtDoctorReport,
};
pub use rendezvous_client::{
    collect_local_lan_addrs, decrypt_endpoint_blob, derive_endpoint_key, encrypt_endpoint_blob,
    filter_and_order_local_ips, ingest_lan_beacon, parse_ip_addr_show, parse_linux_fib_trie,
    parse_reflector_ports, probe_stun_via_shared_socket, spawn_lan_discovery_loop,
    spawn_punch_coordinator_loop, spawn_rendezvous_loop, EndpointDecision, EndpointPayload,
    EndpointSelector, EndpointTier, PathFitness, RendezvousClientConfig,
    HEALTHY_REEXPLORE_INTERVAL, PATH_HYSTERESIS_MARGIN,
};
pub use runtime::{
    broadcast_local_topology_lsa, decode_inband_punch_frame, decode_topology_lsa_frame,
    encode_inband_punch_frame, encode_topology_lsa_frame, extract_destination_ip,
    extract_ipv4_dst_port, extract_source_ip, DaemonRuntime, InbandPunchCoord, PunchCoordCmd,
    RuntimeMetrics, RuntimeMetricsSnapshot, SharedDataPlane, TopologyGossipState,
    UdpHopStatusSnapshot, DEFAULT_RELAY_TTL, INBAND_PUNCH_MAGIC, KEEPALIVE_PING_TAG,
    KEEPALIVE_PONG_TAG, MAX_RELAY_TTL, MAX_TOPOLOGY_NEIGHBORS, TOPOLOGY_GOSSIP_MAGIC,
};
pub use state::{
    ApplyPolicyError, ClientExitError, ClientExitResponse, ClientJoinError, ClientJoinResponse,
    DaemonState, HealthResponse, PeerEndpointStatus, PeerRouteStatus, PolicyApplyResponse,
    RendezvousBootstrapInfo, RoutesResponse, StatusResponse, UdpHopStatus,
};
