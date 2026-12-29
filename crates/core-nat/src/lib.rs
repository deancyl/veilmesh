pub mod executor;
pub mod ipv6;
pub mod punch;
pub mod reflector;
pub mod stun;

#[allow(deprecated)]
pub use executor::{
    decode_obf_punch_probe, decode_punch_probe, encode_obf_punch_probe, encode_punch_probe,
    execute_birthday_paradox_punch, execute_punch_plan, execute_sym_predict_spray,
    execute_udp_cone_punch, probe_direct_upgrade, PunchPlanContext, UpgradeToDirectConfig,
    OBF_PUNCH_MAX_LEN, OBF_PUNCH_MAX_PAD, OBF_PUNCH_MIN_LEN, PROBE_KIND_ACK, PROBE_KIND_SYN,
    PUNCH_PROBE_LEN, PUNCH_PROBE_MAGIC,
};
pub use ipv6::{
    classify_candidates, classify_ip, has_global_ipv6, is_global_ipv6, prefer_ipv6_direct,
    CandidateKind, EndpointCandidate,
};
pub use punch::{
    plan_strategies, PunchCapabilities, PunchOutcome, PunchState, PunchStateMachine, PunchStrategy,
};
pub use reflector::{probe_dual_port_reflector, DualPortReflector, ReflectionResult};
pub use stun::{
    classify_nat, decode_stun_message, encode_binding_request, encode_binding_response,
    infer_port_stride, predict_next_ports, NatProbeObservations, NatType, StunMessage,
    ATTR_CHANGE_REQUEST, ATTR_MAPPED_ADDRESS, ATTR_OTHER_ADDRESS, ATTR_RESPONSE_ORIGIN,
    ATTR_XOR_MAPPED_ADDRESS, MSG_BINDING_REQUEST, MSG_BINDING_RESPONSE, STUN_MAGIC_COOKIE,
};

#[derive(Debug, thiserror::Error)]
pub enum NatError {
    #[error("STUN packet too short: {0} bytes")]
    PacketTooShort(usize),
    #[error("invalid STUN magic cookie: {0:#010x}")]
    InvalidMagicCookie(u32),
    #[error("STUN message length mismatch: header={header}, available={available}")]
    LengthMismatch { header: usize, available: usize },
    #[error("invalid STUN attribute: {0}")]
    InvalidAttribute(String),
    #[error("missing mapped address in STUN/reflector response")]
    MissingMappedAddress,
    #[error("transaction id mismatch")]
    TxIdMismatch,
    #[error("probe timed out after {0:?}")]
    Timeout(std::time::Duration),
    #[error("no punch candidates available")]
    NoCandidates,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
