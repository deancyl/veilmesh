use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::punch::{PunchOutcome, PunchStateMachine, PunchStrategy};
use crate::stun::predict_next_ports;
use crate::NatError;

pub const PUNCH_PROBE_MAGIC: &[u8; 4] = b"VMP1";
pub const PROBE_KIND_SYN: u8 = 0x01;
pub const PROBE_KIND_ACK: u8 = 0x02;
pub const PUNCH_PROBE_LEN: usize = 21;

const SPRAY_BURST_SIZE: usize = 16;
const SPRAY_BURST_PAUSE: Duration = Duration::from_millis(5);
const SPRAY_DRAIN_WINDOW: Duration = Duration::from_millis(500);

/// Encodes a 21-byte hole-punch probe packet (`VMP1` + kind + 16-byte token).
pub fn encode_punch_probe(kind: u8, token: &[u8; 16]) -> [u8; PUNCH_PROBE_LEN] {
    let mut out = [0u8; PUNCH_PROBE_LEN];
    out[0..4].copy_from_slice(PUNCH_PROBE_MAGIC);
    out[4] = kind;
    out[5..21].copy_from_slice(token);
    out
}

/// Decodes a hole-punch probe packet, returning `(kind, token)` on match.
pub fn decode_punch_probe(buf: &[u8]) -> Option<(u8, [u8; 16])> {
    if buf.len() != PUNCH_PROBE_LEN || &buf[0..4] != PUNCH_PROBE_MAGIC {
        return None;
    }
    let kind = buf[4];
    if kind != PROBE_KIND_SYN && kind != PROBE_KIND_ACK {
        return None;
    }
    let mut token = [0u8; 16];
    token.copy_from_slice(&buf[5..21]);
    Some((kind, token))
}

/// Executes concurrent UDP cone hole-punching probes against `remote_candidates`.
///
/// Sends `SYN(probe_token)` to all candidates each round, replies `ACK(probe_token)`
/// upon receiving a matching peer `SYN`, and returns the confirmed remote `SocketAddr`
/// upon receiving a matching `ACK`.
pub async fn execute_udp_cone_punch(
    sock: &UdpSocket,
    remote_candidates: &[SocketAddr],
    probe_token: [u8; 16],
    rounds: usize,
    interval: Duration,
) -> Result<SocketAddr, NatError> {
    if remote_candidates.is_empty() {
        return Err(NatError::NoCandidates);
    }

    let syn = encode_punch_probe(PROBE_KIND_SYN, &probe_token);
    let ack = encode_punch_probe(PROBE_KIND_ACK, &probe_token);
    let mut buf = [0u8; 256];
    let effective_rounds = rounds.max(1);

    for _ in 0..effective_rounds {
        for &target in remote_candidates {
            let _ = sock.send_to(&syn, target).await;
        }

        let deadline = Instant::now() + interval;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, peer))) => {
                    if let Some((kind, tok)) = decode_punch_probe(&buf[..n]) {
                        if tok != probe_token {
                            continue;
                        }
                        match kind {
                            PROBE_KIND_SYN => {
                                let _ = sock.send_to(&ack, peer).await;
                            }
                            PROBE_KIND_ACK => {
                                return Ok(peer);
                            }
                            _ => {}
                        }
                    }
                }
                Ok(Err(_)) => continue,
                Err(_) => break,
            }
        }
    }

    Err(NatError::Timeout(interval * effective_rounds as u32))
}

/// Executes a controlled burst spray across `predicted_ports` on `base_ip`
/// (typically produced by `predict_next_ports()`).
pub async fn execute_sym_predict_spray(
    sock: &UdpSocket,
    base_ip: IpAddr,
    predicted_ports: &[u16],
    probe_token: [u8; 16],
) -> Result<SocketAddr, NatError> {
    if predicted_ports.is_empty() {
        return Err(NatError::NoCandidates);
    }

    let syn = encode_punch_probe(PROBE_KIND_SYN, &probe_token);
    let ack = encode_punch_probe(PROBE_KIND_ACK, &probe_token);
    let mut buf = [0u8; 256];

    for chunk in predicted_ports.chunks(SPRAY_BURST_SIZE) {
        for &port in chunk {
            let target = SocketAddr::new(base_ip, port);
            let _ = sock.send_to(&syn, target).await;
        }

        // Briefly drain responses between bursts so a quick hit exits early.
        let deadline = Instant::now() + SPRAY_BURST_PAUSE;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, peer))) => {
                    if let Some((kind, tok)) = decode_punch_probe(&buf[..n]) {
                        if tok != probe_token {
                            continue;
                        }
                        if kind == PROBE_KIND_SYN {
                            let _ = sock.send_to(&ack, peer).await;
                        } else if kind == PROBE_KIND_ACK {
                            return Ok(peer);
                        }
                    }
                }
                _ => break,
            }
        }
    }

    // Final drain window for late echoes after the spray completes.
    let deadline = Instant::now() + SPRAY_DRAIN_WINDOW;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, peer))) => {
                if let Some((kind, tok)) = decode_punch_probe(&buf[..n]) {
                    if tok != probe_token {
                        continue;
                    }
                    if kind == PROBE_KIND_SYN {
                        let _ = sock.send_to(&ack, peer).await;
                    } else if kind == PROBE_KIND_ACK {
                        return Ok(peer);
                    }
                }
            }
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }

    Err(NatError::Timeout(SPRAY_DRAIN_WINDOW))
}

async fn execute_tcp_sim_open(
    remote_candidates: &[SocketAddr],
    probe_token: [u8; 16],
    timeout: Duration,
) -> Result<SocketAddr, NatError> {
    if remote_candidates.is_empty() {
        return Err(NatError::NoCandidates);
    }

    let syn = encode_punch_probe(PROBE_KIND_SYN, &probe_token);
    for &target in remote_candidates {
        let attempt = tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(target).await?;
            stream.write_all(&syn).await?;
            let mut resp = [0u8; PUNCH_PROBE_LEN];
            stream.read_exact(&mut resp).await?;
            Ok::<_, std::io::Error>((resp, stream.peer_addr().unwrap_or(target)))
        })
        .await;

        if let Ok(Ok((resp, peer))) = attempt {
            if let Some((kind, tok)) = decode_punch_probe(&resp) {
                if tok == probe_token && (kind == PROBE_KIND_SYN || kind == PROBE_KIND_ACK) {
                    return Ok(peer);
                }
            }
        }
    }

    Err(NatError::Timeout(timeout))
}

/// Runtime parameters supplied to `execute_punch_plan`.
#[derive(Debug, Clone)]
pub struct PunchPlanContext {
    pub remote_ipv6_candidates: Vec<SocketAddr>,
    pub remote_udp_candidates: Vec<SocketAddr>,
    pub sym_base_ip: Option<IpAddr>,
    pub sym_last_port: Option<u16>,
    pub sym_stride: Option<i32>,
    pub sym_spray_count: usize,
    pub remote_tcp_candidates: Vec<SocketAddr>,
    pub probe_token: [u8; 16],
    pub cone_rounds: usize,
    pub cone_interval: Duration,
    pub tcp_timeout: Duration,
}

impl Default for PunchPlanContext {
    fn default() -> Self {
        Self {
            remote_ipv6_candidates: Vec::new(),
            remote_udp_candidates: Vec::new(),
            sym_base_ip: None,
            sym_last_port: None,
            sym_stride: None,
            sym_spray_count: 64,
            remote_tcp_candidates: Vec::new(),
            probe_token: [0u8; 16],
            cone_rounds: 3,
            cone_interval: Duration::from_millis(200),
            tcp_timeout: Duration::from_secs(2),
        }
    }
}

/// Drives `PunchStateMachine` across real async UDP/TCP sockets, escalating through:
/// `Ipv6Direct -> UdpCone -> UdpSymPredict -> TcpSimOpen -> DomesticMultiHopRelay`.
pub async fn execute_punch_plan(
    fsm: &mut PunchStateMachine,
    sock: &UdpSocket,
    ctx: &PunchPlanContext,
) -> PunchOutcome {
    let mut current = fsm.start();
    while let Some(strategy) = current {
        match strategy {
            PunchStrategy::Ipv6Direct => {
                match execute_udp_cone_punch(
                    sock,
                    &ctx.remote_ipv6_candidates,
                    ctx.probe_token,
                    ctx.cone_rounds,
                    ctx.cone_interval,
                )
                .await
                {
                    Ok(remote) => {
                        fsm.on_connected(strategy, remote);
                        return PunchOutcome::Succeeded { strategy, remote };
                    }
                    Err(_) => {
                        current = fsm.on_attempt_failed(strategy);
                    }
                }
            }
            PunchStrategy::UdpCone => {
                match execute_udp_cone_punch(
                    sock,
                    &ctx.remote_udp_candidates,
                    ctx.probe_token,
                    ctx.cone_rounds,
                    ctx.cone_interval,
                )
                .await
                {
                    Ok(remote) => {
                        fsm.on_connected(strategy, remote);
                        return PunchOutcome::Succeeded { strategy, remote };
                    }
                    Err(_) => {
                        current = fsm.on_attempt_failed(strategy);
                    }
                }
            }
            PunchStrategy::UdpSymPredict => {
                let res = match (ctx.sym_base_ip, ctx.sym_last_port, ctx.sym_stride) {
                    (Some(base_ip), Some(last_port), Some(stride)) => {
                        let ports = predict_next_ports(last_port, stride, ctx.sym_spray_count);
                        execute_sym_predict_spray(sock, base_ip, &ports, ctx.probe_token).await
                    }
                    _ => Err(NatError::NoCandidates),
                };
                match res {
                    Ok(remote) => {
                        fsm.on_connected(strategy, remote);
                        return PunchOutcome::Succeeded { strategy, remote };
                    }
                    Err(_) => {
                        current = fsm.on_attempt_failed(strategy);
                    }
                }
            }
            PunchStrategy::TcpSimOpen => {
                match execute_tcp_sim_open(
                    &ctx.remote_tcp_candidates,
                    ctx.probe_token,
                    ctx.tcp_timeout,
                )
                .await
                {
                    Ok(remote) => {
                        fsm.on_connected(strategy, remote);
                        return PunchOutcome::Succeeded { strategy, remote };
                    }
                    Err(_) => {
                        current = fsm.on_attempt_failed(strategy);
                    }
                }
            }
            PunchStrategy::DomesticMultiHopRelay => {
                return PunchOutcome::RelayRequired {
                    reason: "direct hole-punch strategies exhausted; falling back to domestic relay".into(),
                };
            }
        }
    }

    PunchOutcome::Failed {
        reason: "all punch strategies exhausted without relay fallback".into(),
    }
}

/// Configuration for background silent relay-to-direct path upgrade probes (default 30–60s).
#[derive(Debug, Clone)]
pub struct UpgradeToDirectConfig {
    pub interval: Duration,
    pub jitter: Duration,
    pub max_attempts: Option<u32>,
    pub probe_rounds: usize,
    pub probe_interval: Duration,
}

impl Default for UpgradeToDirectConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            jitter: Duration::from_secs(30),
            max_attempts: None,
            probe_rounds: 3,
            probe_interval: Duration::from_millis(150),
        }
    }
}

/// Periodically probes `remote_candidates` in the background while traffic flows
/// over domestic relay, returning `Some(SocketAddr)` as soon as a direct path opens.
pub async fn probe_direct_upgrade(
    sock: Arc<UdpSocket>,
    remote_candidates: Vec<SocketAddr>,
    probe_token: [u8; 16],
    config: UpgradeToDirectConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Option<SocketAddr> {
    if remote_candidates.is_empty() {
        return None;
    }

    let mut attempts = 0u32;
    loop {
        if let Some(max) = config.max_attempts {
            if attempts >= max {
                return None;
            }
        }

        let extra = if config.jitter.is_zero() {
            Duration::ZERO
        } else {
            let max_ms = config.jitter.as_millis().min(u64::MAX as u128) as u64;
            let pick = rand::thread_rng().gen_range(0..=max_ms);
            Duration::from_millis(pick)
        };
        let wait = config.interval + extra;

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return None;
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }

        attempts += 1;
        if let Ok(remote) = execute_udp_cone_punch(
            &sock,
            &remote_candidates,
            probe_token,
            config.probe_rounds,
            config.probe_interval,
        )
        .await
        {
            return Some(remote);
        }
    }
}
