use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::punch::{PunchOutcome, PunchStateMachine, PunchStrategy};
use crate::stun::predict_next_ports;
use crate::NatError;

pub const PUNCH_PROBE_MAGIC: &[u8; 4] = b"VMP1";
pub const PROBE_KIND_SYN: u8 = 0x01;
pub const PROBE_KIND_ACK: u8 = 0x02;
pub const PUNCH_PROBE_LEN: usize = 21;
pub const OBF_PUNCH_NONCE_LEN: usize = 8;
pub const OBF_PUNCH_MAC_LEN: usize = 4;
pub const OBF_PUNCH_HEADER_OVERHEAD: usize = OBF_PUNCH_NONCE_LEN + OBF_PUNCH_MAC_LEN;
pub const OBF_PUNCH_MIN_LEN: usize = 29;
pub const OBF_PUNCH_MAX_LEN: usize = 69;
pub const OBF_PUNCH_MAX_PAD: usize = OBF_PUNCH_MAX_LEN - OBF_PUNCH_MIN_LEN;

const SPRAY_BURST_SIZE: usize = 16;
const SPRAY_BURST_PAUSE: Duration = Duration::from_millis(5);
const SPRAY_DRAIN_WINDOW: Duration = Duration::from_millis(500);
const BIRTHDAY_MIN_SOCKETS: usize = 8;
const BIRTHDAY_MAX_SOCKETS: usize = 64;
const BIRTHDAY_BURST_SIZE: usize = 16;
const BIRTHDAY_BURST_PAUSE: Duration = Duration::from_millis(2);

/// Encodes a 21-byte hole-punch probe packet (`VMP1` + kind + 16-byte token).
#[deprecated(note = "use encode_obf_punch_probe to avoid plaintext VMP1 magic on wire")]
pub fn encode_punch_probe(kind: u8, token: &[u8; 16]) -> [u8; PUNCH_PROBE_LEN] {
    let mut out = [0u8; PUNCH_PROBE_LEN];
    out[0..4].copy_from_slice(PUNCH_PROBE_MAGIC);
    out[4] = kind;
    out[5..21].copy_from_slice(token);
    out
}

/// Decodes a hole-punch probe packet, returning `(kind, token)` on match.
#[deprecated(note = "use decode_obf_punch_probe to avoid plaintext VMP1 magic on wire")]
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

fn fresh_obf_punch_probe(key: &[u8; 32], kind: u8, token: &[u8; 16]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let nonce: [u8; OBF_PUNCH_NONCE_LEN] = rng.gen();
    let pad_len = rng.gen_range(0..=OBF_PUNCH_MAX_PAD);
    encode_obf_punch_probe(key, kind, token, &nonce, pad_len)
}

#[inline]
fn arx_quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn obf_prf_block(key: &[u8; 32], nonce: &[u8; 8], domain: u32, len: usize) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let base = i * 4;
        init[4 + i] = u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
    }
    init[12] = domain;
    init[13] = len as u32;
    init[14] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[15] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);

    let mut work = init;
    for _ in 0..10 {
        arx_quarter_round(&mut work, 0, 4, 8, 12);
        arx_quarter_round(&mut work, 1, 5, 9, 13);
        arx_quarter_round(&mut work, 2, 6, 10, 14);
        arx_quarter_round(&mut work, 3, 7, 11, 15);
        arx_quarter_round(&mut work, 0, 5, 10, 15);
        arx_quarter_round(&mut work, 1, 6, 11, 12);
        arx_quarter_round(&mut work, 2, 7, 8, 13);
        arx_quarter_round(&mut work, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = work[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

fn obf_punch_mac(key: &[u8; 32], nonce: &[u8; 8], masked: &[u8]) -> [u8; OBF_PUNCH_MAC_LEN] {
    let total_len = OBF_PUNCH_NONCE_LEN + masked.len() + OBF_PUNCH_MAC_LEN;
    let seed = obf_prf_block(key, nonce, 0x4d41_4331, total_len);
    let mut acc = [0u64; 2];
    acc[0] = u64::from_le_bytes(seed[0..8].try_into().unwrap());
    acc[1] = u64::from_le_bytes(seed[8..16].try_into().unwrap());
    for (i, &b) in masked.iter().enumerate() {
        let mix = (b as u64).wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        acc[i & 1] ^= mix.rotate_left(((i * 7) % 63) as u32);
        acc[0] = acc[0].wrapping_add(acc[1]);
        acc[1] = acc[1].rotate_left(13) ^ acc[0];
        acc[0] = acc[0].rotate_left(32);
        acc[0] = acc[0].wrapping_add(acc[1]);
        acc[1] = acc[1].rotate_left(17) ^ acc[0];
    }
    let final_mix = acc[0] ^ acc[1];
    let bytes = final_mix.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

/// Encodes an obfuscated, variable-length, high-entropy hole-punch probe packet with
/// zero fixed magic bytes on the wire:
/// `nonce[8] || masked(kind(1) || token[16] || pad[pad_len]) || mac[4]`.
///
/// `pad_len` is clamped to `0..=OBF_PUNCH_MAX_PAD` so the wire size lies in
/// `OBF_PUNCH_MIN_LEN..=OBF_PUNCH_MAX_LEN` (29..=69 bytes).
pub fn encode_obf_punch_probe(
    key: &[u8; 32],
    kind: u8,
    token: &[u8; 16],
    nonce: &[u8; 8],
    pad_len: usize,
) -> Vec<u8> {
    let effective_pad = pad_len.min(OBF_PUNCH_MAX_PAD);
    let payload_len = 1 + 16 + effective_pad;
    let total_len = OBF_PUNCH_NONCE_LEN + payload_len + OBF_PUNCH_MAC_LEN;
    let mask = obf_prf_block(key, nonce, 0x4d53_4b31, total_len);

    let mut plain = vec![0u8; payload_len];
    plain[0] = kind;
    plain[1..17].copy_from_slice(token);
    if effective_pad > 0 {
        rand::thread_rng().fill(&mut plain[17..]);
    }

    let mut masked = Vec::with_capacity(payload_len);
    for (i, b) in plain.into_iter().enumerate() {
        masked.push(b ^ mask[i]);
    }
    let mac = obf_punch_mac(key, nonce, &masked);

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&masked);
    out.extend_from_slice(&mac);
    out
}

/// Decodes and authenticates an obfuscated hole-punch probe packet created by
/// [`encode_obf_punch_probe`], returning `(kind, token)` on success.
pub fn decode_obf_punch_probe(key: &[u8; 32], buf: &[u8]) -> Option<(u8, [u8; 16])> {
    if buf.len() < OBF_PUNCH_MIN_LEN || buf.len() > OBF_PUNCH_MAX_LEN {
        return None;
    }
    let nonce: &[u8; 8] = buf[..OBF_PUNCH_NONCE_LEN].try_into().ok()?;
    let masked_end = buf.len() - OBF_PUNCH_MAC_LEN;
    let masked = &buf[OBF_PUNCH_NONCE_LEN..masked_end];
    let mac_recv = &buf[masked_end..];
    let mac_expected = obf_punch_mac(key, nonce, masked);

    let mut diff = 0u8;
    for i in 0..OBF_PUNCH_MAC_LEN {
        diff |= mac_expected[i] ^ mac_recv[i];
    }
    if diff != 0 {
        return None;
    }

    let mask = obf_prf_block(key, nonce, 0x4d53_4b31, buf.len());
    let kind = masked[0] ^ mask[0];
    if kind != PROBE_KIND_SYN && kind != PROBE_KIND_ACK {
        return None;
    }
    let mut token = [0u8; 16];
    for i in 0..16 {
        token[i] = masked[1 + i] ^ mask[1 + i];
    }
    Some((kind, token))
}

/// Executes concurrent UDP cone hole-punching probes against `remote_candidates`.
///
/// Sends obfuscated `SYN(probe_token)` probes to all candidates each round, replies
/// obfuscated `ACK(probe_token)` upon receiving a matching peer `SYN`, and returns the
/// confirmed remote `SocketAddr` upon receiving a matching `ACK`.
pub async fn execute_udp_cone_punch(
    sock: &UdpSocket,
    remote_candidates: &[SocketAddr],
    probe_key: &[u8; 32],
    probe_token: [u8; 16],
    rounds: usize,
    interval: Duration,
) -> Result<SocketAddr, NatError> {
    if remote_candidates.is_empty() {
        return Err(NatError::NoCandidates);
    }

    let mut buf = [0u8; 256];
    let effective_rounds = rounds.max(1);

    for _ in 0..effective_rounds {
        for &target in remote_candidates {
            let syn = fresh_obf_punch_probe(probe_key, PROBE_KIND_SYN, &probe_token);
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
                    if let Some((kind, tok)) = decode_obf_punch_probe(probe_key, &buf[..n]) {
                        if tok != probe_token {
                            continue;
                        }
                        match kind {
                            PROBE_KIND_SYN => {
                                let ack = fresh_obf_punch_probe(
                                    probe_key,
                                    PROBE_KIND_ACK,
                                    &probe_token,
                                );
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
    probe_key: &[u8; 32],
    probe_token: [u8; 16],
) -> Result<SocketAddr, NatError> {
    if predicted_ports.is_empty() {
        return Err(NatError::NoCandidates);
    }

    let mut buf = [0u8; 256];

    for chunk in predicted_ports.chunks(SPRAY_BURST_SIZE) {
        for &port in chunk {
            let target = SocketAddr::new(base_ip, port);
            let syn = fresh_obf_punch_probe(probe_key, PROBE_KIND_SYN, &probe_token);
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
                    if let Some((kind, tok)) = decode_obf_punch_probe(probe_key, &buf[..n]) {
                        if tok != probe_token {
                            continue;
                        }
                        if kind == PROBE_KIND_SYN {
                            let ack =
                                fresh_obf_punch_probe(probe_key, PROBE_KIND_ACK, &probe_token);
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
                if let Some((kind, tok)) = decode_obf_punch_probe(probe_key, &buf[..n]) {
                    if tok != probe_token {
                        continue;
                    }
                    if kind == PROBE_KIND_SYN {
                        let ack = fresh_obf_punch_probe(probe_key, PROBE_KIND_ACK, &probe_token);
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

/// Executes a Birthday Paradox multi-socket UDP hole-punch spray against random high
/// ports on `base_ip` for hard symmetric NAT traversal.
///
/// `socket_count` is clamped to `8..=64`. Returns the winning `(socket, peer_addr)` pair
/// as soon as any socket receives an authenticated obfuscated `ACK`.
pub async fn execute_birthday_paradox_punch(
    base_ip: IpAddr,
    probe_key: &[u8; 32],
    probe_token: [u8; 16],
    socket_count: usize,
    probes_per_socket: usize,
    timeout: Duration,
) -> Result<(Arc<UdpSocket>, SocketAddr), NatError> {
    let count = socket_count.clamp(BIRTHDAY_MIN_SOCKETS, BIRTHDAY_MAX_SOCKETS);
    let per_socket = probes_per_socket.max(1);
    let bind_addr = match base_ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let overall_deadline = Instant::now() + timeout;
    let key = *probe_key;

    let mut sockets = Vec::with_capacity(count);
    let mut self_ports_set = HashSet::with_capacity(count);
    for _ in 0..count {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        if let Ok(local) = sock.local_addr() {
            self_ports_set.insert(local.port());
        }
        sockets.push(sock);
    }
    let self_ports = Arc::new(self_ports_set);

    let mut join_set = JoinSet::new();

    for sock in sockets {
        let self_ports = Arc::clone(&self_ports);
        join_set.spawn(async move {
            let mut buf = [0u8; 256];
            let mut sent = 0usize;
            let is_loopback = base_ip.is_loopback();

            while sent < per_socket && Instant::now() < overall_deadline {
                let burst_end = (sent + BIRTHDAY_BURST_SIZE).min(per_socket);
                while sent < burst_end {
                    let port: u16 = loop {
                        let cand: u16 = rand::thread_rng().gen_range(1024..=u16::MAX);
                        if !is_loopback || !self_ports.contains(&cand) {
                            break cand;
                        }
                    };
                    let target = SocketAddr::new(base_ip, port);
                    let syn = fresh_obf_punch_probe(&key, PROBE_KIND_SYN, &probe_token);
                    let _ = sock.send_to(&syn, target).await;
                    sent += 1;
                }

                let drain_until = (Instant::now() + BIRTHDAY_BURST_PAUSE).min(overall_deadline);
                while Instant::now() < drain_until {
                    let rem = drain_until.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                        Ok(Ok((n, peer))) => {
                            if peer.ip() == base_ip && self_ports.contains(&peer.port()) {
                                continue;
                            }
                            if let Some((kind, tok)) = decode_obf_punch_probe(&key, &buf[..n]) {
                                if tok != probe_token {
                                    continue;
                                }
                                match kind {
                                    PROBE_KIND_SYN => {
                                        let ack =
                                            fresh_obf_punch_probe(&key, PROBE_KIND_ACK, &probe_token);
                                        let _ = sock.send_to(&ack, peer).await;
                                    }
                                    PROBE_KIND_ACK => {
                                        return Some((sock, peer));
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

            // Final listen window until overall timeout expires.
            while Instant::now() < overall_deadline {
                let rem = overall_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, peer))) => {
                        if peer.ip() == base_ip && self_ports.contains(&peer.port()) {
                            continue;
                        }
                        if let Some((kind, tok)) = decode_obf_punch_probe(&key, &buf[..n]) {
                            if tok != probe_token {
                                continue;
                            }
                            match kind {
                                PROBE_KIND_SYN => {
                                    let ack =
                                        fresh_obf_punch_probe(&key, PROBE_KIND_ACK, &probe_token);
                                    let _ = sock.send_to(&ack, peer).await;
                                }
                                PROBE_KIND_ACK => {
                                    return Some((sock, peer));
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Err(_)) => continue,
                    Err(_) => break,
                }
            }

            None
        });
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(winner)) = res {
            join_set.abort_all();
            return Ok(winner);
        }
    }

    Err(NatError::Timeout(timeout))
}

async fn execute_tcp_sim_open(
    remote_candidates: &[SocketAddr],
    probe_key: &[u8; 32],
    probe_token: [u8; 16],
    timeout: Duration,
) -> Result<SocketAddr, NatError> {
    if remote_candidates.is_empty() {
        return Err(NatError::NoCandidates);
    }

    for &target in remote_candidates {
        let nonce: [u8; OBF_PUNCH_NONCE_LEN] = rand::thread_rng().gen();
        let syn = encode_obf_punch_probe(probe_key, PROBE_KIND_SYN, &probe_token, &nonce, 0);
        let attempt = tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(target).await?;
            stream.write_all(&syn).await?;
            let mut resp = [0u8; OBF_PUNCH_MIN_LEN];
            stream.read_exact(&mut resp).await?;
            Ok::<_, std::io::Error>((resp, stream.peer_addr().unwrap_or(target)))
        })
        .await;

        if let Ok(Ok((resp, peer))) = attempt {
            if let Some((kind, tok)) = decode_obf_punch_probe(probe_key, &resp) {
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
    pub probe_key: [u8; 32],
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
            probe_key: [0u8; 32],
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
                    &ctx.probe_key,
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
                    &ctx.probe_key,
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
                        execute_sym_predict_spray(
                            sock,
                            base_ip,
                            &ports,
                            &ctx.probe_key,
                            ctx.probe_token,
                        )
                        .await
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
                    &ctx.probe_key,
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
    probe_key: [u8; 32],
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
            &probe_key,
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
