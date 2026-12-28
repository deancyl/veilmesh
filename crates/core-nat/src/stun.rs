use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::NatError;

pub const STUN_HEADER_LEN: usize = 20;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const MSG_BINDING_REQUEST: u16 = 0x0001;
pub const MSG_BINDING_RESPONSE: u16 = 0x0101;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;

const CHANGE_IP_FLAG: u32 = 0x0000_0004;
const CHANGE_PORT_FLAG: u32 = 0x0000_0002;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub mapped_addr: Option<SocketAddr>,
    pub xor_mapped_addr: Option<SocketAddr>,
    pub other_addr: Option<SocketAddr>,
    pub response_origin: Option<SocketAddr>,
    pub change_ip: bool,
    pub change_port: bool,
}

impl StunMessage {
    pub fn effective_mapped_addr(&self) -> Option<SocketAddr> {
        self.xor_mapped_addr.or(self.mapped_addr)
    }
}

fn write_header(out: &mut Vec<u8>, msg_type: u16, body_len: u16, tx_id: &[u8; 12]) {
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(tx_id);
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    for _ in 0..pad {
        out.push(0);
    }
}

fn encode_addr_value(addr: SocketAddr, xor: bool, tx_id: &[u8; 12]) -> Vec<u8> {
    let magic = STUN_MAGIC_COOKIE.to_be_bytes();
    let mut val = Vec::with_capacity(20);
    val.push(0); // reserved
    match addr {
        SocketAddr::V4(v4) => {
            val.push(0x01); // IPv4
            let port = if xor {
                v4.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16
            } else {
                v4.port()
            };
            val.extend_from_slice(&port.to_be_bytes());
            let mut octets = v4.ip().octets();
            if xor {
                for i in 0..4 {
                    octets[i] ^= magic[i];
                }
            }
            val.extend_from_slice(&octets);
        }
        SocketAddr::V6(v6) => {
            val.push(0x02); // IPv6
            let port = if xor {
                v6.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16
            } else {
                v6.port()
            };
            val.extend_from_slice(&port.to_be_bytes());
            let mut octets = v6.ip().octets();
            if xor {
                for i in 0..4 {
                    octets[i] ^= magic[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            val.extend_from_slice(&octets);
        }
    }
    val
}

fn decode_addr_value(value: &[u8], xor: bool, tx_id: &[u8; 12]) -> Result<SocketAddr, NatError> {
    if value.len() < 8 {
        return Err(NatError::InvalidAttribute(
            "address attribute shorter than 8 bytes".into(),
        ));
    }
    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let magic = STUN_MAGIC_COOKIE.to_be_bytes();
    let port = if xor {
        raw_port ^ (STUN_MAGIC_COOKIE >> 16) as u16
    } else {
        raw_port
    };
    match family {
        0x01 => {
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor {
                for i in 0..4 {
                    octets[i] ^= magic[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            if value.len() < 20 {
                return Err(NatError::InvalidAttribute(
                    "IPv6 address attribute shorter than 20 bytes".into(),
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                for i in 0..4 {
                    octets[i] ^= magic[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(NatError::InvalidAttribute(format!(
            "unsupported address family {other:#x}"
        ))),
    }
}

pub fn encode_binding_request(tx_id: [u8; 12], change_ip: bool, change_port: bool) -> Vec<u8> {
    let mut body = Vec::new();
    if change_ip || change_port {
        let mut flags = 0u32;
        if change_ip {
            flags |= CHANGE_IP_FLAG;
        }
        if change_port {
            flags |= CHANGE_PORT_FLAG;
        }
        push_attr(&mut body, ATTR_CHANGE_REQUEST, &flags.to_be_bytes());
    }
    let mut out = Vec::with_capacity(STUN_HEADER_LEN + body.len());
    write_header(&mut out, MSG_BINDING_REQUEST, body.len() as u16, &tx_id);
    out.extend_from_slice(&body);
    out
}

pub fn encode_binding_response(
    tx_id: [u8; 12],
    mapped: SocketAddr,
    other_addr: Option<SocketAddr>,
    response_origin: Option<SocketAddr>,
) -> Vec<u8> {
    let mut body = Vec::new();
    let xor_val = encode_addr_value(mapped, true, &tx_id);
    push_attr(&mut body, ATTR_XOR_MAPPED_ADDRESS, &xor_val);
    let mapped_val = encode_addr_value(mapped, false, &tx_id);
    push_attr(&mut body, ATTR_MAPPED_ADDRESS, &mapped_val);
    if let Some(other) = other_addr {
        let v = encode_addr_value(other, false, &tx_id);
        push_attr(&mut body, ATTR_OTHER_ADDRESS, &v);
    }
    if let Some(origin) = response_origin {
        let v = encode_addr_value(origin, false, &tx_id);
        push_attr(&mut body, ATTR_RESPONSE_ORIGIN, &v);
    }
    let mut out = Vec::with_capacity(STUN_HEADER_LEN + body.len());
    write_header(&mut out, MSG_BINDING_RESPONSE, body.len() as u16, &tx_id);
    out.extend_from_slice(&body);
    out
}

pub fn decode_stun_message(buf: &[u8]) -> Result<StunMessage, NatError> {
    if buf.len() < STUN_HEADER_LEN {
        return Err(NatError::PacketTooShort(buf.len()));
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let body_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(NatError::InvalidMagicCookie(cookie));
    }
    let available = buf.len() - STUN_HEADER_LEN;
    if body_len > available {
        return Err(NatError::LengthMismatch {
            header: body_len,
            available,
        });
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);

    let mut msg = StunMessage {
        msg_type,
        tx_id,
        mapped_addr: None,
        xor_mapped_addr: None,
        other_addr: None,
        response_origin: None,
        change_ip: false,
        change_port: false,
    };

    let mut cursor = STUN_HEADER_LEN;
    let end = STUN_HEADER_LEN + body_len;
    while cursor < end {
        if cursor + 4 > end {
            return Err(NatError::InvalidAttribute(
                "truncated attribute header".into(),
            ));
        }
        let attr_type = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        let attr_len = u16::from_be_bytes([buf[cursor + 2], buf[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + attr_len > end {
            return Err(NatError::InvalidAttribute(
                "attribute value exceeds message length".into(),
            ));
        }
        let value = &buf[cursor..cursor + attr_len];
        match attr_type {
            ATTR_MAPPED_ADDRESS => {
                msg.mapped_addr = Some(decode_addr_value(value, false, &tx_id)?);
            }
            ATTR_XOR_MAPPED_ADDRESS => {
                msg.xor_mapped_addr = Some(decode_addr_value(value, true, &tx_id)?);
            }
            ATTR_OTHER_ADDRESS => {
                msg.other_addr = Some(decode_addr_value(value, false, &tx_id)?);
            }
            ATTR_RESPONSE_ORIGIN => {
                msg.response_origin = Some(decode_addr_value(value, false, &tx_id)?);
            }
            ATTR_CHANGE_REQUEST => {
                if value.len() != 4 {
                    return Err(NatError::InvalidAttribute(
                        "CHANGE-REQUEST must be 4 bytes".into(),
                    ));
                }
                let flags = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                msg.change_ip = (flags & CHANGE_IP_FLAG) != 0;
                msg.change_port = (flags & CHANGE_PORT_FLAG) != 0;
            }
            _ => {
                // Unknown comprehension-optional attributes are ignored.
            }
        }
        let padded = (attr_len + 3) & !3;
        cursor += padded;
    }

    Ok(msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    Open,
    FullCone,
    RestrictedCone,
    PortRestricted,
    SymmetricIncremental { stride: i32 },
    SymmetricRandom,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct NatProbeObservations {
    pub local_addr: SocketAddr,
    pub mapped_primary: SocketAddr,
    pub mapped_alt_port: Option<SocketAddr>,
    pub mapped_alt_ip: Option<SocketAddr>,
    pub recv_from_alt_ip_alt_port: bool,
    pub recv_from_same_ip_alt_port: bool,
    pub mapped_samples: Vec<SocketAddr>,
}

/// Infers a consistent non-zero port allocation stride from sequential external port samples.
/// Returns `None` if fewer than 2 samples are available or if the deltas look random.
pub fn infer_port_stride(ports: &[u16]) -> Option<i32> {
    if ports.len() < 2 {
        return None;
    }
    let mut deltas = Vec::with_capacity(ports.len() - 1);
    for w in ports.windows(2) {
        let diff = w[1] as i32 - w[0] as i32;
        if diff == 0 {
            return None;
        }
        // Reject wildly large jumps indicative of random ephemeral allocation.
        if diff.abs() > 1024 {
            return None;
        }
        deltas.push(diff);
    }
    let first = deltas[0];
    if deltas.iter().all(|&d| (d - first).abs() <= 1 && d.signum() == first.signum()) {
        Some(first)
    } else {
        None
    }
}

/// Predicts the next `count` candidate external ports given the last observed port and stride,
/// staying within the non-privileged range `1024..=65535`.
pub fn predict_next_ports(last_port: u16, stride: i32, count: usize) -> Vec<u16> {
    if stride == 0 || count == 0 {
        return Vec::new();
    }
    const MIN_PORT: i32 = 1024;
    const MAX_PORT: i32 = 65535;
    const SPAN: i32 = MAX_PORT - MIN_PORT + 1;

    let mut out = Vec::with_capacity(count);
    let mut cur = last_port as i32;
    for _ in 0..count {
        let next = cur + stride;
        let wrapped = if next > MAX_PORT {
            MIN_PORT + ((next - MIN_PORT).rem_euclid(SPAN))
        } else if next < MIN_PORT {
            MIN_PORT + ((next - MIN_PORT).rem_euclid(SPAN))
        } else {
            next
        };
        cur = wrapped;
        out.push(wrapped as u16);
    }
    out
}

/// RFC 5780-inspired NAT behavior classifier from collected probe observations.
pub fn classify_nat(obs: &NatProbeObservations) -> NatType {
    if obs.mapped_primary == obs.local_addr {
        return NatType::Open;
    }

    let endpoint_dependent = match (obs.mapped_alt_port, obs.mapped_alt_ip) {
        (Some(alt_p), _) if alt_p != obs.mapped_primary => true,
        (_, Some(alt_ip)) if alt_ip != obs.mapped_primary => true,
        _ => false,
    };

    if endpoint_dependent {
        let mut ports: Vec<u16> = Vec::new();
        if obs.mapped_samples.len() >= 2 {
            ports.extend(obs.mapped_samples.iter().map(|s| s.port()));
        } else {
            ports.push(obs.mapped_primary.port());
            if let Some(p) = obs.mapped_alt_port {
                if p.port() != obs.mapped_primary.port() {
                    ports.push(p.port());
                }
            }
            if let Some(p) = obs.mapped_alt_ip {
                if Some(&p.port()) != ports.last() {
                    ports.push(p.port());
                }
            }
        }
        return match infer_port_stride(&ports) {
            Some(stride) => NatType::SymmetricIncremental { stride },
            None => NatType::SymmetricRandom,
        };
    }

    if obs.recv_from_alt_ip_alt_port {
        return NatType::FullCone;
    }
    if obs.recv_from_same_ip_alt_port {
        return NatType::RestrictedCone;
    }
    if obs.mapped_alt_ip.is_some() || obs.mapped_alt_port.is_some() {
        return NatType::PortRestricted;
    }
    NatType::Unknown
}
