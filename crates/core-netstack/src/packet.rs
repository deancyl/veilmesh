use std::net::Ipv4Addr;

use crate::NetstackError;

/// Transport protocol extracted from an IPv4 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl From<u8> for L4Protocol {
    fn from(proto: u8) -> Self {
        match proto {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 => Self::Icmp,
            other => Self::Other(other),
        }
    }
}

/// Zero-copy view of parsed IPv4 + L4 header metadata and payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PacketInfo<'a> {
    pub version: u8,
    pub ihl: usize,
    pub total_len: usize,
    pub protocol: L4Protocol,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<u8>,
    pub payload: &'a [u8],
}

/// Quick check whether the buffer starts with an IPv4 header version nibble (`4`).
pub fn is_ipv4_packet(packet: &[u8]) -> bool {
    !packet.is_empty() && (packet[0] >> 4) == 4
}

/// Parses an IPv4 packet header and extracts L4 ports and payload slice without copying.
pub fn inspect_ipv4(packet: &[u8]) -> Result<Ipv4PacketInfo<'_>, NetstackError> {
    if packet.len() < 20 {
        return Err(NetstackError::PacketTooShort {
            len: packet.len(),
            min: 20,
        });
    }

    let version = packet[0] >> 4;
    if version != 4 {
        return Err(NetstackError::InvalidIpVersion(version));
    }

    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 {
        return Err(NetstackError::InvalidHeaderLength(ihl));
    }
    if packet.len() < ihl {
        return Err(NetstackError::TruncatedPacket {
            declared: ihl,
            available: packet.len(),
        });
    }

    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl {
        return Err(NetstackError::InvalidHeaderLength(total_len));
    }
    if packet.len() < total_len {
        return Err(NetstackError::TruncatedPacket {
            declared: total_len,
            available: packet.len(),
        });
    }

    let protocol = L4Protocol::from(packet[9]);
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let l4 = &packet[ihl..total_len];

    let (src_port, dst_port, tcp_flags, payload) = match protocol {
        L4Protocol::Tcp => {
            if l4.len() < 20 {
                return Err(NetstackError::PacketTooShort {
                    len: l4.len(),
                    min: 20,
                });
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 {
                return Err(NetstackError::InvalidHeaderLength(data_offset));
            }
            if l4.len() < data_offset {
                return Err(NetstackError::TruncatedPacket {
                    declared: data_offset,
                    available: l4.len(),
                });
            }
            let flags = l4[13];
            (Some(src_port), Some(dst_port), Some(flags), &l4[data_offset..])
        }
        L4Protocol::Udp => {
            if l4.len() < 8 {
                return Err(NetstackError::PacketTooShort {
                    len: l4.len(),
                    min: 8,
                });
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 {
                return Err(NetstackError::InvalidHeaderLength(udp_len));
            }
            if l4.len() < udp_len {
                return Err(NetstackError::TruncatedPacket {
                    declared: udp_len,
                    available: l4.len(),
                });
            }
            (Some(src_port), Some(dst_port), None, &l4[8..udp_len])
        }
        L4Protocol::Icmp | L4Protocol::Other(_) => (None, None, None, l4),
    };

    Ok(Ipv4PacketInfo {
        version,
        ihl,
        total_len,
        protocol,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        tcp_flags,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_with_options_and_ipv4_options() {
        let mut pkt = vec![0u8; 24 + 24 + 5];
        pkt[0] = (4 << 4) | 6; // IPv4, IHL = 24 bytes
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[100, 64, 0, 1]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 2]);
        // TCP header starts at 24
        pkt[24..26].copy_from_slice(&51234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&443u16.to_be_bytes());
        pkt[24 + 12] = 6 << 4; // 24-byte TCP header
        pkt[24 + 13] = 0x18; // PSH | ACK
        pkt[48..53].copy_from_slice(b"hello");

        let info = inspect_ipv4(&pkt).unwrap();
        assert_eq!(info.ihl, 24);
        assert_eq!(info.src_ip, Ipv4Addr::new(100, 64, 0, 1));
        assert_eq!(info.dst_ip, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(info.src_port, Some(51234));
        assert_eq!(info.dst_port, Some(443));
        assert_eq!(info.tcp_flags, Some(0x18));
        assert_eq!(info.payload, b"hello");
    }

    #[test]
    fn parses_udp_and_rejects_truncation() {
        let mut pkt = vec![0u8; 20 + 8 + 3];
        pkt[0] = 0x45;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        pkt[20..22].copy_from_slice(&10000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&11u16.to_be_bytes());
        pkt[28..31].copy_from_slice(b"dns");

        let info = inspect_ipv4(&pkt).unwrap();
        assert_eq!(info.protocol, L4Protocol::Udp);
        assert_eq!(info.src_port, Some(10000));
        assert_eq!(info.dst_port, Some(53));
        assert_eq!(info.payload, b"dns");

        assert!(inspect_ipv4(&pkt[..10]).is_err());
        assert!(inspect_ipv4(&pkt[..25]).is_err());
        let mut bad_ver = pkt.clone();
        bad_ver[0] = 0x60;
        assert!(!is_ipv4_packet(&bad_ver));
        assert_eq!(
            inspect_ipv4(&bad_ver).unwrap_err(),
            NetstackError::InvalidIpVersion(6)
        );
    }
}
