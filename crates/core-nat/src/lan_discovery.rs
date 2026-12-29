use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 21027;
pub const MAX_LAN_BEACON_SKEW_SECS: u64 = 60;

const LAN_KEY_DOMAIN: &[u8] = b"veilmesh-lan-disc-v1";
const LAN_TAG_DOMAIN: &[u8] = b"veilmesh-lan-tag-v1";
const NET_TAG_LEN: usize = 8;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = NET_TAG_LEN + NONCE_LEN;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanBeacon {
    pub node_id_hex: String,
    pub x25519_pub_hex: String,
    pub udp_port: u16,
    pub lan_addrs: Vec<String>,
    pub timestamp_sec: u64,
}

fn derive_lan_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LAN_KEY_DOMAIN);
    hasher.update(secret);
    *hasher.finalize().as_bytes()
}

pub fn derive_lan_tag(secret: &[u8; 32]) -> [u8; 8] {
    let lan_key = derive_lan_key(secret);
    let mut hasher = blake3::Hasher::new();
    hasher.update(LAN_TAG_DOMAIN);
    hasher.update(&lan_key);
    let digest = hasher.finalize();
    let mut tag = [0u8; NET_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..NET_TAG_LEN]);
    tag
}

fn constant_time_eq_8(a: &[u8], b: &[u8; NET_TAG_LEN]) -> bool {
    if a.len() != NET_TAG_LEN {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..NET_TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn encode_lan_beacon(secret: &[u8; 32], beacon: &LanBeacon) -> Result<Vec<u8>, String> {
    let lan_key = derive_lan_key(secret);
    let net_tag = derive_lan_tag(secret);
    let plaintext = serde_json::to_vec(beacon)
        .map_err(|e| format!("failed to serialize LAN beacon: {e}"))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(&lan_key)
        .map_err(|e| format!("failed to initialize AEAD cipher: {e}"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &net_tag,
            },
        )
        .map_err(|e| format!("failed to encrypt LAN beacon: {e}"))?;

    let mut packet = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    packet.extend_from_slice(&net_tag);
    packet.extend_from_slice(&nonce_bytes);
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

pub fn decode_lan_beacon(
    secret: &[u8; 32],
    packet: &[u8],
    now_sec: u64,
    max_skew_sec: u64,
) -> Result<LanBeacon, String> {
    if packet.len() <= HEADER_LEN {
        return Err(format!("LAN beacon packet too short: {} bytes", packet.len()));
    }

    let expected_tag = derive_lan_tag(secret);
    let wire_tag = &packet[..NET_TAG_LEN];
    if !constant_time_eq_8(wire_tag, &expected_tag) {
        return Err("LAN beacon network tag mismatch".to_string());
    }

    let nonce_bytes = &packet[NET_TAG_LEN..HEADER_LEN];
    let ciphertext = &packet[HEADER_LEN..];

    let lan_key = derive_lan_key(secret);
    let cipher = ChaCha20Poly1305::new_from_slice(&lan_key)
        .map_err(|e| format!("failed to initialize AEAD cipher: {e}"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &expected_tag,
            },
        )
        .map_err(|_| "LAN beacon AEAD verification failed".to_string())?;

    let beacon: LanBeacon = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("failed to deserialize LAN beacon: {e}"))?;

    if now_sec.abs_diff(beacon.timestamp_sec) > max_skew_sec {
        return Err(format!(
            "LAN beacon timestamp skew exceeded: now={now_sec}, ts={}, max_skew={max_skew_sec}",
            beacon.timestamp_sec
        ));
    }

    Ok(beacon)
}

fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

pub fn compute_broadcast_targets(port: u16, local_lan_addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut targets = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port)];
    for addr in local_lan_addrs {
        if let IpAddr::V4(ipv4) = addr.ip() {
            if is_rfc1918(ipv4) {
                let o = ipv4.octets();
                let bcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 255)), port);
                if !targets.contains(&bcast) {
                    targets.push(bcast);
                }
            }
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    fn sample_beacon(ts: u64) -> LanBeacon {
        LanBeacon {
            node_id_hex: "deadbeef0123456789abcdef01234567".to_string(),
            x25519_pub_hex: "11223344556677889900aabbccddeeff".to_string(),
            udp_port: 44332,
            lan_addrs: vec!["192.168.1.42:44332".to_string()],
            timestamp_sec: ts,
        }
    }

    #[test]
    fn round_trip_encode_decode() {
        let secret = [0x42u8; 32];
        let beacon = sample_beacon(1_700_000_000);
        let pkt = encode_lan_beacon(&secret, &beacon).expect("encode should succeed");
        let decoded = decode_lan_beacon(&secret, &pkt, 1_700_000_015, MAX_LAN_BEACON_SKEW_SECS)
            .expect("decode should succeed");
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn rejects_wrong_network_secret() {
        let secret_a = [0x11u8; 32];
        let secret_b = [0x22u8; 32];
        let pkt = encode_lan_beacon(&secret_a, &sample_beacon(1000)).unwrap();
        assert!(decode_lan_beacon(&secret_b, &pkt, 1000, MAX_LAN_BEACON_SKEW_SECS).is_err());
    }

    #[test]
    fn rejects_tampered_bytes() {
        let secret = [0x55u8; 32];
        let pkt = encode_lan_beacon(&secret, &sample_beacon(1000)).unwrap();

        let mut bad_tag = pkt.clone();
        bad_tag[0] ^= 0x01;
        assert!(decode_lan_beacon(&secret, &bad_tag, 1000, MAX_LAN_BEACON_SKEW_SECS).is_err());

        let mut bad_nonce = pkt.clone();
        bad_nonce[NET_TAG_LEN] ^= 0x80;
        assert!(decode_lan_beacon(&secret, &bad_nonce, 1000, MAX_LAN_BEACON_SKEW_SECS).is_err());

        let mut bad_ct = pkt.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x04;
        assert!(decode_lan_beacon(&secret, &bad_ct, 1000, MAX_LAN_BEACON_SKEW_SECS).is_err());
    }

    #[test]
    fn rejects_expired_and_future_timestamps() {
        let secret = [0x77u8; 32];
        let pkt = encode_lan_beacon(&secret, &sample_beacon(1000)).unwrap();

        assert!(decode_lan_beacon(&secret, &pkt, 1060, MAX_LAN_BEACON_SKEW_SECS).is_ok());
        assert!(decode_lan_beacon(&secret, &pkt, 940, MAX_LAN_BEACON_SKEW_SECS).is_ok());
        assert!(decode_lan_beacon(&secret, &pkt, 1061, MAX_LAN_BEACON_SKEW_SECS).is_err());
        assert!(decode_lan_beacon(&secret, &pkt, 939, MAX_LAN_BEACON_SKEW_SECS).is_err());
    }

    #[test]
    fn no_plaintext_node_id_or_vmp_on_wire() {
        let secret = [0x99u8; 32];
        let beacon = sample_beacon(1_700_000_000);
        let pkt = encode_lan_beacon(&secret, &beacon).unwrap();

        let needle_id = beacon.node_id_hex.as_bytes();
        let needle_pub = beacon.x25519_pub_hex.as_bytes();
        let needle_vmp = b"VMP";

        assert!(!pkt.windows(needle_id.len()).any(|w| w == needle_id));
        assert!(!pkt.windows(needle_pub.len()).any(|w| w == needle_pub));
        assert!(!pkt.windows(needle_vmp.len()).any(|w| w == needle_vmp));
    }

    #[test]
    fn compute_broadcast_targets_deduplicates_rfc1918() {
        let addrs: Vec<SocketAddr> = vec![
            "192.168.1.10:5000".parse().unwrap(),
            "192.168.1.20:5001".parse().unwrap(),
            "10.0.5.9:5000".parse().unwrap(),
            "172.16.3.4:5000".parse().unwrap(),
            "172.32.0.1:5000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            "127.0.0.1:5000".parse().unwrap(),
            "[2001:db8::1]:5000".parse().unwrap(),
        ];
        let targets = compute_broadcast_targets(DEFAULT_LAN_DISCOVERY_PORT, &addrs);
        assert_eq!(
            targets,
            vec![
                "255.255.255.255:21027".parse().unwrap(),
                "192.168.1.255:21027".parse().unwrap(),
                "10.0.5.255:21027".parse().unwrap(),
                "172.16.3.255:21027".parse().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn loopback_udp_send_recv_round_trip() {
        let secret = [0xABu8; 32];
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();

        let beacon = sample_beacon(2_000_000);
        let pkt = encode_lan_beacon(&secret, &beacon).unwrap();
        sender.send_to(&pkt, recv_addr).await.unwrap();

        let mut buf = [0u8; 2048];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("recv timed out")
        .unwrap();

        let decoded =
            decode_lan_beacon(&secret, &buf[..len], 2_000_005, MAX_LAN_BEACON_SKEW_SECS).unwrap();
        assert_eq!(decoded, beacon);
    }
}
