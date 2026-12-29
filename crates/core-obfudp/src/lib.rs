pub mod config;
pub mod genome;
pub mod handshake;
pub mod replay;
pub mod session;
pub mod table;
pub mod udphop;

pub use config::{ObfConfig, PreambleMode};
pub use genome::{
    evaluate_pareto, score_fitness, ActionNode, ActionTree, EvolutionaryEngine, FitnessSample,
    ObfGenome, ParetoEvolutionEngine, ParetoObjectives, MAX_TOTAL_AMPLIFICATION, MAX_TREE_DEPTH,
    MAX_TREE_NODES,
};
pub use handshake::{respond_handshake, CookieGenerator, InitiatorHandshake};
pub use replay::ReplayWindow;
pub use session::{
    peek_receiver_index, FrameType, RelayPacket, TransportSession, RELAY_HEADER_LEN,
    TRANSPORT_HEADER_LEN,
};
pub use table::{DecryptedPacket, SessionEntry, SessionTable, DEFAULT_REKEY_GRACE_WINDOW};
pub use udphop::{UdpHopConfig, UdpHopSchedule};

#[derive(Debug, thiserror::Error)]
pub enum ObfUdpError {
    #[error("unexpected obfuscated magic header")]
    UnexpectedHeader,
    #[error("malformed packet")]
    MalformedPacket,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("replayed packet detected")]
    ReplayDetected,
    #[error("handshake timestamp outside allowed window")]
    ExpiredTimestamp,
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("nonce counter exhausted")]
    CounterExhausted,
    #[error("unknown or expired session index {0}")]
    UnknownSession(u32),
    #[error("peer not found in session table")]
    PeerNotFound,
    #[error("relay TTL exhausted")]
    TtlExhausted,
    #[error("cryptographic failure")]
    CryptoFailure,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use std::net::SocketAddr;
    use std::time::Duration;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn gen_keypair() -> ([u8; 32], [u8; 32]) {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk).to_bytes();
        (sk.to_bytes(), pk)
    }

    fn establish_pair(
        cfg: &ObfConfig,
        psk: [u8; 32],
        init_idx: u32,
        resp_idx: u32,
    ) -> (TransportSession, TransportSession, [u8; 32], [u8; 32]) {
        let (s_i_sk, s_i_pk) = gen_keypair();
        let (s_r_sk, s_r_pk) = gen_keypair();
        let (init, msg1) =
            InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk, init_idx).unwrap();
        let (msg2, resp_sess, got_s_i_pk) =
            respond_handshake(cfg.clone(), psk, s_r_sk, resp_idx, &msg1).unwrap();
        assert_eq!(got_s_i_pk, s_i_pk);
        let init_sess = init.finish(&msg2).unwrap();
        (init_sess, resp_sess, s_i_pk, s_r_pk)
    }

    #[test]
    fn obf_config_headers_unique_and_not_wireguard() {
        let mut psk = [0u8; 32];
        OsRng.fill_bytes(&mut psk);
        let cfg = ObfConfig::derive_from_psk(&psk);
        let headers = [cfg.h1, cfg.h2, cfg.h3, cfg.h4];
        for i in 0..headers.len() {
            assert!(!(headers[i][1] == 0
                && headers[i][2] == 0
                && headers[i][3] == 0
                && matches!(headers[i][0], 1..=4)));
            for j in (i + 1)..headers.len() {
                assert_ne!(headers[i], headers[j]);
            }
        }
        let junk = cfg.generate_junk_packets();
        assert_eq!(junk.len(), cfg.junk_count as usize);
        for pkt in &junk {
            assert!(!cfg.matches_any_header(&pkt[..4]));
        }
    }

    #[test]
    fn handshake_v2_exchanges_indices_and_authenticates_all_16_header_bytes() {
        let psk = [0x42u8; 32];
        let wrong_psk = [0x99u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let wrong_cfg = ObfConfig::derive_from_psk(&wrong_psk);

        let (s_i_sk, s_i_pk) = gen_keypair();
        let (s_r_sk, s_r_pk) = gen_keypair();

        let (init, msg1) =
            InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk, 0x11223344)
                .expect("init");
        assert_eq!(init.sender_index(), 0x11223344);

        // Wrong PSK must fail.
        assert!(respond_handshake(wrong_cfg, wrong_psk, s_r_sk, 0x55667788, &msg1).is_err());

        let (msg2, mut resp_sess, got_s_i_pk) =
            respond_handshake(cfg.clone(), psk, s_r_sk, 0x55667788, &msg1).expect("respond");
        assert_eq!(got_s_i_pk, s_i_pk);
        assert_eq!(resp_sess.local_index(), 0x55667788);
        assert_eq!(resp_sess.peer_index(), 0x11223344);

        let mut init_sess = init.finish(&msg2).expect("finish");
        assert_eq!(init_sess.local_index(), 0x11223344);
        assert_eq!(init_sess.peer_index(), 0x55667788);

        let pkt = init_sess
            .encrypt_frame(FrameType::IpPacket, b"hello mesh v2")
            .expect("encrypt");
        assert_eq!(peek_receiver_index(&cfg, &pkt), Some(0x55667788));

        // Tampering receiver_index (bytes 4..8) must be rejected.
        let mut bad_idx = pkt.clone();
        bad_idx[4] ^= 0x01;
        assert!(matches!(
            resp_sess.decrypt_frame(&bad_idx),
            Err(ObfUdpError::UnknownSession(_))
        ));

        // Tampering counter (bytes 8..16) must fail AEAD authentication.
        let mut bad_ctr = pkt.clone();
        bad_ctr[8] ^= 0x01;
        assert!(matches!(
            resp_sess.decrypt_frame(&bad_ctr),
            Err(ObfUdpError::AuthenticationFailed)
        ));

        let (ft, pt) = resp_sess.decrypt_frame(&pkt).expect("decrypt");
        assert_eq!(ft, FrameType::IpPacket);
        assert_eq!(pt, b"hello mesh v2");

        // Replay must be rejected.
        assert!(matches!(
            resp_sess.decrypt_frame(&pkt),
            Err(ObfUdpError::ReplayDetected)
        ));

        // Tampered ciphertext must fail authentication.
        let mut tampered = init_sess
            .encrypt_frame(FrameType::Control, b"ping")
            .expect("encrypt2");
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            resp_sess.decrypt_frame(&tampered),
            Err(ObfUdpError::AuthenticationFailed)
        ));

        // Reverse direction works and targets initiator's index.
        let reply = resp_sess
            .encrypt_frame(FrameType::Keepalive, b"ok")
            .expect("reply");
        assert_eq!(peek_receiver_index(&cfg, &reply), Some(0x11223344));
        let (rft, rpt) = init_sess.decrypt_frame(&reply).expect("decrypt reply");
        assert_eq!(rft, FrameType::Keepalive);
        assert_eq!(rpt, b"ok");
    }

    #[test]
    fn session_table_o1_multi_peer_demux() {
        let psk = [0x24u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let mut table = SessionTable::new(cfg.clone());

        let idx_a = table.allocate_index();
        let idx_b = table.allocate_index();
        let idx_c = table.allocate_index();
        let (mut init_a, resp_a, pk_a, _) = establish_pair(&cfg, psk, 101, idx_a);
        let (mut init_b, resp_b, pk_b, _) = establish_pair(&cfg, psk, 102, idx_b);
        let (mut init_c, resp_c, pk_c, _) = establish_pair(&cfg, psk, 103, idx_c);

        let addr_a: SocketAddr = "10.0.0.1:41001".parse().unwrap();
        let addr_b: SocketAddr = "10.0.0.2:41002".parse().unwrap();
        let addr_c: SocketAddr = "10.0.0.3:41003".parse().unwrap();

        table.insert_session(pk_a, addr_a, resp_a);
        table.insert_session(pk_b, addr_b, resp_b);
        table.insert_session(pk_c, addr_c, resp_c);
        assert_eq!(table.active_session_count(), 3);
        assert_eq!(table.peer_id(idx_b), Some(pk_b));
        assert_eq!(table.peer_addr(&pk_c), Some(addr_c));

        let pkt_c = init_c.encrypt_frame(FrameType::IpPacket, b"from-c").unwrap();
        let pkt_a = init_a.encrypt_frame(FrameType::Control, b"from-a").unwrap();
        let pkt_b = init_b.encrypt_frame(FrameType::Keepalive, b"from-b").unwrap();

        assert_eq!(table.peek_receiver_index(&pkt_b), Some(idx_b));

        let dc = table.decrypt_from_addr(&pkt_c, addr_c).unwrap();
        assert_eq!(dc.peer_id, pk_c);
        assert_eq!(dc.payload, b"from-c");
        assert!(!dc.roamed);

        let da = table.decrypt_from_addr(&pkt_a, addr_a).unwrap();
        assert_eq!(da.peer_id, pk_a);
        assert_eq!(da.frame_type, FrameType::Control);
        assert_eq!(da.payload, b"from-a");

        let db = table.decrypt_from_addr(&pkt_b, addr_b).unwrap();
        assert_eq!(db.peer_id, pk_b);
        assert_eq!(db.frame_type, FrameType::Keepalive);
        assert_eq!(db.payload, b"from-b");

        // Unknown receiver_index rejected cleanly.
        let (mut rogue, _, _, _) = establish_pair(&cfg, psk, 999, 77777);
        let rogue_pkt = rogue.encrypt_frame(FrameType::IpPacket, b"nope").unwrap();
        assert!(matches!(
            table.decrypt_from_addr(&rogue_pkt, addr_a),
            Err(ObfUdpError::UnknownSession(77777))
        ));
    }

    #[test]
    fn session_table_authenticated_nat_roaming_rejects_spoof() {
        let psk = [0x33u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let mut table = SessionTable::new(cfg.clone());

        let resp_idx = table.allocate_index();
        let (mut init, resp, peer_pk, _) = establish_pair(&cfg, psk, 501, resp_idx);
        let initial_addr: SocketAddr = "198.51.100.10:50000".parse().unwrap();
        let spoof_addr: SocketAddr = "203.0.113.99:6666".parse().unwrap();
        let roamed_addr: SocketAddr = "198.51.100.42:51234".parse().unwrap();

        table.insert_session(peer_pk, initial_addr, resp);

        // 1. Tampered packet from spoofed address must NOT hijack endpoint.
        let valid_pkt = init.encrypt_frame(FrameType::IpPacket, b"legit").unwrap();
        let mut tampered = valid_pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(matches!(
            table.decrypt_from_addr(&tampered, spoof_addr),
            Err(ObfUdpError::AuthenticationFailed)
        ));
        assert_eq!(table.peer_addr(&peer_pk), Some(initial_addr));

        // 2. Valid packet from initial addr succeeds, then replay from spoofed addr is rejected.
        let first = table.decrypt_from_addr(&valid_pkt, initial_addr).unwrap();
        assert!(!first.roamed);
        assert!(matches!(
            table.decrypt_from_addr(&valid_pkt, spoof_addr),
            Err(ObfUdpError::ReplayDetected)
        ));
        assert_eq!(table.peer_addr(&peer_pk), Some(initial_addr));

        // 3. Fresh authenticated packet from new NAT endpoint updates peer_addr.
        let moved_pkt = init.encrypt_frame(FrameType::IpPacket, b"roamed").unwrap();
        let moved = table.decrypt_from_addr(&moved_pkt, roamed_addr).unwrap();
        assert!(moved.roamed);
        assert_eq!(moved.peer_addr, roamed_addr);
        assert_eq!(table.peer_addr(&peer_pk), Some(roamed_addr));
    }

    #[test]
    fn session_table_overlapping_zero_drop_rekey() {
        let psk = [0x55u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let mut table = SessionTable::with_grace_window(cfg.clone(), Duration::from_millis(80));

        let addr: SocketAddr = "192.0.2.5:42000".parse().unwrap();
        let (s_i_sk, s_i_pk) = gen_keypair();
        let (s_r_sk, s_r_pk) = gen_keypair();

        // Session 1
        let old_idx = table.allocate_index();
        let (init1, msg1_old) =
            InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk, 1001).unwrap();
        let (msg2_old, resp1, _) =
            respond_handshake(cfg.clone(), psk, s_r_sk, old_idx, &msg1_old).unwrap();
        let mut init1_sess = init1.finish(&msg2_old).unwrap();
        table.insert_session(s_i_pk, addr, resp1);

        // Prepare an in-flight packet encrypted under Session 1 before rotation.
        let inflight_old = init1_sess
            .encrypt_frame(FrameType::IpPacket, b"in-flight-old-key")
            .unwrap();

        // Rotate to Session 2
        let new_idx = table.allocate_index();
        let (init2, msg1_new) =
            InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk, 1002).unwrap();
        let (msg2_new, resp2, _) =
            respond_handshake(cfg.clone(), psk, s_r_sk, new_idx, &msg1_new).unwrap();
        let mut init2_sess = init2.finish(&msg2_new).unwrap();

        let drained_idx = table.rotate_session(s_i_pk, resp2);
        assert_eq!(drained_idx, Some(old_idx));
        assert_eq!(table.active_session_count(), 1);
        assert_eq!(table.total_slot_count(), 2);
        assert_eq!(table.active_receiver_index(&s_i_pk), Some(new_idx));

        // Both old in-flight packet and new packet decrypt cleanly during grace window.
        let d_old = table.decrypt_from_addr(&inflight_old, addr).unwrap();
        assert!(d_old.from_draining_slot);
        assert_eq!(d_old.payload, b"in-flight-old-key");

        let pkt_new = init2_sess
            .encrypt_frame(FrameType::IpPacket, b"new-key-traffic")
            .unwrap();
        let d_new = table.decrypt_from_addr(&pkt_new, addr).unwrap();
        assert!(!d_new.from_draining_slot);
        assert_eq!(d_new.payload, b"new-key-traffic");

        // After grace window elapses, draining slot is rejected and pruned.
        std::thread::sleep(Duration::from_millis(100));
        let late_old = init1_sess
            .encrypt_frame(FrameType::IpPacket, b"too-late")
            .unwrap();
        assert!(matches!(
            table.decrypt_from_addr(&late_old, addr),
            Err(ObfUdpError::UnknownSession(i)) if i == old_idx
        ));
        assert_eq!(table.total_slot_count(), 1);
        assert_eq!(table.active_session_count(), 1);
    }

    #[test]
    fn relay_forward_encode_decode_and_ttl_exhaustion() {
        let target = [0xABu8; 32];
        let mut pkt = RelayPacket::new(target, 3, b"domestic-ip-payload".to_vec());
        let encoded = pkt.encode().unwrap();
        let mut decoded = RelayPacket::decode(&encoded).unwrap();
        assert_eq!(decoded, pkt);

        // Decrementing TTL: 3 -> 2 -> 1 -> Err(TtlExhausted)
        assert_eq!(decoded.decrement_ttl().unwrap(), 2);
        assert_eq!(decoded.decrement_ttl().unwrap(), 1);
        assert!(matches!(
            decoded.decrement_ttl(),
            Err(ObfUdpError::TtlExhausted)
        ));

        // Encoding or decoding with ttl == 0 must fail.
        pkt.ttl = 0;
        assert!(matches!(pkt.encode(), Err(ObfUdpError::TtlExhausted)));
        let mut raw_zero = encoded.clone();
        raw_zero[32] = 0;
        assert!(matches!(
            RelayPacket::decode(&raw_zero),
            Err(ObfUdpError::TtlExhausted)
        ));

        // Truncated packet rejected.
        assert!(matches!(
            RelayPacket::decode(&encoded[..10]),
            Err(ObfUdpError::MalformedPacket)
        ));

        // Roundtrip through encrypted TransportSession as FrameType::RelayForward.
        let psk = [0x77u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let (mut init_sess, mut resp_sess, _, _) = establish_pair(&cfg, psk, 10, 20);
        let valid_encoded = RelayPacket::new(target, 2, b"hop-payload".to_vec())
            .encode()
            .unwrap();
        let wire = init_sess
            .encrypt_frame(FrameType::RelayForward, &valid_encoded)
            .unwrap();
        let (ft, pt) = resp_sess.decrypt_frame(&wire).unwrap();
        assert_eq!(ft, FrameType::RelayForward);
        let relayed = RelayPacket::decode(&pt).unwrap();
        assert_eq!(relayed.target_node_id, target);
        assert_eq!(relayed.ttl, 2);
        assert_eq!(relayed.payload, b"hop-payload");
    }

    #[tokio::test]
    async fn udp_loopback_with_junk_packets() {
        let psk = [0x11u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let (s_i_sk, _s_i_pk) = gen_keypair();
        let (s_r_sk, s_r_pk) = gen_keypair();

        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let server_cfg = cfg.clone();
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, peer) = server.recv_from(&mut buf).await.unwrap();
                if server_cfg.matches_h1(&buf[..n]) {
                    let (msg2, mut sess, _) =
                        respond_handshake(server_cfg.clone(), psk, s_r_sk, 42, &buf[..n]).unwrap();
                    server.send_to(&msg2, peer).await.unwrap();
                    let (n2, _) = server.recv_from(&mut buf).await.unwrap();
                    let (ft, pt) = sess.decrypt_frame(&buf[..n2]).unwrap();
                    assert_eq!(ft, FrameType::IpPacket);
                    assert_eq!(pt, b"over-udp-loopback-v2");
                    break;
                }
            }
        });

        for junk in cfg.generate_junk_packets() {
            client.send_to(&junk, server_addr).await.unwrap();
        }
        let (init, msg1) = InitiatorHandshake::initiate(cfg, psk, s_i_sk, s_r_pk, 7).unwrap();
        client.send_to(&msg1, server_addr).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        let mut sess = init.finish(&buf[..n]).unwrap();
        let frame = sess
            .encrypt_frame(FrameType::IpPacket, b"over-udp-loopback-v2")
            .unwrap();
        client.send_to(&frame, server_addr).await.unwrap();
        srv.await.unwrap();
    }

    fn shannon_entropy(bytes: &[u8]) -> f64 {
        if bytes.is_empty() {
            return 0.0;
        }
        let mut counts = [0usize; 256];
        for &b in bytes {
            counts[b as usize] += 1;
        }
        let len = bytes.len() as f64;
        let mut h = 0.0;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / len;
                h -= p * p.log2();
            }
        }
        h
    }

    fn max_printable_ascii_run(bytes: &[u8]) -> usize {
        let mut best = 0usize;
        let mut cur = 0usize;
        for &b in bytes {
            if (0x20..=0x7E).contains(&b) {
                cur += 1;
                best = best.max(cur);
            } else {
                cur = 0;
            }
        }
        best
    }

    #[test]
    fn v3_header_ranges_non_overlapping_and_masked_transport_zero_overhead() {
        let psk = [0x88u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let ranges = [cfg.h1_range, cfg.h2_range, cfg.h3_range, cfg.h4_range];
        for i in 0..ranges.len() {
            assert!(ranges[i].0 >= 16);
            assert!(ranges[i].1 > ranges[i].0);
            for j in (i + 1)..ranges.len() {
                assert!(ranges[i].1 < ranges[j].0 || ranges[i].0 > ranges[j].1);
            }
        }
        assert!(cfg.matches_h1(&cfg.pick_h1()));
        assert!(cfg.matches_h2(&cfg.pick_h2()));
        assert!(cfg.matches_h3(&cfg.pick_h3()));
        assert!(cfg.matches_h4(&cfg.pick_h4()));

        let (mut init_sess, mut resp_sess, _, _) = establish_pair(&cfg, psk, 100, 200);
        let f1 = init_sess.encrypt_frame(FrameType::IpPacket, b"same-payload").unwrap();
        let f2 = init_sess.encrypt_frame(FrameType::IpPacket, b"same-payload").unwrap();
        let f3 = init_sess.encrypt_frame(FrameType::IpPacket, b"same-payload").unwrap();

        // Masked headers must not expose raw h3 or plaintext counters 0/1/2.
        assert!(!cfg.matches_h3(&f1[0..4]));
        assert_ne!(&f1[0..4], &f2[0..4]);
        assert_ne!(&f1[8..16], &0u64.to_le_bytes());
        assert_ne!(&f2[8..16], &1u64.to_le_bytes());
        assert_ne!(&f3[8..16], &2u64.to_le_bytes());

        // Tampering ciphertext prefix (bytes 16..32) breaks unmasking/auth.
        let mut tampered_ct = f1.clone();
        tampered_ct[20] ^= 0xAA;
        assert!(resp_sess.decrypt_frame(&tampered_ct).is_err());

        // Original frames decrypt cleanly.
        assert_eq!(resp_sess.decrypt_frame(&f1).unwrap().1, b"same-payload");
        assert_eq!(resp_sess.decrypt_frame(&f2).unwrap().1, b"same-payload");
        assert_eq!(resp_sess.decrypt_frame(&f3).unwrap().1, b"same-payload");
    }

    #[test]
    fn usenix23_low_entropy_preamble_modes() {
        let psk = [0x5Au8; 32];
        for mode in [
            PreambleMode::MimicQuic,
            PreambleMode::MimicStun,
            PreambleMode::MimicDns,
            PreambleMode::AdaptiveLowEntropy,
        ] {
            let mut cfg = ObfConfig::derive_from_psk(&psk);
            cfg.preamble_mode = mode;
            cfg.junk_count = 4;
            cfg.junk_min = 64;
            cfg.junk_max = 128;
            let pkts = cfg.generate_junk_packets();
            assert_eq!(pkts.len(), 4);
            for p in &pkts {
                assert!(p.len() >= 64 && p.len() <= 128);
                assert!(!cfg.matches_any_header(&p[..4]));
                assert!(
                    shannon_entropy(p) < 5.5,
                    "mode {mode:?} entropy too high: {}",
                    shannon_entropy(p)
                );
                assert!(
                    max_printable_ascii_run(p) >= 8,
                    "mode {mode:?} missing printable ASCII run"
                );
            }
        }
    }
}
