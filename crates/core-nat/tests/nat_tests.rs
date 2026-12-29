use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use core_nat::{
    classify_candidates, classify_nat, decode_obf_punch_probe, decode_stun_message,
    encode_binding_request, encode_binding_response, encode_obf_punch_probe,
    execute_birthday_paradox_punch, execute_punch_plan, execute_sym_predict_spray,
    execute_udp_cone_punch, has_global_ipv6, infer_port_stride, is_global_ipv6, plan_strategies,
    predict_next_ports, prefer_ipv6_direct, probe_direct_upgrade, probe_dual_port_reflector,
    CandidateKind, DualPortReflector, NatProbeObservations, NatType, PunchCapabilities,
    PunchOutcome, PunchPlanContext, PunchState, PunchStateMachine, PunchStrategy,
    UpgradeToDirectConfig, OBF_PUNCH_MAX_LEN, OBF_PUNCH_MIN_LEN, PROBE_KIND_ACK, PROBE_KIND_SYN,
    PUNCH_PROBE_MAGIC, STUN_MAGIC_COOKIE,
};

#[test]
fn ipv6_global_probe_and_candidate_priority() {
    assert!(is_global_ipv6(&"2409:8a00:1234::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"::".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"fe80::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"fd12:3456::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"2001:db8::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_ipv6(&"ff02::1".parse::<Ipv6Addr>().unwrap()));

    let only_priv: Vec<IpAddr> = vec!["192.168.1.10".parse().unwrap(), "fe80::1".parse().unwrap()];
    assert!(!has_global_ipv6(&only_priv));

    let with_v6: Vec<IpAddr> = vec![
        "100.64.1.2".parse().unwrap(),
        "240e:3b0:1::42".parse().unwrap(),
    ];
    assert!(has_global_ipv6(&with_v6));

    let relay: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let pub_v4: SocketAddr = "203.0.113.10:51820".parse().unwrap(); // TEST-NET-3 is doc, use real-like public
    let real_pub_v4: SocketAddr = "114.114.114.114:51820".parse().unwrap();
    let priv_v4: SocketAddr = "192.168.1.5:51820".parse().unwrap();
    let ula_v6: SocketAddr = "[fd00::1]:51820".parse().unwrap();
    let global_v6: SocketAddr = "[2409:8a00::9]:51820".parse().unwrap();

    let ranked = classify_candidates(&[relay, pub_v4, priv_v4, ula_v6, real_pub_v4, global_v6], |a| {
        *a == relay
    });
    assert_eq!(ranked[0].kind, CandidateKind::Ipv6Global);
    assert_eq!(ranked[0].addr, global_v6);
    assert_eq!(ranked[1].kind, CandidateKind::Ipv4Public);
    assert_eq!(ranked[1].addr, real_pub_v4);
    assert_eq!(ranked.last().unwrap().kind, CandidateKind::Relay);

    let pair = prefer_ipv6_direct(&[priv_v4, global_v6], &[real_pub_v4, "[240e:3b0::7]:51821".parse().unwrap()]);
    assert_eq!(
        pair,
        Some((global_v6, "[240e:3b0::7]:51821".parse().unwrap()))
    );
}

#[test]
fn stun_codec_roundtrip_ipv4_and_ipv6() {
    let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let req = encode_binding_request(tx_id, true, true);
    let decoded_req = decode_stun_message(&req).expect("decode binding request");
    assert_eq!(decoded_req.tx_id, tx_id);
    assert!(decoded_req.change_ip);
    assert!(decoded_req.change_port);

    let mapped_v4: SocketAddr = "114.114.114.114:54321".parse().unwrap();
    let other_v4: SocketAddr = "114.114.114.115:3479".parse().unwrap();
    let origin_v4: SocketAddr = "114.114.114.114:3478".parse().unwrap();
    let resp_v4 = encode_binding_response(tx_id, mapped_v4, Some(other_v4), Some(origin_v4));
    let dec_v4 = decode_stun_message(&resp_v4).expect("decode v4 response");
    assert_eq!(dec_v4.effective_mapped_addr(), Some(mapped_v4));
    assert_eq!(dec_v4.mapped_addr, Some(mapped_v4));
    assert_eq!(dec_v4.xor_mapped_addr, Some(mapped_v4));
    assert_eq!(dec_v4.other_addr, Some(other_v4));
    assert_eq!(dec_v4.response_origin, Some(origin_v4));

    let mapped_v6: SocketAddr = "[2409:8a00:1234::5678]:41000".parse().unwrap();
    let resp_v6 = encode_binding_response(tx_id, mapped_v6, None, None);
    let dec_v6 = decode_stun_message(&resp_v6).expect("decode v6 response");
    assert_eq!(dec_v6.effective_mapped_addr(), Some(mapped_v6));
    assert_eq!(dec_v6.tx_id, tx_id);

    let mut bad = resp_v4.clone();
    bad[4..8].copy_from_slice(&(STUN_MAGIC_COOKIE ^ 1).to_be_bytes());
    assert!(decode_stun_message(&bad).is_err());
}

#[test]
fn nat_classifier_and_port_stride_prediction() {
    let local: SocketAddr = "192.168.1.2:40000".parse().unwrap();
    let ext1: SocketAddr = "114.114.114.114:40000".parse().unwrap();

    // Open
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: local,
            mapped_alt_port: Some(local),
            mapped_alt_ip: Some(local),
            recv_from_alt_ip_alt_port: true,
            recv_from_same_ip_alt_port: true,
            mapped_samples: vec![],
        }),
        NatType::Open
    );

    // Full Cone
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: ext1,
            mapped_alt_port: Some(ext1),
            mapped_alt_ip: Some(ext1),
            recv_from_alt_ip_alt_port: true,
            recv_from_same_ip_alt_port: true,
            mapped_samples: vec![],
        }),
        NatType::FullCone
    );

    // Restricted Cone
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: ext1,
            mapped_alt_port: Some(ext1),
            mapped_alt_ip: Some(ext1),
            recv_from_alt_ip_alt_port: false,
            recv_from_same_ip_alt_port: true,
            mapped_samples: vec![],
        }),
        NatType::RestrictedCone
    );

    // Port Restricted
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: ext1,
            mapped_alt_port: Some(ext1),
            mapped_alt_ip: Some(ext1),
            recv_from_alt_ip_alt_port: false,
            recv_from_same_ip_alt_port: false,
            mapped_samples: vec![],
        }),
        NatType::PortRestricted
    );

    // Symmetric Incremental
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: "114.114.114.114:40000".parse().unwrap(),
            mapped_alt_port: Some("114.114.114.114:40002".parse().unwrap()),
            mapped_alt_ip: Some("114.114.114.114:40004".parse().unwrap()),
            recv_from_alt_ip_alt_port: false,
            recv_from_same_ip_alt_port: false,
            mapped_samples: vec![
                "114.114.114.114:40000".parse().unwrap(),
                "114.114.114.114:40002".parse().unwrap(),
                "114.114.114.114:40004".parse().unwrap(),
            ],
        }),
        NatType::SymmetricIncremental { stride: 2 }
    );

    // Symmetric Random
    assert_eq!(
        classify_nat(&NatProbeObservations {
            local_addr: local,
            mapped_primary: "114.114.114.114:40000".parse().unwrap(),
            mapped_alt_port: Some("114.114.114.114:51923".parse().unwrap()),
            mapped_alt_ip: Some("114.114.114.114:19211".parse().unwrap()),
            recv_from_alt_ip_alt_port: false,
            recv_from_same_ip_alt_port: false,
            mapped_samples: vec![
                "114.114.114.114:40000".parse().unwrap(),
                "114.114.114.114:51923".parse().unwrap(),
                "114.114.114.114:19211".parse().unwrap(),
            ],
        }),
        NatType::SymmetricRandom
    );

    assert_eq!(infer_port_stride(&[40000, 40002, 40004]), Some(2));
    assert_eq!(infer_port_stride(&[40000, 50000, 12000]), None);
    assert_eq!(predict_next_ports(65534, 2, 2), vec![1024, 1026]);
}

#[test]
fn graded_punch_state_machine_escalation() {
    let caps = PunchCapabilities {
        local_nat: NatType::SymmetricIncremental { stride: 2 },
        remote_nat: NatType::PortRestricted,
        has_ipv6_pair: true,
        tcp_sim_open_supported: true,
        has_domestic_relay: true,
    };

    let plan = plan_strategies(&caps);
    assert_eq!(
        plan,
        vec![
            PunchStrategy::Ipv6Direct,
            PunchStrategy::UdpCone,
            PunchStrategy::UdpSymPredict,
            PunchStrategy::TcpSimOpen,
            PunchStrategy::DomesticMultiHopRelay,
        ]
    );

    let mut fsm = PunchStateMachine::new(caps, 2);
    assert_eq!(fsm.start(), Some(PunchStrategy::Ipv6Direct));
    // Retry once before escalating
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::Ipv6Direct),
        Some(PunchStrategy::Ipv6Direct)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::Ipv6Direct),
        Some(PunchStrategy::UdpCone)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::UdpCone),
        Some(PunchStrategy::UdpCone)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::UdpCone),
        Some(PunchStrategy::UdpSymPredict)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::UdpSymPredict),
        Some(PunchStrategy::UdpSymPredict)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::UdpSymPredict),
        Some(PunchStrategy::TcpSimOpen)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::TcpSimOpen),
        Some(PunchStrategy::TcpSimOpen)
    );
    assert_eq!(
        fsm.on_attempt_failed(PunchStrategy::TcpSimOpen),
        Some(PunchStrategy::DomesticMultiHopRelay)
    );
    assert_eq!(fsm.state(), &PunchState::FallbackRelay);
    assert_eq!(fsm.history(), &plan);

    // Dual hard symmetric NAT skips UdpCone and UdpSymPredict directly
    let hard_caps = PunchCapabilities {
        local_nat: NatType::SymmetricRandom,
        remote_nat: NatType::SymmetricRandom,
        has_ipv6_pair: false,
        tcp_sim_open_supported: false,
        has_domestic_relay: true,
    };
    assert_eq!(
        plan_strategies(&hard_caps),
        vec![PunchStrategy::DomesticMultiHopRelay]
    );
}

#[tokio::test]
async fn dual_port_udp_reflector_loopback() {
    let reflector = DualPortReflector::bind(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .expect("bind dual-port reflector");
    let p_addr = reflector.primary_addr();
    let s_addr = reflector.secondary_addr();
    assert_ne!(p_addr.port(), s_addr.port());

    let handles = reflector.spawn_serve();
    let res = probe_dual_port_reflector(p_addr, s_addr, Duration::from_secs(2))
        .await
        .expect("probe dual-port reflector");

    assert!(res.same_mapping);
    assert_eq!(res.primary_mapped, res.local_addr);
    assert_eq!(res.secondary_mapped, res.local_addr);
    assert_eq!(res.stride, None);
    assert_eq!(res.nat_hint, NatType::Open);

    reflector.shutdown();
    for h in handles {
        let _ = h.await;
    }
}

#[tokio::test]
async fn udp_bidirectional_simultaneous_punch_loopback() {
    let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let key = [0x77u8; 32];
    let token = [0xA5u8; 16];

    let task_a = tokio::spawn(async move {
        execute_udp_cone_punch(&sock_a, &[addr_b], &key, token, 5, Duration::from_millis(80)).await
    });
    let task_b = tokio::spawn(async move {
        execute_udp_cone_punch(&sock_b, &[addr_a], &key, token, 5, Duration::from_millis(80)).await
    });

    let res_a = task_a.await.unwrap().expect("peer A punch should succeed");
    let res_b = task_b.await.unwrap().expect("peer B punch should succeed");
    assert_eq!(res_a, addr_b);
    assert_eq!(res_b, addr_a);
}

#[tokio::test]
async fn sym_predict_spray_hits_listener() {
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let base_ip = target_addr.ip();
    let target_port = target_addr.port();
    let key = [0x88u8; 32];
    let token = [0x5Au8; 16];

    // Use a wide stride so predicted ports do not collide with adjacent ephemeral ports
    // allocated by parallel tests on loopback.
    let stride = 100;
    let last_port = target_port.saturating_sub(stride as u16 * 2);
    let predicted = predict_next_ports(last_port, stride, 4);
    assert!(predicted.contains(&target_port));

    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, peer)) = listener.recv_from(&mut buf).await else {
                break;
            };
            assert!(
                !buf[..n]
                    .windows(PUNCH_PROBE_MAGIC.len())
                    .any(|w| w == PUNCH_PROBE_MAGIC),
                "runtime spray probe must not contain plaintext VMP1 magic"
            );
            if let Some((PROBE_KIND_SYN, tok)) = decode_obf_punch_probe(&key, &buf[..n]) {
                if tok == token {
                    let nonce = [0x12u8; 8];
                    let ack = encode_obf_punch_probe(&key, PROBE_KIND_ACK, &token, &nonce, 4);
                    let _ = listener.send_to(&ack, peer).await;
                    break;
                }
            }
        }
    });

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hit = execute_sym_predict_spray(&sender, base_ip, &predicted, &key, token)
        .await
        .expect("predicted spray should hit listener");
    assert_eq!(hit, target_addr);
    let _ = responder.await;
}

#[tokio::test]
async fn execute_punch_plan_escalates_and_relay_to_direct_upgrade_succeeds() {
    // 1. Escalation: UdpCone fails on closed port -> relay required.
    let key = [0x66u8; 32];
    let caps = PunchCapabilities {
        local_nat: NatType::PortRestricted,
        remote_nat: NatType::PortRestricted,
        has_ipv6_pair: false,
        tcp_sim_open_supported: false,
        has_domestic_relay: true,
    };
    let mut fsm = PunchStateMachine::new(caps, 1);
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctx = PunchPlanContext {
        remote_udp_candidates: vec![],
        probe_key: key,
        probe_token: [0x11u8; 16],
        cone_rounds: 1,
        cone_interval: Duration::from_millis(20),
        ..PunchPlanContext::default()
    };
    let outcome = execute_punch_plan(&mut fsm, &sock, &ctx).await;
    assert!(matches!(outcome, PunchOutcome::RelayRequired { .. }));
    assert_eq!(fsm.state(), &PunchState::FallbackRelay);

    // 2. Background relay-to-direct upgrade succeeds once peer begins responding.
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let token = [0x33u8; 16];

    let peer_task = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            let Ok((n, from)) = peer.recv_from(&mut buf).await else {
                break;
            };
            assert!(
                !buf[..n]
                    .windows(PUNCH_PROBE_MAGIC.len())
                    .any(|w| w == PUNCH_PROBE_MAGIC),
                "runtime upgrade probe must not contain plaintext VMP1 magic"
            );
            if let Some((PROBE_KIND_SYN, tok)) = decode_obf_punch_probe(&key, &buf[..n]) {
                if tok == token {
                    let nonce = [0x34u8; 8];
                    let ack = encode_obf_punch_probe(&key, PROBE_KIND_ACK, &token, &nonce, 6);
                    let _ = peer.send_to(&ack, from).await;
                }
            }
        }
    });

    let upgrader_sock = std::sync::Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    let upgraded = probe_direct_upgrade(
        upgrader_sock,
        vec![peer_addr],
        key,
        token,
        UpgradeToDirectConfig {
            interval: Duration::from_millis(15),
            jitter: Duration::ZERO,
            max_attempts: Some(3),
            probe_rounds: 3,
            probe_interval: Duration::from_millis(100),
        },
        rx,
    )
    .await;
    let _ = tx.send(true);
    peer_task.abort();
    assert_eq!(upgraded, Some(peer_addr));
}

#[tokio::test]
async fn birthday_paradox_punch_collides_on_loopback() {
    let base_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let key = [0x55u8; 32];
    let token = [0xC3u8; 16];

    // Open a pool of ephemeral listener sockets simulating the peer's random symmetric NAT
    // mappings; 128 listeners vs 64 * 160 random probes gives >99.9999% collision probability.
    let mut listeners = Vec::with_capacity(128);
    let mut listener_ports = std::collections::HashSet::new();
    for _ in 0..128 {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        listener_ports.insert(port);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, from)) = s.recv_from(&mut buf).await else {
                    break;
                };
                if let Some((PROBE_KIND_SYN, tok)) = decode_obf_punch_probe(&key, &buf[..n]) {
                    if tok == token {
                        let nonce = [0x7Au8; 8];
                        let ack = encode_obf_punch_probe(&key, PROBE_KIND_ACK, &token, &nonce, 8);
                        let _ = s.send_to(&ack, from).await;
                        break;
                    }
                }
            }
        });
        listeners.push(task);
    }

    let (winning_sock, peer_addr) = execute_birthday_paradox_punch(
        base_ip,
        &key,
        token,
        64,
        160,
        Duration::from_secs(4),
    )
    .await
    .expect("birthday paradox punch should hit one of the peer listeners");

    assert_eq!(peer_addr.ip(), base_ip);
    assert!(listener_ports.contains(&peer_addr.port()));
    assert!(winning_sock.local_addr().is_ok());

    for task in listeners {
        task.abort();
    }
}

#[test]
fn obf_punch_probe_roundtrip_auth_and_dpi_indistinguishability() {
    let key = [0x42u8; 32];
    let wrong_key = [0x99u8; 32];
    let token = [0xABu8; 16];
    let nonce_a = [1, 2, 3, 4, 5, 6, 7, 8];
    let nonce_b = [9, 8, 7, 6, 5, 4, 3, 2];

    let pkt_syn = encode_obf_punch_probe(&key, PROBE_KIND_SYN, &token, &nonce_a, 0);
    assert_eq!(pkt_syn.len(), OBF_PUNCH_MIN_LEN);
    assert_eq!(
        decode_obf_punch_probe(&key, &pkt_syn),
        Some((PROBE_KIND_SYN, token))
    );

    let pkt_ack = encode_obf_punch_probe(&key, PROBE_KIND_ACK, &token, &nonce_b, 40);
    assert_eq!(pkt_ack.len(), OBF_PUNCH_MAX_LEN);
    assert_eq!(
        decode_obf_punch_probe(&key, &pkt_ack),
        Some((PROBE_KIND_ACK, token))
    );

    // Oversized pad_len clamps to OBF_PUNCH_MAX_LEN (69 bytes).
    let pkt_clamped = encode_obf_punch_probe(&key, PROBE_KIND_SYN, &token, &nonce_a, 200);
    assert_eq!(pkt_clamped.len(), OBF_PUNCH_MAX_LEN);
    assert_eq!(
        decode_obf_punch_probe(&key, &pkt_clamped),
        Some((PROBE_KIND_SYN, token))
    );

    // Wire bytes must never contain plaintext `VMP1` magic.
    for pkt in [&pkt_syn, &pkt_ack, &pkt_clamped] {
        assert!(
            !pkt.windows(PUNCH_PROBE_MAGIC.len())
                .any(|w| w == PUNCH_PROBE_MAGIC),
            "obfuscated punch probe must not contain VMP1 magic"
        );
    }

    // Wrong key fails authentication.
    assert_eq!(decode_obf_punch_probe(&wrong_key, &pkt_syn), None);

    // Flipping any single byte fails authentication.
    for idx in 0..pkt_syn.len() {
        let mut tampered = pkt_syn.clone();
        tampered[idx] ^= 0x01;
        assert_eq!(
            decode_obf_punch_probe(&key, &tampered),
            None,
            "tampered byte at index {idx} must be rejected"
        );
    }

    // Truncated or oversized packets are rejected.
    assert_eq!(decode_obf_punch_probe(&key, &pkt_syn[..pkt_syn.len() - 1]), None);
    let mut too_long = pkt_ack.clone();
    too_long.push(0x00);
    assert_eq!(decode_obf_punch_probe(&key, &too_long), None);

    // Invalid kind byte is rejected even with matching MAC.
    let pkt_bad_kind = encode_obf_punch_probe(&key, 0x99, &token, &nonce_a, 8);
    assert_eq!(decode_obf_punch_probe(&key, &pkt_bad_kind), None);

    // Different nonce/pad produce different wire lengths and ciphertext bytes.
    let pkt_var = encode_obf_punch_probe(&key, PROBE_KIND_SYN, &token, &nonce_b, 12);
    assert_ne!(pkt_var.len(), pkt_syn.len());
    assert_ne!(&pkt_var[8..25], &pkt_syn[8..25]);
}
