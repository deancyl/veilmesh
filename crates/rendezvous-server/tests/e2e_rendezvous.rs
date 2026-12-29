use core_identity::{NodeKeyPair, PolicyDocument, RootKeyPair};
use core_nat::{probe_dual_port_reflector, DualPortReflector};
use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthServerConfig, StealthStream};
use rand::rngs::OsRng;
use rendezvous_server::protocol::SplitOutboundPayload;
use rendezvous_server::server::run_server_with_options;
use rendezvous_server::{
    current_unix_sec, encode_frame, policy_put_digest, registration_digest,
    registration_digest_with_bucket, run_server, ClientMessage, FrameBuffer, PeerEndpointEntry,
    RendezvousConfig, ServerMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

async fn spawn_mock_fallback() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nMOCK-REAL-SITE")
                    .await;
                let _ = sock.flush().await;
            });
        }
    });
    addr
}

async fn send_req(stream: &mut StealthStream, msg: &ClientMessage) {
    let raw = encode_frame(msg).unwrap();
    stream.send_data(&raw).await.unwrap();
}

async fn recv_resp(stream: &mut StealthStream) -> ServerMessage {
    let mut fb = FrameBuffer::default();
    loop {
        if let Some(msg) = fb.try_pop().unwrap() {
            return msg;
        }
        let chunk = stream.recv_data().await.unwrap().expect("expected message");
        fb.push(&chunk);
    }
}

fn signed_register(key: &NodeKeyPair, blob: &str, ttl_sec: u64, ts: u64) -> ClientMessage {
    signed_register_with_bucket(key, blob, ttl_sec, ts, None)
}

fn signed_register_with_bucket(
    key: &NodeKeyPair,
    blob: &str,
    ttl_sec: u64,
    ts: u64,
    network_bucket: Option<&str>,
) -> ClientMessage {
    let node_id = key.node_id();
    let digest = registration_digest_with_bucket(&node_id, ts, blob, network_bucket);
    let sig = key.sign(&digest);
    ClientMessage::RegisterEndpoints {
        node_id: node_id.to_hex(),
        e2ee_endpoints_blob: blob.into(),
        ttl_sec,
        timestamp_sec: ts,
        signature_hex: hex::encode(sig),
        network_bucket: network_bucket.map(str::to_string),
    }
}

fn signed_policy_put(root: &RootKeyPair, epoch: u64, blob: &str) -> ClientMessage {
    let net_id = root.network_id();
    let digest = policy_put_digest(&net_id, epoch, blob);
    let sig = root.sign(&digest);
    ClientMessage::PutPolicySnapshot {
        network_id: net_id.to_hex(),
        epoch,
        signed_e2ee_blob: blob.into(),
        root_pubkey_hex: hex::encode(root.public_key()),
        signature_hex: hex::encode(sig),
    }
}

#[tokio::test]
async fn e2e_rendezvous_auth_mailbox_guards_and_probe_fallback() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmshort1";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };

    tokio::spawn(async move {
        let _ = run_server(listener, cfg).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };

    // 1. Concurrent active probe must get exact mock real site response.
    let mut probe = TcpStream::connect(srv_addr).await.unwrap();
    probe
        .write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut probe_resp = Vec::new();
    probe.read_to_end(&mut probe_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&probe_resp).ends_with("MOCK-REAL-SITE"));

    // 2. Two peers connect over StealthTLS.
    let mut peer_a = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();
    let mut peer_b = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let attacker = NodeKeyPair::generate();
    let now = current_unix_sec();

    // 3. Valid signed registration for A and B.
    send_req(&mut peer_a, &signed_register(&key_a, "cipher-ep-a", 120, now)).await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);

    send_req(&mut peer_b, &signed_register(&key_b, "cipher-ep-b", 120, now)).await;
    assert_eq!(recv_resp(&mut peer_b).await, ServerMessage::Ack);

    // 4. Hijack attempt: attacker signs blob claiming to be key_a -> MUST be rejected.
    let hijack_digest = registration_digest(&key_a.node_id(), now, "hijacked-blob");
    let hijack_sig = attacker.sign(&hijack_digest);
    send_req(
        &mut peer_b,
        &ClientMessage::RegisterEndpoints {
            node_id: key_a.node_id().to_hex(),
            e2ee_endpoints_blob: "hijacked-blob".into(),
            ttl_sec: 120,
            timestamp_sec: now,
            signature_hex: hex::encode(hijack_sig),
            network_bucket: None,
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_b).await,
        ServerMessage::Error { .. }
    ));

    // 5. Expired timestamp outside ±120s window -> MUST be rejected.
    send_req(
        &mut peer_a,
        &signed_register(&key_a, "expired-blob", 120, now.saturating_sub(300)),
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_a).await,
        ServerMessage::Error { .. }
    ));

    // Query peer A must still return the genuine blob (not hijacked/expired).
    send_req(
        &mut peer_b,
        &ClientMessage::QueryPeer {
            target_node_id: key_a.node_id().to_hex(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_b).await,
        ServerMessage::PeerEndpoints {
            node_id: key_a.node_id().to_hex(),
            e2ee_endpoints_blob: "cipher-ep-a".into(),
        }
    );

    // 6. Live PunchSync blind forwarding from A -> B.
    send_req(
        &mut peer_a,
        &ClientMessage::PunchSync {
            from_node_id: key_a.node_id().to_hex(),
            target_node_id: key_b.node_id().to_hex(),
            e2ee_envelope: "punch-now-cipher".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);
    assert_eq!(
        recv_resp(&mut peer_b).await,
        ServerMessage::PunchDeliver {
            from_node_id: key_a.node_id().to_hex(),
            e2ee_envelope: "punch-now-cipher".into(),
        }
    );

    // 7. Policy snapshot mailbox with root Ed25519 signature & monotonic epoch protection.
    let root = RootKeyPair::generate();
    let fake_root = RootKeyPair::generate();
    let net_id_hex = root.network_id().to_hex();

    // Forged epoch = u64::MAX DoS signed by wrong root key -> MUST be rejected.
    let forged_digest = policy_put_digest(&root.network_id(), u64::MAX, "dos-blob");
    let forged_sig = fake_root.sign(&forged_digest);
    send_req(
        &mut peer_a,
        &ClientMessage::PutPolicySnapshot {
            network_id: net_id_hex.clone(),
            epoch: u64::MAX,
            signed_e2ee_blob: "dos-blob".into(),
            root_pubkey_hex: hex::encode(fake_root.public_key()),
            signature_hex: hex::encode(forged_sig),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_a).await,
        ServerMessage::Error { .. }
    ));

    // Also reject forged signature claiming genuine root pubkey with epoch = u64::MAX.
    send_req(
        &mut peer_a,
        &ClientMessage::PutPolicySnapshot {
            network_id: net_id_hex.clone(),
            epoch: u64::MAX,
            signed_e2ee_blob: "dos-blob-2".into(),
            root_pubkey_hex: hex::encode(root.public_key()),
            signature_hex: hex::encode(forged_sig),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_a).await,
        ServerMessage::Error { .. }
    ));

    // Genuine epoch = 2 succeeds.
    send_req(&mut peer_a, &signed_policy_put(&root, 2, "policy-v2")).await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);

    // Signed stale epoch = 1 is rejected with StaleEpoch.
    send_req(&mut peer_a, &signed_policy_put(&root, 1, "policy-v1-stale")).await;
    assert_eq!(
        recv_resp(&mut peer_a).await,
        ServerMessage::StaleEpoch { current_epoch: 2 }
    );

    // Query returns policy-v2.
    send_req(
        &mut peer_b,
        &ClientMessage::GetPolicySnapshot {
            network_id: net_id_hex.clone(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_b).await,
        ServerMessage::PolicySnapshot {
            network_id: net_id_hex,
            epoch: 2,
            signed_e2ee_blob: "policy-v2".into(),
        }
    );

    // 8. Concurrent PunchDeliver burst + simultaneous requests on peer_b (no frame corruption).
    for i in 0..8 {
        send_req(
            &mut peer_a,
            &ClientMessage::PunchSync {
                from_node_id: key_a.node_id().to_hex(),
                target_node_id: key_b.node_id().to_hex(),
                e2ee_envelope: format!("burst-{i}"),
            },
        )
        .await;
        assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);
    }
    let mut b_fb = FrameBuffer::default();
    let mut received_burst = Vec::new();
    while received_burst.len() < 8 {
        if let Some(msg) = b_fb.try_pop::<ServerMessage>().unwrap() {
            if let ServerMessage::PunchDeliver { e2ee_envelope, .. } = msg {
                received_burst.push(e2ee_envelope);
            } else {
                panic!("unexpected message during burst: {msg:?}");
            }
            continue;
        }
        let chunk = peer_b.recv_data().await.unwrap().expect("burst chunk");
        b_fb.push(&chunk);
    }
    assert_eq!(
        received_burst,
        (0..8).map(|i| format!("burst-{i}")).collect::<Vec<_>>()
    );

    // 9. Mesh relay disabled guard.
    send_req(
        &mut peer_a,
        &ClientMessage::MeshRelayRequest {
            target_node_id: key_b.node_id().to_hex(),
            payload: "blocked".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::RelayDisabled);

    // 10. Split outbound disabled guard.
    send_req(
        &mut peer_a,
        &ClientMessage::SplitOutboundRequest {
            request_id: "req-1".into(),
            e2ee_envelope: "opaque".into(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_a).await,
        ServerMessage::SplitOutboundDisabled
    );
}

#[tokio::test]
async fn e2e_bucket_peer_discovery_isolation_and_punch_spoof_rejection() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmshort2";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };

    tokio::spawn(async move {
        let _ = run_server(listener, cfg).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };

    let mut peer_a = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();
    let mut peer_b = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();
    let mut peer_c = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();
    let mut unreg = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let key_c = NodeKeyPair::generate();
    let now = current_unix_sec();

    let bucket_1 = hex::encode(blake3::hash(b"veilmesh-rdv-bucket-v1-net1").as_bytes());
    let bucket_2 = hex::encode(blake3::hash(b"veilmesh-rdv-bucket-v1-net2").as_bytes());

    // Unregistered connection cannot list peers or send PunchSync.
    send_req(
        &mut unreg,
        &ClientMessage::ListNetworkPeers {
            network_bucket: bucket_1.clone(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut unreg).await,
        ServerMessage::Error { .. }
    ));
    send_req(
        &mut unreg,
        &ClientMessage::PunchSync {
            from_node_id: key_a.node_id().to_hex(),
            target_node_id: key_b.node_id().to_hex(),
            e2ee_envelope: "spoof-unreg".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut unreg).await,
        ServerMessage::Error { .. }
    ));

    // Register A & B in bucket_1, C in bucket_2.
    send_req(
        &mut peer_a,
        &signed_register_with_bucket(&key_a, "blob-a", 120, now, Some(&bucket_1)),
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);

    send_req(
        &mut peer_b,
        &signed_register_with_bucket(&key_b, "blob-b", 120, now, Some(&bucket_1)),
    )
    .await;
    assert_eq!(recv_resp(&mut peer_b).await, ServerMessage::Ack);

    send_req(
        &mut peer_c,
        &signed_register_with_bucket(&key_c, "blob-c", 120, now, Some(&bucket_2)),
    )
    .await;
    assert_eq!(recv_resp(&mut peer_c).await, ServerMessage::Ack);

    // Same-bucket visibility: A sees B (not itself, not C).
    send_req(
        &mut peer_a,
        &ClientMessage::ListNetworkPeers {
            network_bucket: bucket_1.clone(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_a).await,
        ServerMessage::NetworkPeers {
            peers: vec![PeerEndpointEntry {
                node_id: key_b.node_id().to_hex(),
                e2ee_endpoints_blob: "blob-b".into(),
            }],
        }
    );

    // Cross-bucket isolation: C cannot query bucket_1, and listing bucket_2 returns empty.
    send_req(
        &mut peer_c,
        &ClientMessage::ListNetworkPeers {
            network_bucket: bucket_1.clone(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_c).await,
        ServerMessage::Error { .. }
    ));
    send_req(
        &mut peer_c,
        &ClientMessage::ListNetworkPeers {
            network_bucket: bucket_2,
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_c).await,
        ServerMessage::NetworkPeers { peers: vec![] }
    );

    // Spoofed PunchSync from C claiming to be A MUST be rejected.
    send_req(
        &mut peer_c,
        &ClientMessage::PunchSync {
            from_node_id: key_a.node_id().to_hex(),
            target_node_id: key_b.node_id().to_hex(),
            e2ee_envelope: "spoofed-from-c".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut peer_c).await,
        ServerMessage::Error { .. }
    ));
}

#[tokio::test]
async fn dual_port_reflector_binds_and_serves_probes() {
    let reflector = DualPortReflector::bind(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let p1 = reflector.primary_addr();
    let p2 = reflector.secondary_addr();
    let tasks = reflector.spawn_serve();

    let res = probe_dual_port_reflector(p1, p2, std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert!(res.same_mapping);
    assert_eq!(res.primary_mapped, res.local_addr);
    assert_eq!(res.nat_hint, core_nat::NatType::Open);

    reflector.shutdown();
    for t in tasks {
        let _ = t.await;
    }
}

#[tokio::test]
#[ignore = "Requires live VPS env vars: VEILMESH_LIVE_ADDR, VEILMESH_LIVE_PUBKEY, VEILMESH_LIVE_SHORT_ID, VEILMESH_LIVE_SNI"]
async fn live_vps_stealthtls_handshake_and_zero_knowledge_roundtrip() {
    let addr = std::env::var("VEILMESH_LIVE_ADDR").expect("VEILMESH_LIVE_ADDR required");
    let pub_hex = std::env::var("VEILMESH_LIVE_PUBKEY").expect("VEILMESH_LIVE_PUBKEY required");
    let short_hex =
        std::env::var("VEILMESH_LIVE_SHORT_ID").unwrap_or_else(|_| "766d73686f727431".into());
    let sni =
        std::env::var("VEILMESH_LIVE_SNI").unwrap_or_else(|_| "www.microsoft.com".into());

    let pub_bytes: [u8; 32] = hex::decode(pub_hex.trim())
        .expect("valid hex pubkey")
        .try_into()
        .expect("32-byte X25519 pubkey");
    let short_id: [u8; 8] = hex::decode(short_hex.trim())
        .expect("valid hex short_id")
        .try_into()
        .expect("8-byte short_id");

    let cli_cfg = StealthClientConfig {
        server_name: sni,
        server_public_key: pub_bytes,
        short_id,
        padding: PaddingScheme::default(),
    };

    let t0 = std::time::Instant::now();
    let tcp = TcpStream::connect(&addr).await.expect("tcp connect VPS");
    let tcp_ms = t0.elapsed().as_millis();

    let t1 = std::time::Instant::now();
    let mut stream = StealthStream::connect(tcp, &cli_cfg)
        .await
        .expect("StealthTLS v2 handshake to live VPS");
    let hs_ms = t1.elapsed().as_millis();

    let node = NodeKeyPair::generate();
    let root = RootKeyPair::generate();
    let now = current_unix_sec();

    let t2 = std::time::Instant::now();
    send_req(
        &mut stream,
        &signed_register(&node, "live-smoke-cipher-blob", 60, now),
    )
    .await;
    assert_eq!(recv_resp(&mut stream).await, ServerMessage::Ack);
    let reg_ms = t2.elapsed().as_millis();

    let net_id_hex = root.network_id().to_hex();
    send_req(
        &mut stream,
        &signed_policy_put(&root, 1, "live-smoke-policy-v1"),
    )
    .await;
    assert_eq!(recv_resp(&mut stream).await, ServerMessage::Ack);

    send_req(
        &mut stream,
        &ClientMessage::GetPolicySnapshot {
            network_id: net_id_hex.clone(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::PolicySnapshot {
            network_id: net_id_hex,
            epoch: 1,
            signed_e2ee_blob: "live-smoke-policy-v1".into(),
        }
    );

    send_req(
        &mut stream,
        &ClientMessage::MeshRelayRequest {
            target_node_id: node.node_id().to_hex(),
            payload: "blocked".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut stream).await, ServerMessage::RelayDisabled);

    println!(
        "LIVE_VPS_OK tcp_ms={tcp_ms} stealthtls_hs_ms={hs_ms} register_rtt_ms={reg_ms}"
    );
}

#[tokio::test]
async fn e2e_split_outbound_ssrf_guard_and_loopback_tcp_forward() {
    let fallback_addr = spawn_mock_fallback().await;

    // 1. Production mode (enable_split_outbound=true, allow_loopback_for_test=false)
    // must block private & loopback targets via SSRF guard.
    let sk_prod = StaticSecret::random_from_rng(OsRng);
    let pk_prod = PublicKey::from(&sk_prod).to_bytes();
    let short_id = *b"vmssrf01";

    let prod_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prod_addr = prod_listener.local_addr().unwrap();
    let prod_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk_prod.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: true,
    };
    tokio::spawn(async move {
        let _ = run_server(prod_listener, prod_cfg).await;
    });

    let prod_cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk_prod,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut prod_stream =
        StealthStream::connect(TcpStream::connect(prod_addr).await.unwrap(), &prod_cli_cfg)
            .await
            .unwrap();

    for blocked_host in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1"] {
        let envelope = serde_json::to_string(&SplitOutboundPayload {
            host: blocked_host.into(),
            port: 80,
            request_hex: hex::encode(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"),
        })
        .unwrap();
        send_req(
            &mut prod_stream,
            &ClientMessage::SplitOutboundRequest {
                request_id: format!("ssrf-{blocked_host}"),
                e2ee_envelope: envelope,
            },
        )
        .await;
        match recv_resp(&mut prod_stream).await {
            ServerMessage::Error { message } => {
                assert!(
                    message.contains("SSRF blocked"),
                    "expected SSRF blocked for {blocked_host}, got: {message}"
                );
            }
            other => panic!("expected SSRF error for {blocked_host}, got: {other:?}"),
        }
    }

    // 2. Test mode with allow_loopback_for_test=true forwards HTTP/TCP to loopback target.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut req_buf = [0u8; 512];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            if n > 0 {
                let body = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nLOOPBACK-TARGET!";
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            }
        }
    });

    let sk_test = StaticSecret::random_from_rng(OsRng);
    let pk_test = PublicKey::from(&sk_test).to_bytes();
    let test_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let test_srv_addr = test_listener.local_addr().unwrap();
    let test_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk_test.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: true,
    };
    tokio::spawn(async move {
        let _ = run_server_with_options(test_listener, test_cfg, true).await;
    });

    let test_cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk_test,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut test_stream =
        StealthStream::connect(TcpStream::connect(test_srv_addr).await.unwrap(), &test_cli_cfg)
            .await
            .unwrap();

    let envelope = serde_json::to_string(&SplitOutboundPayload {
        host: "127.0.0.1".into(),
        port: target_addr.port(),
        request_hex: hex::encode(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    })
    .unwrap();
    send_req(
        &mut test_stream,
        &ClientMessage::SplitOutboundRequest {
            request_id: "loopback-ok-1".into(),
            e2ee_envelope: envelope,
        },
    )
    .await;

    match recv_resp(&mut test_stream).await {
        ServerMessage::SplitOutboundResponse {
            request_id,
            response_hex,
            truncated,
        } => {
            assert_eq!(request_id, "loopback-ok-1");
            assert!(!truncated);
            let body = hex::decode(response_hex).unwrap();
            assert!(
                String::from_utf8_lossy(&body).ends_with("LOOPBACK-TARGET!"),
                "unexpected response body: {}",
                String::from_utf8_lossy(&body)
            );
        }
        other => panic!("expected SplitOutboundResponse, got: {other:?}"),
    }
}

#[tokio::test]
async fn e2e_dual_mode_policy_put_signed_document_json() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmpol001";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };
    tokio::spawn(async move {
        let _ = run_server(listener, cfg).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut stream =
        StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
            .await
            .unwrap();

    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let net_id_hex = net_id.to_hex();
    let root_pub_hex = hex::encode(root.public_key());

    let doc = PolicyDocument::new(net_id, 3, current_unix_sec());
    let signed = doc.sign(&root).unwrap();
    let signed_json = serde_json::to_string(&signed).unwrap();
    let sig_hex = hex::encode(signed.signature);

    // 1. Tampered JSON (1 byte changed in issued_at / epoch) MUST be rejected.
    let tampered_json = signed_json.replace("\"epoch\":3", "\"epoch\":4");
    send_req(
        &mut stream,
        &ClientMessage::PutPolicySnapshot {
            network_id: net_id_hex.clone(),
            epoch: 3,
            signed_e2ee_blob: tampered_json,
            root_pubkey_hex: root_pub_hex.clone(),
            signature_hex: sig_hex.clone(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut stream).await,
        ServerMessage::Error { .. }
    ));

    // 2. Epoch mismatch between envelope and document MUST be rejected.
    send_req(
        &mut stream,
        &ClientMessage::PutPolicySnapshot {
            network_id: net_id_hex.clone(),
            epoch: 9,
            signed_e2ee_blob: signed_json.clone(),
            root_pubkey_hex: root_pub_hex.clone(),
            signature_hex: sig_hex.clone(),
        },
    )
    .await;
    assert!(matches!(
        recv_resp(&mut stream).await,
        ServerMessage::Error { .. }
    ));

    // 3. Valid SignedPolicyDocument JSON succeeds with doc.signature_hex.
    send_req(
        &mut stream,
        &ClientMessage::PutPolicySnapshot {
            network_id: net_id_hex.clone(),
            epoch: 3,
            signed_e2ee_blob: signed_json.clone(),
            root_pubkey_hex: root_pub_hex,
            signature_hex: sig_hex,
        },
    )
    .await;
    assert_eq!(recv_resp(&mut stream).await, ServerMessage::Ack);

    // 4. GetPolicySnapshot returns the exact stored SignedPolicyDocument JSON.
    send_req(
        &mut stream,
        &ClientMessage::GetPolicySnapshot {
            network_id: net_id_hex.clone(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::PolicySnapshot {
            network_id: net_id_hex,
            epoch: 3,
            signed_e2ee_blob: signed_json,
        }
    );
}

#[tokio::test]
async fn e2e_split_stream_full_duplex_multi_turn() {
    let fallback_addr = spawn_mock_fallback().await;

    // Echo target server supporting multiple back-and-forth turns on a single TCP connection.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut reply = b"ECHO:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        if sock.write_all(&reply).await.is_err() {
                            break;
                        }
                        let _ = sock.flush().await;
                    }
                }
            }
        }
    });

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmstrm01";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: true,
    };
    tokio::spawn(async move {
        let _ = run_server_with_options(listener, cfg, true).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut stream =
        StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
            .await
            .unwrap();

    send_req(
        &mut stream,
        &ClientMessage::SplitStreamOpen {
            stream_id: 1,
            host: "127.0.0.1".into(),
            port: target_addr.port(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::SplitStreamOpened { stream_id: 1 }
    );

    for turn in 1..=4 {
        let payload = format!("ws-turn-{turn}");
        send_req(
            &mut stream,
            &ClientMessage::SplitStreamData {
                stream_id: 1,
                data_hex: hex::encode(payload.as_bytes()),
            },
        )
        .await;
        match recv_resp(&mut stream).await {
            ServerMessage::SplitStreamData {
                stream_id,
                data_hex,
            } => {
                assert_eq!(stream_id, 1);
                let got = hex::decode(data_hex).unwrap();
                assert_eq!(got, format!("ECHO:{payload}").as_bytes());
            }
            other => panic!("expected SplitStreamData on turn {turn}, got: {other:?}"),
        }
    }

    send_req(&mut stream, &ClientMessage::SplitStreamClose { stream_id: 1 }).await;
}

#[tokio::test]
async fn e2e_split_stream_large_payload_over_100kib() {
    let fallback_addr = spawn_mock_fallback().await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let total_len: usize = 128 * 1024;
    let expected: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();
    let expected_for_srv = expected.clone();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut received = vec![0u8; expected_for_srv.len()];
            if sock.read_exact(&mut received).await.is_ok() && received == expected_for_srv {
                let _ = sock.write_all(&received).await;
                let _ = sock.flush().await;
            }
            let _ = sock.shutdown().await;
        }
    });

    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmstrm02";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: true,
    };
    tokio::spawn(async move {
        let _ = run_server_with_options(listener, cfg, true).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut stream =
        StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
            .await
            .unwrap();

    send_req(
        &mut stream,
        &ClientMessage::SplitStreamOpen {
            stream_id: 7,
            host: "127.0.0.1".into(),
            port: target_addr.port(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::SplitStreamOpened { stream_id: 7 }
    );

    // Send 128 KiB in 16 KiB chunks (protocol frame limit).
    for chunk in expected.chunks(rendezvous_server::protocol::MAX_SPLIT_STREAM_CHUNK_BYTES) {
        send_req(
            &mut stream,
            &ClientMessage::SplitStreamData {
                stream_id: 7,
                data_hex: hex::encode(chunk),
            },
        )
        .await;
    }

    let mut fb = FrameBuffer::default();
    let mut received = Vec::with_capacity(total_len);
    loop {
        let msg: ServerMessage = loop {
            if let Some(m) = fb.try_pop().unwrap() {
                break m;
            }
            let chunk = stream.recv_data().await.unwrap().expect("expected stream frame");
            fb.push(&chunk);
        };
        match msg {
            ServerMessage::SplitStreamData {
                stream_id,
                data_hex,
            } => {
                assert_eq!(stream_id, 7);
                received.extend_from_slice(&hex::decode(data_hex).unwrap());
            }
            ServerMessage::SplitStreamClosed { stream_id, reason } => {
                assert_eq!(stream_id, 7);
                assert_eq!(reason, None);
                break;
            }
            other => panic!("unexpected message during large stream: {other:?}"),
        }
    }

    assert_eq!(received.len(), total_len);
    assert_eq!(received, expected);
}

#[tokio::test]
async fn e2e_split_stream_ssrf_blocked() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmstrm03";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: true,
    };
    tokio::spawn(async move {
        let _ = run_server(listener, cfg).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut stream =
        StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
            .await
            .unwrap();

    for (idx, blocked_host) in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1"]
        .iter()
        .enumerate()
    {
        let sid = (idx + 1) as u32;
        send_req(
            &mut stream,
            &ClientMessage::SplitStreamOpen {
                stream_id: sid,
                host: (*blocked_host).into(),
                port: 80,
            },
        )
        .await;
        match recv_resp(&mut stream).await {
            ServerMessage::SplitStreamClosed {
                stream_id,
                reason: Some(reason),
            } => {
                assert_eq!(stream_id, sid);
                assert!(
                    reason.contains("SSRF blocked"),
                    "expected SSRF blocked for {blocked_host}, got: {reason}"
                );
            }
            other => panic!("expected SplitStreamClosed SSRF error for {blocked_host}, got: {other:?}"),
        }
    }
}

#[tokio::test]
async fn e2e_split_stream_disabled_by_default() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmstrm04";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };
    tokio::spawn(async move {
        let _ = run_server(listener, cfg).await;
    });

    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: pk,
        short_id,
        padding: PaddingScheme {
            initial_packets: 0,
            ..PaddingScheme::default()
        },
    };
    let mut stream =
        StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
            .await
            .unwrap();

    send_req(
        &mut stream,
        &ClientMessage::SplitStreamOpen {
            stream_id: 1,
            host: "127.0.0.1".into(),
            port: 80,
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::SplitOutboundDisabled
    );

    send_req(
        &mut stream,
        &ClientMessage::SplitStreamData {
            stream_id: 1,
            data_hex: hex::encode(b"ping"),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::SplitOutboundDisabled
    );

    send_req(&mut stream, &ClientMessage::SplitStreamClose { stream_id: 1 }).await;
    assert_eq!(
        recv_resp(&mut stream).await,
        ServerMessage::SplitOutboundDisabled
    );
}
