use core_identity::{NodeKeyPair, RootKeyPair};
use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthServerConfig, StealthStream};
use rand::rngs::OsRng;
use rendezvous_server::{
    current_unix_sec, encode_frame, policy_put_digest, registration_digest, run_server,
    ClientMessage, FrameBuffer, RendezvousConfig, ServerMessage,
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
    let node_id = key.node_id();
    let digest = registration_digest(&node_id, ts, blob);
    let sig = key.sign(&digest);
    ClientMessage::RegisterEndpoints {
        node_id: node_id.to_hex(),
        e2ee_endpoints_blob: blob.into(),
        ttl_sec,
        timestamp_sec: ts,
        signature_hex: hex::encode(sig),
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
