use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthServerConfig, StealthStream};
use rand::rngs::OsRng;
use rendezvous_server::{
    encode_frame, run_server, ClientMessage, FrameBuffer, RendezvousConfig, ServerMessage,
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

#[tokio::test]
async fn e2e_rendezvous_signaling_mailbox_relay_guard_and_probe_fallback() {
    let fallback_addr = spawn_mock_fallback().await;
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    let short_id = *b"vmshort1";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(sk.to_bytes(), short_id, fallback_addr),
        allow_mesh_relay: false,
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

    // Concurrent active probe must get exact mock real site response.
    let mut probe = TcpStream::connect(srv_addr).await.unwrap();
    probe
        .write_all(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut probe_resp = Vec::new();
    probe.read_to_end(&mut probe_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&probe_resp).ends_with("MOCK-REAL-SITE"));

    // Two clients connect over StealthTLS.
    let mut peer_a = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();
    let mut peer_b = StealthStream::connect(TcpStream::connect(srv_addr).await.unwrap(), &cli_cfg)
        .await
        .unwrap();

    // Register both peers with opaque E2EE blobs.
    send_req(
        &mut peer_a,
        &ClientMessage::RegisterEndpoints {
            node_id: "node-a".into(),
            e2ee_endpoints_blob: "cipher-ep-a".into(),
            ttl_sec: 120,
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);

    send_req(
        &mut peer_b,
        &ClientMessage::RegisterEndpoints {
            node_id: "node-b".into(),
            e2ee_endpoints_blob: "cipher-ep-b".into(),
            ttl_sec: 120,
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_b).await, ServerMessage::Ack);

    // Query peer B from A.
    send_req(
        &mut peer_a,
        &ClientMessage::QueryPeer {
            target_node_id: "node-b".into(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_a).await,
        ServerMessage::PeerEndpoints {
            node_id: "node-b".into(),
            e2ee_endpoints_blob: "cipher-ep-b".into(),
        }
    );

    // Live PunchSync blind forwarding from A -> B.
    send_req(
        &mut peer_a,
        &ClientMessage::PunchSync {
            from_node_id: "node-a".into(),
            target_node_id: "node-b".into(),
            e2ee_envelope: "punch-now-cipher".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);
    assert_eq!(
        recv_resp(&mut peer_b).await,
        ServerMessage::PunchDeliver {
            from_node_id: "node-a".into(),
            e2ee_envelope: "punch-now-cipher".into(),
        }
    );

    // Policy snapshot mailbox with monotonic epoch protection.
    send_req(
        &mut peer_a,
        &ClientMessage::PutPolicySnapshot {
            network_id: "net-1".into(),
            epoch: 2,
            signed_e2ee_blob: "policy-v2".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::Ack);

    send_req(
        &mut peer_a,
        &ClientMessage::PutPolicySnapshot {
            network_id: "net-1".into(),
            epoch: 1,
            signed_e2ee_blob: "policy-v1-stale".into(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_a).await,
        ServerMessage::StaleEpoch { current_epoch: 2 }
    );

    send_req(
        &mut peer_b,
        &ClientMessage::GetPolicySnapshot {
            network_id: "net-1".into(),
        },
    )
    .await;
    assert_eq!(
        recv_resp(&mut peer_b).await,
        ServerMessage::PolicySnapshot {
            network_id: "net-1".into(),
            epoch: 2,
            signed_e2ee_blob: "policy-v2".into(),
        }
    );

    // Mesh relay must be explicitly rejected when allow_mesh_relay=false.
    send_req(
        &mut peer_a,
        &ClientMessage::MeshRelayRequest {
            target_node_id: "node-b".into(),
            payload: "blocked".into(),
        },
    )
    .await;
    assert_eq!(recv_resp(&mut peer_a).await, ServerMessage::RelayDisabled);
}
