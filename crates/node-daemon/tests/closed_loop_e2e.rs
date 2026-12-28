//! Full closed-loop E2E verification across all VeilMesh layers (Windows loopback, zero manual steps).
//!
//! Covers:
//! - Loop 1: Domestic P2P + DualPortReflector + ObfUDP handshake with junk packets + replay rejection
//! - Loop 2: Symmetric NAT4 -> domestic OpenWrt multi-hop relay (never touches OverseasRendezvous)
//! - Loop 3: Panel Web API + signed PolicyDocument switch to OpenWrt exit + rollback 409 + fw4 ruleset
//! - Loop 4: Cross-border split-routing (FakeIpPool + SplitRuleSet + StealthOutboundBridge) over
//!           real StealthStream + rendezvous-server active-probe transparent fallback
//! - Loop 5: Cross-layer parity (core-ffi C-ABI lifecycle + MockTun bidirectional dual-stack transfer)

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use veilmesh_ffi::{
    vm_engine_create, vm_engine_free, vm_engine_memory_stats, vm_engine_set_exit_node,
    vm_engine_start, vm_engine_status_json, vm_engine_stop, vm_string_free, VmMemoryStats, VM_OK,
};
use core_identity::{
    ExitMode, NodeEntry, NodeKeyPair, NodeRole, PolicyDocument, RootKeyPair, VirtualAddrs,
};
use core_mesh::{LinkMetrics, MeshRouter, NodeClass};
use core_nat::{probe_dual_port_reflector, DualPortReflector, NatType, PunchCapabilities, PunchStateMachine};
use core_netstack::{
    FakeIpPool, MuxFrame, MuxFrameKind, MuxProto, NetstackError, OutboundMux, RouteAction,
    SplitRuleSet, StealthOutboundBridge, StealthRecordTransport,
};
use core_obfudp::{respond_handshake, FrameType, InitiatorHandshake, ObfConfig, ObfUdpError};
use core_stealthtls::{
    AcceptOutcome, PaddingScheme, StealthClientConfig, StealthServerConfig, StealthStream,
};
use core_tun::{mock_tun_pair, TunConfig, TunDevice};
use node_daemon::{
    generate_fw4_ruleset, generate_fw4_teardown, serve_http, DaemonConfig, DaemonState, Fw4Config,
};
use rand::rngs::OsRng;
use rendezvous_server::{
    decode_frame, encode_frame, run_server, ClientMessage, RendezvousConfig, ServerMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use x25519_dalek::{PublicKey, StaticSecret};

fn gen_x25519() -> ([u8; 32], [u8; 32]) {
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk).to_bytes();
    (sk.to_bytes(), pk)
}

async fn http_exchange(addr: SocketAddr, request: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect http");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write http request");
    stream.flush().await.expect("flush http request");
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .expect("read http response");
    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, head.to_string(), body.to_string())
}

async fn spawn_mock_real_site() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let body = format!("MOCK-REAL-WEBSITE-OK:{n}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    addr
}

struct StealthStreamAdapter {
    inner: StealthStream,
    /// Buffers raw bytes across AnyTLS chunks so `MuxFrame` decoding never sees partial records.
    buf: Vec<u8>,
}

impl StealthStreamAdapter {
    fn new(inner: StealthStream) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }
}

impl StealthRecordTransport for StealthStreamAdapter {
    async fn send_data(&mut self, data: &[u8]) -> Result<(), NetstackError> {
        self.inner
            .send_data(data)
            .await
            .map_err(|e| NetstackError::Io(e.to_string()))
    }

    async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, NetstackError> {
        loop {
            if self.buf.len() >= core_netstack::MUX_HEADER_LEN {
                let payload_len = u16::from_be_bytes([self.buf[6], self.buf[7]]) as usize;
                let frame_len = core_netstack::MUX_HEADER_LEN + payload_len;
                if self.buf.len() >= frame_len {
                    let frame: Vec<u8> = self.buf.drain(..frame_len).collect();
                    return Ok(Some(frame));
                }
            }
            match self
                .inner
                .recv_data()
                .await
                .map_err(|e| NetstackError::Io(e.to_string()))?
            {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => return Ok(None),
            }
        }
    }

    async fn send_close(&mut self) -> Result<(), NetstackError> {
        self.inner
            .send_close()
            .await
            .map_err(|e| NetstackError::Io(e.to_string()))
    }
}

// ============================================================================
// Loop 1: Domestic P2P + Dual-Port Reflector + ObfUDP + Replay Rejection
// ============================================================================
#[tokio::test]
async fn loop1_domestic_p2p_reflector_and_obfudp_replay_protection() {
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let reflector = DualPortReflector::bind(bind_addr, bind_addr)
        .await
        .expect("bind dual-port reflector");
    let r_primary = reflector.primary_addr();
    let r_secondary = reflector.secondary_addr();
    assert_ne!(r_primary.port(), r_secondary.port());
    let serve_handles = reflector.spawn_serve();

    let reflection = probe_dual_port_reflector(r_primary, r_secondary, Duration::from_secs(2))
        .await
        .expect("probe dual-port reflector");
    assert_eq!(reflection.primary_mapped.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        reflection.secondary_mapped.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    reflector.shutdown();
    for h in serve_handles {
        let _ = h.await;
    }

    // ObfUDP session over loopback with junk packets + replay rejection.
    let psk = [0x5Au8; 32];
    let cfg = ObfConfig::derive_from_psk(&psk);
    let (s_i_sk, _s_i_pk) = gen_x25519();
    let (s_r_sk, s_r_pk) = gen_x25519();

    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let srv_cfg = cfg.clone();
    let srv = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            if n >= 4 && buf[..4] == srv_cfg.h1 {
                let (msg2, mut sess, _) =
                    respond_handshake(srv_cfg.clone(), psk, s_r_sk, &buf[..n]).expect("respond");
                server.send_to(&msg2, peer).await.unwrap();

                let (n2, _) = server.recv_from(&mut buf).await.unwrap();
                let first_pkt = buf[..n2].to_vec();
                let (ft, pt) = sess.decrypt_frame(&first_pkt).expect("decrypt valid frame");
                assert_eq!(ft, FrameType::IpPacket);
                assert_eq!(pt, b"veilmesh-loop1-ip-frame");

                // Receive replayed copy and verify hard rejection.
                let (n3, _) = server.recv_from(&mut buf).await.unwrap();
                let replay_err = sess.decrypt_frame(&buf[..n3]);
                assert!(matches!(replay_err, Err(ObfUdpError::ReplayDetected)));
                break;
            }
        }
    });

    for junk in cfg.generate_junk_packets() {
        client.send_to(&junk, server_addr).await.unwrap();
    }
    let (init, msg1) = InitiatorHandshake::initiate(cfg, psk, s_i_sk, s_r_pk).unwrap();
    client.send_to(&msg1, server_addr).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = client.recv_from(&mut buf).await.unwrap();
    let mut cli_sess = init.finish(&buf[..n]).unwrap();
    let frame = cli_sess
        .encrypt_frame(FrameType::IpPacket, b"veilmesh-loop1-ip-frame")
        .unwrap();
    client.send_to(&frame, server_addr).await.unwrap();
    // Send exact replay.
    client.send_to(&frame, server_addr).await.unwrap();

    srv.await.unwrap();
}

// ============================================================================
// Loop 2: Symmetric NAT4 -> Domestic OpenWrt Multi-Hop Relay
// ============================================================================
#[tokio::test]
async fn loop2_symmetric_nat4_routes_via_domestic_openwrt_never_overseas() {
    let peer_a = NodeKeyPair::generate().node_id();
    let peer_b = NodeKeyPair::generate().node_id();
    let openwrt_relay = NodeKeyPair::generate().node_id();
    let overseas_rdv = NodeKeyPair::generate().node_id();

    let mut sm = PunchStateMachine::new(
        PunchCapabilities {
            has_ipv6_pair: false,
            local_nat: NatType::SymmetricRandom,
            remote_nat: NatType::SymmetricRandom,
            tcp_sim_open_supported: false,
            has_domestic_relay: true,
        },
        3,
    );
    assert_eq!(
        sm.start(),
        Some(core_nat::PunchStrategy::DomesticMultiHopRelay)
    );

    let mut router = MeshRouter::new(peer_a);
    router.set_node_class(peer_a, NodeClass::DomesticPeer);
    router.set_node_class(peer_b, NodeClass::DomesticPeer);
    router.set_node_class(openwrt_relay, NodeClass::DomesticRelay);
    router.set_node_class(overseas_rdv, NodeClass::OverseasRendezvous);

    // Direct edge exists in graph but is excluded as failed.
    router.upsert_bidirectional_link(
        peer_a,
        peer_b,
        LinkMetrics {
            rtt_ms: 15,
            loss_bps: 10000,
            direct: true,
        },
    );
    // Overseas rendezvous offers a deceptively low-latency link — MUST NEVER be selected!
    router.upsert_bidirectional_link(peer_a, overseas_rdv, LinkMetrics::relay(5, 0));
    router.upsert_bidirectional_link(overseas_rdv, peer_b, LinkMetrics::relay(5, 0));
    // Domestic OpenWrt relay path.
    router.upsert_bidirectional_link(peer_a, openwrt_relay, LinkMetrics::relay(18, 0));
    router.upsert_bidirectional_link(openwrt_relay, peer_b, LinkMetrics::relay(22, 0));

    let path = router
        .select_domestic_path(&peer_b, true)
        .expect("must find domestic OpenWrt relay path");
    assert_eq!(path.next_hop, openwrt_relay);
    assert_eq!(path.hops, 2);
    assert!(!path.path.contains(&overseas_rdv));
    assert_eq!(path.path, vec![peer_a, openwrt_relay, peer_b]);
}

// ============================================================================
// Loop 3: Panel API + Signed Policy Switch to OpenWrt Exit + fw4 Validation
// ============================================================================
#[tokio::test]
async fn loop3_panel_api_signed_policy_rollback_guard_and_fw4_ruleset() {
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let openwrt = NodeKeyPair::generate();
    let client = NodeKeyPair::generate();

    let panel_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("apps")
        .join("panel-web")
        .canonicalize()
        .expect("apps/panel-web directory must exist");

    let cfg = DaemonConfig {
        panel_dir: Some(panel_dir),
        so_mark: 0x564D,
        dry_run_fw4: true,
        ..DaemonConfig::default()
    };
    let state = DaemonState::new_with_root(&cfg, root.public_key());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    // 1. GET /api/health
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/health HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let health_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health_json["app"], "veilmesh");
    assert_eq!(health_json["status"], "ok");

    // 2. GET /index.html
    let (code, hdr, body) = http_exchange(
        api_addr,
        &format!("GET /index.html HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    assert!(hdr.to_ascii_lowercase().contains("text/html"));
    assert!(body.contains("VeilMesh"));

    // 3. Reject path traversal (/../Cargo.toml)
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!("GET /../Cargo.toml HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert!(code == 403 || code == 400);

    // 4. POST /api/policy epoch 1 (builtin_split)
    let mut doc1 = PolicyDocument::new(net_id, 1, 1_700_000_001);
    doc1.nodes.push(NodeEntry {
        node_id: openwrt.node_id(),
        x25519_pub: openwrt.x25519_public(),
        name: "openwrt-home".into(),
        roles: vec![NodeRole::ExitNode, NodeRole::Relay],
    });
    doc1.nodes.push(NodeEntry {
        node_id: client.node_id(),
        x25519_pub: client.x25519_public(),
        name: "win11-dev".into(),
        roles: vec![NodeRole::Client],
    });
    doc1.exit_policy.exit_mode = ExitMode::BuiltinSplit;
    let signed1 = doc1.sign(&root).unwrap();
    let payload1 = serde_json::to_string(&signed1).unwrap();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload1.len(),
            payload1
        ),
    )
    .await;
    assert_eq!(code, 200, "epoch 1 apply failed: {body}");

    // 5. POST /api/policy epoch 2 (switch to OpenWrt openwrt_passthrough + follow_exit_dns)
    let mut doc2 = doc1.clone();
    doc2.epoch = 2;
    doc2.issued_at = 1_700_000_002;
    doc2.exit_policy.default_exit_node = Some(openwrt.node_id());
    doc2.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    doc2.dns_policy.follow_exit_dns = true;
    doc2.dns_policy.upstream_dns = Some("100.64.0.1:53".into());
    let signed2 = doc2.sign(&root).unwrap();
    let payload2 = serde_json::to_string(&signed2).unwrap();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload2.len(),
            payload2
        ),
    )
    .await;
    assert_eq!(code, 200, "epoch 2 apply failed: {body}");
    let applied2: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(applied2["epoch"], 2);
    assert_eq!(applied2["exit_mode"], "openwrt_passthrough");
    assert_eq!(applied2["follow_exit_dns"], true);
    assert_eq!(applied2["default_exit_node"], openwrt.node_id().to_hex());

    // 6. Reject stale epoch 1 rollback with 409 Conflict
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload1.len(),
            payload1
        ),
    )
    .await;
    assert_eq!(code, 409, "stale epoch rollback must return 409 Conflict");

    // 7. Reject tampered signature with 400 Bad Request
    let mut tampered = signed2.clone();
    tampered.document.epoch = 3;
    let payload_tampered = serde_json::to_string(&tampered).unwrap();
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload_tampered.len(),
            payload_tampered
        ),
    )
    .await;
    assert_eq!(code, 400, "tampered policy must return 400 Bad Request");

    // 8. Validate OpenWrt fw4 ruleset and atomic teardown.
    let fw4_cfg = Fw4Config::openwrt_default(0x564D, ExitMode::OpenwrtPassthrough);
    let ruleset = generate_fw4_ruleset(&fw4_cfg);
    let teardown = generate_fw4_teardown(&fw4_cfg);
    assert!(ruleset.contains("table inet veilmesh"));
    assert!(ruleset.contains("0x564d"));
    assert!(ruleset.contains("masquerade"));
    assert!(ruleset.contains("maxseg size set rt mtu"));
    assert_eq!(teardown.trim(), "delete table inet veilmesh");

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

// ============================================================================
// Loop 4: Cross-Border Split-Routing + StealthTLS Mux + Active-Probe Fallback
// ============================================================================
#[tokio::test]
async fn loop4_split_routing_stealth_mux_and_active_probe_fallback() {
    // 1. FakeIP + SplitRuleSet routing decision
    let mut fakeip = FakeIpPool::new(16).unwrap();
    let ip_foreign = fakeip.allocate("www.google.com");
    let ip_cn = fakeip.allocate("www.qq.com");
    let mut rules = SplitRuleSet::new(RouteAction::Direct);
    rules.add_domain_suffix("google.com", RouteAction::StealthOutbound);
    rules.add_domain_suffix("qq.com", RouteAction::Direct);

    assert_eq!(
        rules.classify(fakeip.lookup_domain(ip_foreign).as_deref(), Some(IpAddr::V4(ip_foreign))),
        RouteAction::StealthOutbound
    );
    assert_eq!(
        rules.classify(fakeip.lookup_domain(ip_cn).as_deref(), Some(IpAddr::V4(ip_cn))),
        RouteAction::Direct
    );

    // 2. Real rendezvous-server with mock real website fallback
    let real_site = spawn_mock_real_site().await;
    let (srv_sk, srv_pk) = gen_x25519();
    let short_id = *b"vmshort1";
    let rdv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_listener.local_addr().unwrap();
    let rdv_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(srv_sk, short_id, real_site),
        allow_mesh_relay: false,
    };
    tokio::spawn(async move {
        let _ = run_server(rdv_listener, rdv_cfg).await;
    });

    // 3. Authenticated rendezvous signaling round-trip + concurrent active probe fallback
    let cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: srv_pk,
        short_id,
        padding: PaddingScheme::default(),
    };
    let cli_tcp = TcpStream::connect(rdv_addr).await.unwrap();
    let mut cli_stream = StealthStream::connect(cli_tcp, &cli_cfg).await.unwrap();
    let reg = encode_frame(&ClientMessage::RegisterEndpoints {
        node_id: "node-loop4".into(),
        e2ee_endpoints_blob: "blob".into(),
        ttl_sec: 60,
    })
    .unwrap();
    cli_stream.send_data(&reg).await.unwrap();
    let resp_raw = cli_stream.recv_data().await.unwrap().expect("rdv response");
    let resp: ServerMessage = decode_frame(&resp_raw).unwrap();
    assert!(matches!(resp, ServerMessage::Ack));
    let _ = cli_stream.send_close().await;

    // Concurrent plain HTTP active probe MUST transparently receive the mock real site!
    let (code, _hdr, body) = http_exchange(
        rdv_addr,
        "GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    assert!(body.starts_with("MOCK-REAL-WEBSITE-OK:"));

    // 4. L4 StealthOutboundBridge mux round-trip over a real StealthStream
    let (mux_sk, mux_pk) = gen_x25519();
    let mux_srv_cfg = StealthServerConfig::new(mux_sk, short_id, real_site);
    let mux_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mux_addr = mux_listener.local_addr().unwrap();

    let mux_srv = tokio::spawn(async move {
        let (tcp, _) = mux_listener.accept().await.unwrap();
        let AcceptOutcome::Authenticated(stream) =
            StealthStream::accept_or_fallback(tcp, &mux_srv_cfg)
                .await
                .unwrap()
        else {
            panic!("expected authenticated mux stream");
        };
        let mut adapter = StealthStreamAdapter::new(stream);
        let open_raw = adapter.recv_data().await.unwrap().expect("open frame");
        let open = MuxFrame::decode(&open_raw).unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        assert_eq!(open.proto, MuxProto::Tcp);
        assert_eq!(open.payload, b"www.google.com:443");

        let data_raw = adapter.recv_data().await.unwrap().expect("data frame");
        let data = MuxFrame::decode(&data_raw).unwrap();
        assert_eq!(data.kind, MuxFrameKind::Data);
        assert_eq!(data.payload, b"mux-ping-payload");

        let reply = MuxFrame::data(data.stream_id, MuxProto::Tcp, b"mux-pong-payload".to_vec());
        adapter.send_data(&reply.encode().unwrap()).await.unwrap();
        let _ = adapter.send_close().await;
    });

    let mux_cli_cfg = StealthClientConfig {
        server_name: "www.example.com".into(),
        server_public_key: mux_pk,
        short_id,
        padding: PaddingScheme::default(),
    };
    let mux_cli_tcp = TcpStream::connect(mux_addr).await.unwrap();
    let mux_cli_stream = StealthStream::connect(mux_cli_tcp, &mux_cli_cfg)
        .await
        .unwrap();
    let bridge = StealthOutboundBridge::new(StealthStreamAdapter::new(mux_cli_stream));

    let (stream_id, mut rx) = bridge
        .open_stream(MuxProto::Tcp, "www.google.com:443")
        .await
        .unwrap();
    bridge
        .send_stream_data(stream_id, MuxProto::Tcp, b"mux-ping-payload".to_vec())
        .await
        .unwrap();
    let pumped = bridge.pump_once().await.unwrap().expect("pumped mux reply");
    assert_eq!(pumped.stream_id, stream_id);
    let reply = rx.recv().await.expect("stream channel reply");
    assert_eq!(reply.payload, b"mux-pong-payload");
    bridge.shutdown().await.unwrap();
    mux_srv.await.unwrap();
}

// ============================================================================
// Loop 5: Cross-Layer Parity (core-ffi C-ABI + MockTun Dual-Stack Transfer)
// ============================================================================
#[tokio::test]
async fn loop5_ffi_lifecycle_and_mock_tun_dual_stack_parity() {
    // 1. core-ffi C-ABI lifecycle inside unified workspace
    let cfg_json =
        CString::new(r#"{"node_name":"e2e-ffi-node","packet_pool_capacity":128}"#).unwrap();
    let exit_hex = CString::new("aa".repeat(32)).unwrap();
    unsafe {
        let handle = vm_engine_create(cfg_json.as_ptr());
        assert!(!handle.is_null());

        assert_eq!(vm_engine_set_exit_node(handle, exit_hex.as_ptr()), VM_OK);
        assert_eq!(vm_engine_start(handle), VM_OK);

        let status_ptr = vm_engine_status_json(handle);
        assert!(!status_ptr.is_null());
        let status_str = CStr::from_ptr(status_ptr).to_str().unwrap();
        let status_val: serde_json::Value = serde_json::from_str(status_str).unwrap();
        assert_eq!(status_val["state"], "running");
        assert_eq!(status_val["node_name"], "e2e-ffi-node");
        vm_string_free(status_ptr);

        let mut stats = VmMemoryStats::default();
        assert_eq!(vm_engine_memory_stats(handle, &mut stats), VM_OK);
        assert_eq!(stats.pool_capacity_slots, 128);
        assert!(stats.pool_budget_bytes < stats.target_rss_limit_bytes);

        assert_eq!(vm_engine_stop(handle), VM_OK);
        vm_engine_free(handle);
        // Double-free must be a safe no-op guarded by the handle registry.
        vm_engine_free(handle);
    }

    // 2. MockTun pair dual-stack packet transfer & clean shutdown
    let root = RootKeyPair::generate();
    let node_a = NodeKeyPair::generate();
    let node_b = NodeKeyPair::generate();
    let addrs_a = VirtualAddrs::derive(&root.network_id(), &node_a.node_id());
    let addrs_b = VirtualAddrs::derive(&root.network_id(), &node_b.node_id());
    let tun_cfg_a = TunConfig::with_dual_stack("vm-e2e-a", addrs_a.ipv4, 10, addrs_a.ipv6, 64);
    let tun_cfg_b = TunConfig::with_dual_stack("vm-e2e-b", addrs_b.ipv4, 10, addrs_b.ipv6, 64);
    tun_cfg_a.validate().unwrap();
    tun_cfg_b.validate().unwrap();

    let (mut tun_a, mut tun_b) = mock_tun_pair(tun_cfg_a.clone(), tun_cfg_b, 8).unwrap();
    let tun_cfg = tun_cfg_a;
    let mut pkt_v4 = vec![0u8; 40];
    pkt_v4[0] = 0x45; // IPv4 header
    let mut pkt_v6 = vec![0u8; 60];
    pkt_v6[0] = 0x60; // IPv6 header

    tun_a.write_packet(&pkt_v4).await.unwrap();
    tun_b.write_packet(&pkt_v6).await.unwrap();

    let mut rx_buf = vec![0u8; tun_cfg.mtu];
    let n_v4 = tun_b.read_packet(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n_v4], pkt_v4.as_slice());
    let n_v6 = tun_a.read_packet(&mut rx_buf).await.unwrap();
    assert_eq!(&rx_buf[..n_v6], pkt_v6.as_slice());

    tun_a.shutdown().await.unwrap();
    assert!(tun_b.read_packet(&mut rx_buf).await.is_err());
}
