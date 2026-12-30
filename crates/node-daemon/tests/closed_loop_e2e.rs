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
    sign_invite, ExitMode, NodeEntry, NodeKeyPair, NodeRole, PolicyDocument, RootKeyPair,
    SplitRouteRule, SubnetRouteRule, VirtualAddrs,
};
use core_mesh::{LinkMetrics, MeshRouter, NodeClass};
use core_nat::{probe_dual_port_reflector, DualPortReflector, NatType, PunchCapabilities, PunchStateMachine};
use core_netstack::{
    FakeIpPool, MuxFrame, MuxFrameKind, MuxProto, NetstackError, OutboundMux, RouteAction,
    SplitRuleSet, StealthOutboundBridge, StealthRecordReader, StealthRecordWriter,
};
use core_obfudp::{respond_handshake, FrameType, InitiatorHandshake, ObfConfig, ObfUdpError, SessionTable};
use core_stealthtls::{
    AcceptOutcome, PaddingScheme, StealthClientConfig, StealthReader, StealthServerConfig,
    StealthStream, StealthWriter,
};
use core_tun::{create_marked_udp_socket, mock_tun_pair, TunConfig, TunDevice};
use node_daemon::{
    generate_fw4_ruleset, generate_fw4_teardown, run_openwrt_doctor, serve_http, DaemonConfig,
    DaemonRuntime, DaemonState, DoctorStatus, Fw4Config, RuntimeMetrics, SharedDataPlane,
};
use rand::rngs::OsRng;
use rendezvous_server::{
    current_unix_sec, decode_frame, encode_frame, policy_put_digest, registration_digest,
    run_server, ClientMessage, RendezvousConfig, ServerMessage,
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

fn is_unprivileged_so_mark_err(err: &core_tun::TunError) -> bool {
    let msg = err.to_string();
    msg.contains("Operation not permitted") || msg.contains("CAP_NET_ADMIN")
}

/// Bind a loopback UDP socket with `SO_MARK` when permitted, falling back to unmarked
/// loopback on unprivileged Linux containers (such as GitHub Actions `ubuntu-latest`).
fn bind_test_udp_socket(label: &str) -> UdpSocket {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    match create_marked_udp_socket(addr, Some(0x564D)) {
        Ok(sock) => sock,
        Err(err) if cfg!(target_os = "linux") && is_unprivileged_so_mark_err(&err) => {
            create_marked_udp_socket(addr, None).expect(label)
        }
        Err(err) => panic!("{label}: {err:?}"),
    }
}

/// Return `Some(mark)` when `SO_MARK` is supported in the current privilege context,
/// or `None` on unprivileged Linux runners without `CAP_NET_ADMIN`.
fn test_optional_so_mark(mark: u32) -> Option<u32> {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    match create_marked_udp_socket(addr, Some(mark)) {
        Ok(_) => Some(mark),
        Err(err) if cfg!(target_os = "linux") && is_unprivileged_so_mark_err(&err) => None,
        Err(_) => Some(mark),
    }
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

struct StealthReaderAdapter {
    inner: StealthReader,
    /// Buffers raw bytes across AnyTLS chunks so `MuxFrame` decoding never sees partial records.
    buf: Vec<u8>,
}

impl StealthReaderAdapter {
    fn new(inner: StealthReader) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }
}

impl StealthRecordReader for StealthReaderAdapter {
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
}

struct StealthWriterAdapter {
    inner: StealthWriter,
}

impl StealthWriterAdapter {
    fn new(inner: StealthWriter) -> Self {
        Self { inner }
    }
}

impl StealthRecordWriter for StealthWriterAdapter {
    async fn send_data(&mut self, data: &[u8]) -> Result<(), NetstackError> {
        self.inner
            .send_data(data)
            .await
            .map_err(|e| NetstackError::Io(e.to_string()))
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
            if srv_cfg.matches_h1(&buf[..n]) {
                let (msg2, mut sess, _) =
                    respond_handshake(srv_cfg.clone(), psk, s_r_sk, 42, &buf[..n]).expect("respond");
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
    let (init, msg1) = InitiatorHandshake::initiate(cfg, psk, s_i_sk, s_r_pk, 7).unwrap();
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
        enable_split_outbound: false,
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
    let peer_key = NodeKeyPair::generate();
    let peer_id = peer_key.node_id();
    let reg_ts = current_unix_sec();
    let reg_blob = "blob";
    let reg_sig = peer_key.sign(&registration_digest(&peer_id, reg_ts, reg_blob));
    let reg = encode_frame(&ClientMessage::RegisterEndpoints {
        node_id: peer_id.to_hex(),
        e2ee_endpoints_blob: reg_blob.into(),
        ttl_sec: 60,
        timestamp_sec: reg_ts,
        signature_hex: hex::encode(reg_sig),
        network_bucket: None,
    })
    .unwrap();
    cli_stream.send_data(&reg).await.unwrap();
    let resp_raw = cli_stream.recv_data().await.unwrap().expect("rdv response");
    let resp: ServerMessage = decode_frame(&resp_raw).unwrap();
    assert!(matches!(resp, ServerMessage::Ack));

    let root_key = RootKeyPair::generate();
    let net_id = root_key.network_id();
    let pol_blob = "e2ee-policy-epoch-1";
    let pol_sig = root_key.sign(&policy_put_digest(&net_id, 1, pol_blob));
    let pol_put = encode_frame(&ClientMessage::PutPolicySnapshot {
        network_id: net_id.to_hex(),
        epoch: 1,
        signed_e2ee_blob: pol_blob.into(),
        root_pubkey_hex: hex::encode(root_key.public_key()),
        signature_hex: hex::encode(pol_sig),
    })
    .unwrap();
    cli_stream.send_data(&pol_put).await.unwrap();
    let pol_resp_raw = cli_stream.recv_data().await.unwrap().expect("policy put response");
    let pol_resp: ServerMessage = decode_frame(&pol_resp_raw).unwrap();
    assert!(matches!(pol_resp, ServerMessage::Ack));
    let _ = cli_stream.send_close().await;

    // Concurrent plain HTTP active probe MUST transparently receive the mock real site!
    let (code, _hdr, body) = http_exchange(
        rdv_addr,
        "GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    assert!(body.starts_with("MOCK-REAL-WEBSITE-OK:"));

    // 4. L4 StealthOutboundBridge mux round-trip over a real split StealthStream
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
        let (srv_reader, srv_writer) = stream.into_split();
        let mut reader = StealthReaderAdapter::new(srv_reader);
        let mut writer = StealthWriterAdapter::new(srv_writer);
        let open_raw = reader.recv_data().await.unwrap().expect("open frame");
        let open = MuxFrame::decode(&open_raw).unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        assert_eq!(open.proto, MuxProto::Tcp);
        assert_eq!(open.payload, b"www.google.com:443");

        let data_raw = reader.recv_data().await.unwrap().expect("data frame");
        let data = MuxFrame::decode(&data_raw).unwrap();
        assert_eq!(data.kind, MuxFrameKind::Data);
        assert_eq!(data.payload, b"mux-ping-payload");

        let reply = MuxFrame::data(data.stream_id, MuxProto::Tcp, b"mux-pong-payload".to_vec());
        writer.send_data(&reply.encode().unwrap()).await.unwrap();
        let _ = writer.send_close().await;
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
    let (cli_reader, cli_writer) = mux_cli_stream.into_split();
    let bridge = StealthOutboundBridge::new(
        StealthReaderAdapter::new(cli_reader),
        StealthWriterAdapter::new(cli_writer),
    );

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

// ============================================================================
// Helper: Establish a paired v2 ObfUDP TransportSession over memory
// ============================================================================
fn establish_v2_pair(
    cfg: &ObfConfig,
    psk: [u8; 32],
    idx_a: u32,
    idx_b: u32,
) -> (core_obfudp::TransportSession, core_obfudp::TransportSession) {
    let (a_sk, _a_pk) = gen_x25519();
    let (b_sk, b_pk) = gen_x25519();
    let (init, msg1) =
        InitiatorHandshake::initiate(cfg.clone(), psk, a_sk, b_pk, idx_a).expect("initiate v2");
    let (msg2, sess_b, _) =
        respond_handshake(cfg.clone(), psk, b_sk, idx_b, &msg1).expect("respond v2");
    let sess_a = init.finish(&msg2).expect("finish v2");
    (sess_a, sess_b)
}

fn make_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5 (20B)
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

// ============================================================================
// Persistence, Quarantine, API Security Hardening, and OpenWrt Doctor CLI
// ============================================================================
#[tokio::test]
async fn persistence_quarantine_api_origin_token_and_doctor_cli() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    let data_dir = std::env::temp_dir().join(format!("veilmesh-daemon-persist-{:x}", hasher.finish()));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();

    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let exit_node = NodeKeyPair::generate();

    let cfg = DaemonConfig {
        data_dir: Some(data_dir.clone()),
        root_pubkey_hex: Some(hex::encode(root.public_key())),
        api_token: Some("secret-token-123".to_string()),
        so_mark: 0x564D,
        dry_run_fw4: true,
        ..DaemonConfig::default()
    };

    let state1 = DaemonState::from_config(&cfg).expect("init persisted state");
    let status1 = state1.status().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state1.clone(), shutdown_rx));

    // Build signed policy epoch 1.
    let mut doc1 = PolicyDocument::new(net_id, 1, 1_700_000_100);
    doc1.nodes.push(NodeEntry {
        node_id: exit_node.node_id(),
        x25519_pub: exit_node.x25519_public(),
        name: "relay-openwrt".into(),
        roles: vec![NodeRole::ExitNode, NodeRole::Relay],
    });
    doc1.exit_policy.default_exit_node = Some(exit_node.node_id());
    doc1.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    let payload1 = serde_json::to_string(&doc1.sign(&root).unwrap()).unwrap();

    // 1. Foreign Origin must be rejected with 403 Forbidden and no wildcard CORS header.
    let (code, hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: https://evil.example\r\nX-VeilMesh-Token: secret-token-123\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload1.len(),
            payload1
        ),
    )
    .await;
    assert_eq!(code, 403, "foreign origin must be blocked");
    assert!(!hdr.contains("Access-Control-Allow-Origin: *"));

    // 2. Missing X-VeilMesh-Token must return 401 Unauthorized.
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload1.len(),
            payload1
        ),
    )
    .await;
    assert_eq!(code, 401, "missing api token must return 401");

    // 3. Same-origin loopback with valid token succeeds (200 OK).
    let (code, hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: secret-token-123\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload1.len(),
            payload1
        ),
    )
    .await;
    assert_eq!(code, 200);
    assert!(hdr.contains("Access-Control-Allow-Origin: http://127.0.0.1:18920"));
    assert!(!hdr.contains("Access-Control-Allow-Origin: *"));

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;

    // 4. Restart preserves NodeId, derived IPs, and monotonic epoch.
    assert!(data_dir.join("identity.json").exists());
    assert!(data_dir.join("config.json").exists());
    assert!(data_dir.join("policy.json").exists());

    let state2 = DaemonState::from_config(&cfg).expect("reload persisted state");
    let status2 = state2.status().await;
    assert_eq!(status2.node_id, status1.node_id);
    assert_eq!(status2.virtual_ipv4, status1.virtual_ipv4);
    assert_eq!(status2.virtual_ipv6, status1.virtual_ipv6);
    assert_eq!(status2.epoch, 1);

    // 5. Corrupt policy.json is quarantined to policy.json.corrupted (never silently overwritten).
    std::fs::write(data_dir.join("policy.json"), "{ not-valid-json").unwrap();
    let state3 = DaemonState::from_config(&cfg).expect("reload with corrupt policy");
    assert_eq!(state3.status().await.epoch, 0);
    assert!(data_dir.join("policy.json.corrupted").exists());
    let backup_text = std::fs::read_to_string(data_dir.join("policy.json.corrupted")).unwrap();
    assert_eq!(backup_text, "{ not-valid-json");

    // 6. Doctor report helper returns honest structured JSON.
    let report = run_openwrt_doctor("vm0", 0x564D, true);
    assert_eq!(report.tun_name, "vm0");
    assert!(report.checks.iter().all(|c| c.status == DoctorStatus::Skipped));

    let _ = std::fs::remove_dir_all(&data_dir);
}

// ============================================================================
// Loop 6: Live DaemonRuntime (TUN -> ObfUDP v2 -> TUN, Roaming, Rekey, Relay)
// ============================================================================
#[tokio::test]
async fn loop6_live_daemon_runtime_roaming_rekey_and_relay() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::{Mutex, RwLock};

    let psk = [0xA7u8; 32];
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let id_a = NodeKeyPair::generate().node_id();
    let id_b = NodeKeyPair::generate().node_id();
    let id_relay = NodeKeyPair::generate().node_id();
    let id_c = NodeKeyPair::generate().node_id();

    let ip_a = Ipv4Addr::new(100, 64, 0, 1);
    let ip_b = Ipv4Addr::new(100, 64, 0, 2);
    let ip_c = Ipv4Addr::new(100, 64, 0, 3);

    let mut ip_map = HashMap::new();
    ip_map.insert(IpAddr::V4(ip_a), id_a);
    ip_map.insert(IpAddr::V4(ip_b), id_b);
    ip_map.insert(IpAddr::V4(ip_c), id_c);

    // Real marked UDP sockets bound on loopback (falls back to unmarked on unprivileged Linux CI).
    let sock_a = Arc::new(bind_test_udp_socket("marked udp A"));
    let sock_b = Arc::new(bind_test_udp_socket("marked udp B"));
    let sock_relay = Arc::new(bind_test_udp_socket("marked udp Relay"));
    let sock_c = Arc::new(bind_test_udp_socket("marked udp C"));

    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let addr_relay = sock_relay.local_addr().unwrap();
    let addr_c = sock_c.local_addr().unwrap();

    // SessionTables for A, B, Relay, C.
    let mut table_a = SessionTable::new(obf_cfg.clone());
    let mut table_b = SessionTable::new(obf_cfg.clone());
    let mut table_relay = SessionTable::new(obf_cfg.clone());
    let mut table_c = SessionTable::new(obf_cfg.clone());

    // Direct pair A <-> B.
    let (ab_a, ab_b) = establish_v2_pair(&obf_cfg, psk, 101, 201);
    table_a.insert_session(*id_b.as_bytes(), addr_b, ab_a);
    table_b.insert_session(*id_a.as_bytes(), addr_a, ab_b);

    // Relay chain A <-> Relay <-> C.
    let (ar_a, ar_r) = establish_v2_pair(&obf_cfg, psk, 102, 301);
    table_a.insert_session(*id_relay.as_bytes(), addr_relay, ar_a);
    table_relay.insert_session(*id_a.as_bytes(), addr_a, ar_r);

    let (rc_r, rc_c) = establish_v2_pair(&obf_cfg, psk, 302, 401);
    table_relay.insert_session(*id_c.as_bytes(), addr_c, rc_r);
    table_c.insert_session(*id_relay.as_bytes(), addr_relay, rc_c);

    // MeshRouters: A->B direct; A->Relay->C multi-hop (OverseasRendezvous never used).
    let overseas = NodeKeyPair::generate().node_id();
    let mut router_a = MeshRouter::new(id_a);
    router_a.set_node_class(id_relay, core_mesh::NodeClass::DomesticRelay);
    router_a.set_node_class(overseas, core_mesh::NodeClass::OverseasRendezvous);
    router_a.upsert_bidirectional_link(id_a, id_b, LinkMetrics::direct(10));
    router_a.upsert_bidirectional_link(id_a, id_relay, LinkMetrics::relay(12, 0));
    router_a.upsert_bidirectional_link(id_relay, id_c, LinkMetrics::relay(15, 0));
    router_a.upsert_bidirectional_link(id_a, overseas, LinkMetrics::relay(1, 0));
    router_a.upsert_bidirectional_link(overseas, id_c, LinkMetrics::relay(1, 0));

    let mut router_b = MeshRouter::new(id_b);
    router_b.upsert_bidirectional_link(id_b, id_a, LinkMetrics::direct(10));

    let mut router_relay = MeshRouter::new(id_relay);
    router_relay.set_node_class(id_relay, core_mesh::NodeClass::DomesticRelay);
    router_relay.set_node_class(overseas, core_mesh::NodeClass::OverseasRendezvous);
    router_relay.upsert_bidirectional_link(id_relay, id_a, LinkMetrics::relay(12, 0));
    router_relay.upsert_bidirectional_link(id_relay, id_c, LinkMetrics::relay(15, 0));
    router_relay.upsert_bidirectional_link(id_relay, overseas, LinkMetrics::relay(1, 0));
    router_relay.upsert_bidirectional_link(overseas, id_c, LinkMetrics::relay(1, 0));

    let mut router_c = MeshRouter::new(id_c);
    router_c.set_node_class(id_relay, core_mesh::NodeClass::DomesticRelay);
    router_c.upsert_bidirectional_link(id_c, id_relay, LinkMetrics::relay(15, 0));
    router_c.upsert_bidirectional_link(id_relay, id_a, LinkMetrics::relay(12, 0));

    // MockTun pairs: (app_X, runtime_X).
    let (mut app_a, tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("app-a", ip_a, 10, "fd00::1".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-a", ip_a, 10, "fd00::1".parse().unwrap(), 64),
        16,
    )
    .unwrap();
    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-b", ip_b, 10, "fd00::2".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-b", ip_b, 10, "fd00::2".parse().unwrap(), 64),
        16,
    )
    .unwrap();
    let (_app_relay, tun_relay) = mock_tun_pair(
        TunConfig::with_dual_stack("app-r", Ipv4Addr::new(100, 64, 0, 254), 10, "fd00::fe".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-r", Ipv4Addr::new(100, 64, 0, 254), 10, "fd00::fe".parse().unwrap(), 64),
        16,
    )
    .unwrap();
    let (mut app_c, tun_c) = mock_tun_pair(
        TunConfig::with_dual_stack("app-c", ip_c, 10, "fd00::3".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-c", ip_c, 10, "fd00::3".parse().unwrap(), 64),
        16,
    )
    .unwrap();

    let metrics_a = Arc::new(RuntimeMetrics::new());
    let metrics_b = Arc::new(RuntimeMetrics::new());
    let metrics_relay = Arc::new(RuntimeMetrics::new());
    let metrics_c = Arc::new(RuntimeMetrics::new());

    let sessions_a = Arc::new(Mutex::new(table_a));
    let sessions_b = Arc::new(Mutex::new(table_b));
    let sessions_relay = Arc::new(Mutex::new(table_relay));
    let sessions_c = Arc::new(Mutex::new(table_c));

    let make_plane = |sessions, router, ip_to_node, metrics| {
        let (punch_events_tx, _) = tokio::sync::broadcast::channel(64);
        let (policy_broadcast_tx, _) = tokio::sync::broadcast::channel(32);
        let (inbound_policy_tx, _) = tokio::sync::broadcast::channel(32);
        let (punch_cmd_tx, punch_cmd_rx) = tokio::sync::mpsc::channel(128);
        SharedDataPlane {
            sessions,
            router: Arc::new(RwLock::new(router)),
            exit_resolver: Arc::new(RwLock::new(core_mesh::ExitResolver::new(
                core_identity::ExitPolicy::default(),
            ))),
            ip_to_node: Arc::new(RwLock::new(ip_to_node)),
            revoked_nodes: Arc::new(RwLock::new(std::collections::BTreeSet::new())),
            metrics,
            static_peers: Arc::new(RwLock::new(HashMap::new())),
            known_peers: Arc::new(RwLock::new(HashMap::new())),
            stun_waiters: Arc::new(Mutex::new(HashMap::new())),
            punch_events_tx,
            pending_handshakes: Arc::new(Mutex::new(Vec::new())),
            local_x25519_secret: Arc::new(RwLock::new([0u8; 32])),
            network_psk: Arc::new(RwLock::new([0u8; 32])),
            punch_network_key: Arc::new(RwLock::new(None)),
            mesh_cidr_v4: Arc::new(RwLock::new(core_identity::Ipv4Cidr::CGNAT)),
            peer_endpoints: Arc::new(RwLock::new(HashMap::new())),
            rendezvous_connected: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            exit_route_guard: Arc::new(Mutex::new(None)),
            policy_broadcast_tx,
            inbound_policy_tx,
            local_policy_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            evolution_engine: Arc::new(Mutex::new(core_obfudp::EvolutionaryEngine::new_seeded(
                0x564D_0001,
                12,
            ))),
            pareto_engine: Arc::new(Mutex::new(core_obfudp::ParetoEvolutionEngine::new_seeded(
                0x564D_0002,
                12,
            ))),
            active_genome: Arc::new(RwLock::new(core_obfudp::ObfGenome::default_baseline())),
            evolution_samples: Arc::new(Mutex::new(Vec::new())),
            udp_hop: Arc::new(RwLock::new(None)),
            magic_dns: Arc::new(RwLock::new(core_netstack::MagicDnsRegistry::default())),
            peer_relay_max_rtt_ms: Arc::new(std::sync::atomic::AtomicU32::new(
                node_daemon::config::DEFAULT_PEER_RELAY_MAX_RTT_MS,
            )),
            node_class: Arc::new(RwLock::new(NodeClass::DomesticPeer)),
            disable_peer_relay: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            port_mapping: Arc::new(RwLock::new(None)),
            discovered_pubkeys: Arc::new(RwLock::new(HashMap::new())),
            punch_cmd_tx,
            punch_cmd_rx: Arc::new(Mutex::new(Some(punch_cmd_rx))),
            local_nat_type: Arc::new(RwLock::new(NatType::Unknown)),
            local_mapped_addr: Arc::new(RwLock::new(None)),
            peer_last_seen: Arc::new(RwLock::new(HashMap::new())),
            local_x25519_pub: Arc::new(RwLock::new([0u8; 32])),
            topology_gossip: Arc::new(Mutex::new(node_daemon::TopologyGossipState::default())),
            current_policy: Arc::new(RwLock::new(None)),
        }
    };

    let mut rt_a = DaemonRuntime::start(
        tun_a,
        sock_a.clone(),
        id_a,
        make_plane(sessions_a.clone(), router_a, ip_map.clone(), metrics_a.clone()),
    );
    let mut rt_b = DaemonRuntime::start(
        tun_b,
        sock_b.clone(),
        id_b,
        make_plane(sessions_b.clone(), router_b, ip_map.clone(), metrics_b.clone()),
    );
    let mut rt_relay = DaemonRuntime::start(
        tun_relay,
        sock_relay.clone(),
        id_relay,
        make_plane(
            sessions_relay.clone(),
            router_relay,
            ip_map.clone(),
            metrics_relay.clone(),
        ),
    );
    let mut rt_c = DaemonRuntime::start(
        tun_c,
        sock_c.clone(),
        id_c,
        make_plane(sessions_c.clone(), router_c, ip_map.clone(), metrics_c.clone()),
    );

    // 1. Live direct delivery: TUN_A -> ObfUDP v2 -> TUN_B.
    let direct_pkt = make_ipv4_packet(ip_a, ip_b, b"loop6-direct-a-to-b");
    app_a.write_packet(&direct_pkt).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for direct packet on TUN_B")
        .unwrap();
    assert_eq!(&rx_buf[..n], direct_pkt.as_slice());
    assert!(metrics_a.snapshot().tx_packets >= 1);
    assert!(metrics_b.snapshot().rx_packets >= 1);

    // 2. Spoofed packet MUST NOT hijack peer B's endpoint on A.
    let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut forged = vec![0u8; 48];
    forged[0..4].copy_from_slice(&obf_cfg.h3);
    forged[4..8].copy_from_slice(&101u32.to_le_bytes()); // A's active receiver_index for B
    attacker_sock.send_to(&forged, addr_a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(metrics_a.snapshot().roamed_events, 0);
    assert_eq!(
        sessions_a.lock().await.peer_addr(id_b.as_bytes()),
        Some(addr_b),
        "spoofed packet must not hijack peer B endpoint"
    );

    // 3. Authenticated NAT roaming: B sends a valid encrypted frame from a new UDP port.
    let new_b_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let new_b_addr = new_b_sock.local_addr().unwrap();
    let roam_pkt = make_ipv4_packet(ip_b, ip_a, b"loop6-roamed-from-new-port");
    let (_, roam_frame) = sessions_b
        .lock()
        .await
        .encrypt_for_peer(id_a.as_bytes(), FrameType::IpPacket, &roam_pkt)
        .unwrap();
    new_b_sock.send_to(&roam_frame, addr_a).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), app_a.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for roamed packet on TUN_A")
        .unwrap();
    assert_eq!(&rx_buf[..n], roam_pkt.as_slice());
    assert_eq!(metrics_a.snapshot().roamed_events, 1);
    assert_eq!(
        sessions_a.lock().await.peer_addr(id_b.as_bytes()),
        Some(new_b_addr)
    );

    // Subsequent packet from A routes to B's new UDP port.
    let post_roam_pkt = make_ipv4_packet(ip_a, ip_b, b"loop6-routed-to-new-port");
    app_a.write_packet(&post_roam_pkt).await.unwrap();
    let (wire_n, from_addr) = tokio::time::timeout(Duration::from_secs(2), new_b_sock.recv_from(&mut rx_buf))
        .await
        .expect("timeout waiting for packet at B's new roamed port")
        .unwrap();
    assert_eq!(from_addr, addr_a);
    let dec = sessions_b
        .lock()
        .await
        .decrypt_from_addr(&rx_buf[..wire_n], from_addr)
        .expect("B decrypts packet sent to roamed port");
    assert_eq!(dec.payload, post_roam_pkt);

    // 4. Overlapping zero-drop Rekey: rotate A<->B session while an old-key packet is in flight.
    let old_inflight_pkt = make_ipv4_packet(ip_b, ip_a, b"loop6-inflight-old-key");
    let (_, old_inflight_frame) = sessions_b
        .lock()
        .await
        .encrypt_for_peer(id_a.as_bytes(), FrameType::IpPacket, &old_inflight_pkt)
        .unwrap();
    let (new_ab_a, new_ab_b) = establish_v2_pair(&obf_cfg, psk, 111, 211);
    let prev_idx_a = sessions_a.lock().await.rotate_session(*id_b.as_bytes(), new_ab_a);
    let prev_idx_b = sessions_b.lock().await.rotate_session(*id_a.as_bytes(), new_ab_b);
    assert_eq!(prev_idx_a, Some(101));
    assert_eq!(prev_idx_b, Some(201));

    // Deliver the in-flight frame encrypted with the OLD key -> MUST still decrypt cleanly!
    new_b_sock.send_to(&old_inflight_frame, addr_a).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), app_a.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for in-flight old-key packet after rekey")
        .unwrap();
    assert_eq!(&rx_buf[..n], old_inflight_pkt.as_slice());

    // 5. Domestic RelayForward multi-hop: A -> OpenWrt Relay -> C.
    let relay_pkt = make_ipv4_packet(ip_a, ip_c, b"loop6-domestic-relay-a-to-c");
    app_a.write_packet(&relay_pkt).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), app_c.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for relayed packet on TUN_C")
        .unwrap();
    assert_eq!(&rx_buf[..n], relay_pkt.as_slice());
    assert!(metrics_relay.snapshot().relayed_packets >= 1);

    // 6. Verify live metrics flow into GET /api/status.
    let api_state = DaemonState::new_with_root(&DaemonConfig::default(), RootKeyPair::generate().public_key());
    api_state.set_runtime_metrics(metrics_a.clone()).await;
    let st = api_state.status().await;
    assert_eq!(st.tx_packets, metrics_a.snapshot().tx_packets);
    assert_eq!(st.rx_packets, metrics_a.snapshot().rx_packets);
    assert_eq!(st.roamed_events, 1);
    assert!(st.active_sessions >= 2);

    // Clean shutdown with zero orphan tasks.
    rt_a.shutdown().await;
    rt_b.shutdown().await;
    rt_relay.shutdown().await;
    rt_c.shutdown().await;
}

// ============================================================================
// Loop 7: /api/doctor, /api/routes, /api/client/join, /client/ static jail
// ============================================================================
#[tokio::test]
async fn loop7_doctor_routes_client_join_and_client_static_jail() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    let base_dir = std::env::temp_dir().join(format!("veilmesh-loop7-{:x}", hasher.finish()));
    let data_dir = base_dir.join("data");
    let client_dir = base_dir.join("client");
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&client_dir).unwrap();
    std::fs::write(
        client_dir.join("index.html"),
        "<!doctype html><html><body>VeilMesh Client UI</body></html>",
    )
    .unwrap();
    std::fs::write(base_dir.join("secret.txt"), "top-secret").unwrap();

    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let exit_node = NodeKeyPair::generate();
    let cfg = DaemonConfig {
        data_dir: Some(data_dir.clone()),
        client_dir: Some(client_dir.clone()),
        root_pubkey_hex: Some(hex::encode(root.public_key())),
        api_token: Some("loop7-token".to_string()),
        so_mark: 0x564D,
        dry_run_fw4: true,
        tun_name: "vm7".to_string(),
        ..DaemonConfig::default()
    };
    let state = DaemonState::from_config(&cfg).expect("init loop7 state");
    state.set_tun_status("mock".to_string(), true).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    // 1. GET /api/status exposes tun_mode and tun_active
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let status_val: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_val["tun_mode"], "mock");
    assert_eq!(status_val["tun_active"], true);

    // 2. GET /api/doctor returns live structured OpenWrtDoctorReport
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/doctor HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let doc_val: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc_val["tun_name"], "vm7");
    assert_eq!(doc_val["dry_run"], true);
    assert_eq!(doc_val["so_mark"], "0x564d");
    assert!(doc_val["checks"].is_array());

    // 3. GET /api/routes before policy loaded returns empty arrays
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/routes HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let routes0: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(routes0["epoch"], 0);
    assert_eq!(routes0["subnet_routes"], serde_json::json!([]));
    assert_eq!(routes0["split_rules"], serde_json::json!([]));

    // 4. Apply signed PolicyDocument with subnet_routes and split_rules, verify /api/routes
    let mut pol = PolicyDocument::new(net_id, 1, 1_700_000_200);
    pol.nodes.push(NodeEntry {
        node_id: exit_node.node_id(),
        x25519_pub: exit_node.x25519_public(),
        name: "openwrt-exit".into(),
        roles: vec![NodeRole::ExitNode, NodeRole::Relay],
    });
    pol.exit_policy.default_exit_node = Some(exit_node.node_id());
    pol.exit_policy.per_node_exit.insert(exit_node.node_id().to_hex(), exit_node.node_id());
    pol.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    pol.dns_policy.upstream_dns = Some("100.64.0.1:53".into());
    pol.dns_policy.follow_exit_dns = true;
    pol.subnet_routes.push(SubnetRouteRule {
        cidr: "192.168.50.0/24".into(),
        via_node_id: exit_node.node_id(),
        comment: Some("office-lan".into()),
    });
    pol.split_rules.push(SplitRouteRule {
        match_type: "domain_suffix".into(),
        pattern: "google.com".into(),
        action: "stealth_outbound".into(),
        priority: 10,
    });
    let pol_body = serde_json::to_string(&pol.sign(&root).unwrap()).unwrap();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nX-VeilMesh-Token: loop7-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            pol_body.len(),
            pol_body
        ),
    )
    .await;
    assert_eq!(code, 200, "policy apply failed: {body}");

    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/routes HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let routes1: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(routes1["epoch"], 1);
    assert_eq!(routes1["exit_mode"], "openwrt_passthrough");
    assert_eq!(routes1["default_exit_node"], exit_node.node_id().to_hex());
    assert_eq!(routes1["dns_policy"]["follow_exit_dns"], true);
    assert_eq!(routes1["subnet_routes"][0]["cidr"], "192.168.50.0/24");
    assert_eq!(routes1["subnet_routes"][0]["comment"], "office-lan");
    assert_eq!(routes1["split_rules"][0]["pattern"], "google.com");
    assert_eq!(routes1["split_rules"][0]["priority"], 10);

    // 5. POST /api/client/join tests
    let now_sec = current_unix_sec();
    let valid_invite = sign_invite(
        &root,
        "rdv.veilmesh.local:8443",
        [0x11; 8],
        now_sec + 3600,
        Some("Home Mesh".into()),
    )
    .unwrap();
    let valid_payload = serde_json::json!({ "join_uri": valid_invite.to_uri() }).to_string();

    // 5a. Foreign origin -> 403 Forbidden
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: https://evil.example\r\nX-VeilMesh-Token: loop7-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
    )
    .await;
    assert_eq!(code, 403, "foreign origin must be rejected on /api/client/join");

    // 5b. Missing token -> 401 Unauthorized
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
    )
    .await;
    assert_eq!(code, 401, "missing token must be rejected on /api/client/join");

    // 5c. Expired invite -> 400 Bad Request
    let expired_invite = sign_invite(
        &root,
        "rdv.veilmesh.local:8443",
        [0x22; 8],
        now_sec.saturating_sub(60),
        Some("Expired Mesh".into()),
    )
    .unwrap();
    let expired_payload = serde_json::json!({ "join_uri": expired_invite.to_uri() }).to_string();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: loop7-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            expired_payload.len(),
            expired_payload
        ),
    )
    .await;
    assert_eq!(code, 400, "expired invite must return 400: {body}");

    // 5d. Tampered invite -> 400 Bad Request
    let mut tampered_invite = valid_invite.clone();
    tampered_invite.rendezvous_addr = "evil.example:443".into();
    let tampered_payload = serde_json::json!({ "join_uri": tampered_invite.to_uri() }).to_string();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nX-VeilMesh-Token: loop7-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            tampered_payload.len(),
            tampered_payload
        ),
    )
    .await;
    assert_eq!(code, 400, "tampered invite must return 400: {body}");

    // 5e. Valid invite -> 200 OK & persisted atomically into data_dir/config.json
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: loop7-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
    )
    .await;
    assert_eq!(code, 200, "valid invite join failed: {body}");
    let join_val: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(join_val["ok"], true);
    assert_eq!(join_val["network_id"], net_id.to_hex());
    assert_eq!(join_val["rendezvous_addr"], "rdv.veilmesh.local:8443");
    assert_eq!(join_val["expiry_sec"], now_sec + 3600);
    assert_eq!(join_val["network_name"], "Home Mesh");

    let persisted_cfg_raw = std::fs::read_to_string(data_dir.join("config.json")).unwrap();
    let persisted_cfg: serde_json::Value = serde_json::from_str(&persisted_cfg_raw).unwrap();
    assert_eq!(persisted_cfg["join_network_id"], net_id.to_hex());
    assert_eq!(persisted_cfg["join_rendezvous_addr"], "rdv.veilmesh.local:8443");
    assert_eq!(persisted_cfg["join_network_name"], "Home Mesh");

    // 6. Static serving under /client/ & path traversal rejection
    let (code, hdr, body) = http_exchange(
        api_addr,
        &format!("GET /client/ HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    assert!(hdr.to_ascii_lowercase().contains("text/html"));
    assert!(body.contains("VeilMesh Client UI"));

    for bad_path in [
        "/client/../secret.txt",
        "/client/%2e%2e/secret.txt",
        "/client/..\\secret.txt",
    ] {
        let (code, _hdr, _body) = http_exchange(
            api_addr,
            &format!("GET {bad_path} HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
        )
        .await;
        assert_eq!(code, 403, "expected 403 for traversal path {bad_path}");
    }

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&base_dir);
}

// ============================================================================
// N5: Live POST /api/policy hot-updates DaemonRuntime 3-tier routing
//     (public IP -> default exit node, subnet CIDR -> subnet gateway)
// ============================================================================
#[tokio::test]
async fn n5_policy_hot_update_routes_public_and_subnet_in_live_runtime() {
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let cfg = DaemonConfig::default();
    let state = DaemonState::new_with_root(&cfg, root.public_key());
    let (local_id, _, local_addrs) = state.runtime_bootstrap_info().await;
    let plane = state.data_plane().await;

    let exit_keys = NodeKeyPair::generate();
    let exit_id = exit_keys.node_id();
    let gw_keys = NodeKeyPair::generate();
    let gw_id = gw_keys.node_id();

    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let sock_local = Arc::new(bind_test_udp_socket("marked udp local"));
    let sock_exit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_gw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_local = sock_local.local_addr().unwrap();
    let addr_exit = sock_exit.local_addr().unwrap();
    let addr_gw = sock_gw.local_addr().unwrap();

    let (le_l, le_e) = establish_v2_pair(&obf_cfg, psk, 1001, 2001);
    let (lg_l, lg_g) = establish_v2_pair(&obf_cfg, psk, 1002, 3001);

    let mut exit_table = SessionTable::new(obf_cfg.clone());
    exit_table.insert_session(*local_id.as_bytes(), addr_local, le_e);
    let mut gw_table = SessionTable::new(obf_cfg.clone());
    gw_table.insert_session(*local_id.as_bytes(), addr_local, lg_g);

    {
        let mut s = plane.sessions.lock().await;
        s.insert_session(*exit_id.as_bytes(), addr_exit, le_l);
        s.insert_session(*gw_id.as_bytes(), addr_gw, lg_l);
    }
    {
        let mut r = plane.router.write().await;
        r.upsert_bidirectional_link(local_id, exit_id, LinkMetrics::direct(12));
        r.upsert_bidirectional_link(local_id, gw_id, LinkMetrics::direct(8));
    }

    let (mut app_tun, rt_tun) = mock_tun_pair(
        TunConfig::with_dual_stack("app-n5", local_addrs.ipv4, 10, local_addrs.ipv6, 64),
        TunConfig::with_dual_stack("rt-n5", local_addrs.ipv4, 10, local_addrs.ipv6, 64),
        16,
    )
    .unwrap();
    let mut rt = DaemonRuntime::start(rt_tun, sock_local.clone(), local_id, plane.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    // Hot-apply signed policy via POST /api/policy assigning OpenWrt exit & 192.168.50.0/24 subnet route.
    let mut doc = PolicyDocument::new(net_id, 1, 1_700_000_500);
    doc.nodes.push(NodeEntry {
        node_id: exit_id,
        x25519_pub: exit_keys.x25519_public(),
        name: "openwrt-exit".into(),
        roles: vec![NodeRole::ExitNode, NodeRole::Relay],
    });
    doc.nodes.push(NodeEntry {
        node_id: gw_id,
        x25519_pub: gw_keys.x25519_public(),
        name: "office-gw".into(),
        roles: vec![NodeRole::Relay],
    });
    doc.exit_policy.default_exit_node = Some(exit_id);
    doc.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    doc.subnet_routes.push(SubnetRouteRule {
        cidr: "192.168.50.0/24".into(),
        via_node_id: gw_id,
        comment: Some("office-lan".into()),
    });
    let payload = serde_json::to_string(&doc.sign(&root).unwrap()).unwrap();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        ),
    )
    .await;
    assert_eq!(code, 200, "POST /api/policy failed: {body}");

    // Tier 3: Public IP 1.1.1.1 MUST route immediately to OpenWrt exit node.
    let pub_pkt = make_ipv4_packet(local_addrs.ipv4, Ipv4Addr::new(1, 1, 1, 1), b"n5-public-exit");
    app_tun.write_packet(&pub_pkt).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), sock_exit.recv_from(&mut rx_buf))
        .await
        .expect("timeout waiting for public IP packet at OpenWrt exit")
        .unwrap();
    let dec_exit = exit_table.decrypt_from_addr(&rx_buf[..n], from).unwrap();
    assert_eq!(dec_exit.frame_type, FrameType::IpPacket);
    assert_eq!(dec_exit.payload, pub_pkt);

    // Tier 2: Subnet IP 192.168.50.10 MUST route immediately to subnet_routes gateway.
    let sub_pkt = make_ipv4_packet(
        local_addrs.ipv4,
        Ipv4Addr::new(192, 168, 50, 10),
        b"n5-subnet-gw",
    );
    app_tun.write_packet(&sub_pkt).await.unwrap();
    let (n2, from2) = tokio::time::timeout(Duration::from_secs(2), sock_gw.recv_from(&mut rx_buf))
        .await
        .expect("timeout waiting for subnet packet at gateway")
        .unwrap();
    let dec_gw = gw_table.decrypt_from_addr(&rx_buf[..n2], from2).unwrap();
    assert_eq!(dec_gw.frame_type, FrameType::IpPacket);
    assert_eq!(dec_gw.payload, sub_pkt);

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
    rt.shutdown().await;
}

// ============================================================================
// N6: join_root_pubkey_hex updates trust root immediately AND across restart
// ============================================================================
#[tokio::test]
async fn n6_client_join_persists_root_trust_across_restart() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        .hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    let data_dir = std::env::temp_dir().join(format!("veilmesh-n6-{:x}", hasher.finish()));
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();

    // No --root-pubkey-hex CLI override: starts with its own random key.
    let cfg = DaemonConfig {
        data_dir: Some(data_dir.clone()),
        root_pubkey_hex: None,
        ..DaemonConfig::default()
    };
    let state1 = DaemonState::from_config(&cfg).expect("init n6 state1");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state1.clone(), shutdown_rx));

    // Real admin root key creates an invite.
    let admin_root = RootKeyPair::generate();
    let admin_net_id = admin_root.network_id();
    let now_sec = current_unix_sec();
    let invite = sign_invite(
        &admin_root,
        "rdv.admin.example:8443",
        [0x77; 8],
        now_sec + 3600,
        Some("Admin Mesh".into()),
    )
    .unwrap();
    let join_payload = serde_json::json!({ "join_uri": invite.to_uri() }).to_string();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/join HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            join_payload.len(),
            join_payload
        ),
    )
    .await;
    assert_eq!(code, 200, "POST /api/client/join failed: {body}");

    // Immediately verify state1 trusts admin_root for signed policies.
    let mut doc1 = PolicyDocument::new(admin_net_id, 1, 1_700_000_600);
    doc1.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    let signed1 = doc1.sign(&admin_root).unwrap();
    let p1 = serde_json::to_string(&signed1).unwrap();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            p1.len(),
            p1
        ),
    )
    .await;
    assert_eq!(code, 200, "joined node must immediately accept admin-signed policy: {body}");

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;

    // Reload from disk with NO --root-pubkey-hex CLI override.
    let state2 = DaemonState::from_config(&cfg).expect("reload n6 state2");
    assert_eq!(state2.status().await.network_id, admin_net_id.to_hex());
    assert_eq!(state2.status().await.epoch, 1);

    // Reloaded daemon must accept epoch 2 signed by admin_root.
    let mut doc2 = doc1.clone();
    doc2.epoch = 2;
    doc2.issued_at = 1_700_000_601;
    let signed2 = doc2.sign(&admin_root).unwrap();
    let p2 = serde_json::to_vec(&signed2).unwrap();
    let applied2 = state2
        .apply_policy_json(&p2)
        .await
        .expect("reloaded state must accept admin-signed policy epoch 2");
    assert_eq!(applied2.epoch, 2);

    let _ = std::fs::remove_dir_all(&data_dir);
}

// ============================================================================
// N7: GET /api/status reflects real online/RTT/hops from shared SessionTable & MeshRouter
// ============================================================================
#[tokio::test]
async fn n7_status_reports_real_online_rtt_and_hops() {
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let state = DaemonState::new_with_root(&DaemonConfig::default(), root.public_key());
    let (local_id, _, _) = state.runtime_bootstrap_info().await;
    let plane = state.data_plane().await;

    let peer = NodeKeyPair::generate();
    let peer_id = peer.node_id();
    let mut doc = PolicyDocument::new(net_id, 1, 1_700_000_700);
    doc.nodes.push(NodeEntry {
        node_id: peer_id,
        x25519_pub: peer.x25519_public(),
        name: "openwrt-peer".into(),
        roles: vec![NodeRole::ExitNode, NodeRole::Relay],
    });
    let signed = doc.sign(&root).unwrap();
    state
        .apply_policy_json(&serde_json::to_vec(&signed).unwrap())
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    // Before any session exists -> online: false, rtt_ms: 0, hops: 0.
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st_offline: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st_offline["active_sessions"], 0);
    assert_eq!(st_offline["peers"][0]["online"], false);
    assert_eq!(st_offline["peers"][0]["rtt_ms"], 0);
    assert_eq!(st_offline["peers"][0]["hops"], 0);

    // Insert real session and LinkStats into the shared plane.
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);
    let (sess_local, _sess_peer) = establish_v2_pair(&obf_cfg, psk, 5001, 6001);
    {
        let mut s = plane.sessions.lock().await;
        s.insert_session(*peer_id.as_bytes(), "127.0.0.1:41234".parse().unwrap(), sess_local);
    }
    {
        let mut r = plane.router.write().await;
        r.record_link_received(local_id, peer_id, true, Some(27));
    }

    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st_online: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st_online["active_sessions"], 1);
    assert_eq!(st_online["peers"][0]["online"], true);
    assert_eq!(st_online["peers"][0]["rtt_ms"], 27);
    assert_eq!(st_online["peers"][0]["hops"], 1);

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

// ============================================================================
// Real dual-node live ObfUDP Noise_IK handshake + bidirectional MockTun IPv4
// configured ONLY via `--peer` & `--mesh-cidr-v4 10.196.0.0/16`
// ============================================================================
#[tokio::test]
async fn live_dual_node_static_peer_handshake_and_bidirectional_ipv4() {
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let root_hex = hex::encode(root.public_key());

    let sock_a = Arc::new(bind_test_udp_socket("marked udp A"));
    let sock_b = Arc::new(bind_test_udp_socket("marked udp B"));
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let cfg_a = DaemonConfig {
        root_pubkey_hex: Some(root_hex.clone()),
        mesh_cidr_v4: "10.196.0.0/16".to_string(),
        ..DaemonConfig::default()
    };
    let cfg_b = DaemonConfig {
        root_pubkey_hex: Some(root_hex),
        mesh_cidr_v4: "10.196.0.0/16".to_string(),
        ..DaemonConfig::default()
    };

    let state_a = DaemonState::new_with_root(&cfg_a, root.public_key());
    let state_b = DaemonState::new_with_root(&cfg_b, root.public_key());
    let status_a = state_a.status().await;
    let status_b = state_b.status().await;

    assert_eq!(status_a.mesh_cidr_v4, "10.196.0.0/16");
    assert_eq!(status_b.mesh_cidr_v4, "10.196.0.0/16");
    let ip_a: Ipv4Addr = status_a.virtual_ipv4.parse().unwrap();
    let ip_b: Ipv4Addr = status_b.virtual_ipv4.parse().unwrap();
    assert_eq!(&ip_a.octets()[0..2], &[10, 196]);
    assert_eq!(&ip_b.octets()[0..2], &[10, 196]);

    let (id_a, _, addrs_a) = state_a.runtime_bootstrap_info().await;
    let (id_b, _, addrs_b) = state_b.runtime_bootstrap_info().await;
    let plane_a = state_a.data_plane().await;
    let plane_b = state_b.data_plane().await;

    // Register each other strictly via StaticPeerSpec (--peer format).
    let spec_b = node_daemon::StaticPeerSpec::parse(&format!(
        "{}@{}@{}",
        status_b.node_id, status_b.x25519_pubkey_hex, addr_b
    ))
    .expect("parse peer B spec");
    let spec_a = node_daemon::StaticPeerSpec::parse(&format!(
        "{}@{}@{}",
        status_a.node_id, status_a.x25519_pubkey_hex, addr_a
    ))
    .expect("parse peer A spec");
    plane_a
        .known_peers
        .write()
        .await
        .insert(spec_b.x25519_pub, spec_b);
    plane_b
        .known_peers
        .write()
        .await
        .insert(spec_a.x25519_pub, spec_a);

    let (mut app_a, tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("app-hs-a", addrs_a.ipv4, 16, addrs_a.ipv6, 64),
        TunConfig::with_dual_stack("rt-hs-a", addrs_a.ipv4, 16, addrs_a.ipv6, 64),
        16,
    )
    .unwrap();
    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-hs-b", addrs_b.ipv4, 16, addrs_b.ipv6, 64),
        TunConfig::with_dual_stack("rt-hs-b", addrs_b.ipv4, 16, addrs_b.ipv6, 64),
        16,
    )
    .unwrap();

    let mut rt_a = DaemonRuntime::start(tun_a, sock_a, id_a, plane_a.clone());
    let mut rt_b = DaemonRuntime::start(tun_b, sock_b, id_b, plane_b.clone());

    // Wait for automatic Noise_IK handshake to complete and populate sessions/ip_to_node/router.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let a_ok = plane_a.sessions.lock().await.active_session_count() == 1
            && plane_a
                .ip_to_node
                .read()
                .await
                .contains_key(&IpAddr::V4(ip_b));
        let b_ok = plane_b.sessions.lock().await.active_session_count() == 1
            && plane_b
                .ip_to_node
                .read()
                .await
                .contains_key(&IpAddr::V4(ip_a));
        if a_ok && b_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for automatic Noise_IK handshake between A and B"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify bidirectional IPv4 delivery through the live encrypted ObfUDP tunnel.
    let pkt_a2b = make_ipv4_packet(ip_a, ip_b, b"live-hs-a-to-b");
    app_a.write_packet(&pkt_a2b).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for A->B packet")
        .unwrap();
    assert_eq!(&rx_buf[..n], pkt_a2b.as_slice());

    let pkt_b2a = make_ipv4_packet(ip_b, ip_a, b"live-hs-b-to-a");
    app_b.write_packet(&pkt_b2a).await.unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), app_a.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for B->A packet")
        .unwrap();
    assert_eq!(&rx_buf[..n2], pkt_b2a.as_slice());

    rt_a.shutdown().await;
    rt_b.shutdown().await;
}

// ============================================================================
// Regression: POST /api/client/join refreshes plane.sessions ObfConfig
// ============================================================================
#[tokio::test]
async fn client_join_refreshes_session_table_obf_config() {
    let cfg = DaemonConfig::default();
    let state = DaemonState::from_config(&cfg).expect("init state");
    let plane = state.data_plane().await;

    let initial_obf = plane.sessions.lock().await.config().clone();
    let admin_root = RootKeyPair::generate();
    let expected_new_obf = ObfConfig::derive_from_psk(admin_root.network_id().as_bytes());
    assert_ne!(initial_obf, expected_new_obf);

    let invite = sign_invite(
        &admin_root,
        "rdv.join-refresh.example:8443",
        [0x42; 8],
        current_unix_sec() + 3600,
        Some("Refresh Mesh".into()),
    )
    .unwrap();
    let body = serde_json::json!({ "join_uri": invite.to_uri() }).to_string();
    state
        .join_client_json(body.as_bytes())
        .await
        .expect("join should succeed");

    let updated_obf = plane.sessions.lock().await.config().clone();
    assert_eq!(
        updated_obf, expected_new_obf,
        "POST /api/client/join must refresh plane.sessions ObfConfig to new network_id"
    );
    assert_eq!(
        *plane.network_psk.read().await,
        *admin_root.network_id().as_bytes()
    );
}

// ============================================================================
// Phase 1+2 E2E: Auto STUN -> RegisterEndpoints -> ListNetworkPeers -> VMP1 punch
// -> ObfUDP v2 Noise_IK -> bidirectional IPv4 (NO --peer, only shared InviteUri)
// ============================================================================
#[tokio::test]
async fn auto_discovery_rendezvous_punch_and_bidirectional_ipv4() {
    use std::sync::Arc;

    // 1. Start local DualPortReflector and RendezvousServer.
    let real_site = spawn_mock_real_site().await;
    let reflector = DualPortReflector::bind(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .expect("bind dual-port reflector");
    let reflector_ports = (
        reflector.primary_addr().port(),
        reflector.secondary_addr().port(),
    );
    let reflector_handles = reflector.spawn_serve();

    let (rdv_sk, rdv_pk) = gen_x25519();
    let short_id = *b"vmshort1";
    let rdv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_listener.local_addr().unwrap();
    let rdv_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(rdv_sk, short_id, real_site),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };
    let rdv_task = tokio::spawn(async move {
        let _ = run_server(rdv_listener, rdv_cfg).await;
    });

    // 2. Build a shared InviteUri with stealth server_pubkey, sni, and network_key.
    let root = RootKeyPair::generate();
    let network_key = [0x7Bu8; 32];
    let invite = core_identity::invite::sign_invite_with_stealth(
        &root,
        &rdv_addr.to_string(),
        short_id,
        current_unix_sec() + 3600,
        Some("Auto Punch Mesh".into()),
        Some(rdv_pk),
        Some("www.microsoft.com".into()),
        Some(network_key),
    )
    .expect("sign stealth invite");
    let join_uri = invite.to_uri();

    // 3. Boot two DaemonStates with NO --peer (only --join-uri + --reflector-ports).
    let reflector_ports_str = format!("{},{}", reflector_ports.0, reflector_ports.1);
    let cfg_a = DaemonConfig {
        join_uri: Some(join_uri.clone()),
        reflector_ports: reflector_ports_str.clone(),
        ..DaemonConfig::default()
    };
    let cfg_b = DaemonConfig {
        join_uri: Some(join_uri),
        reflector_ports: reflector_ports_str,
        ..DaemonConfig::default()
    };
    let state_a = DaemonState::from_config(&cfg_a).expect("state A from invite");
    let state_b = DaemonState::from_config(&cfg_b).expect("state B from invite");
    let status_a = state_a.status().await;
    let status_b = state_b.status().await;
    let ip_a: Ipv4Addr = status_a.virtual_ipv4.parse().unwrap();
    let ip_b: Ipv4Addr = status_b.virtual_ipv4.parse().unwrap();

    let (id_a, _, addrs_a) = state_a.runtime_bootstrap_info().await;
    let (id_b, _, addrs_b) = state_b.runtime_bootstrap_info().await;
    let plane_a = state_a.data_plane().await;
    let plane_b = state_b.data_plane().await;
    assert!(plane_a.known_peers.read().await.is_empty());
    assert!(plane_b.known_peers.read().await.is_empty());

    let sock_a = Arc::new(bind_test_udp_socket("auto udp A"));
    let sock_b = Arc::new(bind_test_udp_socket("auto udp B"));

    let (mut app_a, tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("app-auto-a", addrs_a.ipv4, 10, addrs_a.ipv6, 64),
        TunConfig::with_dual_stack("rt-auto-a", addrs_a.ipv4, 10, addrs_a.ipv6, 64),
        16,
    )
    .unwrap();
    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-auto-b", addrs_b.ipv4, 10, addrs_b.ipv6, 64),
        TunConfig::with_dual_stack("rt-auto-b", addrs_b.ipv4, 10, addrs_b.ipv6, 64),
        16,
    )
    .unwrap();

    let mut rt_a = DaemonRuntime::start(tun_a, Arc::clone(&sock_a), id_a, plane_a.clone());
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());

    let boot_a = state_a
        .rendezvous_bootstrap(&cfg_a)
        .await
        .expect("bootstrap A")
        .expect("bootstrap A present");
    let boot_b = state_b
        .rendezvous_bootstrap(&cfg_b)
        .await
        .expect("bootstrap B")
        .expect("bootstrap B present");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let _coord_a = node_daemon::spawn_punch_coordinator_loop(
        id_a,
        Arc::clone(&sock_a),
        plane_a.clone(),
        shutdown_rx.clone(),
    );
    let _coord_b = node_daemon::spawn_punch_coordinator_loop(
        id_b,
        Arc::clone(&sock_b),
        plane_b.clone(),
        shutdown_rx.clone(),
    );
    let loop_a = node_daemon::spawn_rendezvous_loop(
        node_daemon::RendezvousClientConfig {
            rendezvous_addr: boot_a.rendezvous_addr,
            server_pubkey: boot_a.server_pubkey,
            sni: boot_a.sni,
            short_id: boot_a.short_id,
            reflector_ports: boot_a.reflector_ports,
            so_mark: test_optional_so_mark(boot_a.so_mark),
            network_key: boot_a.network_key,
        },
        boot_a.node_keys,
        boot_a.network_id,
        sock_a,
        plane_a.clone(),
        shutdown_rx.clone(),
    );
    let loop_b = node_daemon::spawn_rendezvous_loop(
        node_daemon::RendezvousClientConfig {
            rendezvous_addr: boot_b.rendezvous_addr,
            server_pubkey: boot_b.server_pubkey,
            sni: boot_b.sni,
            short_id: boot_b.short_id,
            reflector_ports: boot_b.reflector_ports,
            so_mark: test_optional_so_mark(boot_b.so_mark),
            network_key: boot_b.network_key,
        },
        boot_b.node_keys,
        boot_b.network_id,
        sock_b,
        plane_b.clone(),
        shutdown_rx,
    );

    // 4. Wait for STUN -> RegisterEndpoints -> ListNetworkPeers -> VMP1 punch -> Noise_IK.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let a_ok = plane_a.sessions.lock().await.active_session_count() == 1
            && plane_a
                .ip_to_node
                .read()
                .await
                .contains_key(&IpAddr::V4(ip_b));
        let b_ok = plane_b.sessions.lock().await.active_session_count() == 1
            && plane_b
                .ip_to_node
                .read()
                .await
                .contains_key(&IpAddr::V4(ip_a));
        if a_ok && b_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for auto-discovery + VMP1 punch + Noise_IK session"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 5. Verify bidirectional IPv4 traffic over the auto-discovered tunnel.
    let pkt_a2b = make_ipv4_packet(ip_a, ip_b, b"auto-punch-a-to-b");
    app_a.write_packet(&pkt_a2b).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for A->B auto-punch packet")
        .unwrap();
    assert_eq!(&rx_buf[..n], pkt_a2b.as_slice());

    let pkt_b2a = make_ipv4_packet(ip_b, ip_a, b"auto-punch-b-to-a");
    app_b.write_packet(&pkt_b2a).await.unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), app_a.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for B->A auto-punch packet")
        .unwrap();
    assert_eq!(&rx_buf[..n2], pkt_b2a.as_slice());

    // 6. Clean shutdown.
    let _ = shutdown_tx.send(true);
    let _ = loop_a.await;
    let _ = loop_b.await;
    rt_a.shutdown().await;
    rt_b.shutdown().await;
    rdv_task.abort();
    reflector.shutdown();
    for h in reflector_handles {
        let _ = h.await;
    }
}

// ============================================================================
// v0.1.3: Heuristic + Evolutionary Multi-Path Endpoint Selector & Anti-Flap
// ============================================================================
#[test]
fn heuristic_path_fitness_prefers_lan_and_prevents_flapping() {
    use node_daemon::{
        filter_and_order_local_ips, parse_ip_addr_show, parse_linux_fib_trie, EndpointDecision,
        EndpointPayload, EndpointSelector, EndpointTier, PathFitness, HEALTHY_REEXPLORE_INTERVAL,
        PATH_HYSTERESIS_MARGIN,
    };
    use std::time::Instant;

    // 1. Local IP filtering & tier ordering: excludes loopback, link-local, FakeIP 198.18/15,
    //    and local virtual mesh_cidr_v4; puts RFC1918 LAN first and CGNAT last.
    let mesh_cidr = core_identity::Ipv4Cidr::parse_cidr("10.196.0.0/16").unwrap();
    let ordered = filter_and_order_local_ips(
        vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 12, 34)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 196, 42, 7)), // inside mesh_cidr_v4 -> excluded
            IpAddr::V4(Ipv4Addr::new(100, 84, 6, 74)), // CGNAT overlay -> last
            IpAddr::V4(Ipv4Addr::new(58, 247, 145, 45)), // public IPv4 -> middle
            IpAddr::V6("2409:8a00:1234::1".parse().unwrap()), // global IPv6 -> ahead of pub IPv4
            IpAddr::V4(Ipv4Addr::new(192, 168, 2, 186)), // physical LAN -> first
        ],
        51820,
        mesh_cidr,
    );
    assert_eq!(
        ordered,
        vec![
            "192.168.2.186:51820".parse::<SocketAddr>().unwrap(),
            "[2409:8a00:1234::1]:51820".parse::<SocketAddr>().unwrap(),
            "58.247.145.45:51820".parse::<SocketAddr>().unwrap(),
            "100.84.6.74:51820".parse::<SocketAddr>().unwrap(),
        ]
    );

    // Linux parsers cover /proc/net/fib_trie and `ip -4 -o addr show`.
    let sample_trie = "\
Main:\n  +-- 0.0.0.0/0 3 0 5\n\
Local:\n  +-- 192.168.2.0/24 2 0 2\n     |-- 192.168.2.1\n        /32 host LOCAL\n     |-- 192.168.2.255\n        /32 link BROADCAST\n     |-- 100.84.6.74\n        /32 host LOCAL\n";
    assert_eq!(
        parse_linux_fib_trie(sample_trie),
        vec![Ipv4Addr::new(192, 168, 2, 1), Ipv4Addr::new(100, 84, 6, 74)]
    );
    let sample_ip_out = "2: br-lan    inet 192.168.2.1/24 brd 192.168.2.255 scope global br-lan\n3: eth1      inet 58.247.145.45/24 scope global eth1\n";
    assert_eq!(
        parse_ip_addr_show(sample_ip_out),
        vec![Ipv4Addr::new(192, 168, 2, 1), Ipv4Addr::new(58, 247, 145, 45)]
    );

    // EndpointPayload::candidate_addrs orders RFC1918 LAN ahead of mapped public WAN.
    let ep_payload = EndpointPayload {
        node_id: "aa".repeat(32),
        x25519_pub_hex: "bb".repeat(32),
        lan_addrs: vec![
            "100.84.6.74:51820".parse().unwrap(),
            "192.168.2.1:51820".parse().unwrap(),
        ],
        mapped_addr: Some("58.247.145.45:51820".parse().unwrap()),
        nat_type: "PortRestricted".into(),
    };
    let cands = ep_payload.candidate_addrs();
    assert_eq!(cands[0], "192.168.2.1:51820".parse::<SocketAddr>().unwrap());
    assert_eq!(cands[1], "58.247.145.45:51820".parse::<SocketAddr>().unwrap());
    assert_eq!(cands[2], "100.84.6.74:51820".parse::<SocketAddr>().unwrap());

    // 2. Heuristic PathFitness scoring: RFC1918 LAN decisively beats 500ms WAN & CGNAT.
    let lan_addr: SocketAddr = "192.168.2.1:51820".parse().unwrap();
    let wan_slow: SocketAddr = "58.247.145.45:51820".parse().unwrap();
    let cgnat_addr: SocketAddr = "100.84.6.74:51820".parse().unwrap();
    let ipv6_addr: SocketAddr = "[2409:8a00:1234::1]:51820".parse().unwrap();

    let f_lan = PathFitness::evaluate(lan_addr, 2, 0);
    let f_ipv6 = PathFitness::evaluate(ipv6_addr, 15, 0);
    let f_wan_500ms = PathFitness::evaluate(wan_slow, 500, 0);
    let f_cgnat = PathFitness::evaluate(cgnat_addr, 25, 0);
    assert_eq!(f_lan.tier, EndpointTier::LanPhysical);
    assert_eq!(f_lan.score, 996);
    assert_eq!(f_ipv6.tier, EndpointTier::DirectIpv6);
    assert_eq!(f_ipv6.score, 670);
    assert_eq!(f_wan_500ms.tier, EndpointTier::DirectPublicIpv4);
    assert_eq!(f_wan_500ms.score, -500);
    assert_eq!(f_cgnat.tier, EndpointTier::OverlayCgnat);
    assert_eq!(f_cgnat.score, 150);
    assert!(f_lan.score - f_wan_500ms.score >= PATH_HYSTERESIS_MARGIN);

    // 3. Hysteresis prevents flapping between WAN/CGNAT/LAN & migrates when advantage >= 150.
    let peer_id = NodeKeyPair::generate().node_id();
    let mut selector = EndpointSelector::new();
    let t0 = Instant::now();

    // Probe timestamp measurement.
    let token = [0x99u8; 16];
    selector.record_probe_sent(token, lan_addr, t0);
    assert_eq!(
        selector.measure_probe_rtt_ms(token, lan_addr, t0 + Duration::from_millis(7)),
        Some(7)
    );

    // Adopt 500ms WAN initially (no active session yet).
    selector.mark_explored(peer_id, false, t0);
    assert_eq!(
        selector.evaluate_candidate(peer_id, false, f_wan_500ms),
        EndpointDecision::Adopted(f_wan_500ms)
    );

    // Once active session is established, healthy peer MUST NOT be re-punched within 60s.
    assert!(!selector.should_explore_peer(&peer_id, true, t0 + Duration::from_secs(10)));
    assert!(!selector.should_explore_peer(&peer_id, true, t0 + Duration::from_secs(59)));
    assert!(selector.should_explore_peer(&peer_id, true, t0 + HEALTHY_REEXPLORE_INTERVAL));
    // If session drops, re-exploration happens immediately.
    assert!(selector.should_explore_peer(&peer_id, false, t0 + Duration::from_secs(1)));

    // Evolutionary probe discovers physical LAN -> beats 500ms WAN by 1496 >= 150 -> Migrated!
    assert_eq!(
        selector.evaluate_candidate(peer_id, true, f_lan),
        EndpointDecision::Migrated {
            from: f_wan_500ms,
            to: f_lan,
        }
    );

    // Late-arriving CGNAT or fast WAN or noisy 1ms-better LAN MUST be rejected by hysteresis!
    let f_wan_fast = PathFitness::evaluate(wan_slow, 20, 0); // score 460 < 996 + 150
    let f_lan_noisy = PathFitness::evaluate("192.168.2.2:51820".parse().unwrap(), 1, 0); // score 998 (delta +2 < 150)
    assert!(matches!(
        selector.evaluate_candidate(peer_id, true, f_cgnat),
        EndpointDecision::RejectedByHysteresis { .. }
    ));
    assert!(matches!(
        selector.evaluate_candidate(peer_id, true, f_wan_fast),
        EndpointDecision::RejectedByHysteresis { .. }
    ));
    assert!(matches!(
        selector.evaluate_candidate(peer_id, true, f_lan_noisy),
        EndpointDecision::RejectedByHysteresis { .. }
    ));
    assert_eq!(selector.incumbent(&peer_id), Some(f_lan));

    // Confirming same endpoint updates RTT cleanly without migration.
    let f_lan_refreshed = PathFitness::evaluate(lan_addr, 1, 0);
    assert_eq!(
        selector.evaluate_candidate(peer_id, true, f_lan_refreshed),
        EndpointDecision::RefreshedSameEndpoint(f_lan_refreshed)
    );
    assert_eq!(selector.incumbent(&peer_id), Some(f_lan_refreshed));
}

// ============================================================================
// v0.1.3: POST /api/client/exit switches ExitResolver, updates /api/status,
//         and enforces strict same-origin (403) + token (401) guards
// ============================================================================
#[tokio::test]
async fn client_exit_api_switches_exit_and_enforces_same_origin() {
    let root = RootKeyPair::generate();
    let cfg = DaemonConfig {
        api_token: Some("exit-api-token".to_string()),
        ..DaemonConfig::default()
    };
    let state = DaemonState::new_with_root(&cfg, root.public_key());
    let (local_id, _, _) = state.runtime_bootstrap_info().await;
    let plane = state.data_plane().await;

    let openwrt_exit = NodeKeyPair::generate().node_id();
    let openwrt_hex = openwrt_exit.to_hex();

    // Seed an active endpoint entry to also verify GET /api/status diagnostic fields.
    plane.peer_endpoints.write().await.insert(
        openwrt_exit,
        node_daemon::PathFitness::evaluate("192.168.2.1:51820".parse().unwrap(), 2, 0),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    // 1. Cross-origin POST /api/client/exit MUST be rejected with 403 Forbidden.
    let set_body = serde_json::json!({
        "exit_node_id": openwrt_hex,
        "apply_system_routes": true
    })
    .to_string();
    let (code, hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/exit HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: https://attacker.example\r\nX-VeilMesh-Token: exit-api-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            set_body.len(),
            set_body
        ),
    )
    .await;
    assert_eq!(code, 403, "cross-origin POST /api/client/exit must return 403");
    assert!(!hdr.contains("Access-Control-Allow-Origin: *"));

    // 2. Missing X-VeilMesh-Token MUST return 401 Unauthorized.
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/exit HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            set_body.len(),
            set_body
        ),
    )
    .await;
    assert_eq!(code, 401, "missing token on POST /api/client/exit must return 401");

    // 3. Invalid exit_node_id MUST return 400 Bad Request.
    let bad_body = serde_json::json!({ "exit_node_id": "not-64-hex" }).to_string();
    let (code, _hdr, _body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/exit HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: exit-api-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            bad_body.len(),
            bad_body
        ),
    )
    .await;
    assert_eq!(code, 400, "invalid exit_node_id must return 400");

    // 4. Valid same-origin POST /api/client/exit switches ExitResolver and returns honest diagnostics.
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/exit HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: exit-api-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            set_body.len(),
            set_body
        ),
    )
    .await;
    assert_eq!(code, 200, "valid POST /api/client/exit failed: {body}");
    let resp_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp_json["ok"], true);
    assert_eq!(resp_json["exit_node_id"], openwrt_hex);
    assert_eq!(resp_json["routes_applied"], false); // api-only mode has no active OS TUN
    assert!(resp_json["competing_tun_detected"].is_boolean());
    assert!(!resp_json["message"].as_str().unwrap_or("").is_empty());

    // Verify ExitResolver directly updated in SharedDataPlane.
    {
        let resolver = plane.exit_resolver.read().await;
        let resolved = resolver
            .resolve_for_node(&local_id)
            .expect("exit resolver must resolve new exit node");
        assert_eq!(resolved.exit_node, openwrt_exit);
    }

    // 5. GET /api/status reflects updated default_exit_node & v0.1.3 diagnostics.
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st["default_exit_node"], openwrt_hex);
    assert_eq!(st["rendezvous_connected"], false);
    assert_eq!(st["exit_routes_active"], false);
    assert!(st["competing_tun_detected"].is_boolean());
    assert_eq!(st["active_peer_endpoints"].as_array().unwrap().len(), 1);
    assert_eq!(st["active_peer_endpoints"][0]["node_id"], openwrt_hex);
    assert_eq!(st["active_peer_endpoints"][0]["endpoint"], "192.168.2.1:51820");
    assert_eq!(st["active_peer_endpoints"][0]["path_tier"], "lan_physical");
    assert_eq!(st["active_peer_endpoints"][0]["fitness_score"], 996);
    assert_eq!(st["active_peer_endpoints"][0]["rtt_ms"], 2);

    // 6. Clearing exit_node_id returns to direct mode cleanly.
    let clear_body = serde_json::json!({
        "exit_node_id": null,
        "apply_system_routes": false
    })
    .to_string();
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!(
            "POST /api/client/exit HTTP/1.1\r\nHost: {api_addr}\r\nOrigin: http://127.0.0.1:18920\r\nX-VeilMesh-Token: exit-api-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            clear_body.len(),
            clear_body
        ),
    )
    .await;
    assert_eq!(code, 200, "clearing exit node failed: {body}");
    let clear_json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(clear_json["ok"], true);
    assert!(clear_json["exit_node_id"].is_null());
    assert_eq!(clear_json["routes_applied"], false);

    assert!(plane.exit_resolver.read().await.resolve_for_node(&local_id).is_none());
    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st2: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(st2["default_exit_node"].is_null());

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

// ============================================================================
// Loop: Policy Auto-Sync (ObfUDP Control Gossip + Anti-Rollback + Tamper Reject)
// ============================================================================
#[tokio::test]
async fn loop_policy_auto_sync_gossip_and_anti_rollback() {
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let fallback_site = spawn_mock_real_site().await;

    let (srv_sk, srv_pk) = gen_x25519();
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let rdv_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(srv_sk, short_id, fallback_site),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };
    let rdv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_listener.local_addr().unwrap();
    let rdv_task = tokio::spawn(async move {
        let _ = run_server(rdv_listener, rdv_cfg).await;
    });

    let reflector = DualPortReflector::bind(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .expect("bind reflector");
    let refl_ports = (
        reflector.primary_addr().port(),
        reflector.secondary_addr().port(),
    );
    let refl_handles = reflector.spawn_serve();

    let cfg_a = DaemonConfig::default();
    let cfg_b = DaemonConfig::default();
    let state_a = DaemonState::new_with_root(&cfg_a, root.public_key());
    let state_b = DaemonState::new_with_root(&cfg_b, root.public_key());

    let (id_a, _, addrs_a) = state_a.runtime_bootstrap_info().await;
    let (id_b, _, addrs_b) = state_b.runtime_bootstrap_info().await;
    let st_a0 = state_a.status().await;
    let st_b0 = state_b.status().await;
    let x_pub_a: [u8; 32] = hex::decode(&st_a0.x25519_pubkey_hex).unwrap().try_into().unwrap();
    let x_pub_b: [u8; 32] = hex::decode(&st_b0.x25519_pubkey_hex).unwrap().try_into().unwrap();

    let sock_a = std::sync::Arc::new(bind_test_udp_socket("bind sock_a"));
    let sock_b = std::sync::Arc::new(bind_test_udp_socket("bind sock_b"));
    let udp_addr_a = sock_a.local_addr().unwrap();
    let udp_addr_b = sock_b.local_addr().unwrap();

    let plane_a = state_a.data_plane().await;
    let plane_b = state_b.data_plane().await;

    // Seed mutual known_peers so ObfUDP Noise_IK handshake establishes deterministically on loopback.
    plane_a.known_peers.write().await.insert(
        x_pub_b,
        node_daemon::StaticPeerSpec {
            node_id: id_b,
            x25519_pub: x_pub_b,
            addr: udp_addr_b,
        },
    );
    plane_b.known_peers.write().await.insert(
        x_pub_a,
        node_daemon::StaticPeerSpec {
            node_id: id_a,
            x25519_pub: x_pub_a,
            addr: udp_addr_a,
        },
    );

    let (_app_a, rt_tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("vma-app", addrs_a.ipv4, 16, addrs_a.ipv6, 64),
        TunConfig::with_dual_stack("vma", addrs_a.ipv4, 16, addrs_a.ipv6, 64),
        64,
    )
    .unwrap();
    let (_app_b, rt_tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("vmb-app", addrs_b.ipv4, 16, addrs_b.ipv6, 64),
        TunConfig::with_dual_stack("vmb", addrs_b.ipv4, 16, addrs_b.ipv6, 64),
        64,
    )
    .unwrap();

    let mut rt_a = DaemonRuntime::start(rt_tun_a, std::sync::Arc::clone(&sock_a), id_a, plane_a.clone());
    let mut rt_b = DaemonRuntime::start(rt_tun_b, std::sync::Arc::clone(&sock_b), id_b, plane_b.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bridge_a = state_a.spawn_policy_sync_bridge(shutdown_rx.clone()).await;
    let bridge_b = state_b.spawn_policy_sync_bridge(shutdown_rx.clone()).await;

    let api_listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr_a = api_listener_a.local_addr().unwrap();
    let http_a = tokio::spawn(serve_http(api_listener_a, state_a.clone(), shutdown_rx.clone()));

    let rdv_client_cfg = node_daemon::RendezvousClientConfig {
        rendezvous_addr: rdv_addr,
        server_pubkey: srv_pk,
        sni: "www.example.com".into(),
        short_id,
        reflector_ports: refl_ports,
        so_mark: test_optional_so_mark(0x564D),
        network_key: None,
    };
    let rdv_task_a = node_daemon::spawn_rendezvous_loop(
        rdv_client_cfg.clone(),
        NodeKeyPair::generate(),
        net_id,
        std::sync::Arc::clone(&sock_a),
        plane_a.clone(),
        shutdown_rx.clone(),
    );
    let rdv_task_b = node_daemon::spawn_rendezvous_loop(
        rdv_client_cfg,
        NodeKeyPair::generate(),
        net_id,
        std::sync::Arc::clone(&sock_b),
        plane_b.clone(),
        shutdown_rx.clone(),
    );

    // Wait for ObfUDP Noise_IK session between Node A and Node B to establish.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let a_active = plane_a.sessions.lock().await.active_receiver_index(id_b.as_bytes()).is_some();
        let b_active = plane_b.sessions.lock().await.active_receiver_index(id_a.as_bytes()).is_some();
        if a_active && b_active {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for ObfUDP session between node A and node B"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. POST /api/policy epoch 1 to Node A -> Node B auto-syncs via FrameType::Control gossip.
    let mut doc1 = PolicyDocument::new(net_id, 1, 1_700_000_001);
    doc1.nodes.push(NodeEntry {
        node_id: id_a,
        x25519_pub: x_pub_a,
        name: "node-a".into(),
        roles: vec![NodeRole::ExitNode],
    });
    doc1.nodes.push(NodeEntry {
        node_id: id_b,
        x25519_pub: x_pub_b,
        name: "node-b".into(),
        roles: vec![NodeRole::Client],
    });
    doc1.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
    let signed1 = doc1.sign(&root).unwrap();
    let body1 = serde_json::to_string(&signed1).unwrap();
    let (code, _, resp) = http_exchange(
        api_addr_a,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr_a}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body1.len(),
            body1
        ),
    )
    .await;
    assert_eq!(code, 200, "POST /api/policy epoch 1 failed: {resp}");

    let sync1_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st_b = state_b.status().await;
        if st_b.epoch == 1 {
            assert_eq!(st_b.policy_synced_epoch, 1);
            assert_eq!(st_b.policy_sync_source.as_deref(), Some("p2p_gossip"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < sync1_deadline,
            "node B did not auto-sync to epoch 1"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 2. POST /api/policy epoch 2 (BuiltinSplit) to Node A -> Node B auto-syncs to epoch 2.
    let mut doc2 = doc1.clone();
    doc2.epoch = 2;
    doc2.issued_at = 1_700_000_002;
    doc2.exit_policy.exit_mode = ExitMode::BuiltinSplit;
    doc2.exit_policy.default_exit_node = Some(id_a);
    let signed2 = doc2.sign(&root).unwrap();
    let body2 = serde_json::to_string(&signed2).unwrap();
    let (code, _, resp) = http_exchange(
        api_addr_a,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr_a}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body2.len(),
            body2
        ),
    )
    .await;
    assert_eq!(code, 200, "POST /api/policy epoch 2 failed: {resp}");

    let sync2_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st_b = state_b.status().await;
        if st_b.epoch == 2 {
            assert_eq!(st_b.policy_synced_epoch, 2);
            assert_eq!(st_b.policy_sync_source.as_deref(), Some("p2p_gossip"));
            assert_eq!(st_b.exit_mode, ExitMode::BuiltinSplit);
            break;
        }
        assert!(
            tokio::time::Instant::now() < sync2_deadline,
            "node B did not auto-sync to epoch 2"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Tampered epoch 3 (flipped signature byte) MUST be rejected by Node B.
    let mut doc3 = doc2.clone();
    doc3.epoch = 3;
    let mut tampered = doc3.sign(&root).unwrap();
    tampered.signature[0] ^= 0xFF;
    let tampered_payload = node_daemon::runtime::encode_policy_gossip_frame(&tampered).unwrap();
    let tampered_frame = {
        let mut table = plane_a.sessions.lock().await;
        table
            .encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &tampered_payload)
            .unwrap()
            .1
    };
    sock_a.send_to(&tampered_frame, udp_addr_b).await.unwrap();

    // 4. Validly signed rollback epoch 1 MUST be rejected by Node B.
    let rollback_payload = node_daemon::runtime::encode_policy_gossip_frame(&signed1).unwrap();
    let rollback_frame = {
        let mut table = plane_a.sessions.lock().await;
        table
            .encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &rollback_payload)
            .unwrap()
            .1
    };
    sock_a.send_to(&rollback_frame, udp_addr_b).await.unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    let st_b_final = state_b.status().await;
    assert_eq!(st_b_final.epoch, 2, "tampered/rollback policies must be rejected");
    assert_eq!(st_b_final.policy_synced_epoch, 2);
    assert_eq!(st_b_final.exit_mode, ExitMode::BuiltinSplit);

    let _ = shutdown_tx.send(true);
    let _ = http_a.await;
    let _ = bridge_a.await;
    let _ = bridge_b.await;
    let _ = rdv_task_a.await;
    let _ = rdv_task_b.await;
    rdv_task.abort();
    reflector.shutdown();
    for h in refl_handles {
        let _ = h.await;
    }
    rt_a.shutdown().await;
    rt_b.shutdown().await;
}

// ============================================================================
// Loop: Policy Auto-Sync via Rendezvous Mailbox (PutPolicySnapshot -> GetPolicySnapshot)
// ============================================================================
#[tokio::test]
async fn loop_policy_auto_sync_via_rendezvous_mailbox() {
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let fallback_site = spawn_mock_real_site().await;

    let (srv_sk, srv_pk) = gen_x25519();
    let short_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let rdv_cfg = RendezvousConfig {
        stealth: StealthServerConfig::new(srv_sk, short_id, fallback_site),
        allow_mesh_relay: false,
        enable_split_outbound: false,
    };
    let rdv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdv_addr = rdv_listener.local_addr().unwrap();
    let rdv_task = tokio::spawn(async move {
        let _ = run_server(rdv_listener, rdv_cfg).await;
    });

    let reflector = DualPortReflector::bind(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .expect("bind reflector");
    let refl_ports = (
        reflector.primary_addr().port(),
        reflector.secondary_addr().port(),
    );
    let refl_handles = reflector.spawn_serve();

    let rdv_client_cfg = node_daemon::RendezvousClientConfig {
        rendezvous_addr: rdv_addr,
        server_pubkey: srv_pk,
        sni: "www.example.com".into(),
        short_id,
        reflector_ports: refl_ports,
        so_mark: test_optional_so_mark(0x564D),
        network_key: None,
    };

    // Node A: API + rendezvous client (no P2P known_peers, no DaemonRuntime gossip).
    let state_a = DaemonState::new_with_root(&DaemonConfig::default(), root.public_key());
    let (id_a, _, _) = state_a.runtime_bootstrap_info().await;
    let x_pub_a: [u8; 32] = hex::decode(&state_a.status().await.x25519_pubkey_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let sock_a = std::sync::Arc::new(bind_test_udp_socket("bind sock_a mailbox"));
    let plane_a = state_a.data_plane().await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let api_listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr_a = api_listener_a.local_addr().unwrap();
    let http_a = tokio::spawn(serve_http(api_listener_a, state_a.clone(), shutdown_rx.clone()));
    let rdv_task_a = node_daemon::spawn_rendezvous_loop(
        rdv_client_cfg.clone(),
        NodeKeyPair::generate(),
        net_id,
        std::sync::Arc::clone(&sock_a),
        plane_a.clone(),
        shutdown_rx.clone(),
    );

    // Wait for Node A to register on rendezvous-server.
    let reg_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if state_a.status().await.rendezvous_connected {
            break;
        }
        assert!(
            tokio::time::Instant::now() < reg_deadline,
            "node A did not connect to rendezvous-server"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // POST /api/policy epoch 1 (NO rdv_signature_hex -> relies on dual-mode SignedPolicyDocument verification).
    let mut doc1 = PolicyDocument::new(net_id, 1, 1_700_000_010);
    doc1.nodes.push(NodeEntry {
        node_id: id_a,
        x25519_pub: x_pub_a,
        name: "node-a-mailbox".into(),
        roles: vec![NodeRole::ExitNode],
    });
    doc1.exit_policy.exit_mode = ExitMode::BuiltinSplit;
    doc1.exit_policy.default_exit_node = Some(id_a);
    let signed1 = doc1.sign(&root).unwrap();
    let body1 = serde_json::to_string(&signed1).unwrap();
    let (code, _, resp) = http_exchange(
        api_addr_a,
        &format!(
            "POST /api/policy HTTP/1.1\r\nHost: {api_addr_a}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body1.len(),
            body1
        ),
    )
    .await;
    assert_eq!(code, 200, "POST /api/policy epoch 1 failed: {resp}");

    // Give Node A's StealthTLS client a brief moment to deliver PutPolicySnapshot.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Node B starts later with NO P2P peers; it must pull epoch 1 directly from rendezvous-server.
    let state_b = DaemonState::new_with_root(&DaemonConfig::default(), root.public_key());
    let sock_b = std::sync::Arc::new(bind_test_udp_socket("bind sock_b mailbox"));
    let plane_b = state_b.data_plane().await;
    let bridge_b = state_b.spawn_policy_sync_bridge(shutdown_rx.clone()).await;
    let rdv_task_b = node_daemon::spawn_rendezvous_loop(
        rdv_client_cfg,
        NodeKeyPair::generate(),
        net_id,
        std::sync::Arc::clone(&sock_b),
        plane_b.clone(),
        shutdown_rx.clone(),
    );

    let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let st_b = state_b.status().await;
        if st_b.epoch == 1 {
            assert_eq!(st_b.policy_synced_epoch, 1);
            assert_eq!(st_b.policy_sync_source.as_deref(), Some("rendezvous"));
            assert_eq!(st_b.exit_mode, ExitMode::BuiltinSplit);
            break;
        }
        assert!(
            tokio::time::Instant::now() < sync_deadline,
            "node B did not pull epoch 1 via rendezvous GetPolicySnapshot"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = shutdown_tx.send(true);
    let _ = http_a.await;
    let _ = bridge_b.await;
    let _ = rdv_task_a.await;
    let _ = rdv_task_b.await;
    rdv_task.abort();
    reflector.shutdown();
    for h in refl_handles {
        let _ = h.await;
    }
}

// ============================================================================
// Stage 2 Integration: ObfUDP v3 Masked Headers, Low-Entropy Preamble,
// Live ObfGenome Evolution (Session-Safe), MagicDNS & Subnet Remap Exposure
// ============================================================================
#[tokio::test]
async fn stage2_obfudp_v3_masked_header_evolution_magic_dns_and_remaps() {
    use core_mesh::{SubnetPrefix, SubnetRemapRule};
    use core_obfudp::FitnessSample;
    use node_daemon::runtime::{peer_magic_dns_name, EVOLUTION_SAMPLE_BATCH};

    // 1. ObfUDP v3 masked transport header: first 4 bytes on wire != fixed cfg.h3.
    let psk = [0x77u8; 32];
    let cfg = ObfConfig::derive_from_psk(&psk);
    let (s_i_sk, _s_i_pk) = gen_x25519();
    let (s_r_sk, s_r_pk) = gen_x25519();

    let (init, msg1) = InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk, 11).unwrap();
    assert!(
        cfg.matches_h1(&msg1),
        "v3 H1 handshake header must match derived h1_range"
    );
    let (msg2, mut srv_sess, _init_pk) =
        respond_handshake(cfg.clone(), psk, s_r_sk, 22, &msg1).expect("respond v3 H1");
    assert!(
        cfg.matches_h2(&msg2),
        "v3 H2 handshake header must match derived h2_range"
    );
    let mut cli_sess = init.finish(&msg2).expect("finish v3 handshake");

    let wire_frame = cli_sess
        .encrypt_frame(FrameType::IpPacket, b"veilmesh-v3-masked-hdr-check")
        .expect("encrypt v3 frame");
    assert!(wire_frame.len() >= 32);
    assert_ne!(
        &wire_frame[0..4],
        &cfg.h3,
        "ObfUDP v3 wire header must be XOR-masked and not expose fixed h3"
    );
    let (ft, pt) = srv_sess.decrypt_frame(&wire_frame).expect("decrypt v3 frame");
    assert_eq!(ft, FrameType::IpPacket);
    assert_eq!(pt, b"veilmesh-v3-masked-hdr-check");

    // 2. Low-entropy protocol-mimic preamble packets avoid h1..h4 ranges.
    let preambles = cfg.generate_junk_packets();
    assert!(!preambles.is_empty(), "default preamble packets must be non-empty");
    for pkt in &preambles {
        assert!(!cfg.matches_any_header(pkt), "preamble must never collide with h1..h4");
        let printable = pkt.iter().filter(|b| b.is_ascii_graphic() || **b == b' ').count();
        assert!(
            printable >= pkt.len() / 3,
            "USENIX'23 low-entropy preamble should contain printable ASCII metadata"
        );
    }

    // 3. ObfGenome real-time feedback evolution preserves active sessions & updates /api/status.
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let peer_keys = NodeKeyPair::generate();
    let state = DaemonState::new_with_root(&DaemonConfig::default(), root.public_key());
    let plane = state.data_plane().await;

    let peer_addr: SocketAddr = "127.0.0.1:45555".parse().unwrap();
    {
        let mut table = plane.sessions.lock().await;
        table.insert_session(*peer_keys.node_id().as_bytes(), peer_addr, cli_sess);
        assert_eq!(table.active_session_count(), 1);
    }

    for i in 0..EVOLUTION_SAMPLE_BATCH {
        plane
            .record_obf_fitness_sample(FitnessSample {
                rtt_ms: 25 + (i as u32) * 5,
                loss_pct: 1.0,
                jitter_ms: 3,
                handshake_ok: true,
                blocked_signal: false,
            })
            .await;
    }

    {
        let table = plane.sessions.lock().await;
        assert_eq!(
            table.active_session_count(),
            1,
            "ObfGenome evolution must never clear existing active sessions"
        );
        assert!(
            table
                .active_receiver_index(peer_keys.node_id().as_bytes())
                .is_some(),
            "existing peer session slot must stay active after evolution"
        );
    }

    // 4. MagicDNS auto-registration (via policy sync) & SubnetRemapRule exposure in GET /api/status.
    let mut doc = PolicyDocument::new(net_id, 1, 1_700_000_100);
    doc.nodes.push(NodeEntry {
        node_id: peer_keys.node_id(),
        x25519_pub: peer_keys.x25519_public(),
        name: "magic-peer".into(),
        roles: vec![NodeRole::Client],
    });
    let signed = doc.sign(&root).unwrap();
    state
        .apply_policy_doc(signed, "api")
        .await
        .expect("apply policy for MagicDNS");

    {
        let mut resolver = plane.exit_resolver.write().await;
        resolver
            .add_subnet_remap(
                SubnetRemapRule::new(
                    SubnetPrefix::parse("10.50.1.0/24").unwrap(),
                    SubnetPrefix::parse("192.168.1.0/24").unwrap(),
                    peer_keys.node_id(),
                )
                .unwrap(),
            )
            .unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let http_task = tokio::spawn(serve_http(listener, state.clone(), shutdown_rx));

    let (code, _hdr, body) = http_exchange(
        api_addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {api_addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st: serde_json::Value = serde_json::from_str(&body).unwrap();

    assert!(
        st["obf_genome"]["generation"].as_u64().unwrap_or(0) >= 1,
        "obf_genome.generation must advance after feedback batch: {st}"
    );
    assert!(st["obf_genome"]["summary"].is_string());
    assert!(st["obf_genome"]["preamble_mode"].is_string());
    assert!(st["obf_genome"]["burst_count"].as_u64().is_some());
    assert!(st["obf_genome"]["iat_jitter_ms"].as_u64().is_some());
    assert!(st["obf_genome"]["junk_count"].as_u64().is_some());

    let expected_dns = peer_magic_dns_name(&peer_keys.node_id());
    assert!(
        st["magic_dns_entries"].get(&expected_dns).is_some(),
        "expected MagicDNS entry {expected_dns} in status: {}",
        st["magic_dns_entries"]
    );
    let remaps = st["subnet_remaps"].as_array().expect("subnet_remaps array");
    assert_eq!(remaps.len(), 1);
    assert_eq!(remaps[0]["virtual_prefix"], "10.50.1.0/24");
    assert_eq!(remaps[0]["target_prefix"], "192.168.1.0/24");
    assert_eq!(remaps[0]["via_node"], peer_keys.node_id().to_hex());

    let _ = shutdown_tx.send(true);
    let _ = http_task.await;
}

#[tokio::test]
async fn p2_status_exposes_action_tree_pareto_and_udphop() {
    let root = RootKeyPair::generate();

    // 1. Default config: udp_hop disabled, action_tree & pareto_front_size populated.
    let cfg_off = DaemonConfig::default();
    let state_off = DaemonState::new_with_root(&cfg_off, root.public_key());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_off = listener.local_addr().unwrap();
    let (tx_off, rx_off) = watch::channel(false);
    let task_off = tokio::spawn(serve_http(listener, state_off, rx_off));

    let (code, _hdr, body) = http_exchange(
        addr_off,
        &format!("GET /api/status HTTP/1.1\r\nHost: {addr_off}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        !st["obf_genome"]["action_tree"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "expected non-empty action_tree: {st}"
    );
    assert!(
        st["obf_genome"]["pareto_front_size"].as_u64().unwrap_or(0) >= 1,
        "expected pareto_front_size >= 1: {st}"
    );
    assert_eq!(st["udp_hop"]["enabled"], false);
    assert_eq!(st["udp_hop"]["current_port"], 0);

    let _ = tx_off.send(true);
    let _ = task_off.await;

    // 2. Enabled via DaemonConfig udp_hop_range & udp_hop_interval.
    let cfg_on = DaemonConfig {
        udp_hop_range: Some((45_820, 45_920)),
        udp_hop_interval: 60,
        ..DaemonConfig::default()
    };
    let state_on = DaemonState::new_with_root(&cfg_on, root.public_key());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_on = listener.local_addr().unwrap();
    let (tx_on, rx_on) = watch::channel(false);
    let task_on = tokio::spawn(serve_http(listener, state_on, rx_on));

    let (code, _hdr, body) = http_exchange(
        addr_on,
        &format!("GET /api/status HTTP/1.1\r\nHost: {addr_on}\r\n\r\n"),
    )
    .await;
    assert_eq!(code, 200);
    let st_on: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(st_on["udp_hop"]["enabled"], true);
    assert_eq!(st_on["udp_hop"]["port_start"], 45_820);
    assert_eq!(st_on["udp_hop"]["port_end"], 45_920);
    assert_eq!(st_on["udp_hop"]["interval_secs"], 60);
    let cur_port = st_on["udp_hop"]["current_port"].as_u64().unwrap_or(0);
    assert!(
        (45_820..=45_920).contains(&cur_port),
        "current_port {cur_port} out of configured hop range"
    );
    let next_in = st_on["udp_hop"]["next_hop_in_secs"].as_u64().unwrap_or(0);
    assert!((1..=60).contains(&next_in), "unexpected next_hop_in_secs {next_in}");

    let _ = tx_on.send(true);
    let _ = task_on.await;
}

#[tokio::test]
async fn p1_5_dynamic_domestic_peer_relay_bridges_double_hard_nat() {
    use std::sync::Arc;
    let psk = [0xA5u8; 32];
    let obf_cfg = ObfConfig::derive_from_psk(&psk);
    let net_id = core_identity::NetworkId(psk);

    let key_a = NodeKeyPair::generate();
    let key_r = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let key_overseas = NodeKeyPair::generate();
    let id_a = key_a.node_id();
    let id_r = key_r.node_id();
    let id_b = key_b.node_id();
    let id_overseas = key_overseas.node_id();

    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_r = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    let addr_r = sock_r.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let ip_a = Ipv4Addr::new(100, 64, 10, 1);
    let ip_r = Ipv4Addr::new(100, 64, 10, 2);
    let ip_b = Ipv4Addr::new(100, 64, 10, 3);

    let vaddrs_a = VirtualAddrs::derive(&net_id, &id_a);
    let vaddrs_r = VirtualAddrs::derive(&net_id, &id_r);
    let vaddrs_b = VirtualAddrs::derive(&net_id, &id_b);

    let plane_a = SharedDataPlane::new_with_config(
        id_a,
        net_id,
        vaddrs_a,
        *key_a.x25519_secret_bytes(),
        core_identity::Ipv4Cidr::CGNAT,
    );
    let plane_r = SharedDataPlane::new_with_config(
        id_r,
        net_id,
        vaddrs_r,
        *key_r.x25519_secret_bytes(),
        core_identity::Ipv4Cidr::CGNAT,
    );
    let plane_b = SharedDataPlane::new_with_config(
        id_b,
        net_id,
        vaddrs_b,
        *key_b.x25519_secret_bytes(),
        core_identity::Ipv4Cidr::CGNAT,
    );

    // Only establish sessions A <-> R and R <-> B. Strictly NO direct A <-> B session or link!
    let (sess_ar_a, sess_ar_r) = establish_v2_pair(&obf_cfg, psk, 301, 401);
    let (sess_rb_r, sess_rb_b) = establish_v2_pair(&obf_cfg, psk, 402, 502);
    plane_a
        .sessions
        .lock()
        .await
        .insert_session(*id_r.as_bytes(), addr_r, sess_ar_a);
    plane_r
        .sessions
        .lock()
        .await
        .insert_session(*id_a.as_bytes(), addr_a, sess_ar_r);
    plane_r
        .sessions
        .lock()
        .await
        .insert_session(*id_b.as_bytes(), addr_b, sess_rb_r);
    plane_b
        .sessions
        .lock()
        .await
        .insert_session(*id_r.as_bytes(), addr_r, sess_rb_b);

    // Shared IP -> NodeId map.
    for plane in [&plane_a, &plane_r, &plane_b] {
        let mut ip_map = plane.ip_to_node.write().await;
        ip_map.insert(IpAddr::V4(ip_a), id_a);
        ip_map.insert(IpAddr::V4(ip_r), id_r);
        ip_map.insert(IpAddr::V4(ip_b), id_b);
    }

    // Configure routers: R is a normal DomesticPeer (NOT DomesticRelay),
    // and OverseasRendezvous is present with ultra-low RTT (1ms) and MUST be excluded.
    let setup_router = |local, peer_1, peer_2, is_hub: bool| {
        let mut r = MeshRouter::new(local);
        r.set_node_class(id_a, core_mesh::NodeClass::DomesticPeer);
        r.set_node_class(id_r, core_mesh::NodeClass::DomesticPeer);
        r.set_node_class(id_b, core_mesh::NodeClass::DomesticPeer);
        r.set_node_class(id_overseas, core_mesh::NodeClass::OverseasRendezvous);
        if is_hub {
            r.record_link_received(local, peer_1, true, Some(20));
            r.upsert_link(peer_1, local, LinkMetrics::direct(20));
            r.record_link_received(local, peer_2, true, Some(25));
            r.upsert_link(peer_2, local, LinkMetrics::direct(25));
        } else {
            // Spoke <-> R with healthy LinkStats (20ms, 0% loss).
            r.record_link_received(local, peer_1, true, Some(20));
            r.upsert_link(peer_1, local, LinkMetrics::direct(20));
            // R <-> remote spoke (known topology edge, no direct spoke-spoke edge!).
            r.upsert_bidirectional_link(peer_1, peer_2, LinkMetrics::direct(25));
            // Fast overseas rendezvous edge MUST never be promoted or traversed.
            r.record_link_received(local, id_overseas, true, Some(1));
            r.upsert_link(id_overseas, local, LinkMetrics::direct(1));
            r.upsert_bidirectional_link(id_overseas, peer_2, LinkMetrics::direct(1));
        }
        r
    };

    *plane_a.router.write().await = setup_router(id_a, id_r, id_b, false);
    *plane_r.router.write().await = setup_router(id_r, id_a, id_b, true);
    *plane_b.router.write().await = setup_router(id_b, id_r, id_a, false);

    // Before promotion, A and B cannot reach each other via normal DomesticPeer R.
    assert!(plane_a.router.read().await.next_hop_for(&id_b).is_none());
    assert!(plane_b.router.read().await.next_hop_for(&id_a).is_none());

    let (mut app_a, tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("app-a", ip_a, 10, "fd00::1".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-a", ip_a, 10, "fd00::1".parse().unwrap(), 64),
        16,
    )
    .unwrap();
    let (_app_r, tun_r) = mock_tun_pair(
        TunConfig::with_dual_stack("app-r", ip_r, 10, "fd00::2".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-r", ip_r, 10, "fd00::2".parse().unwrap(), 64),
        16,
    )
    .unwrap();
    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-b", ip_b, 10, "fd00::3".parse().unwrap(), 64),
        TunConfig::with_dual_stack("rt-b", ip_b, 10, "fd00::3".parse().unwrap(), 64),
        16,
    )
    .unwrap();

    let mut rt_a = DaemonRuntime::start(tun_a, sock_a, id_a, plane_a.clone());
    let mut rt_r = DaemonRuntime::start(tun_r, sock_r, id_r, plane_r.clone());
    let mut rt_b = DaemonRuntime::start(tun_b, sock_b, id_b, plane_b.clone());

    // Wait for the maintenance tick to automatically promote healthy DomesticPeer R.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let a_ok = plane_a.router.read().await.active_dynamic_relays() == vec![id_r];
            let b_ok = plane_b.router.read().await.active_dynamic_relays() == vec![id_r];
            if a_ok && b_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("maintenance tick must promote healthy DomesticPeer R on A and B");

    // Verify overseas rendezvous is strictly excluded from active dynamic relays and routes.
    let route_ab = plane_a.router.read().await.next_hop_for(&id_b).expect("A->R->B route");
    assert!(route_ab.via_relay);
    assert_eq!(route_ab.path, vec![id_a, id_r, id_b]);
    assert!(!route_ab.path.contains(&id_overseas));

    // Real IPv4 A -> R -> B.
    let pkt_ab = make_ipv4_packet(ip_a, ip_b, b"p1-5-a-to-b-via-dynamic-peer-relay");
    app_a.write_packet(&pkt_ab).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for A->R->B packet on TUN_B")
        .unwrap();
    assert_eq!(&rx_buf[..n], pkt_ab.as_slice());

    // Real IPv4 B -> R -> A.
    let pkt_ba = make_ipv4_packet(ip_b, ip_a, b"p1-5-b-to-a-via-dynamic-peer-relay");
    app_b.write_packet(&pkt_ba).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), app_a.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for B->R->A packet on TUN_A")
        .unwrap();
    assert_eq!(&rx_buf[..n], pkt_ba.as_slice());

    // Verify node R relayed both packets.
    let relayed_r = plane_r.metrics.snapshot().relayed_packets;
    assert!(
        relayed_r >= 2,
        "expected node R relayed_packets >= 2, got {relayed_r}"
    );
    let pr_a = plane_a.peer_relay_status().await;
    assert!(pr_a.enabled);
    assert_eq!(pr_a.max_rtt_ms, node_daemon::config::DEFAULT_PEER_RELAY_MAX_RTT_MS);
    assert_eq!(pr_a.active_relays, vec![id_r.to_hex()]);
    assert!(pr_a.relayed_packets >= 1);

    rt_a.shutdown().await;
    rt_r.shutdown().await;
    rt_b.shutdown().await;
}

#[tokio::test]
async fn e2e_vmtop1_gossip_multihop_and_overseas_relay_refusal() {
    use core_identity::NetworkId;
    use core_obfudp::RelayPacket;
    use node_daemon::{broadcast_local_topology_lsa, StaticPeerSpec};
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let key_a = NodeKeyPair::generate();
    let key_r = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let key_o = NodeKeyPair::generate();
    let (id_a, id_r, id_b, id_o) = (key_a.node_id(), key_r.node_id(), key_b.node_id(), key_o.node_id());

    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vr = VirtualAddrs::derive_in_cidr(&net_id, &id_r, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);
    let vo = VirtualAddrs::derive_in_cidr(&net_id, &id_o, core_identity::Ipv4Cidr::CGNAT);

    let sock_a = Arc::new(bind_test_udp_socket("bind A"));
    let sock_r = Arc::new(bind_test_udp_socket("bind R"));
    let sock_b = Arc::new(bind_test_udp_socket("bind B"));
    let sock_o = Arc::new(bind_test_udp_socket("bind O"));
    let (addr_a, addr_r, addr_b, addr_o) = (
        sock_a.local_addr().unwrap(),
        sock_r.local_addr().unwrap(),
        sock_b.local_addr().unwrap(),
        sock_o.local_addr().unwrap(),
    );

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_r = SharedDataPlane::new_with_config(id_r, net_id, vr, *key_r.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_b = SharedDataPlane::new_with_config(id_b, net_id, vb, *key_b.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_o = SharedDataPlane::new_with_config(id_o, net_id, vo, *key_o.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);

    *plane_a.local_x25519_pub.write().await = key_a.x25519_public();
    *plane_r.local_x25519_pub.write().await = key_r.x25519_public();
    *plane_b.local_x25519_pub.write().await = key_b.x25519_public();
    *plane_o.local_x25519_pub.write().await = key_o.x25519_public();

    *plane_r.node_class.write().await = NodeClass::DomesticRelay;
    *plane_o.node_class.write().await = NodeClass::OverseasRendezvous;

    let (mut app_a, tun_a) = mock_tun_pair(
        TunConfig::with_dual_stack("app-a", va.ipv4, 10, va.ipv6, 64),
        TunConfig::with_dual_stack("rt-a", va.ipv4, 10, va.ipv6, 64),
        64,
    )
    .unwrap();
    let (_app_r, tun_r) = mock_tun_pair(
        TunConfig::with_dual_stack("app-r", vr.ipv4, 10, vr.ipv6, 64),
        TunConfig::with_dual_stack("rt-r", vr.ipv4, 10, vr.ipv6, 64),
        64,
    )
    .unwrap();
    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-b", vb.ipv4, 10, vb.ipv6, 64),
        TunConfig::with_dual_stack("rt-b", vb.ipv4, 10, vb.ipv6, 64),
        64,
    )
    .unwrap();
    let (_app_o, tun_o) = mock_tun_pair(
        TunConfig::with_dual_stack("app-o", vo.ipv4, 10, vo.ipv6, 64),
        TunConfig::with_dual_stack("rt-o", vo.ipv4, 10, vo.ipv6, 64),
        64,
    )
    .unwrap();

    // Register A<->R and R<->B only (NO manual upsert_link for A<->B!).
    plane_a.known_peers.write().await.insert(key_r.x25519_public(), StaticPeerSpec { node_id: id_r, x25519_pub: key_r.x25519_public(), addr: addr_r });
    plane_r.known_peers.write().await.insert(key_a.x25519_public(), StaticPeerSpec { node_id: id_a, x25519_pub: key_a.x25519_public(), addr: addr_a });
    plane_r.known_peers.write().await.insert(key_b.x25519_public(), StaticPeerSpec { node_id: id_b, x25519_pub: key_b.x25519_public(), addr: addr_b });
    plane_b.known_peers.write().await.insert(key_r.x25519_public(), StaticPeerSpec { node_id: id_r, x25519_pub: key_r.x25519_public(), addr: addr_r });

    // Direct Noise_IK session A<->O to verify OverseasRendezvous RelayForward refusal.
    plane_a.known_peers.write().await.insert(key_o.x25519_public(), StaticPeerSpec { node_id: id_o, x25519_pub: key_o.x25519_public(), addr: addr_o });
    plane_o.known_peers.write().await.insert(key_a.x25519_public(), StaticPeerSpec { node_id: id_a, x25519_pub: key_a.x25519_public(), addr: addr_a });

    for (pa, ida, ska, pka, addra, pb, idb, skb, pkb, addrb) in [
        (&plane_a, id_a, *key_a.x25519_secret_bytes(), key_a.x25519_public(), addr_a, &plane_r, id_r, *key_r.x25519_secret_bytes(), key_r.x25519_public(), addr_r),
        (&plane_r, id_r, *key_r.x25519_secret_bytes(), key_r.x25519_public(), addr_r, &plane_b, id_b, *key_b.x25519_secret_bytes(), key_b.x25519_public(), addr_b),
        (&plane_a, id_a, *key_a.x25519_secret_bytes(), key_a.x25519_public(), addr_a, &plane_o, id_o, *key_o.x25519_secret_bytes(), key_o.x25519_public(), addr_o),
    ] {
        let _ = (pka, ska);
        let idx_a = pa.sessions.lock().await.allocate_index();
        let idx_b = pb.sessions.lock().await.allocate_index();
        let (hs, h1) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, ska, pkb, idx_a).unwrap();
        let (h2, s_resp, _) = respond_handshake(obf_cfg.clone(), psk, skb, idx_b, &h1).unwrap();
        let s_init = hs.finish(&h2).unwrap();
        pa.sessions.lock().await.insert_session(*idb.as_bytes(), addrb, s_init);
        pb.sessions.lock().await.insert_session(*ida.as_bytes(), addra, s_resp);
        pa.router.write().await.upsert_bidirectional_link(ida, idb, LinkMetrics::direct(5));
        pb.router.write().await.upsert_bidirectional_link(idb, ida, LinkMetrics::direct(5));
    }

    let mut rt_a = DaemonRuntime::start(tun_a, Arc::clone(&sock_a), id_a, plane_a.clone());
    let mut rt_r = DaemonRuntime::start(tun_r, Arc::clone(&sock_r), id_r, plane_r.clone());
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());
    let mut rt_o = DaemonRuntime::start(tun_o, Arc::clone(&sock_o), id_o, plane_o.clone());

    // Trigger R to broadcast VMTOP1 LSA to A and B.
    broadcast_local_topology_lsa(id_r, &sock_r, &plane_r, true).await;

    // Wait for A to discover B purely from VMTOP1 gossip (zero manual upsert_link!).
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let has_route = plane_a.router.read().await.select_domestic_path(&id_b, false).is_some();
            let has_ip = plane_a.ip_to_node.read().await.contains_key(&IpAddr::V4(vb.ipv4));
            if has_route && has_ip {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("A must discover B and A->R->B route via VMTOP1 gossip");

    let route_ab = plane_a.router.read().await.select_domestic_path(&id_b, false).unwrap();
    assert!(route_ab.via_relay);
    assert_eq!(route_ab.next_hop, id_r);

    // Send real IPv4 packet A -> R -> B using gossip-discovered route and IP.
    let pkt_ab = make_ipv4_packet(va.ipv4, vb.ipv4, b"vmtop1-gossip-multihop-ok");
    app_a.write_packet(&pkt_ab).await.unwrap();
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("timeout waiting for gossip-routed A->R->B packet")
        .unwrap();
    assert_eq!(&rx_buf[..n], pkt_ab.as_slice());

    // OverseasRendezvous MUST hard-reject RelayForward transit and increment relay_refused.
    let relay_payload = RelayPacket::new(*id_b.as_bytes(), 4, pkt_ab.clone()).encode().unwrap();
    let (_, wire) = plane_a
        .sessions
        .lock()
        .await
        .encrypt_for_peer(id_o.as_bytes(), FrameType::RelayForward, &relay_payload)
        .unwrap();
    sock_a.send_to(&wire, addr_o).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if plane_o.metrics.snapshot().relay_refused >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("OverseasRendezvous must refuse RelayForward and increment relay_refused");

    rt_a.shutdown().await;
    rt_r.shutdown().await;
    rt_b.shutdown().await;
    rt_o.shutdown().await;
}

#[tokio::test]
async fn e2e_authenticated_roaming_updates_peer_endpoints_without_blackhole() {
    use core_identity::NetworkId;
    use node_daemon::PathFitness;
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let (id_a, id_b) = (key_a.node_id(), key_b.node_id());
    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);

    let sock_a_old = Arc::new(bind_test_udp_socket("bind A old"));
    let sock_a_new = Arc::new(bind_test_udp_socket("bind A new"));
    let sock_b = Arc::new(bind_test_udp_socket("bind B"));
    let addr_a_old = sock_a_old.local_addr().unwrap();
    let addr_a_new = sock_a_new.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_b = SharedDataPlane::new_with_config(id_b, net_id, vb, *key_b.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);

    let (hs, h1) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, *key_a.x25519_secret_bytes(), key_b.x25519_public(), 1).unwrap();
    let (h2, s_b, _) = respond_handshake(obf_cfg, psk, *key_b.x25519_secret_bytes(), 2, &h1).unwrap();
    let s_a = hs.finish(&h2).unwrap();

    plane_a.sessions.lock().await.insert_session(*id_b.as_bytes(), addr_b, s_a);
    plane_b.sessions.lock().await.insert_session(*id_a.as_bytes(), addr_a_old, s_b);
    plane_b.peer_endpoints.write().await.insert(id_a, PathFitness::evaluate(addr_a_old, 1, 0));

    let (_app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-roam-b", vb.ipv4, 10, vb.ipv6, 64),
        TunConfig::with_dual_stack("rt-roam-b", vb.ipv4, 10, vb.ipv6, 64),
        64,
    )
    .unwrap();
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());

    // Send authenticated frame from A's NEW socket (roaming event).
    let pkt = make_ipv4_packet(va.ipv4, vb.ipv4, b"roam-no-blackhole");
    let (_, wire) = plane_a
        .sessions
        .lock()
        .await
        .encrypt_for_peer(id_b.as_bytes(), FrameType::IpPacket, &pkt)
        .unwrap();
    sock_a_new.send_to(&wire, addr_b).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if plane_b.metrics.snapshot().roamed_events >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("B must record roamed_events >= 1");

    let updated = plane_b.peer_endpoints.read().await.get(&id_a).map(|pf| pf.endpoint);
    assert_eq!(updated, Some(addr_a_new));

    rt_b.shutdown().await;
}

#[tokio::test]
async fn e2e_encrypted_lan_beacon_feeds_punch_coordinator_offline() {
    use core_identity::NetworkId;
    use core_nat::lan_discovery::{decode_lan_beacon, encode_lan_beacon, LanBeacon, MAX_LAN_BEACON_SKEW_SECS};
    use node_daemon::{ingest_lan_beacon, spawn_punch_coordinator_loop};
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let network_key = [0xA7u8; 32];

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let (id_a, id_b) = (key_a.node_id(), key_b.node_id());
    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);

    let sock_a = Arc::new(bind_test_udp_socket("bind LAN A"));
    let sock_b = bind_test_udp_socket("bind LAN B");
    let addr_b = sock_b.local_addr().unwrap();

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    *plane_a.punch_network_key.write().await = Some(network_key);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let coord_task = spawn_punch_coordinator_loop(id_a, Arc::clone(&sock_a), plane_a.clone(), shutdown_rx);

    let beacon = LanBeacon {
        node_id_hex: id_b.to_hex(),
        x25519_pub_hex: hex::encode(key_b.x25519_public()),
        udp_port: addr_b.port(),
        lan_addrs: vec![addr_b.to_string()],
        timestamp_sec: current_unix_sec(),
    };
    let wire = encode_lan_beacon(&network_key, &beacon).unwrap();
    let decoded = decode_lan_beacon(&network_key, &wire, current_unix_sec(), MAX_LAN_BEACON_SKEW_SECS).unwrap();
    assert!(ingest_lan_beacon(&decoded, addr_b, id_a, &plane_a).await);

    assert_eq!(plane_a.metrics.snapshot().lan_discovered_peers, 1);
    assert!(plane_a.discovered_pubkeys.read().await.contains_key(&key_b.x25519_public()));
    assert!(plane_a.ip_to_node.read().await.contains_key(&IpAddr::V4(vb.ipv4)));

    // Verify decoupled punch coordinator actually sprays an obf-punch probe to B without any rendezvous!
    let mut buf = [0u8; 2048];
    let (n, src) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf))
        .await
        .expect("expected obf-punch SYN from decoupled punch coordinator")
        .unwrap();
    assert!(n > 0);
    assert_eq!(src, sock_a.local_addr().unwrap());

    let _ = shutdown_tx.send(true);
    let _ = coord_task.await;
}

fn make_ipv4_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5 (20B)
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn e2e_vmtop1_spoofing_guard_and_neighbor_cap() {
    use core_identity::NetworkId;
    use core_mesh::{NeighborLink, TopologyLsa};
    use node_daemon::runtime::DEFAULT_TOPOLOGY_LSA_HOP_TTL;
    use node_daemon::{encode_topology_lsa_frame, MAX_TOPOLOGY_NEIGHBORS};
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let key_c = NodeKeyPair::generate();
    let key_d = NodeKeyPair::generate();
    let (id_a, id_b, id_c, id_d) = (key_a.node_id(), key_b.node_id(), key_c.node_id(), key_d.node_id());

    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);
    let vc = VirtualAddrs::derive_in_cidr(&net_id, &id_c, core_identity::Ipv4Cidr::CGNAT);

    let sock_a = Arc::new(bind_test_udp_socket("bind top A"));
    let sock_b = Arc::new(bind_test_udp_socket("bind top B"));
    let sock_c = Arc::new(bind_test_udp_socket("bind top C"));
    let (addr_a, addr_b, addr_c) = (
        sock_a.local_addr().unwrap(),
        sock_b.local_addr().unwrap(),
        sock_c.local_addr().unwrap(),
    );

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_b = SharedDataPlane::new_with_config(id_b, net_id, vb, *key_b.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_c = SharedDataPlane::new_with_config(id_c, net_id, vc, *key_c.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);

    let (hs_ab, h1_ab) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, *key_a.x25519_secret_bytes(), key_b.x25519_public(), 1).unwrap();
    let (h2_ab, s_b_from_a, _) = respond_handshake(obf_cfg.clone(), psk, *key_b.x25519_secret_bytes(), 2, &h1_ab).unwrap();
    let s_a_to_b = hs_ab.finish(&h2_ab).unwrap();
    plane_a.sessions.lock().await.insert_session(*id_b.as_bytes(), addr_b, s_a_to_b);
    plane_b.sessions.lock().await.insert_session(*id_a.as_bytes(), addr_a, s_b_from_a);
    plane_b.peer_last_seen.write().await.insert(id_a, std::time::Instant::now());

    let (hs_cb, h1_cb) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, *key_c.x25519_secret_bytes(), key_b.x25519_public(), 3).unwrap();
    let (h2_cb, s_b_from_c, _) = respond_handshake(obf_cfg, psk, *key_b.x25519_secret_bytes(), 4, &h1_cb).unwrap();
    let s_c_to_b = hs_cb.finish(&h2_cb).unwrap();
    plane_c.sessions.lock().await.insert_session(*id_b.as_bytes(), addr_b, s_c_to_b);
    plane_b.sessions.lock().await.insert_session(*id_c.as_bytes(), addr_c, s_b_from_c);
    plane_b.peer_last_seen.write().await.insert(id_c, std::time::Instant::now());

    let (_app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-top-b", vb.ipv4, 10, vb.ipv6, 64),
        TunConfig::with_dual_stack("rt-top-b", vb.ipv4, 10, vb.ipv6, 64),
        64,
    )
    .unwrap();
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());

    // 1. Spoofed origin == local_node_id (B) sent by C must be rejected.
    let spoof_local = TopologyLsa {
        origin: id_b,
        origin_x25519_pub: key_c.x25519_public(),
        seq: 99,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL,
        node_class: NodeClass::DomesticPeer,
        can_relay: true,
        neighbors: vec![],
    };
    let (_, wire) = plane_c.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &encode_topology_lsa_frame(&spoof_local).unwrap()).unwrap();
    sock_c.send_to(&wire, addr_b).await.unwrap();

    // 2. Spoofed 1-hop LSA from C claiming direct neighbor A's origin (both full TTL and lower TTL override).
    let spoof_direct_full_ttl = TopologyLsa {
        origin: id_a,
        origin_x25519_pub: key_c.x25519_public(),
        seq: 50,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL,
        node_class: NodeClass::DomesticPeer,
        can_relay: false,
        neighbors: vec![],
    };
    let (_, wire) = plane_c.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &encode_topology_lsa_frame(&spoof_direct_full_ttl).unwrap()).unwrap();
    sock_c.send_to(&wire, addr_b).await.unwrap();

    let spoof_direct_lower_ttl = TopologyLsa {
        origin: id_a,
        origin_x25519_pub: key_c.x25519_public(),
        seq: 51,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL - 1,
        node_class: NodeClass::DomesticPeer,
        can_relay: false,
        neighbors: vec![],
    };
    let (_, wire) = plane_c.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &encode_topology_lsa_frame(&spoof_direct_lower_ttl).unwrap()).unwrap();
    sock_c.send_to(&wire, addr_b).await.unwrap();

    // 3. Spoofed 1-hop full-TTL LSA from C claiming unknown node D must be rejected.
    let spoof_unknown_full_ttl = TopologyLsa {
        origin: id_d,
        origin_x25519_pub: key_d.x25519_public(),
        seq: 1,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL,
        node_class: NodeClass::DomesticPeer,
        can_relay: false,
        neighbors: vec![],
    };
    let (_, wire) = plane_c.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &encode_topology_lsa_frame(&spoof_unknown_full_ttl).unwrap()).unwrap();
    sock_c.send_to(&wire, addr_b).await.unwrap();

    // 4. Legitimate self-originated LSA from A with 40 neighbors must be accepted & truncated to MAX_TOPOLOGY_NEIGHBORS (32).
    let neighbors_40: Vec<NeighborLink> = (0..40)
        .map(|_| {
            let k = NodeKeyPair::generate();
            NeighborLink {
                node_id: k.node_id(),
                x25519_pub: k.x25519_public(),
                rtt_ms: 10,
                loss_bps: 0,
            }
        })
        .collect();
    let big_lsa = TopologyLsa {
        origin: id_a,
        origin_x25519_pub: key_a.x25519_public(),
        seq: 1,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL,
        node_class: NodeClass::DomesticPeer,
        can_relay: true,
        neighbors: neighbors_40,
    };
    let (_, wire) = plane_a.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::Control, &encode_topology_lsa_frame(&big_lsa).unwrap()).unwrap();
    sock_a.send_to(&wire, addr_b).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let g = plane_b.topology_gossip.lock().await;
            if g.last_lsa.contains_key(&id_a) {
                break;
            }
            drop(g);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("legitimate LSA from A should be ingested");

    let g = plane_b.topology_gossip.lock().await;
    assert!(!g.last_lsa.contains_key(&id_b), "spoofed local origin must be rejected");
    assert!(!g.last_lsa.contains_key(&id_d), "spoofed 1-hop unknown origin must be rejected");
    let stored_a = g.last_lsa.get(&id_a).unwrap();
    assert_eq!(stored_a.seq, 1, "direct neighbor A LSA must not be overridden by C");
    assert_eq!(stored_a.neighbors.len(), MAX_TOPOLOGY_NEIGHBORS, "neighbors must be capped at 32");
    drop(g);

    rt_b.shutdown().await;
}

#[tokio::test]
async fn e2e_group_acl_enforce_deny_and_allow_ports() {
    use core_identity::{GroupAclRule, NetworkId};
    use node_daemon::extract_ipv4_dst_port;
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let (id_a, id_b) = (key_a.node_id(), key_b.node_id());
    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);

    // Build policy: group "clients" -> "servers" deny port 22, allow everything else.
    let mut doc = PolicyDocument::new(net_id, 1, 1_700_000_001);
    doc.node_groups.insert(id_a.to_hex(), vec!["clients".to_string()]);
    doc.node_groups.insert(id_b.to_hex(), vec!["servers".to_string()]);
    doc.group_acls.push(GroupAclRule {
        name: "deny-ssh".to_string(),
        src_group: "clients".to_string(),
        dst_group: "servers".to_string(),
        ports: vec![22],
        action: "deny".to_string(),
        priority: 10,
    });

    let sock_a = Arc::new(bind_test_udp_socket("bind acl A"));
    let sock_b = Arc::new(bind_test_udp_socket("bind acl B"));
    let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_b = SharedDataPlane::new_with_config(id_b, net_id, vb, *key_b.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    *plane_b.current_policy.write().await = Some(doc);

    let (hs, h1) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, *key_a.x25519_secret_bytes(), key_b.x25519_public(), 1).unwrap();
    let (h2, s_b, _) = respond_handshake(obf_cfg, psk, *key_b.x25519_secret_bytes(), 2, &h1).unwrap();
    let s_a = hs.finish(&h2).unwrap();
    plane_a.sessions.lock().await.insert_session(*id_b.as_bytes(), addr_b, s_a);
    plane_b.sessions.lock().await.insert_session(*id_a.as_bytes(), addr_a, s_b);

    let (mut app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-acl-b", vb.ipv4, 10, vb.ipv6, 64),
        TunConfig::with_dual_stack("rt-acl-b", vb.ipv4, 10, vb.ipv6, 64),
        64,
    )
    .unwrap();
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());

    let denied_pkt = make_ipv4_udp_packet(va.ipv4, vb.ipv4, 40000, 22, b"blocked-ssh");
    let allowed_pkt = make_ipv4_udp_packet(va.ipv4, vb.ipv4, 40001, 443, b"allowed-https");
    assert_eq!(extract_ipv4_dst_port(&denied_pkt), 22);
    assert_eq!(extract_ipv4_dst_port(&allowed_pkt), 443);
    assert_eq!(extract_ipv4_dst_port(&[0x45, 0x00]), 0); // malformed/truncated

    // Send denied port 22 packet first, then allowed port 443 packet.
    let (_, wire_deny) = plane_a.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::IpPacket, &denied_pkt).unwrap();
    sock_a.send_to(&wire_deny, addr_b).await.unwrap();
    let (_, wire_allow) = plane_a.sessions.lock().await.encrypt_for_peer(id_b.as_bytes(), FrameType::IpPacket, &allowed_pkt).unwrap();
    sock_a.send_to(&wire_allow, addr_b).await.unwrap();

    // The first packet arriving on app_b MUST be the allowed port 443 packet.
    let mut rx_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(2), app_b.read_packet(&mut rx_buf))
        .await
        .expect("allowed packet must be delivered to TUN")
        .unwrap();
    assert_eq!(&rx_buf[..n], allowed_pkt.as_slice());
    assert!(
        plane_b.metrics.snapshot().acl_denied_packets >= 1,
        "denied packet must increment acl_denied_packets"
    );

    rt_b.shutdown().await;
}

#[tokio::test]
async fn e2e_relay_forward_high_ttl_dropped_and_refused() {
    use core_identity::NetworkId;
    use core_obfudp::RelayPacket;
    use node_daemon::MAX_RELAY_TTL;
    use std::sync::Arc;

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let psk = *net_id.as_bytes();
    let obf_cfg = ObfConfig::derive_from_psk(&psk);

    let key_a = NodeKeyPair::generate();
    let key_b = NodeKeyPair::generate();
    let (id_a, id_b) = (key_a.node_id(), key_b.node_id());
    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let vb = VirtualAddrs::derive_in_cidr(&net_id, &id_b, core_identity::Ipv4Cidr::CGNAT);

    let sock_a = Arc::new(bind_test_udp_socket("bind rttl A"));
    let sock_b = Arc::new(bind_test_udp_socket("bind rttl B"));
    let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

    let plane_a = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);
    let plane_b = SharedDataPlane::new_with_config(id_b, net_id, vb, *key_b.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);

    let (hs, h1) = InitiatorHandshake::initiate(obf_cfg.clone(), psk, *key_a.x25519_secret_bytes(), key_b.x25519_public(), 1).unwrap();
    let (h2, s_b, _) = respond_handshake(obf_cfg, psk, *key_b.x25519_secret_bytes(), 2, &h1).unwrap();
    let s_a = hs.finish(&h2).unwrap();
    plane_a.sessions.lock().await.insert_session(*id_b.as_bytes(), addr_b, s_a);
    plane_b.sessions.lock().await.insert_session(*id_a.as_bytes(), addr_a, s_b);

    let (_app_b, tun_b) = mock_tun_pair(
        TunConfig::with_dual_stack("app-rttl-b", vb.ipv4, 10, vb.ipv6, 64),
        TunConfig::with_dual_stack("rt-rttl-b", vb.ipv4, 10, vb.ipv6, 64),
        64,
    )
    .unwrap();
    let mut rt_b = DaemonRuntime::start(tun_b, Arc::clone(&sock_b), id_b, plane_b.clone());

    let pkt = make_ipv4_packet(va.ipv4, vb.ipv4, b"forged-high-ttl");
    let relay_payload = RelayPacket::new(*id_b.as_bytes(), MAX_RELAY_TTL + 1, pkt)
        .encode()
        .unwrap();
    let (_, wire) = plane_a
        .sessions
        .lock()
        .await
        .encrypt_for_peer(id_b.as_bytes(), FrameType::RelayForward, &relay_payload)
        .unwrap();
    sock_a.send_to(&wire, addr_b).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if plane_b.metrics.snapshot().relay_refused >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("forged high-TTL RelayForward must be dropped and increment relay_refused");

    rt_b.shutdown().await;
}

#[tokio::test]
async fn udphop_epoch_boundary_grace_window_and_active_target() {
    use core_identity::NetworkId;
    use core_obfudp::{UdpHopConfig, UdpHopSchedule};

    let root = RootKeyPair::generate();
    let net_id = NetworkId::from_root_public_key(&root.public_key());
    let key_a = NodeKeyPair::generate();
    let id_a = key_a.node_id();
    let va = VirtualAddrs::derive_in_cidr(&net_id, &id_a, core_identity::Ipv4Cidr::CGNAT);
    let plane = SharedDataPlane::new_with_config(id_a, net_id, va, *key_a.x25519_secret_bytes(), core_identity::Ipv4Cidr::CGNAT);

    let base: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    // Disabled by default -> returns base unchanged.
    assert_eq!(plane.active_hop_target_at(base, 1_700_000_000).await, base);

    let cfg = UdpHopConfig {
        port_start: 20_000,
        port_end: 20_500,
        interval_secs: 60,
        grace_secs: 10,
    };
    let sched = UdpHopSchedule::new(*net_id.as_bytes(), cfg.clone()).unwrap();
    plane.configure_udp_hop(Some(cfg)).await.unwrap();

    // Exact epoch boundary: t_prev = 1_700_000_039, t_next = 1_700_000_040 (interval 60s).
    let t_boundary = (1_700_000_000 / 60 + 1) * 60;
    let target_before = plane.active_hop_target_at(base, t_boundary - 1).await;
    let target_after = plane.active_hop_target_at(base, t_boundary).await;
    assert_eq!(target_before.ip(), base.ip());
    assert_eq!(target_after.ip(), base.ip());
    assert_eq!(target_before.port(), sched.active_port_at(t_boundary - 1));
    assert_eq!(target_after.port(), sched.active_port_at(t_boundary));

    // Grace window right at boundary must accept both adjacent epoch ports.
    let valid_before = sched.valid_ports_at(t_boundary - 1);
    let valid_after = sched.valid_ports_at(t_boundary);
    assert!(valid_before.contains(&target_before.port()));
    assert!(valid_before.contains(&target_after.port()));
    assert!(valid_after.contains(&target_before.port()));
    assert!(valid_after.contains(&target_after.port()));

    // Disabling udphop restores original base_addr.
    plane.configure_udp_hop(None).await.unwrap();
    assert_eq!(plane.active_hop_target_at(base, t_boundary).await, base);
}
