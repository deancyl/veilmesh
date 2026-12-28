pub mod auth;
pub mod padding;
pub mod stream;
pub mod tls_frame;

pub use auth::{build_auth_session_id, verify_auth_session_id, ReplayCache};
pub use padding::{MimicProfile, PaddingScheme};
pub use stream::{
    AcceptOutcome, StealthClientConfig, StealthReader, StealthServerConfig, StealthStream,
    StealthWriter, KIND_CLOSE, KIND_DATA, KIND_HANDSHAKE_MIMIC, KIND_PADDING,
};
pub use tls_frame::{
    generate_valid_mlkem768_ek, GROUP_X25519, GROUP_X25519_MLKEM768, MAX_TLS_CIPHERTEXT_LEN,
    MAX_TLS_PLAINTEXT_LEN, MLKEM768_EK_LEN, MLKEM768_POLY_BYTES, MLKEM768_Q,
    TLS_CHANGE_CIPHER_SPEC_RECORD, TLS_CONTENT_CCS,
};

#[derive(Debug, thiserror::Error)]
pub enum StealthTlsError {
    #[error("invalid TLS record")]
    InvalidTlsRecord,
    #[error("missing X25519 key_share extension")]
    MissingKeyShare,
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("replayed ClientHello session_id")]
    ReplayDetected,
    #[error("frame too large")]
    FrameTooLarge,
    #[error("cryptographic failure")]
    CryptoFailure,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use x25519_dalek::{PublicKey, StaticSecret};

    async fn spawn_mock_real_site() -> std::net::SocketAddr {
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
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nREAL-SITE-ECHO:{}",
                        15 + n,
                        n
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        addr
    }

    fn gen_server_key() -> ([u8; 32], [u8; 32]) {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk).to_bytes();
        (sk.to_bytes(), pk)
    }

    #[tokio::test]
    async fn authenticated_stream_bidirectional() {
        let fallback = spawn_mock_real_site().await;
        let (sk, pk) = gen_server_key();
        let short_id = *b"vmshort1";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cfg = StealthServerConfig::new(sk, short_id, fallback);

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match StealthStream::accept_or_fallback(tcp, &srv_cfg)
                .await
                .unwrap()
            {
                AcceptOutcome::Authenticated(mut s) => {
                    let mut collected = Vec::new();
                    while collected.len() < 120 {
                        let chunk = s.recv_data().await.unwrap().expect("expected data");
                        collected.extend_from_slice(&chunk);
                    }
                    assert_eq!(&collected, b"A".repeat(120).as_slice());
                    s.send_data(b"server-pong").await.unwrap();
                    s.send_close().await.unwrap();
                    // Drain any trailing padding/close frames from client before dropping to avoid TCP RST on Windows.
                    while matches!(s.recv_data().await, Ok(Some(_))) {}
                }
                AcceptOutcome::FallbackCompleted => panic!("expected authenticated stream"),
            }
        });

        let client_tcp = TcpStream::connect(addr).await.unwrap();
        let cli_cfg = StealthClientConfig {
            server_name: "www.example.com".into(),
            server_public_key: pk,
            short_id,
            padding: PaddingScheme::default(),
        };
        let mut cli = StealthStream::connect(client_tcp, &cli_cfg).await.unwrap();
        cli.send_data(&vec![b'A'; 120]).await.unwrap();
        let pong = cli.recv_data().await.unwrap().expect("pong");
        assert_eq!(pong, b"server-pong");
        drop(cli);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn active_probe_suite_always_falls_back_transparently() {
        let fallback = spawn_mock_real_site().await;
        let (sk, pk) = gen_server_key();
        let short_id = *b"vmshort1";
        let srv_cfg = StealthServerConfig::new(sk, short_id, fallback);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let cfg = srv_cfg.clone();
                tokio::spawn(async move {
                    let _ = StealthStream::accept_or_fallback(tcp, &cfg).await;
                });
            }
        });

        // (a) Plain HTTP GET /
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("REAL-SITE-ECHO:"));

        // (b) Random garbage bytes
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"\x99\x88\x77\x66not-tls").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("REAL-SITE-ECHO:"));

        // (c) ClientHello with wrong short_id
        let e_c = StaticSecret::random_from_rng(OsRng);
        let e_c_pub = PublicKey::from(&e_c).to_bytes();
        let shared = e_c.diffie_hellman(&PublicKey::from(pk)).to_bytes();
        let mut rand_b = [0u8; 32];
        OsRng.fill_bytes(&mut rand_b);
        let bad_sid =
            build_auth_session_id(&shared, &rand_b, *b"badshort", auth::now_unix_sec()).unwrap();
        let bad_hello =
            tls_frame::build_chrome_client_hello("www.example.com", &rand_b, &bad_sid, &e_c_pub);
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&bad_hello).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("REAL-SITE-ECHO:"));

        // (d) ClientHello with expired timestamp
        let expired_sid = build_auth_session_id(
            &shared,
            &rand_b,
            short_id,
            auth::now_unix_sec().saturating_sub(3600),
        )
        .unwrap();
        let expired_hello = tls_frame::build_chrome_client_hello(
            "www.example.com",
            &rand_b,
            &expired_sid,
            &e_c_pub,
        );
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&expired_hello).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("REAL-SITE-ECHO:"));

        // (e) Valid ClientHello succeeds once, then REPLAY falls back!
        let valid_sid =
            build_auth_session_id(&shared, &rand_b, short_id, auth::now_unix_sec()).unwrap();
        let valid_hello =
            tls_frame::build_chrome_client_hello("www.example.com", &rand_b, &valid_sid, &e_c_pub);
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        s1.write_all(&valid_hello).await.unwrap();
        let mut hdr = [0u8; 5];
        s1.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], tls_frame::TLS_CONTENT_HANDSHAKE);

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(&valid_hello).await.unwrap();
        let mut resp = Vec::new();
        s2.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("REAL-SITE-ECHO:"));
    }

    #[test]
    fn mlkem768_ek_all_coefficients_strictly_below_3329() {
        for _ in 0..8 {
            let ek = tls_frame::generate_valid_mlkem768_ek();
            assert_eq!(ek.len(), tls_frame::MLKEM768_EK_LEN);
            let mut i = 0;
            let mut count = 0;
            while i < tls_frame::MLKEM768_POLY_BYTES {
                let c0 = (ek[i] as u16) | (((ek[i + 1] & 0x0F) as u16) << 8);
                let c1 = ((ek[i + 1] >> 4) as u16) | ((ek[i + 2] as u16) << 4);
                assert!(c0 < tls_frame::MLKEM768_Q, "coeff {count} >= 3329: {c0}");
                assert!(c1 < tls_frame::MLKEM768_Q, "coeff {} >= 3329: {c1}", count + 1);
                i += 3;
                count += 2;
            }
            assert_eq!(count, 768);
        }

        // Also check embedded hybrid key share in ClientHello.
        let e_c = StaticSecret::random_from_rng(OsRng);
        let e_c_pub = PublicKey::from(&e_c).to_bytes();
        let mut rand_b = [0u8; 32];
        OsRng.fill_bytes(&mut rand_b);
        let ch = tls_frame::build_chrome_client_hello("www.example.com", &rand_b, &[0x42; 32], &e_c_pub);
        let hybrid = tls_frame::extract_key_share_mlkem768(&ch)
            .unwrap()
            .expect("expected 0x11EC hybrid key share");
        assert_eq!(hybrid.len(), 1216);
        assert_eq!(&hybrid[1184..1216], &e_c_pub);
        let mut i = 0;
        while i < tls_frame::MLKEM768_POLY_BYTES {
            let c0 = (hybrid[i] as u16) | (((hybrid[i + 1] & 0x0F) as u16) << 8);
            let c1 = ((hybrid[i + 1] >> 4) as u16) | ((hybrid[i + 2] as u16) << 4);
            assert!(c0 < tls_frame::MLKEM768_Q);
            assert!(c1 < tls_frame::MLKEM768_Q);
            i += 3;
        }
    }

    #[test]
    fn client_hello_extension_permutation_preserves_sni_and_x25519() {
        let e_c = StaticSecret::random_from_rng(OsRng);
        let e_c_pub = PublicKey::from(&e_c).to_bytes();
        let mut rand_b = [0u8; 32];
        OsRng.fill_bytes(&mut rand_b);
        let sid = [0x11u8; 32];

        let mut seen_orders = std::collections::HashSet::new();
        for _ in 0..16 {
            let ch = tls_frame::build_chrome_client_hello("cdn.example.org", &rand_b, &sid, &e_c_pub);
            let parsed = tls_frame::parse_client_hello(&ch).unwrap();
            assert_eq!(parsed.sni.as_deref(), Some("cdn.example.org"));
            assert_eq!(parsed.key_share_x25519, e_c_pub);

            let exts = tls_frame::extract_client_hello_ext_types(&ch).unwrap();
            // Leading and trailing GREASE + final padding extension.
            assert_eq!(exts.last().copied(), Some(0x0015));
            assert!(exts.contains(&0x0005), "missing status_request");
            assert!(exts.contains(&0x0012), "missing signed_certificate_timestamp");
            assert!(exts.contains(&0x001B), "missing compress_certificate");
            assert!(exts.contains(&0x0033), "missing key_share");
            // Permutation happens on the interior slice (excluding leading/trailing GREASE and padding).
            let middle = exts[1..exts.len() - 2].to_vec();
            seen_orders.insert(middle);
        }
        assert!(
            seen_orders.len() > 1,
            "expected extension order to permute across ClientHellos"
        );
    }

    #[tokio::test]
    async fn into_split_concurrent_full_duplex_large_payloads() {
        let fallback = spawn_mock_real_site().await;
        let (sk, pk) = gen_server_key();
        let short_id = *b"vmshort2";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cfg = StealthServerConfig::new(sk, short_id, fallback);

        // > 40 KiB payloads to exercise strict RFC 8446 <= 16384B record fragmentation.
        let payload_len = 48 * 1024 + 137;
        let mut c2s_payload = vec![0u8; payload_len];
        let mut s2c_payload = vec![0u8; payload_len];
        OsRng.fill_bytes(&mut c2s_payload);
        OsRng.fill_bytes(&mut s2c_payload);
        let c2s_expected = c2s_payload.clone();
        let s2c_expected = s2c_payload.clone();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match StealthStream::accept_or_fallback(tcp, &srv_cfg)
                .await
                .unwrap()
            {
                AcceptOutcome::Authenticated(stream) => {
                    let (mut reader, mut writer) = stream.into_split();
                    let s_tx = tokio::spawn(async move {
                        writer.send_data(&s2c_payload).await.unwrap();
                        writer.send_close().await.unwrap();
                    });
                    let s_rx = tokio::spawn(async move {
                        let mut got = Vec::with_capacity(payload_len);
                        while let Some(chunk) = reader.recv_data().await.unwrap() {
                            assert!(
                                chunk.len() <= tls_frame::MAX_TLS_PLAINTEXT_LEN - 3,
                                "chunk exceeded RFC 8446 plaintext limit: {}",
                                chunk.len()
                            );
                            got.extend_from_slice(&chunk);
                        }
                        got
                    });
                    s_tx.await.unwrap();
                    let got = s_rx.await.unwrap();
                    assert_eq!(got, c2s_expected);
                }
                AcceptOutcome::FallbackCompleted => panic!("expected authenticated stream"),
            }
        });

        let client_tcp = TcpStream::connect(addr).await.unwrap();
        let cli_cfg = StealthClientConfig {
            server_name: "www.example.com".into(),
            server_public_key: pk,
            short_id,
            padding: PaddingScheme::default(),
        };
        let cli = StealthStream::connect(client_tcp, &cli_cfg).await.unwrap();
        let (mut cli_reader, mut cli_writer) = cli.into_split();

        let c_tx = tokio::spawn(async move {
            cli_writer.send_data(&c2s_payload).await.unwrap();
            cli_writer.send_close().await.unwrap();
        });
        let c_rx = tokio::spawn(async move {
            let mut got = Vec::with_capacity(payload_len);
            while let Some(chunk) = cli_reader.recv_data().await.unwrap() {
                assert!(chunk.len() <= tls_frame::MAX_TLS_PLAINTEXT_LEN - 3);
                got.extend_from_slice(&chunk);
            }
            got
        });

        c_tx.await.unwrap();
        let got_s2c = c_rx.await.unwrap();
        assert_eq!(got_s2c, s2c_expected);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_incoming_tls_record_rejected() {
        let fallback = spawn_mock_real_site().await;
        let (sk, pk) = gen_server_key();
        let short_id = *b"vmshort3";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cfg = StealthServerConfig::new(sk, short_id, fallback)
            .with_mimic(MimicProfile::disabled());
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            match StealthStream::accept_or_fallback(tcp, &srv_cfg)
                .await
                .unwrap()
            {
                AcceptOutcome::Authenticated(mut s) => {
                    let err = s.recv_data().await.unwrap_err();
                    assert!(matches!(err, StealthTlsError::FrameTooLarge));
                }
                AcceptOutcome::FallbackCompleted => panic!("expected authenticated stream"),
            }
        });

        let mut raw = TcpStream::connect(addr).await.unwrap();
        let e_c = StaticSecret::random_from_rng(OsRng);
        let e_c_pub = PublicKey::from(&e_c).to_bytes();
        let shared = e_c.diffie_hellman(&PublicKey::from(pk)).to_bytes();
        let mut rand_b = [0u8; 32];
        OsRng.fill_bytes(&mut rand_b);
        let sid = build_auth_session_id(&shared, &rand_b, short_id, auth::now_unix_sec()).unwrap();
        let ch = tls_frame::build_chrome_client_hello("www.example.com", &rand_b, &sid, &e_c_pub);
        raw.write_all(&ch).await.unwrap();
        raw.flush().await.unwrap();
        let mut sh_hdr = [0u8; 5];
        raw.read_exact(&mut sh_hdr).await.unwrap();
        let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
        let mut sh_body = vec![0u8; sh_len];
        raw.read_exact(&mut sh_body).await.unwrap();

        let bad_len = (tls_frame::MAX_TLS_CIPHERTEXT_LEN + 1) as u16;
        let mut oversized_hdr = [0u8; 5];
        oversized_hdr[0] = tls_frame::TLS_CONTENT_APPDATA;
        oversized_hdr[1..3].copy_from_slice(&tls_frame::TLS_LEGACY_VERSION);
        oversized_hdr[3..5].copy_from_slice(&bad_len.to_be_bytes());
        raw.write_all(&oversized_hdr).await.unwrap();
        raw.flush().await.unwrap();
        srv.await.unwrap();
    }
}
