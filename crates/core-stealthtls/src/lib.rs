pub mod auth;
pub mod padding;
pub mod stream;
pub mod tls_frame;

pub use auth::{build_auth_session_id, verify_auth_session_id, ReplayCache};
pub use padding::PaddingScheme;
pub use stream::{AcceptOutcome, StealthClientConfig, StealthServerConfig, StealthStream};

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
}
