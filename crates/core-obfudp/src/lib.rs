pub mod config;
pub mod handshake;
pub mod replay;
pub mod session;

pub use config::ObfConfig;
pub use handshake::{respond_handshake, InitiatorHandshake};
pub use replay::ReplayWindow;
pub use session::{FrameType, TransportSession};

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
    #[error("cryptographic failure")]
    CryptoFailure,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use rand::RngCore;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn gen_keypair() -> ([u8; 32], [u8; 32]) {
        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk).to_bytes();
        (sk.to_bytes(), pk)
    }

    #[test]
    fn obf_config_headers_unique_and_not_wireguard() {
        let mut psk = [0u8; 32];
        OsRng.fill_bytes(&mut psk);
        let cfg = ObfConfig::derive_from_psk(&psk);
        let headers = [cfg.h1, cfg.h2, cfg.h3, cfg.h4];
        for i in 0..headers.len() {
            assert!(!(headers[i][1] == 0 && headers[i][2] == 0 && headers[i][3] == 0 && matches!(headers[i][0], 1..=4)));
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
    fn handshake_bidirectional_replay_tamper_and_wrong_psk() {
        let psk = [0x42u8; 32];
        let wrong_psk = [0x99u8; 32];
        let cfg = ObfConfig::derive_from_psk(&psk);
        let wrong_cfg = ObfConfig::derive_from_psk(&wrong_psk);

        let (s_i_sk, s_i_pk) = gen_keypair();
        let (s_r_sk, s_r_pk) = gen_keypair();

        let (init, msg1) =
            InitiatorHandshake::initiate(cfg.clone(), psk, s_i_sk, s_r_pk).expect("init");

        // Wrong PSK must fail.
        assert!(respond_handshake(wrong_cfg, wrong_psk, s_r_sk, &msg1).is_err());

        let (msg2, mut resp_sess, got_s_i_pk) =
            respond_handshake(cfg.clone(), psk, s_r_sk, &msg1).expect("respond");
        assert_eq!(got_s_i_pk, s_i_pk);

        let mut init_sess = init.finish(&msg2).expect("finish");

        let pkt = init_sess
            .encrypt_frame(FrameType::IpPacket, b"hello mesh")
            .expect("encrypt");
        let (ft, pt) = resp_sess.decrypt_frame(&pkt).expect("decrypt");
        assert_eq!(ft, FrameType::IpPacket);
        assert_eq!(pt, b"hello mesh");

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

        // Reverse direction works.
        let reply = resp_sess
            .encrypt_frame(FrameType::Keepalive, b"ok")
            .expect("reply");
        let (rft, rpt) = init_sess.decrypt_frame(&reply).expect("decrypt reply");
        assert_eq!(rft, FrameType::Keepalive);
        assert_eq!(rpt, b"ok");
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
                if buf[..n].len() >= 4 && buf[..4] == server_cfg.h1 {
                    let (msg2, mut sess, _) =
                        respond_handshake(server_cfg.clone(), psk, s_r_sk, &buf[..n]).unwrap();
                    server.send_to(&msg2, peer).await.unwrap();
                    let (n2, _) = server.recv_from(&mut buf).await.unwrap();
                    let (ft, pt) = sess.decrypt_frame(&buf[..n2]).unwrap();
                    assert_eq!(ft, FrameType::IpPacket);
                    assert_eq!(pt, b"over-udp-loopback");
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
        let mut sess = init.finish(&buf[..n]).unwrap();
        let frame = sess
            .encrypt_frame(FrameType::IpPacket, b"over-udp-loopback")
            .unwrap();
        client.send_to(&frame, server_addr).await.unwrap();
        srv.await.unwrap();
    }
}
