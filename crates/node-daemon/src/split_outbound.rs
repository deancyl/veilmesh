use core_netstack::{FakeIpPool, RouteAction, SplitRuleSet};
use core_stealthtls::StealthStream;
use rendezvous_server::protocol::{
    encode_frame, ClientMessage, FrameBuffer, ServerMessage, SplitOutboundPayload,
};
use std::net::{IpAddr, Ipv4Addr};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SplitOutboundError {
    #[error("split outbound is disabled on rendezvous server")]
    Disabled,
    #[error("split outbound server error: {0}")]
    ServerError(String),
    #[error("unexpected server response: {0}")]
    UnexpectedResponse(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid response hex: {0}")]
    InvalidHex(String),
    #[error("stealth stream closed before response")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitOutboundResult {
    pub request_id: String,
    pub response_bytes: Vec<u8>,
    pub truncated: bool,
}

/// Split-routing engine built on `core_netstack::{SplitRuleSet, RouteAction, FakeIpPool}`.
#[derive(Debug)]
pub struct SplitOutboundRouter {
    rules: SplitRuleSet,
    fakeip: FakeIpPool,
}

impl SplitOutboundRouter {
    pub fn new(rules: SplitRuleSet) -> Self {
        Self {
            rules,
            fakeip: FakeIpPool::with_default_capacity(),
        }
    }

    /// Creates a router preloaded with direct rules for private/loopback CIDRs and `.cn` domains.
    pub fn with_default_rules() -> Self {
        let mut rules = SplitRuleSet::new(RouteAction::Direct);
        for cidr in [
            "10.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ] {
            let _ = rules.add_cidr(cidr, RouteAction::Direct);
        }
        rules.add_domain_suffix("cn", RouteAction::Direct);
        rules.add_domain_suffix("local", RouteAction::Direct);
        Self::new(rules)
    }

    pub fn rules(&self) -> &SplitRuleSet {
        &self.rules
    }

    pub fn rules_mut(&mut self) -> &mut SplitRuleSet {
        &mut self.rules
    }

    pub fn fakeip(&self) -> &FakeIpPool {
        &self.fakeip
    }

    pub fn fakeip_mut(&mut self) -> &mut FakeIpPool {
        &mut self.fakeip
    }

    pub fn allocate_fakeip(&mut self, domain: &str) -> Ipv4Addr {
        self.fakeip.allocate(domain)
    }

    /// Decides whether `host` (domain name or IP literal, including FakeIP) should go
    /// `RouteAction::Direct`, `RouteAction::StealthOutbound`, `RouteAction::OpenWrtExit`,
    /// or `RouteAction::Block`.
    pub fn route_decision(&mut self, host: &str) -> RouteAction {
        let trimmed = host.trim();
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return self.route_decision_ip(ip);
        }
        self.rules.classify(Some(trimmed), None)
    }

    /// Decides routing for an IP address, resolving FakeIP (`198.18.0.0/15`) back to its domain.
    pub fn route_decision_ip(&mut self, ip: IpAddr) -> RouteAction {
        if let IpAddr::V4(v4) = ip {
            if FakeIpPool::contains_ip(v4) {
                let domain = self.fakeip.lookup_domain(v4);
                return self.rules.classify(domain.as_deref(), Some(ip));
            }
        }
        if is_direct_private_ip(ip) {
            return RouteAction::Direct;
        }
        self.rules.classify(None, Some(ip))
    }
}

fn is_direct_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_direct_private_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

/// Sends a `SplitOutboundRequest` over an established `StealthTLS v2` stream and returns
/// the forwarded TCP response bytes.
pub async fn execute_split_outbound(
    stream: &mut StealthStream,
    request_id: &str,
    host: &str,
    port: u16,
    request_bytes: &[u8],
) -> Result<SplitOutboundResult, SplitOutboundError> {
    let payload = SplitOutboundPayload {
        host: host.to_string(),
        port,
        request_hex: hex::encode(request_bytes),
    };
    let e2ee_envelope =
        serde_json::to_string(&payload).map_err(|e| SplitOutboundError::Protocol(e.to_string()))?;

    let req = ClientMessage::SplitOutboundRequest {
        request_id: request_id.to_string(),
        e2ee_envelope,
    };
    let frame = encode_frame(&req).map_err(|e| SplitOutboundError::Protocol(e.to_string()))?;
    stream
        .send_data(&frame)
        .await
        .map_err(|e| SplitOutboundError::Transport(e.to_string()))?;

    let mut fb = FrameBuffer::default();
    let msg: ServerMessage = loop {
        if let Some(parsed) = fb
            .try_pop::<ServerMessage>()
            .map_err(SplitOutboundError::Protocol)?
        {
            break parsed;
        }
        let chunk = stream
            .recv_data()
            .await
            .map_err(|e| SplitOutboundError::Transport(e.to_string()))?
            .ok_or(SplitOutboundError::Closed)?;
        fb.push(&chunk);
    };

    match msg {
        ServerMessage::SplitOutboundResponse {
            request_id,
            response_hex,
            truncated,
        } => {
            let response_bytes =
                hex::decode(&response_hex).map_err(|e| SplitOutboundError::InvalidHex(e.to_string()))?;
            Ok(SplitOutboundResult {
                request_id,
                response_bytes,
                truncated,
            })
        }
        ServerMessage::SplitOutboundDisabled => Err(SplitOutboundError::Disabled),
        ServerMessage::Error { message } => Err(SplitOutboundError::ServerError(message)),
        other => Err(SplitOutboundError::UnexpectedResponse(format!("{other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthServerConfig};
    use rand::rngs::OsRng;
    use rendezvous_server::server::run_server_with_options;
    use rendezvous_server::RendezvousConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn route_decision_splits_direct_private_cn_and_overseas_rules() {
        let mut router = SplitOutboundRouter::with_default_rules();
        router
            .rules_mut()
            .add_domain_suffix("google.com", RouteAction::StealthOutbound);
        router
            .rules_mut()
            .add_exact_domain("api.github.com", RouteAction::StealthOutbound);
        router
            .rules_mut()
            .add_exact_domain("www.baidu.com", RouteAction::Direct);
        router
            .rules_mut()
            .add_keyword("doubleclick", RouteAction::Block);

        // Private / loopback / link-local IPs always stay direct.
        assert_eq!(router.route_decision("127.0.0.1"), RouteAction::Direct);
        assert_eq!(router.route_decision("192.168.1.10"), RouteAction::Direct);
        assert_eq!(router.route_decision("10.0.0.5"), RouteAction::Direct);
        assert_eq!(router.route_decision("172.16.0.1"), RouteAction::Direct);
        assert_eq!(router.route_decision("169.254.1.1"), RouteAction::Direct);
        assert_eq!(router.route_decision("::1"), RouteAction::Direct);

        // Domestic / .cn domains stay direct.
        assert_eq!(router.route_decision("www.baidu.com"), RouteAction::Direct);
        assert_eq!(router.route_decision("www.gov.cn"), RouteAction::Direct);
        assert_eq!(router.route_decision("news.example.cn"), RouteAction::Direct);

        // Overseas matched domains route through StealthTLS outbound.
        assert_eq!(
            router.route_decision("www.google.com"),
            RouteAction::StealthOutbound
        );
        assert_eq!(
            router.route_decision("api.github.com"),
            RouteAction::StealthOutbound
        );
        assert_eq!(
            router.route_decision("ads.doubleclick.net"),
            RouteAction::Block
        );

        // FakeIP reverse lookup routes according to allocated domain.
        let fake_google = router.allocate_fakeip("mail.google.com.");
        let fake_cn = router.allocate_fakeip("www.baidu.com");
        assert_eq!(
            router.route_decision(&fake_google.to_string()),
            RouteAction::StealthOutbound
        );
        assert_eq!(
            router.route_decision(&fake_cn.to_string()),
            RouteAction::Direct
        );
    }

    async fn spawn_echo_http_target() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let resp =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nSPLIT-PONG!";
                        let _ = sock.write_all(resp).await;
                        let _ = sock.flush().await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn execute_split_outbound_over_stealthtls_v2() {
        let target_addr = spawn_echo_http_target().await;
        let fallback_addr = spawn_echo_http_target().await;

        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk).to_bytes();
        let short_id = *b"vmsplit1";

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

        let http_req = b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let result = execute_split_outbound(
            &mut stream,
            "split-client-1",
            "127.0.0.1",
            target_addr.port(),
            http_req,
        )
        .await
        .expect("split outbound should succeed");

        assert_eq!(result.request_id, "split-client-1");
        assert!(!result.truncated);
        assert!(String::from_utf8_lossy(&result.response_bytes).ends_with("SPLIT-PONG!"));
    }
}
