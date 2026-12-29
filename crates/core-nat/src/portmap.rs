use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

pub const NAT_PMP_PORT: u16 = 5351;
pub const NAT_PMP_TIMEOUT_MS: u64 = 1000;
pub const UPNP_TIMEOUT_MS: u64 = 1500;

const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const NAT_PMP_VERSION: u8 = 0;
const NAT_PMP_OP_EXT_IP_REQ: u8 = 0;
const NAT_PMP_OP_EXT_IP_RESP: u8 = 128;
const NAT_PMP_OP_UDP_MAP_REQ: u8 = 1;
const NAT_PMP_OP_UDP_MAP_RESP: u8 = 129;

const UPNP_SERVICE_WAN_IP_V1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const UPNP_SERVICE_WAN_IP_V2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const UPNP_SERVICE_WAN_PPP_V1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    pub protocol: String,
    pub external_addr: SocketAddr,
    pub internal_port: u16,
    pub lease_secs: u32,
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ---------------------------------------------------------------------------

pub fn encode_nat_pmp_external_ip_request() -> [u8; 2] {
    [NAT_PMP_VERSION, NAT_PMP_OP_EXT_IP_REQ]
}

pub fn decode_nat_pmp_external_ip_response(buf: &[u8]) -> Result<Ipv4Addr, String> {
    if buf.len() < 12 {
        return Err(format!("NAT-PMP external IP response too short: {}", buf.len()));
    }
    if buf[0] != NAT_PMP_VERSION {
        return Err(format!("unexpected NAT-PMP version: {}", buf[0]));
    }
    if buf[1] != NAT_PMP_OP_EXT_IP_RESP {
        return Err(format!("unexpected NAT-PMP opcode: {}", buf[1]));
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(format!("NAT-PMP external IP error code: {result_code}"));
    }
    Ok(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
}

pub fn encode_nat_pmp_udp_map_request(
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = NAT_PMP_VERSION;
    pkt[1] = NAT_PMP_OP_UDP_MAP_REQ;
    pkt[4..6].copy_from_slice(&internal_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    pkt
}

pub fn decode_nat_pmp_udp_map_response(buf: &[u8]) -> Result<(u16, u16, u32), String> {
    if buf.len() < 16 {
        return Err(format!("NAT-PMP mapping response too short: {}", buf.len()));
    }
    if buf[0] != NAT_PMP_VERSION {
        return Err(format!("unexpected NAT-PMP version: {}", buf[0]));
    }
    if buf[1] != NAT_PMP_OP_UDP_MAP_RESP {
        return Err(format!("unexpected NAT-PMP opcode: {}", buf[1]));
    }
    let result_code = u16::from_be_bytes([buf[2], buf[3]]);
    if result_code != 0 {
        return Err(format!("NAT-PMP mapping error code: {result_code}"));
    }
    let internal_port = u16::from_be_bytes([buf[8], buf[9]]);
    let external_port = u16::from_be_bytes([buf[10], buf[11]]);
    let lease_secs = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Ok((internal_port, external_port, lease_secs))
}

async fn try_nat_pmp_map_with_port(
    gateway: Ipv4Addr,
    nat_pmp_port: u16,
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    let deadline = Instant::now() + timeout;
    let target = SocketAddr::V4(SocketAddrV4::new(gateway, nat_pmp_port));
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.connect(target).await.ok()?;

    let mut buf = [0u8; 64];

    // Step 1: Request external IPv4 address.
    let ip_req = encode_nat_pmp_external_ip_request();
    sock.send(&ip_req).await.ok()?;
    let rem = deadline.checked_duration_since(Instant::now())?;
    let n = tokio::time::timeout(rem, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let external_ip = decode_nat_pmp_external_ip_response(&buf[..n]).ok()?;

    // Step 2: Request UDP port mapping.
    let map_req = encode_nat_pmp_udp_map_request(internal_port, internal_port, lease_secs);
    sock.send(&map_req).await.ok()?;
    let rem = deadline.checked_duration_since(Instant::now())?;
    let n = tokio::time::timeout(rem, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let (mapped_int, mapped_ext, granted_lease) =
        decode_nat_pmp_udp_map_response(&buf[..n]).ok()?;

    Some(PortMapping {
        protocol: "nat-pmp".to_string(),
        external_addr: SocketAddr::new(IpAddr::V4(external_ip), mapped_ext),
        internal_port: mapped_int,
        lease_secs: granted_lease,
    })
}

pub async fn try_nat_pmp_map(
    gateway: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    try_nat_pmp_map_with_port(gateway, NAT_PMP_PORT, internal_port, lease_secs, timeout).await
}

// ---------------------------------------------------------------------------
// UPnP IGDv1 / IGDv2 (SSDP + SOAP)
// ---------------------------------------------------------------------------

pub fn build_ssdp_msearch(mx_secs: u8) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: 239.255.255.250:1900\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {mx_secs}\r\n\
         ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
         \r\n"
    )
}

pub fn parse_ssdp_location(response: &str) -> Option<String> {
    for line in response.lines() {
        let trimmed = line.trim();
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                let url = value.trim();
                if !url.is_empty() {
                    return Some(url.to_string());
                }
            }
        }
    }
    None
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let tag_lower = tag.to_ascii_lowercase();
    let mut search_from = 0;

    while let Some(rel_lt) = lower[search_from..].find('<') {
        let start_lt = search_from + rel_lt;
        let rest = &lower[start_lt + 1..];
        let Some(rel_gt) = rest.find('>') else {
            break;
        };
        let open_inner = rest[..rel_gt].trim();
        if !open_inner.starts_with('/') {
            let elem_name = open_inner
                .split_whitespace()
                .next()
                .unwrap_or("")
                .rsplit(':')
                .next()
                .unwrap_or("");
            if elem_name == tag_lower {
                let content_start = start_lt + 1 + rel_gt + 1;
                if let Some(end_pos) = find_closing_tag(&lower[content_start..], &tag_lower) {
                    let raw = xml[content_start..content_start + end_pos].trim();
                    if !raw.is_empty() {
                        return Some(raw.to_string());
                    }
                }
            }
        }
        search_from = start_lt + 1 + rel_gt + 1;
    }
    None
}

fn find_closing_tag(lower_haystack: &str, tag_lower: &str) -> Option<usize> {
    let mut pos = 0;
    while let Some(rel) = lower_haystack[pos..].find("</") {
        let start = pos + rel;
        let after = &lower_haystack[start + 2..];
        if let Some(gt) = after.find('>') {
            let name = after[..gt].trim().rsplit(':').next().unwrap_or("");
            if name == tag_lower {
                return Some(start);
            }
            pos = start + 2 + gt + 1;
        } else {
            break;
        }
    }
    None
}

fn resolve_url(base_url: &str, control_url: &str) -> Option<String> {
    if control_url.starts_with("http://") || control_url.starts_with("https://") {
        return Some(control_url.to_string());
    }
    let after_scheme = base_url.strip_prefix("http://")?;
    let authority = after_scheme.split('/').next()?;
    if control_url.starts_with('/') {
        Some(format!("http://{authority}{control_url}"))
    } else {
        let base_dir = base_url
            .rfind('/')
            .map(|idx| &base_url[..=idx])
            .unwrap_or(base_url);
        Some(format!("{base_dir}{control_url}"))
    }
}

fn extract_upnp_service_and_control_url(xml: &str, base_url: &str) -> Option<(String, String)> {
    let lower = xml.to_ascii_lowercase();
    let preferred_types = [
        UPNP_SERVICE_WAN_IP_V1,
        UPNP_SERVICE_WAN_IP_V2,
        UPNP_SERVICE_WAN_PPP_V1,
    ];

    let mut pos = 0;
    while let Some(rel_start) = lower[pos..].find("<service>") {
        let block_start = pos + rel_start;
        let Some(rel_end) = lower[block_start..].find("</service>") else {
            break;
        };
        let block = &xml[block_start..block_start + rel_end + "</service>".len()];
        if let Some(svc_type) = extract_xml_tag_value(block, "serviceType") {
            if preferred_types.iter().any(|p| p.eq_ignore_ascii_case(&svc_type)) {
                if let Some(ctrl) = extract_xml_tag_value(block, "controlURL") {
                    if let Some(resolved) = resolve_url(base_url, &ctrl) {
                        return Some((svc_type, resolved));
                    }
                }
            }
        }
        pos = block_start + rel_end + "</service>".len();
    }

    let fallback = extract_xml_tag_value(xml, "controlURL")?;
    Some((
        UPNP_SERVICE_WAN_IP_V1.to_string(),
        resolve_url(base_url, &fallback)?,
    ))
}

pub fn extract_upnp_control_url(xml: &str, base_url: &str) -> Option<String> {
    extract_upnp_service_and_control_url(xml, base_url).map(|(_, url)| url)
}

pub fn build_soap_add_port_mapping(
    service_type: &str,
    internal_ip: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
    description: &str,
) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{internal_port}</NewInternalPort>\
         <NewInternalClient>{internal_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>{description}</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping>\
         </s:Body>\
         </s:Envelope>"
    )
}

pub fn build_soap_get_external_ip(service_type: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:GetExternalIPAddress xmlns:u=\"{service_type}\"/>\
         </s:Body>\
         </s:Envelope>"
    )
}

pub fn parse_soap_external_ip_response(xml: &str) -> Option<Ipv4Addr> {
    let ip_str = extract_xml_tag_value(xml, "NewExternalIPAddress")?;
    ip_str.trim().parse::<Ipv4Addr>().ok()
}

pub fn parse_soap_add_port_mapping_ok(http_status_line: &str, body: &str) -> bool {
    let status_ok = http_status_line.contains(" 200 ");
    let has_fault = body.to_ascii_lowercase().contains("fault");
    status_ok && !has_fault
}

fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (authority.to_string(), 80),
    };
    Some((host, port, path.to_string()))
}

async fn http_request(
    url: &str,
    method: &str,
    headers: &[(&str, String)],
    body: &str,
    deadline: Instant,
) -> Option<(String, String)> {
    let (host, port, path) = parse_http_url(url)?;
    let rem = deadline.checked_duration_since(Instant::now())?;
    let mut stream = tokio::time::timeout(rem, TcpStream::connect((host.as_str(), port)))
        .await
        .ok()?
        .ok()?;

    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);

    let rem = deadline.checked_duration_since(Instant::now())?;
    tokio::time::timeout(rem, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut raw = Vec::new();
    let rem = deadline.checked_duration_since(Instant::now())?;
    let _ = tokio::time::timeout(rem, stream.read_to_end(&mut raw))
        .await
        .ok()?;

    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    let status_line = head.lines().next()?.to_string();
    Some((status_line, resp_body.to_string()))
}

async fn local_ipv4_for_peer(peer_host: &str, peer_port: u16) -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.connect((peer_host, peer_port)).await.ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

pub async fn try_upnp_map(
    internal_port: u16,
    lease_secs: u32,
    timeout: Duration,
) -> Option<PortMapping> {
    let deadline = Instant::now() + timeout;
    let ssdp_sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let msearch = build_ssdp_msearch(1);
    let ssdp_target = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT));
    ssdp_sock.send_to(msearch.as_bytes(), ssdp_target).await.ok()?;

    let mut buf = [0u8; 2048];
    let rem = deadline.checked_duration_since(Instant::now())?;
    let (n, _) = tokio::time::timeout(rem, ssdp_sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let ssdp_resp = String::from_utf8_lossy(&buf[..n]);
    let location = parse_ssdp_location(&ssdp_resp)?;

    let (status, desc_xml) = http_request(&location, "GET", &[], "", deadline).await?;
    if !status.contains(" 200 ") {
        return None;
    }

    let (service_type, control_url) = extract_upnp_service_and_control_url(&desc_xml, &location)?;
    let (gw_host, gw_port, _) = parse_http_url(&control_url)?;
    let internal_ip = local_ipv4_for_peer(&gw_host, gw_port).await?;

    let add_body = build_soap_add_port_mapping(
        &service_type,
        internal_ip,
        internal_port,
        internal_port,
        lease_secs,
        "veilmesh",
    );
    let add_headers = [
        ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
        ("SOAPAction", format!("\"{service_type}#AddPortMapping\"")),
    ];
    let (add_status, add_resp_body) =
        http_request(&control_url, "POST", &add_headers, &add_body, deadline).await?;
    if !parse_soap_add_port_mapping_ok(&add_status, &add_resp_body) {
        return None;
    }

    let ext_body = build_soap_get_external_ip(&service_type);
    let ext_headers = [
        ("Content-Type", "text/xml; charset=\"utf-8\"".to_string()),
        (
            "SOAPAction",
            format!("\"{service_type}#GetExternalIPAddress\""),
        ),
    ];
    let (_, ext_resp_body) =
        http_request(&control_url, "POST", &ext_headers, &ext_body, deadline).await?;
    let ext_ip = parse_soap_external_ip_response(&ext_resp_body)?;

    Some(PortMapping {
        protocol: "upnp".to_string(),
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), internal_port),
        internal_port,
        lease_secs,
    })
}

pub async fn try_discover_and_map(
    gateway_hint: Option<Ipv4Addr>,
    internal_port: u16,
    lease_secs: u32,
) -> Option<PortMapping> {
    if let Some(gw) = gateway_hint {
        if let Some(mapping) =
            try_nat_pmp_map(gw, internal_port, lease_secs, Duration::from_millis(NAT_PMP_TIMEOUT_MS))
                .await
        {
            return Some(mapping);
        }
    }

    try_upnp_map(
        internal_port,
        lease_secs,
        Duration::from_millis(UPNP_TIMEOUT_MS),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_pmp_encode_decode_external_ip() {
        let req = encode_nat_pmp_external_ip_request();
        assert_eq!(req, [0, 0]);

        let mut resp = [0u8; 12];
        resp[0] = 0;
        resp[1] = 128;
        resp[2..4].copy_from_slice(&0u16.to_be_bytes());
        resp[4..8].copy_from_slice(&12345u32.to_be_bytes());
        resp[8..12].copy_from_slice(&[203, 0, 113, 9]);

        assert_eq!(
            decode_nat_pmp_external_ip_response(&resp).unwrap(),
            Ipv4Addr::new(203, 0, 113, 9)
        );
    }

    #[test]
    fn nat_pmp_encode_decode_udp_map() {
        let req = encode_nat_pmp_udp_map_request(4433, 4433, 3600);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 1);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 4433);
        assert_eq!(u16::from_be_bytes([req[6], req[7]]), 4433);
        assert_eq!(u32::from_be_bytes([req[8], req[9], req[10], req[11]]), 3600);

        let mut resp = [0u8; 16];
        resp[0] = 0;
        resp[1] = 129;
        resp[2..4].copy_from_slice(&0u16.to_be_bytes());
        resp[4..8].copy_from_slice(&99u32.to_be_bytes());
        resp[8..10].copy_from_slice(&4433u16.to_be_bytes());
        resp[10..12].copy_from_slice(&54321u16.to_be_bytes());
        resp[12..16].copy_from_slice(&1800u32.to_be_bytes());

        assert_eq!(
            decode_nat_pmp_udp_map_response(&resp).unwrap(),
            (4433, 54321, 1800)
        );
    }

    #[tokio::test]
    async fn nat_pmp_loopback_mock_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            // 1. External IP request
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &[0, 0]);
            let mut ip_resp = [0u8; 12];
            ip_resp[1] = 128;
            ip_resp[8..12].copy_from_slice(&[198, 51, 100, 77]);
            server.send_to(&ip_resp, peer).await.unwrap();

            // 2. UDP map request
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 12);
            let int_p = u16::from_be_bytes([buf[4], buf[5]]);
            let mut map_resp = [0u8; 16];
            map_resp[1] = 129;
            map_resp[8..10].copy_from_slice(&int_p.to_be_bytes());
            map_resp[10..12].copy_from_slice(&60001u16.to_be_bytes());
            map_resp[12..16].copy_from_slice(&1200u32.to_be_bytes());
            server.send_to(&map_resp, peer).await.unwrap();
        });

        let mapping = try_nat_pmp_map_with_port(
            Ipv4Addr::LOCALHOST,
            port,
            40123,
            3600,
            Duration::from_secs(2),
        )
        .await
        .expect("mock NAT-PMP should succeed");

        task.await.unwrap();
        assert_eq!(mapping.protocol, "nat-pmp");
        assert_eq!(mapping.external_addr, "198.51.100.77:60001".parse().unwrap());
        assert_eq!(mapping.internal_port, 40123);
        assert_eq!(mapping.lease_secs, 1200);
    }

    #[test]
    fn upnp_ssdp_xml_soap_parsers() {
        let msearch = build_ssdp_msearch(2);
        assert!(msearch.contains("M-SEARCH * HTTP/1.1"));
        assert!(msearch.contains("MX: 2"));

        let ssdp_resp = "HTTP/1.1 200 OK\r\nCache-Control: max-age=120\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(ssdp_resp).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );

        let desc_xml = r#"
        <root>
          <device>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
                <controlURL>/ctl/L3F</controlURL>
              </service>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </root>"#;
        assert_eq!(
            extract_upnp_control_url(desc_xml, "http://192.168.1.1:5000/rootDesc.xml").as_deref(),
            Some("http://192.168.1.1:5000/ctl/IPConn")
        );

        let add_xml = build_soap_add_port_mapping(
            UPNP_SERVICE_WAN_IP_V1,
            Ipv4Addr::new(192, 168, 1, 50),
            4433,
            4433,
            3600,
            "veilmesh",
        );
        assert!(add_xml.contains("<NewExternalPort>4433</NewExternalPort>"));
        assert!(add_xml.contains("<NewInternalClient>192.168.1.50</NewInternalClient>"));
        assert!(parse_soap_add_port_mapping_ok("HTTP/1.1 200 OK", "<u:AddPortMappingResponse/>"));
        assert!(!parse_soap_add_port_mapping_ok("HTTP/1.1 500 Internal Server Error", "<s:Fault/>"));

        let ext_req = build_soap_get_external_ip(UPNP_SERVICE_WAN_IP_V1);
        assert!(ext_req.contains("GetExternalIPAddress"));

        let ext_resp = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.5</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
        assert_eq!(
            parse_soap_external_ip_response(ext_resp),
            Some(Ipv4Addr::new(203, 0, 113, 5))
        );
    }

    #[tokio::test]
    async fn nat_pmp_timeout_returns_none_quickly() {
        // Bind an unused local port and never reply.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = blackhole.local_addr().unwrap().port();
        let start = Instant::now();
        let res = try_nat_pmp_map_with_port(
            Ipv4Addr::LOCALHOST,
            port,
            5555,
            60,
            Duration::from_millis(120),
        )
        .await;
        assert!(res.is_none());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
