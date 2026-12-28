use rand::rngs::OsRng;
use rand::Rng;

use crate::StealthTlsError;

pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_CONTENT_APPDATA: u8 = 0x17;
pub const TLS_LEGACY_VERSION: [u8; 2] = [0x03, 0x03];
pub const TLS_RECORD_HEADER_VERSION: [u8; 2] = [0x03, 0x01];
const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;

const GREASE_VALUES: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

fn random_grease() -> u16 {
    GREASE_VALUES[OsRng.gen_range(0..GREASE_VALUES.len())]
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub client_random: [u8; 32],
    pub session_id: [u8; 32],
    pub sni: Option<String>,
    pub key_share_x25519: [u8; 32],
    pub record_len: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedServerHello {
    pub server_random: [u8; 32],
    pub session_id: [u8; 32],
    pub key_share_x25519: [u8; 32],
}

/// Build a Chrome 130+-style TLS 1.3 `ClientHello` record embedding the
/// REALITY-style 32-byte authenticated `session_id` and ephemeral X25519 `key_share`.
pub fn build_chrome_client_hello(
    server_name: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    client_x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let grease_cipher = random_grease();
    let grease_group = random_grease();
    let grease_version = random_grease();
    let grease_ext1 = random_grease();
    let mut grease_ext2 = random_grease();
    if grease_ext2 == grease_ext1 {
        grease_ext2 ^= 0x1010;
    }

    let mut exts = Vec::with_capacity(512);
    // Leading GREASE extension.
    push_ext(&mut exts, grease_ext1, &[]);

    // server_name (0x0000)
    let name_bytes = server_name.as_bytes();
    let mut sni_body = Vec::with_capacity(5 + name_bytes.len());
    sni_body.extend_from_slice(&((3 + name_bytes.len()) as u16).to_be_bytes());
    sni_body.push(0x00); // host_name
    sni_body.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(name_bytes);
    push_ext(&mut exts, 0x0000, &sni_body);

    // extended_master_secret (0x0017)
    push_ext(&mut exts, 0x0017, &[]);
    // renegotiation_info (0xff01)
    push_ext(&mut exts, 0xFF01, &[0x00]);

    // supported_groups (0x000a): GREASE, X25519, secp256r1, secp384r1
    let mut groups = Vec::with_capacity(10);
    groups.extend_from_slice(&8u16.to_be_bytes());
    groups.extend_from_slice(&grease_group.to_be_bytes());
    groups.extend_from_slice(&0x001Du16.to_be_bytes()); // x25519
    groups.extend_from_slice(&0x0017u16.to_be_bytes()); // secp256r1
    groups.extend_from_slice(&0x0018u16.to_be_bytes()); // secp384r1
    push_ext(&mut exts, 0x000A, &groups);

    // ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000B, &[0x01, 0x00]);

    // ALPN (0x0010): h2, http/1.1
    let alpn: &[u8] = &[
        0x00, 0x0C, // list len 12
        0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];
    push_ext(&mut exts, 0x0010, alpn);

    // signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut sig_body = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_body.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        sig_body.extend_from_slice(&alg.to_be_bytes());
    }
    push_ext(&mut exts, 0x000D, &sig_body);

    // psk_key_exchange_modes (0x002d): psk_dhe_ke
    push_ext(&mut exts, 0x002D, &[0x01, 0x01]);

    // supported_versions (0x002b): GREASE, TLS 1.3, TLS 1.2
    let mut sv = Vec::with_capacity(7);
    sv.push(6);
    sv.extend_from_slice(&grease_version.to_be_bytes());
    sv.extend_from_slice(&0x0304u16.to_be_bytes());
    sv.extend_from_slice(&0x0303u16.to_be_bytes());
    push_ext(&mut exts, 0x002B, &sv);

    // key_share (0x0033): X25519
    let mut ks = Vec::with_capacity(2 + 4 + 32);
    ks.extend_from_slice(&36u16.to_be_bytes());
    ks.extend_from_slice(&0x001Du16.to_be_bytes()); // X25519
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(client_x25519_pub);
    push_ext(&mut exts, 0x0033, &ks);

    // Trailing GREASE extension.
    push_ext(&mut exts, grease_ext2, &[0x00]);

    // Build ClientHello body.
    let ciphers: &[u16] = &[
        grease_cipher,
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
    ];
    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&TLS_LEGACY_VERSION);
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_record(HS_CLIENT_HELLO, &body, TLS_RECORD_HEADER_VERSION)
}

/// Build a TLS 1.3 `ServerHello` carrying the server's ephemeral X25519 key share.
pub fn build_server_hello(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    server_x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(64);
    // supported_versions (TLS 1.3)
    push_ext(&mut exts, 0x002B, &0x0304u16.to_be_bytes());
    // key_share (X25519)
    let mut ks = Vec::with_capacity(36);
    ks.extend_from_slice(&0x001Du16.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(server_x25519_pub);
    push_ext(&mut exts, 0x0033, &ks);

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&TLS_LEGACY_VERSION);
    body.extend_from_slice(server_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&0x1303u16.to_be_bytes()); // TLS_CHACHA20_POLY1305_SHA256
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_record(HS_SERVER_HELLO, &body, TLS_LEGACY_VERSION)
}

fn wrap_handshake_record(hs_type: u8, body: &[u8], record_ver: [u8; 2]) -> Vec<u8> {
    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.push(TLS_CONTENT_HANDSHAKE);
    out.extend_from_slice(&record_ver);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(hs_type);
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

/// Parse a TLS 1.3 `ClientHello` record from `buf`.
pub fn parse_client_hello(buf: &[u8]) -> Result<ParsedClientHello, StealthTlsError> {
    if buf.len() < 5 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    if buf[0] != TLS_CONTENT_HANDSHAKE || buf[1] != 0x03 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + rec_len || rec_len < 4 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let hs = &buf[5..5 + rec_len];
    if hs[0] != HS_CLIENT_HELLO {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let body = &hs[4..4 + hs_len];
    if body.len() < 2 + 32 + 1 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let mut pos = 2;
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;

    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len != 32 || body.len() < pos + sid_len {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;

    if body.len() < pos + 2 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if body.len() < pos + 1 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + ext_total {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let exts = &body[pos..pos + ext_total];
    let mut epos = 0;
    let mut sni = None;
    let mut key_share_x25519 = None;

    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            return Err(StealthTlsError::InvalidTlsRecord);
        }
        let ebody = &exts[epos..epos + elen];
        epos += elen;

        match etype {
            0x0000 if ebody.len() >= 5 => {
                let name_len = u16::from_be_bytes([ebody[3], ebody[4]]) as usize;
                if 5 + name_len <= ebody.len() {
                    sni = String::from_utf8(ebody[5..5 + name_len].to_vec()).ok();
                }
            }
            0x0033 if ebody.len() >= 2 => {
                let list_len = u16::from_be_bytes([ebody[0], ebody[1]]) as usize;
                let mut kpos = 2;
                let end = (2 + list_len).min(ebody.len());
                while kpos + 4 <= end {
                    let group = u16::from_be_bytes([ebody[kpos], ebody[kpos + 1]]);
                    let klen = u16::from_be_bytes([ebody[kpos + 2], ebody[kpos + 3]]) as usize;
                    kpos += 4;
                    if kpos + klen > end {
                        break;
                    }
                    if group == 0x001D && klen == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&ebody[kpos..kpos + 32]);
                        key_share_x25519 = Some(pk);
                        break;
                    }
                    kpos += klen;
                }
            }
            _ => {}
        }
    }

    let key_share_x25519 = key_share_x25519.ok_or(StealthTlsError::MissingKeyShare)?;
    Ok(ParsedClientHello {
        client_random,
        session_id,
        sni,
        key_share_x25519,
        record_len: 5 + rec_len,
    })
}

/// Parse a TLS 1.3 `ServerHello` record from `buf`.
pub fn parse_server_hello(buf: &[u8]) -> Result<ParsedServerHello, StealthTlsError> {
    if buf.len() < 5 || buf[0] != TLS_CONTENT_HANDSHAKE || buf[1] != 0x03 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + rec_len || rec_len < 4 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let hs = &buf[5..5 + rec_len];
    if hs[0] != HS_SERVER_HELLO {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let body = &hs[4..4 + hs_len];
    if body.len() < 2 + 32 + 1 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let mut pos = 2;
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len != 32 || body.len() < pos + 32 + 3 + 2 {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&body[pos..pos + 32]);
    pos += 32 + 2 + 1; // cipher + compression
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + ext_total {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let exts = &body[pos..pos + ext_total];
    let mut epos = 0;
    let mut key_share_x25519 = None;
    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            break;
        }
        let ebody = &exts[epos..epos + elen];
        epos += elen;
        if etype == 0x0033 && ebody.len() == 36 {
            let group = u16::from_be_bytes([ebody[0], ebody[1]]);
            let klen = u16::from_be_bytes([ebody[2], ebody[3]]) as usize;
            if group == 0x001D && klen == 32 {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&ebody[4..36]);
                key_share_x25519 = Some(pk);
            }
        }
    }
    let key_share_x25519 = key_share_x25519.ok_or(StealthTlsError::MissingKeyShare)?;
    Ok(ParsedServerHello {
        server_random,
        session_id,
        key_share_x25519,
    })
}
