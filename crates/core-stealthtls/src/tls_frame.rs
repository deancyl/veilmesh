use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;

use crate::StealthTlsError;

pub const TLS_CONTENT_CCS: u8 = 0x14;
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_CONTENT_APPDATA: u8 = 0x17;
pub const TLS_LEGACY_VERSION: [u8; 2] = [0x03, 0x03];
pub const TLS_RECORD_HEADER_VERSION: [u8; 2] = [0x03, 0x01];
/// RFC 8446 §5.1 maximum TLSInnerPlaintext length (2^14 bytes).
pub const MAX_TLS_PLAINTEXT_LEN: usize = 16384;
/// RFC 8446 §5.2 maximum TLSCiphertext length (2^14 + 256 bytes).
pub const MAX_TLS_CIPHERTEXT_LEN: usize = MAX_TLS_PLAINTEXT_LEN + 256;
/// Standard TLS 1.3 middlebox-compatibility ChangeCipherSpec record.
pub const TLS_CHANGE_CIPHER_SPEC_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

pub const GROUP_X25519: u16 = 0x001D;
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const MLKEM768_Q: u16 = 3329;
/// FIPS 203 ML-KEM-768 encapsulation key encoded polynomial vector bytes (`3 * 384`).
pub const MLKEM768_POLY_BYTES: usize = 1152;
/// FIPS 203 ML-KEM-768 encapsulation key total length (`1152 + 32` byte `rho` seed).
pub const MLKEM768_EK_LEN: usize = MLKEM768_POLY_BYTES + 32;
/// FIPS 203 ML-KEM-768 decapsulation key total length.
pub const MLKEM768_DK_LEN: usize = 2400;
/// FIPS 203 ML-KEM-768 ciphertext total length.
pub const MLKEM768_CT_LEN: usize = 1088;
pub const TLS_CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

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

/// Generate a real FIPS 203 ML-KEM-768 keypair `(ek, dk)`.
///
/// Returns `(ek_bytes (1184B), dk_bytes (2400B))`.
pub fn generate_mlkem768_keypair() -> (Vec<u8>, Vec<u8>) {
    let (ek, dk) = ml_kem_768::KG::try_keygen()
        .expect("FIPS 203 ML-KEM-768 keygen with OS RNG should not fail");
    (ek.into_bytes().to_vec(), dk.into_bytes().to_vec())
}

/// Encapsulate a 32-byte shared secret against a peer's ML-KEM-768 encapsulation key.
pub fn mlkem768_encaps(ek_bytes: &[u8]) -> Result<([u8; 32], Vec<u8>), StealthTlsError> {
    let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes
        .try_into()
        .map_err(|_| StealthTlsError::InvalidTlsRecord)?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    Ok((ssk.into_bytes(), ct.into_bytes().to_vec()))
}

/// Decapsulate a 32-byte shared secret from an ML-KEM-768 ciphertext using `dk`.
pub fn mlkem768_decaps(
    dk_bytes: &[u8],
    ct_bytes: &[u8],
) -> Result<[u8; 32], StealthTlsError> {
    let dk_arr: [u8; MLKEM768_DK_LEN] = dk_bytes
        .try_into()
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    let ct_arr: [u8; MLKEM768_CT_LEN] = ct_bytes
        .try_into()
        .map_err(|_| StealthTlsError::InvalidTlsRecord)?;
    let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
        .map_err(|_| StealthTlsError::InvalidTlsRecord)?;
    let ssk = dk
        .try_decaps(&ct)
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    Ok(ssk.into_bytes())
}

/// Generate a valid FIPS 203 ML-KEM-768 encapsulation key (`1184` bytes).
///
/// Generated via real `fips203::ml_kem_768::KG::try_keygen()`, so every encoded
/// 12-bit polynomial coefficient is naturally `< 3329`.
pub fn generate_valid_mlkem768_ek() -> [u8; MLKEM768_EK_LEN] {
    let (ek, _dk) = generate_mlkem768_keypair();
    ek.try_into()
        .expect("ML-KEM-768 encapsulation key must be 1184 bytes")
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
    pub cipher_suite: u16,
    pub selected_group: u16,
    pub key_share_x25519: [u8; 32],
    pub key_share_pq_ct: Option<Vec<u8>>,
}

/// Build a Chrome 130+-style TLS 1.3 `ClientHello` record embedding:
/// - the REALITY-style 32-byte authenticated `session_id`
/// - hybrid `X25519MLKEM768` (`0x11EC`) + `X25519` (`0x001D`) key shares
/// - permuted modern Chrome extensions (`status_request`, `signed_certificate_timestamp`,
///   `compress_certificate`, `padding`) flanked by GREASE extensions.
pub fn build_chrome_client_hello(
    server_name: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    client_x25519_pub: &[u8; 32],
) -> Vec<u8> {
    build_chrome_client_hello_with_ek(
        server_name,
        client_random,
        session_id,
        client_x25519_pub,
        None,
    )
}

/// Build a Chrome 130+-style TLS 1.3 `ClientHello` using an explicit ML-KEM-768
/// encapsulation key `ek` (`1184` bytes) if provided.
pub fn build_chrome_client_hello_with_ek(
    server_name: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    client_x25519_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
) -> Vec<u8> {
    let grease_cipher = random_grease();
    let grease_group = random_grease();
    let grease_version = random_grease();
    let grease_ext1 = random_grease();
    let mut grease_ext2 = random_grease();
    if grease_ext2 == grease_ext1 {
        grease_ext2 ^= 0x1010;
    }

    let mut permuted: Vec<(u16, Vec<u8>)> = Vec::with_capacity(14);

    // server_name (0x0000)
    let name_bytes = server_name.as_bytes();
    let mut sni_body = Vec::with_capacity(5 + name_bytes.len());
    sni_body.extend_from_slice(&((3 + name_bytes.len()) as u16).to_be_bytes());
    sni_body.push(0x00); // host_name
    sni_body.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_body.extend_from_slice(name_bytes);
    permuted.push((0x0000, sni_body));

    // extended_master_secret (0x0017)
    permuted.push((0x0017, Vec::new()));
    // renegotiation_info (0xff01)
    permuted.push((0xFF01, vec![0x00]));

    // supported_groups (0x000a): GREASE, X25519MLKEM768, X25519, secp256r1, secp384r1
    let mut groups = Vec::with_capacity(12);
    groups.extend_from_slice(&10u16.to_be_bytes());
    groups.extend_from_slice(&grease_group.to_be_bytes());
    groups.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    groups.extend_from_slice(&GROUP_X25519.to_be_bytes());
    groups.extend_from_slice(&0x0017u16.to_be_bytes()); // secp256r1
    groups.extend_from_slice(&0x0018u16.to_be_bytes()); // secp384r1
    permuted.push((0x000A, groups));

    // ec_point_formats (0x000b)
    permuted.push((0x000B, vec![0x01, 0x00]));

    // ALPN (0x0010): h2, http/1.1
    permuted.push((
        0x0010,
        vec![
            0x00, 0x0C, // list len 12
            0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    ));

    // status_request (0x0005): OCSP
    permuted.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    // signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut sig_body = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_body.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        sig_body.extend_from_slice(&alg.to_be_bytes());
    }
    permuted.push((0x000D, sig_body));

    // signed_certificate_timestamp (0x0012)
    permuted.push((0x0012, Vec::new()));

    // compress_certificate (0x001b): brotli (0x0002)
    permuted.push((0x001B, vec![0x02, 0x00, 0x02]));

    // psk_key_exchange_modes (0x002d): psk_dhe_ke
    permuted.push((0x002D, vec![0x01, 0x01]));

    // supported_versions (0x002b): GREASE, TLS 1.3, TLS 1.2
    let mut sv = Vec::with_capacity(7);
    sv.push(6);
    sv.extend_from_slice(&grease_version.to_be_bytes());
    sv.extend_from_slice(&0x0304u16.to_be_bytes());
    sv.extend_from_slice(&0x0303u16.to_be_bytes());
    permuted.push((0x002B, sv));

    // key_share (0x0033): hybrid X25519MLKEM768 (0x11EC, 1216B) + X25519 (0x001D, 32B)
    let generated_ek;
    let mlkem_ek_slice: &[u8] = match mlkem_ek {
        Some(ek) if ek.len() == MLKEM768_EK_LEN => ek,
        _ => {
            generated_ek = generate_valid_mlkem768_ek();
            &generated_ek
        }
    };
    let hybrid_len = MLKEM768_EK_LEN + 32; // 1216
    let ks_entries_len = (4 + hybrid_len) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + ks_entries_len);
    ks.extend_from_slice(&(ks_entries_len as u16).to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(hybrid_len as u16).to_be_bytes());
    ks.extend_from_slice(mlkem_ek_slice);
    ks.extend_from_slice(client_x25519_pub);
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(client_x25519_pub);
    permuted.push((0x0033, ks));

    // Randomize non-fixed extension order per connection (Chrome 110+ behavior).
    permuted.shuffle(&mut OsRng);

    let mut exts = Vec::with_capacity(1800);
    // Leading GREASE extension.
    push_ext(&mut exts, grease_ext1, &[]);
    for (ext_type, ext_body) in permuted {
        push_ext(&mut exts, ext_type, &ext_body);
    }
    // Trailing GREASE extension.
    push_ext(&mut exts, grease_ext2, &[0x00]);
    // padding (0x0015) at the tail to match Chrome-sized ClientHello.
    let target_ext_len = 1720usize;
    let pad_len = if exts.len() + 4 < target_ext_len {
        target_ext_len - (exts.len() + 4)
    } else {
        OsRng.gen_range(16..=64)
    };
    let pad_body = vec![0u8; pad_len];
    push_ext(&mut exts, 0x0015, &pad_body);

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

/// Build a TLS 1.3 `ServerHello` carrying either:
/// - hybrid `X25519MLKEM768` (`0x11EC`) with `pq_ct (1088B) || e_s_pub (32B)` and
///   `TLS_AES_128_GCM_SHA256` (`0x1301`) when `pq_ct` is `Some`, or
/// - pure `X25519` (`0x001D`) with `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) when `None`.
pub fn build_server_hello(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    server_x25519_pub: &[u8; 32],
    pq_ct: Option<&[u8]>,
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(64 + pq_ct.map_or(0, |c| c.len()));
    // supported_versions (TLS 1.3)
    push_ext(&mut exts, 0x002B, &0x0304u16.to_be_bytes());
    let (cipher_suite, ks) = match pq_ct {
        Some(ct) => {
            let mut ks = Vec::with_capacity(4 + ct.len() + 32);
            ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
            ks.extend_from_slice(&((ct.len() + 32) as u16).to_be_bytes());
            ks.extend_from_slice(ct);
            ks.extend_from_slice(server_x25519_pub);
            (TLS_CIPHER_AES_128_GCM_SHA256, ks)
        }
        None => {
            let mut ks = Vec::with_capacity(36);
            ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
            ks.extend_from_slice(&32u16.to_be_bytes());
            ks.extend_from_slice(server_x25519_pub);
            (TLS_CIPHER_CHACHA20_POLY1305_SHA256, ks)
        }
    };
    push_ext(&mut exts, 0x0033, &ks);

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&TLS_LEGACY_VERSION);
    body.extend_from_slice(server_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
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
    pos += 32;
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2 + 1; // cipher + compression
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + ext_total {
        return Err(StealthTlsError::InvalidTlsRecord);
    }
    let exts = &body[pos..pos + ext_total];
    let mut epos = 0;
    let mut selected_group = None;
    let mut key_share_x25519 = None;
    let mut key_share_pq_ct = None;
    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            break;
        }
        let ebody = &exts[epos..epos + elen];
        epos += elen;
        if etype == 0x0033 && ebody.len() >= 4 {
            let group = u16::from_be_bytes([ebody[0], ebody[1]]);
            let klen = u16::from_be_bytes([ebody[2], ebody[3]]) as usize;
            if 4 + klen > ebody.len() {
                continue;
            }
            if group == GROUP_X25519 && klen == 32 {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&ebody[4..36]);
                selected_group = Some(GROUP_X25519);
                key_share_x25519 = Some(pk);
                key_share_pq_ct = None;
            } else if group == GROUP_X25519_MLKEM768 && klen == MLKEM768_CT_LEN + 32 {
                let ct = ebody[4..4 + MLKEM768_CT_LEN].to_vec();
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&ebody[4 + MLKEM768_CT_LEN..4 + MLKEM768_CT_LEN + 32]);
                selected_group = Some(GROUP_X25519_MLKEM768);
                key_share_x25519 = Some(pk);
                key_share_pq_ct = Some(ct);
            }
        }
    }
    let key_share_x25519 = key_share_x25519.ok_or(StealthTlsError::MissingKeyShare)?;
    let selected_group = selected_group.ok_or(StealthTlsError::MissingKeyShare)?;
    Ok(ParsedServerHello {
        server_random,
        session_id,
        cipher_suite,
        selected_group,
        key_share_x25519,
        key_share_pq_ct,
    })
}

/// Extract ordered TLS extension type IDs from a `ClientHello` record.
pub fn extract_client_hello_ext_types(buf: &[u8]) -> Result<Vec<u16>, StealthTlsError> {
    let exts = slice_client_hello_extensions(buf)?;
    let mut out = Vec::new();
    let mut epos = 0;
    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            return Err(StealthTlsError::InvalidTlsRecord);
        }
        out.push(etype);
        epos += elen;
    }
    Ok(out)
}

/// Extract the raw `X25519MLKEM768` (`0x11EC`) hybrid key_share bytes (`1216` bytes)
/// from a `ClientHello` record, if present.
pub fn extract_key_share_mlkem768(buf: &[u8]) -> Result<Option<Vec<u8>>, StealthTlsError> {
    let exts = slice_client_hello_extensions(buf)?;
    let mut epos = 0;
    while epos + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]) as usize;
        epos += 4;
        if epos + elen > exts.len() {
            return Err(StealthTlsError::InvalidTlsRecord);
        }
        let ebody = &exts[epos..epos + elen];
        epos += elen;
        if etype == 0x0033 && ebody.len() >= 2 {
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
                if group == GROUP_X25519_MLKEM768 {
                    return Ok(Some(ebody[kpos..kpos + klen].to_vec()));
                }
                kpos += klen;
            }
        }
    }
    Ok(None)
}

fn slice_client_hello_extensions(buf: &[u8]) -> Result<&[u8], StealthTlsError> {
    if buf.len() < 5 || buf[0] != TLS_CONTENT_HANDSHAKE || buf[1] != 0x03 {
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
    let mut pos = 2 + 32;
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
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
    Ok(&body[pos..pos + ext_total])
}
