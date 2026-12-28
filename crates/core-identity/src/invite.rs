use serde::{Deserialize, Serialize};

use crate::keys::{decode_hex32, hex32, hex64, verify_ed25519, NetworkId, RootKeyPair};
use crate::IdentityError;

const INVITE_DOMAIN: &[u8] = b"veilmesh-invite-v1";
const URI_PREFIX: &str = "veilmesh://join?";

/// Signed 30-second join invitation URI payload for onboarding a new VeilMesh node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteUri {
    pub network_id: NetworkId,
    #[serde(with = "hex32")]
    pub root_pubkey: [u8; 32],
    pub rendezvous_addr: String,
    #[serde(with = "hex8")]
    pub short_id: [u8; 8],
    pub expiry_sec: u64,
    pub network_name: Option<String>,
    #[serde(with = "hex64")]
    pub signature: [u8; 64],
}

impl InviteUri {
    /// Compute the domain-separated BLAKE3-256 signing digest over canonical invite fields.
    ///
    /// Canonical encoding uses RFC 3986 percent-encoding on free-form string fields separated
    /// by `\n`, ensuring zero delimiter ambiguity and byte-for-byte parity with panel-web.
    pub fn signing_digest(&self) -> [u8; 32] {
        let canonical = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            self.network_id.to_hex(),
            hex::encode(self.root_pubkey),
            percent_encode_rfc3986(&self.rendezvous_addr),
            hex::encode(self.short_id),
            self.expiry_sec,
            self.network_name
                .as_deref()
                .map(percent_encode_rfc3986)
                .unwrap_or_default(),
        );
        let mut hasher = blake3::Hasher::new();
        hasher.update(INVITE_DOMAIN);
        hasher.update(canonical.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Verify network ID binding, expiry (`expiry_sec == 0 || now_sec <= expiry_sec`),
    /// and the Ed25519 signature over the canonical digest.
    pub fn verify_invite(&self, now_sec: u64) -> Result<(), IdentityError> {
        let expected_net = NetworkId::from_root_public_key(&self.root_pubkey);
        if self.network_id != expected_net {
            return Err(IdentityError::NetworkMismatch);
        }
        if self.expiry_sec != 0 && now_sec > self.expiry_sec {
            return Err(IdentityError::InviteExpired {
                expiry_sec: self.expiry_sec,
                now_sec,
            });
        }
        let digest = self.signing_digest();
        verify_ed25519(&self.root_pubkey, &digest, &self.signature)
    }

    /// Encode this invite as a `veilmesh://join?...` URI.
    pub fn to_uri(&self) -> String {
        let mut uri = format!(
            "{URI_PREFIX}net={}&rk={}&rdv={}&sid={}&exp={}",
            self.network_id.to_hex(),
            hex::encode(self.root_pubkey),
            percent_encode_rfc3986(&self.rendezvous_addr),
            hex::encode(self.short_id),
            self.expiry_sec,
        );
        if let Some(name) = self.network_name.as_deref() {
            if !name.is_empty() {
                uri.push_str("&name=");
                uri.push_str(&percent_encode_rfc3986(name));
            }
        }
        uri.push_str("&sig=");
        uri.push_str(&hex::encode(self.signature));
        uri
    }

    /// Parse a `veilmesh://join?...` URI into an [`InviteUri`].
    ///
    /// Note: this only validates syntax and field encoding; callers MUST call
    /// [`InviteUri::verify_invite`] before trusting the parsed fields.
    pub fn from_uri(s: &str) -> Result<Self, IdentityError> {
        let trimmed = s.trim();
        let query = trimmed
            .strip_prefix(URI_PREFIX)
            .ok_or_else(|| IdentityError::InvalidInviteUri("must start with veilmesh://join?".into()))?;
        if query.is_empty() {
            return Err(IdentityError::InvalidInviteUri("empty query string".into()));
        }

        let mut net: Option<String> = None;
        let mut rk: Option<String> = None;
        let mut rdv: Option<String> = None;
        let mut sid: Option<String> = None;
        let mut exp: Option<String> = None;
        let mut name: Option<String> = None;
        let mut sig: Option<String> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                return Err(IdentityError::InvalidInviteUri("empty query parameter".into()));
            }
            let (k, v) = pair
                .split_once('=')
                .ok_or_else(|| IdentityError::InvalidInviteUri(format!("missing '=' in '{pair}'")))?;
            let target = match k {
                "net" => &mut net,
                "rk" => &mut rk,
                "rdv" => &mut rdv,
                "sid" => &mut sid,
                "exp" => &mut exp,
                "name" => &mut name,
                "sig" => &mut sig,
                other => {
                    return Err(IdentityError::InvalidInviteUri(format!(
                        "unknown parameter '{other}'"
                    )));
                }
            };
            if target.is_some() {
                return Err(IdentityError::InvalidInviteUri(format!(
                    "duplicate parameter '{k}'"
                )));
            }
            *target = Some(v.to_string());
        }

        let network_id = NetworkId::from_hex(
            net.as_deref()
                .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'net'".into()))?,
        )?;
        let root_pubkey = decode_hex32(
            rk.as_deref()
                .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'rk'".into()))?,
        )?;
        let rdv_raw = rdv
            .as_deref()
            .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'rdv'".into()))?;
        let rendezvous_addr = percent_decode(rdv_raw)?;
        if rendezvous_addr.is_empty() {
            return Err(IdentityError::InvalidInviteUri("'rdv' cannot be empty".into()));
        }
        let short_id = decode_hex8(
            sid.as_deref()
                .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'sid'".into()))?,
        )?;
        let exp_raw = exp
            .as_deref()
            .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'exp'".into()))?;
        let expiry_sec = exp_raw
            .parse::<u64>()
            .map_err(|_| IdentityError::InvalidInviteUri("invalid 'exp' integer".into()))?;
        let network_name = match name {
            Some(raw) => {
                let decoded = percent_decode(&raw)?;
                if decoded.is_empty() {
                    None
                } else {
                    Some(decoded)
                }
            }
            None => None,
        };
        let signature = decode_hex64(
            sig.as_deref()
                .ok_or_else(|| IdentityError::InvalidInviteUri("missing 'sig'".into()))?,
        )?;

        Ok(Self {
            network_id,
            root_pubkey,
            rendezvous_addr,
            short_id,
            expiry_sec,
            network_name,
            signature,
        })
    }
}

/// Sign a new [`InviteUri`] with the network's Ed25519 root keypair.
pub fn sign_invite(
    root: &RootKeyPair,
    rendezvous_addr: impl Into<String>,
    short_id: [u8; 8],
    expiry_sec: u64,
    network_name: Option<String>,
) -> Result<InviteUri, IdentityError> {
    let rendezvous_addr = rendezvous_addr.into();
    if rendezvous_addr.trim().is_empty() {
        return Err(IdentityError::InvalidInviteUri(
            "rendezvous_addr cannot be empty".into(),
        ));
    }
    let normalized_name = network_name.filter(|s| !s.is_empty());
    let mut invite = InviteUri {
        network_id: root.network_id(),
        root_pubkey: root.public_key(),
        rendezvous_addr,
        short_id,
        expiry_sec,
        network_name: normalized_name,
        signature: [0u8; 64],
    };
    let digest = invite.signing_digest();
    invite.signature = root.sign(&digest);
    Ok(invite)
}

fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

fn percent_decode(input: &str) -> Result<String, IdentityError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(IdentityError::InvalidInviteUri(
                    "truncated percent-encoding".into(),
                ));
            }
            let hi = from_hex_digit(bytes[i + 1])?;
            let lo = from_hex_digit(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| IdentityError::InvalidInviteUri("invalid UTF-8 in parameter".into()))
}

fn from_hex_digit(b: u8) -> Result<u8, IdentityError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(IdentityError::InvalidInviteUri(
            "invalid hex escape in parameter".into(),
        )),
    }
}

fn decode_hex8(s: &str) -> Result<[u8; 8], IdentityError> {
    let bytes = hex::decode(s).map_err(|_| IdentityError::InvalidHex)?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidInviteUri("invalid short_id length, expected 8 bytes".into()))
}

fn decode_hex64(s: &str) -> Result<[u8; 64], IdentityError> {
    let bytes = hex::decode(s).map_err(|_| IdentityError::InvalidHex)?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidInviteUri("invalid signature length, expected 64 bytes".into()))
}

mod hex8 {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 8], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(&s).map_err(serde::de::Error::custom)?;
        decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 8-byte hex string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_roundtrip_uri_with_and_without_name() {
        let root = RootKeyPair::generate();
        let sid = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let invite = sign_invite(
            &root,
            "rdv.example.com:8443/v1?x=1",
            sid,
            1_800_000_000,
            Some("家庭组网 Mesh".into()),
        )
        .expect("sign invite");

        let uri = invite.to_uri();
        assert!(uri.starts_with("veilmesh://join?net="));
        assert!(uri.contains("&rk="));
        assert!(uri.contains("&rdv="));
        assert!(uri.contains("&sid=123456789abcdef0"));
        assert!(uri.contains("&exp=1800000000"));
        assert!(uri.contains("&name="));
        assert!(uri.contains("&sig="));

        let parsed = InviteUri::from_uri(&uri).expect("parse uri");
        assert_eq!(parsed, invite);
        assert!(parsed.verify_invite(1_700_000_000).is_ok());

        // Without network_name
        let invite_no_name = sign_invite(&root, "198.51.100.1:443", sid, 0, None).unwrap();
        let uri_no_name = invite_no_name.to_uri();
        assert!(!uri_no_name.contains("&name="));
        let parsed_no_name = InviteUri::from_uri(&uri_no_name).unwrap();
        assert_eq!(parsed_no_name, invite_no_name);
        // expiry_sec == 0 never expires
        assert!(parsed_no_name.verify_invite(u64::MAX).is_ok());
    }

    #[test]
    fn tampered_invite_fields_are_rejected() {
        let root = RootKeyPair::generate();
        let sid = [0xaa; 8];
        let invite = sign_invite(&root, "rdv.example.com:443", sid, 2_000_000_000, Some("lab".into()))
            .unwrap();

        let mut tampered_rdv = invite.clone();
        tampered_rdv.rendezvous_addr = "evil.example.com:443".into();
        assert!(matches!(
            tampered_rdv.verify_invite(1_700_000_000),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_exp = invite.clone();
        tampered_exp.expiry_sec = 0;
        assert!(matches!(
            tampered_exp.verify_invite(1_700_000_000),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_name = invite.clone();
        tampered_name.network_name = Some("spoofed".into());
        assert!(matches!(
            tampered_name.verify_invite(1_700_000_000),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_sid = invite.clone();
        tampered_sid.short_id[0] ^= 0xff;
        assert!(matches!(
            tampered_sid.verify_invite(1_700_000_000),
            Err(IdentityError::InvalidSignature)
        ));
    }

    #[test]
    fn expired_invite_is_rejected() {
        let root = RootKeyPair::generate();
        let invite = sign_invite(&root, "rdv.example.com:443", [1u8; 8], 1_700_000_100, None).unwrap();
        assert!(invite.verify_invite(1_700_000_100).is_ok());
        assert!(matches!(
            invite.verify_invite(1_700_000_101),
            Err(IdentityError::InviteExpired {
                expiry_sec: 1_700_000_100,
                now_sec: 1_700_000_101
            })
        ));
    }

    #[test]
    fn wrong_root_key_is_rejected() {
        let root = RootKeyPair::generate();
        let wrong = RootKeyPair::generate();
        let invite = sign_invite(&root, "rdv.example.com:443", [2u8; 8], 0, None).unwrap();

        // Swapping root_pubkey breaks network_id binding
        let mut wrong_rk = invite.clone();
        wrong_rk.root_pubkey = wrong.public_key();
        assert!(matches!(
            wrong_rk.verify_invite(0),
            Err(IdentityError::NetworkMismatch)
        ));

        // Swapping both root_pubkey and network_id still fails Ed25519 signature check
        let mut wrong_both = invite.clone();
        wrong_both.root_pubkey = wrong.public_key();
        wrong_both.network_id = wrong.network_id();
        assert!(matches!(
            wrong_both.verify_invite(0),
            Err(IdentityError::InvalidSignature)
        ));
    }

    #[test]
    fn malformed_invite_uris_are_rejected() {
        assert!(InviteUri::from_uri("https://example.com").is_err());
        assert!(InviteUri::from_uri("veilmesh://join?").is_err());
        assert!(InviteUri::from_uri("veilmesh://join?net=abcd").is_err());
        assert!(InviteUri::from_uri("veilmesh://join?net=aa&net=bb").is_err());
        assert!(InviteUri::from_uri("veilmesh://join?net=aa&unknown=1").is_err());
    }
}
