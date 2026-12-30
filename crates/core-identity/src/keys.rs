use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::ZeroizeOnDrop;

use crate::IdentityError;

const NETWORK_ID_DOMAIN: &[u8] = b"veilmesh-network-id-v1";
const SUB_CA_DOMAIN: &[u8] = b"veilmesh-sub-ca-v1";

/// 32-byte network identifier derived deterministically from a root Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NetworkId(#[serde(with = "hex32")] pub [u8; 32]);

impl NetworkId {
    pub fn from_root_public_key(root_pub: &[u8; 32]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NETWORK_ID_DOMAIN);
        hasher.update(root_pub);
        Self(*hasher.finalize().as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, IdentityError> {
        let bytes = decode_hex32(s)?;
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NetworkId({})", &self.to_hex()[..12])
    }
}

impl std::fmt::Display for NetworkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte node identifier equal to the node's Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeId(#[serde(with = "hex32")] pub [u8; 32]);

impl NodeId {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, IdentityError> {
        let bytes = decode_hex32(s)?;
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeId({})", &self.to_hex()[..12])
    }
}

impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Offline Ed25519 root keypair that signs PolicyDocuments.
#[derive(ZeroizeOnDrop)]
pub struct RootKeyPair {
    secret: [u8; 32],
    #[zeroize(skip)]
    public: [u8; 32],
}

impl RootKeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self {
            secret: signing.to_bytes(),
            public: signing.verifying_key().to_bytes(),
        }
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&secret);
        let public = signing.verifying_key().to_bytes();
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn network_id(&self) -> NetworkId {
        NetworkId::from_root_public_key(&self.public)
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.secret);
        signing.sign(message).to_bytes()
    }

    pub fn issue_sub_ca(
        &self,
        sub_ca_id: impl Into<String>,
        sub_pubkey: [u8; 32],
        issued_at: u64,
        expires_at: u64,
        allowed_groups: Vec<String>,
    ) -> Result<SubCaCert, IdentityError> {
        if expires_at <= issued_at {
            return Err(IdentityError::InvalidSubCaValidity {
                issued_at,
                expires_at,
            });
        }
        let sub_ca_id = sub_ca_id.into();
        let digest = sub_ca_signing_digest(&sub_ca_id, &sub_pubkey, issued_at, expires_at, &allowed_groups)?;
        let root_signature = self.sign(&digest);
        Ok(SubCaCert {
            sub_ca_id,
            sub_pubkey,
            issued_at,
            expires_at,
            allowed_groups,
            root_signature,
        })
    }
}

/// Delegated Sub-CA certificate signed by the offline Ed25519 root keypair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubCaCert {
    pub sub_ca_id: String,
    #[serde(with = "hex32")]
    pub sub_pubkey: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub allowed_groups: Vec<String>,
    #[serde(with = "hex64")]
    pub root_signature: [u8; 64],
}

#[derive(Serialize)]
struct SubCaSigningPayload<'a> {
    sub_ca_id: &'a str,
    #[serde(with = "hex32")]
    sub_pubkey: &'a [u8; 32],
    issued_at: u64,
    expires_at: u64,
    allowed_groups: &'a [String],
}

fn sub_ca_signing_digest(
    sub_ca_id: &str,
    sub_pubkey: &[u8; 32],
    issued_at: u64,
    expires_at: u64,
    allowed_groups: &[String],
) -> Result<[u8; 32], IdentityError> {
    let payload = SubCaSigningPayload {
        sub_ca_id,
        sub_pubkey,
        issued_at,
        expires_at,
        allowed_groups,
    };
    let bytes =
        serde_json::to_vec(&payload).map_err(|e| IdentityError::Serialization(e.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(SUB_CA_DOMAIN);
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

impl SubCaCert {
    pub fn verify(&self, root_pubkey: &[u8; 32], now_sec: u64) -> Result<(), IdentityError> {
        if self.expires_at <= self.issued_at {
            return Err(IdentityError::InvalidSubCaValidity {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
            });
        }
        if now_sec > self.expires_at {
            return Err(IdentityError::SubCaExpired {
                expires_at: self.expires_at,
                now_sec,
            });
        }
        let digest = sub_ca_signing_digest(
            &self.sub_ca_id,
            &self.sub_pubkey,
            self.issued_at,
            self.expires_at,
            &self.allowed_groups,
        )?;
        verify_ed25519(root_pubkey, &digest, &self.root_signature)
    }
}

pub fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), IdentityError> {
    let verifying =
        VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    verifying
        .verify(message, &sig)
        .map_err(|_| IdentityError::InvalidSignature)
}

/// Per-node identity containing an Ed25519 identity keypair and a static X25519 keypair.
#[derive(ZeroizeOnDrop)]
pub struct NodeKeyPair {
    ed25519_secret: [u8; 32],
    #[zeroize(skip)]
    ed25519_public: [u8; 32],
    x25519_secret: [u8; 32],
    #[zeroize(skip)]
    x25519_public: [u8; 32],
}

impl NodeKeyPair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let x_secret = X25519StaticSecret::random_from_rng(OsRng);
        let x_public = X25519PublicKey::from(&x_secret);
        Self {
            ed25519_secret: signing.to_bytes(),
            ed25519_public: signing.verifying_key().to_bytes(),
            x25519_secret: x_secret.to_bytes(),
            x25519_public: x_public.to_bytes(),
        }
    }

    pub fn from_secrets(ed25519_secret: [u8; 32], x25519_secret: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&ed25519_secret);
        let x_sk = X25519StaticSecret::from(x25519_secret);
        let x_pk = X25519PublicKey::from(&x_sk);
        Self {
            ed25519_secret,
            ed25519_public: signing.verifying_key().to_bytes(),
            x25519_secret,
            x25519_public: x_pk.to_bytes(),
        }
    }

    pub fn node_id(&self) -> NodeId {
        NodeId(self.ed25519_public)
    }

    pub fn ed25519_secret_bytes(&self) -> &[u8; 32] {
        &self.ed25519_secret
    }

    pub fn ed25519_public(&self) -> [u8; 32] {
        self.ed25519_public
    }

    pub fn x25519_secret_bytes(&self) -> &[u8; 32] {
        &self.x25519_secret
    }

    pub fn x25519_public(&self) -> [u8; 32] {
        self.x25519_public
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.ed25519_secret);
        signing.sign(message).to_bytes()
    }
}

pub(crate) fn decode_hex32(s: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = hex::decode(s).map_err(|_| IdentityError::InvalidHex)?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidKeyLength)
}

pub(crate) mod hex32 {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(&s).map_err(serde::de::Error::custom)?;
        decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32-byte hex string"))
    }
}

pub(crate) mod hex64 {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let decoded = hex::decode(&s).map_err(serde::de::Error::custom)?;
        decoded
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 64-byte hex string"))
    }
}
