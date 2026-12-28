use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::ZeroizeOnDrop;

use crate::IdentityError;

const NETWORK_ID_DOMAIN: &[u8] = b"veilmesh-network-id-v1";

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
