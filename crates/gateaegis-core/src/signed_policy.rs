//! Ed25519 signatures and local revision protection for Aegis Guard policies.

pub(crate) mod paths;
mod store;

use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::admin::config_digest;
use crate::aegis_guard::{AegisPolicy, MAX_POLICY_BYTES};

pub use paths::migration_output_conflicts;
pub(crate) use store::StateLease;
pub use store::{RevisionState, TrustKey, TrustStore};

const VERSION: u32 = 1;
const DOMAIN: &[u8] = b"gateaegis:aegis-guard:ed25519:v1\0";
const MAX_SIGNATURE_BYTES: usize = 2048;

type Result<T> = std::result::Result<T, SignedPolicyError>;

/// A sanitized failure. Metadata is present only after its signature was verified.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SignedPolicyError {
    /// Stable reason code, independent of filesystem paths and document contents.
    pub code: &'static str,
    /// Cryptographically verified policy identity, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<Box<PolicyIdentity>>,
}

impl SignedPolicyError {
    fn new(code: &'static str) -> Self {
        Self {
            code,
            verified: None,
        }
    }

    fn with_identity(mut self, identity: &PolicyIdentity) -> Self {
        self.verified = Some(Box::new(identity.clone()));
        self
    }
}

impl std::fmt::Display for SignedPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

impl std::error::Error for SignedPolicyError {}

/// Identity of the exact signed policy checked by a server or inspection command.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyIdentity {
    /// Administrator-approved policy stream identifier.
    pub id: String,
    /// Positive, monotonically increasing revision in this stream.
    pub revision: u64,
    /// Lowercase SHA-256 fingerprint of the raw Ed25519 public key.
    pub key_id: String,
    /// Lowercase SHA-256 digest of the exact standalone policy TOML bytes.
    pub sha256: String,
}

impl PolicyIdentity {
    /// Check the identifier, revision and digest formats.
    pub fn is_valid(&self) -> bool {
        valid_id(&self.id)
            && self.revision != 0
            && decode_hex::<32>(&self.key_id).is_some()
            && decode_hex::<32>(&self.sha256).is_some()
    }

    pub(crate) fn audit_label(&self) -> String {
        format!("{}@{}:{}", self.id, self.revision, self.key_id)
    }

    fn message(&self) -> Vec<u8> {
        // The ID is bounded to 64 ASCII characters, with no NUL. The remaining
        // fields are fixed-width (8-byte big-endian revision and two hex digests).
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(self.id.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        bytes.extend_from_slice(self.key_id.as_bytes());
        bytes.extend_from_slice(self.sha256.as_bytes());
        bytes
    }
}

/// Server-side conditional reload requirement for a verified policy and optional startup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPrecondition {
    /// The policy identity the candidate is intended to run under.
    pub identity: PolicyIdentity,
    /// Optional identifier returned by the running server's Admin API to detect restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl PolicyPrecondition {
    pub(crate) fn is_valid(&self) -> bool {
        self.identity.is_valid()
            && self
                .instance
                .as_ref()
                .is_none_or(|id| decode_hex::<16>(id).is_some())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    policy: PolicyIdentity,
    signature: String,
}

/// A policy verified using administrator-supplied trust and revision stores.
/// Keeping this value or inspecting its policy does not advance revision state.
pub struct VerifiedPolicy {
    policy: Arc<AegisPolicy>,
    identity: PolicyIdentity,
    signature: Signature,
    trust: TrustStore,
    state: RevisionState,
}

impl VerifiedPolicy {
    /// Load and verify one TOML document and its detached signature.
    pub fn load(
        policy: &Path,
        signature: &Path,
        trust: TrustStore,
        state: RevisionState,
    ) -> Result<Self> {
        let bytes = store::read_policy(policy)?;
        let protected = paths::PolicyPaths::new(&[policy, signature, trust.root(), state.root()])
            .map_err(|_| SignedPolicyError::new("policy_protected_path_unavailable"))?;
        let envelope_bytes = store::read(signature, MAX_SIGNATURE_BYTES)
            .map_err(|_| SignedPolicyError::new("policy_signature_unreadable"))?;
        let envelope: Envelope = serde_json::from_slice(&envelope_bytes)
            .map_err(|_| SignedPolicyError::new("policy_signature_invalid_document"))?;
        let identity = envelope.policy;
        if envelope.version != VERSION || !identity.is_valid() {
            return Err(SignedPolicyError::new("policy_signature_invalid_document"));
        }
        let signature = decode_hex(&envelope.signature)
            .map(|bytes| Signature::from_bytes(&bytes))
            .ok_or_else(|| SignedPolicyError::new("policy_signature_invalid_document"))?;
        trust.verify(&identity, &signature)?;
        if config_digest(&bytes) != identity.sha256 {
            return Err(SignedPolicyError::new("policy_signature_content_mismatch")
                .with_identity(&identity));
        }
        let policy = parse_policy(&bytes)
            .map_err(|err| err.with_identity(&identity))?
            .with_verified_identity(identity.clone())
            .with_protected_paths(protected);
        state
            .check(&identity)
            .map_err(|err| err.with_identity(&identity))?;
        Ok(Self {
            policy: Arc::new(policy),
            identity,
            signature,
            trust,
            state,
        })
    }

    /// The immutable policies and constraints evaluated for this process.
    pub fn policy(&self) -> &AegisPolicy {
        &self.policy
    }

    /// The signature-verified identity presented by verification and publication reports.
    pub fn identity(&self) -> &PolicyIdentity {
        &self.identity
    }

    pub(crate) fn shared_policy(&self) -> Arc<AegisPolicy> {
        Arc::clone(&self.policy)
    }

    pub(crate) fn new_instance(&self) -> Result<String> {
        let mut bytes = [0; 16];
        gateaegis_tls::fill_os_random(&mut bytes).map_err(|_| {
            SignedPolicyError::new("policy_instance_unavailable").with_identity(&self.identity)
        })?;
        Ok(encode_hex(&bytes))
    }

    pub(crate) fn lock_startup(&self) -> Result<StateLease> {
        self.revalidate()?;
        self.state
            .lease(&self.identity)
            .map_err(|err| err.with_identity(&self.identity))
    }

    pub(crate) fn commit_startup(&self, lease: &StateLease) -> Result<()> {
        let _trust = self
            .trust
            .lock_for_activation()
            .map_err(|err| err.with_identity(&self.identity))?;
        self.revalidate()?;
        lease
            .commit(&self.state, &self.identity)
            .map_err(|err| err.with_identity(&self.identity))
    }

    fn revalidate(&self) -> Result<()> {
        self.trust
            .verify(&self.identity, &self.signature)
            .map_err(|err| err.with_identity(&self.identity))
    }
}

/// Sign an existing TOML policy with an Ed25519 key read from a protected file.
/// Keys can be raw 32-byte seeds or PKCS#8 DER.
/// The detached signature is written to a new file. The private key is never returned.
pub fn sign_file(
    policy: &Path,
    secret_key: &Path,
    signature: &Path,
    id: String,
    revision: u64,
) -> Result<PolicyIdentity> {
    if !valid_id(&id) || revision == 0 {
        return Err(SignedPolicyError::new("policy_signing_invalid_identity"));
    }
    let bytes = store::read_policy(policy)?;
    parse_policy(&bytes)?;
    let signing = load_signing_key(secret_key)?;
    let identity = PolicyIdentity {
        id,
        revision,
        key_id: key_id(&signing.verifying_key()),
        sha256: config_digest(&bytes),
    };
    let envelope = Envelope {
        version: VERSION,
        signature: encode_hex(&signing.sign(&identity.message()).to_bytes()),
        policy: identity.clone(),
    };
    store::create_json(signature, &envelope, "policy_signature_output_failed")?;
    Ok(identity)
}

/// Generate an Ed25519 keypair using the operating system CSPRNG.
/// The new secret file is a raw 32-byte seed. The new public file contains raw public-key hex.
pub fn generate_keypair(secret: &Path, public: &Path) -> Result<String> {
    let mut seed = Zeroizing::new([0; 32]);
    gateaegis_tls::fill_os_random(&mut *seed)
        .map_err(|_| SignedPolicyError::new("policy_key_randomness_unavailable"))?;
    let signing = SigningKey::from_bytes(&seed);
    store::create(secret, &*seed, "policy_key_output_failed")?;
    write_public_key(&signing.verifying_key(), public)
}

/// Export only the public component of an existing private key to a new file.
pub fn export_public_key(secret: &Path, public: &Path) -> Result<String> {
    write_public_key(&load_signing_key(secret)?.verifying_key(), public)
}

fn write_public_key(verifying: &VerifyingKey, public: &Path) -> Result<String> {
    store::create(
        public,
        encode_hex(verifying.as_bytes()).as_bytes(),
        "policy_key_output_failed",
    )?;
    Ok(key_id(verifying))
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    let bytes = store::read_secret(path)?;
    if let Ok(seed) = <&[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(SigningKey::from_bytes(seed));
    }
    SigningKey::from_pkcs8_der(&bytes)
        .map_err(|_| SignedPolicyError::new("policy_signing_invalid_private_key"))
}

fn parse_policy(bytes: &[u8]) -> Result<AegisPolicy> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| SignedPolicyError::new("policy_invalid_encoding"))?;
    AegisPolicy::from_toml_str(text).map_err(|err| SignedPolicyError::new(err.code))
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn key_id(key: &VerifyingKey) -> String {
    config_digest(key.as_bytes())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if hex.len() != N * 2 {
        return None;
    }
    let mut bytes = [0; N];
    for (out, pair) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *out = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    Some(bytes)
}
