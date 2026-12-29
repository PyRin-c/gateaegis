//! Administrator-controlled trust records and a durable local revision floor.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    MAX_POLICY_BYTES, PolicyIdentity, Result, SignedPolicyError, VERSION, decode_hex, encode_hex,
    key_id, valid_id,
};

const MAX_KEYS: usize = 256;
const MAX_TRUST_BYTES: usize = 128 * 1024;
const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
const TRUST_FILE: &str = "keys.jsonl";
const STATE_FILE: &str = "revisions.jsonl";
const LOCK_FILE: &str = "writer.lock";

/// Administrator-owned directory containing Ed25519 verification keys and revocations.
#[derive(Clone)]
pub struct TrustStore(PathBuf);

/// Public information about a trusted or revoked policy signing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    /// SHA-256 fingerprint of the raw public key.
    pub key_id: String,
    /// Hex-encoded raw Ed25519 public key.
    pub public_key: String,
    /// Revoked keys stay in the store and cannot be added again.
    pub revoked: bool,
}

impl TrustKey {
    fn verifying_key(&self) -> Option<VerifyingKey> {
        let key = VerifyingKey::from_bytes(&decode_hex(&self.public_key)?).ok()?;
        (!key.is_weak() && key_id(&key) == self.key_id).then_some(key)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustHeader {
    version: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum TrustEvent {
    Add { key_id: String, public_key: String },
    Revoke { key_id: String },
}

impl TrustStore {
    pub(super) fn root(&self) -> &Path {
        &self.0
    }

    /// Select a protected directory provisioned independently of application configuration.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    /// Initialize an empty trust store in an existing protected directory.
    pub fn initialize(&self) -> Result<()> {
        const CODE: &str = "policy_trust_initialize_failed";
        protected_directory(&self.0).map_err(|_| SignedPolicyError::new(CODE))?;
        create_file(&self.0.join(LOCK_FILE), b"", 0o644)
            .map_err(|_| SignedPolicyError::new(CODE))?;
        let bytes = json_line(&TrustHeader { version: VERSION }, CODE)?;
        create_file(&self.0.join(TRUST_FILE), &bytes, 0o644)
            .map_err(|_| SignedPolicyError::new(CODE))
    }

    /// Read and validate all entries, including revocations.
    pub fn list(&self) -> Result<Vec<TrustKey>> {
        Ok(self.load()?.0)
    }

    /// Add a raw Ed25519 public-key hex file, verifying its fingerprint.
    pub fn add(&self, public_key_file: &Path) -> Result<TrustKey> {
        let bytes = read(public_key_file, 128)
            .map_err(|_| SignedPolicyError::new("policy_trust_invalid_public_key"))?;
        let key = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| decode_hex(text.trim()))
            .and_then(|raw| VerifyingKey::from_bytes(&raw).ok())
            .filter(|key| !key.is_weak())
            .ok_or_else(|| SignedPolicyError::new("policy_trust_invalid_public_key"))?;
        let entry = TrustKey {
            key_id: key_id(&key),
            public_key: encode_hex(key.as_bytes()),
            revoked: false,
        };
        let _lock = lock(&self.0, "policy_trust_lock_unavailable")?;
        let (keys, len) = self.load()?;
        if keys.iter().any(|key| key.key_id == entry.key_id) {
            return Err(SignedPolicyError::new(
                "policy_trust_key_already_registered",
            ));
        }
        if keys.len() == MAX_KEYS {
            return Err(SignedPolicyError::new("policy_trust_key_limit"));
        }
        self.append(
            &TrustEvent::Add {
                key_id: entry.key_id.clone(),
                public_key: entry.public_key.clone(),
            },
            len,
        )?;
        Ok(entry)
    }

    /// Revoke a registered key by fingerprint. Repeated revocation is harmless.
    pub fn revoke(&self, key_id: &str) -> Result<TrustKey> {
        let _lock = lock(&self.0, "policy_trust_lock_unavailable")?;
        let (keys, len) = self.load()?;
        let mut entry = keys
            .into_iter()
            .find(|key| key.key_id == key_id)
            .ok_or_else(|| SignedPolicyError::new("policy_signature_untrusted_key"))?;
        if entry.revoked {
            append_synced(&self.0.join(TRUST_FILE), len, b"")
                .map_err(|_| SignedPolicyError::new("policy_trust_write_failed"))?;
        } else {
            self.append(
                &TrustEvent::Revoke {
                    key_id: entry.key_id.clone(),
                },
                len,
            )?;
            entry.revoked = true;
        }
        Ok(entry)
    }

    pub(super) fn verify(&self, identity: &PolicyIdentity, signature: &Signature) -> Result<()> {
        let (keys, _) = self.load()?;
        let entry = keys
            .iter()
            .find(|key| key.key_id == identity.key_id)
            .ok_or_else(|| SignedPolicyError::new("policy_signature_untrusted_key"))?;
        let key = entry
            .verifying_key()
            .ok_or_else(|| SignedPolicyError::new("policy_trust_invalid_document"))?;
        key.verify_strict(&identity.message(), signature)
            .map_err(|_| SignedPolicyError::new("policy_signature_invalid"))?;
        if entry.revoked {
            return Err(
                SignedPolicyError::new("policy_signature_revoked_key").with_identity(identity)
            );
        }
        Ok(())
    }

    pub(super) fn lock_for_activation(&self) -> Result<File> {
        const CODE: &str = "policy_trust_lock_unavailable";
        let file =
            open_regular(&self.0.join(LOCK_FILE)).map_err(|_| SignedPolicyError::new(CODE))?;
        fs2::FileExt::try_lock_shared(&file).map_err(|_| SignedPolicyError::new(CODE))?;
        Ok(file)
    }

    fn load(&self) -> Result<(Vec<TrustKey>, usize)> {
        let bytes = protected_directory(&self.0)
            .and_then(|()| {
                regular_file(&self.0.join(LOCK_FILE))?;
                read(&self.0.join(TRUST_FILE), MAX_TRUST_BYTES)
            })
            .map_err(|_| SignedPolicyError::new("policy_trust_unreadable"))?;
        let error = || SignedPolicyError::new("policy_trust_invalid_document");
        let mut lines = lines(&bytes).ok_or_else(error)?;
        let header: TrustHeader =
            serde_json::from_slice(lines.next().ok_or_else(error)?).map_err(|_| error())?;
        if header.version != VERSION {
            return Err(error());
        }
        let mut ids = HashSet::new();
        let mut keys: Vec<TrustKey> = Vec::new();
        for line in lines {
            match serde_json::from_slice(line).map_err(|_| error())? {
                TrustEvent::Add { key_id, public_key } => {
                    let entry = TrustKey {
                        key_id,
                        public_key,
                        revoked: false,
                    };
                    if keys.len() == MAX_KEYS
                        || entry.verifying_key().is_none()
                        || !ids.insert(entry.key_id.clone())
                    {
                        return Err(error());
                    }
                    keys.push(entry);
                }
                TrustEvent::Revoke { key_id } => {
                    let key = keys
                        .iter_mut()
                        .find(|key| key.key_id == key_id && !key.revoked)
                        .ok_or_else(error)?;
                    key.revoked = true;
                }
            }
        }
        Ok((keys, bytes.len()))
    }

    fn append(&self, event: &TrustEvent, len: usize) -> Result<()> {
        const CODE: &str = "policy_trust_write_failed";
        let bytes = json_line(event, CODE)?;
        append_synced(&self.0.join(TRUST_FILE), len, &bytes)
            .map_err(|_| SignedPolicyError::new(CODE))
    }
}

/// Per-service durable revision state, provisioned separately from trust and configuration.
#[derive(Clone)]
pub struct RevisionState(PathBuf);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateHeader {
    version: u32,
    policy_id: String,
}

#[derive(Eq, PartialEq)]
struct Head {
    identity: Option<PolicyIdentity>,
    size: usize,
}

// Hold across successful startup and the lifetime of the running controller.
// The lock file is distinct from the journal, so read-only inspection can still run.
pub(crate) struct StateLease {
    _lock: File,
    original: Head,
}

impl RevisionState {
    pub(super) fn root(&self) -> &Path {
        &self.0
    }

    /// Select an administrator-provisioned directory outside configuration distribution.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    /// Initialize a fresh state directory for one policy ID before first deployment.
    pub fn initialize(&self, policy_id: String) -> Result<()> {
        const CODE: &str = "policy_state_initialize_failed";
        if !valid_id(&policy_id) {
            return Err(SignedPolicyError::new("policy_state_invalid_id"));
        }
        protected_directory(&self.0).map_err(|_| SignedPolicyError::new(CODE))?;
        create(&self.0.join(LOCK_FILE), b"", CODE)?;
        create_json(
            &self.0.join(STATE_FILE),
            &StateHeader {
                version: VERSION,
                policy_id,
            },
            CODE,
        )
    }

    pub(super) fn check(&self, identity: &PolicyIdentity) -> Result<()> {
        protected_directory(&self.0)
            .and_then(|()| regular_file(&self.0.join(LOCK_FILE)))
            .map_err(|_| SignedPolicyError::new("policy_state_unreadable"))?;
        self.head(identity).map(|_| ())
    }

    pub(super) fn lease(&self, identity: &PolicyIdentity) -> Result<StateLease> {
        let lock = lock(&self.0, "policy_state_lock_unavailable")?;
        let original = self.head(identity)?;
        original.record_for(identity)?;
        open_append(&self.0.join(STATE_FILE), original.size)
            .map_err(|_| SignedPolicyError::new("policy_state_write_failed"))?;
        Ok(StateLease {
            _lock: lock,
            original,
        })
    }

    fn head(&self, candidate: &PolicyIdentity) -> Result<Head> {
        let bytes = read(&self.0.join(STATE_FILE), MAX_STATE_BYTES)
            .map_err(|_| SignedPolicyError::new("policy_state_unreadable"))?;
        let invalid = || SignedPolicyError::new("policy_state_invalid_document");
        // Each record, including the final one, must have its terminating newline.
        let mut lines = lines(&bytes).ok_or_else(invalid)?;
        let header: StateHeader =
            serde_json::from_slice(lines.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
        if header.version != VERSION || !valid_id(&header.policy_id) {
            return Err(invalid());
        }
        if header.policy_id != candidate.id {
            return Err(SignedPolicyError::new("policy_state_id_mismatch"));
        }
        let mut identity: Option<PolicyIdentity> = None;
        for line in lines {
            let next: PolicyIdentity = serde_json::from_slice(line).map_err(|_| invalid())?;
            if !next.is_valid()
                || next.id != header.policy_id
                || identity
                    .as_ref()
                    .is_some_and(|last| last.revision >= next.revision)
            {
                return Err(invalid());
            }
            identity = Some(next);
        }
        if let Some(last) = &identity {
            if candidate.revision < last.revision {
                return Err(SignedPolicyError::new("policy_state_stale_revision"));
            }
            if candidate.revision == last.revision && candidate != last {
                return Err(SignedPolicyError::new("policy_state_revision_conflict"));
            }
        }
        Ok(Head {
            identity,
            size: bytes.len(),
        })
    }
}

impl StateLease {
    pub(crate) fn commit(&self, state: &RevisionState, candidate: &PolicyIdentity) -> Result<()> {
        const CODE: &str = "policy_state_write_failed";
        let head = state.head(candidate)?;
        if head != self.original {
            return Err(SignedPolicyError::new("policy_state_changed"));
        }
        let record = head.record_for(candidate)?;
        // A torn record fails closed. An intact record conservatively raises the floor.
        append_synced(&state.0.join(STATE_FILE), head.size, &record)
            .map_err(|_| SignedPolicyError::new(CODE))
    }
}

impl Head {
    fn record_for(&self, candidate: &PolicyIdentity) -> Result<Vec<u8>> {
        let record = if self.identity.as_ref() == Some(candidate) {
            Vec::new()
        } else {
            json_line(candidate, "policy_state_write_failed")?
        };
        if self.size + record.len() > MAX_STATE_BYTES {
            return Err(SignedPolicyError::new("policy_state_full"));
        }
        Ok(record)
    }
}

fn lines(bytes: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    Some(bytes.strip_suffix(b"\n")?.split(|&byte| byte == b'\n'))
}

fn append_synced(path: &Path, len: usize, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_append(path, len)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn open_append(path: &Path, len: usize) -> io::Result<File> {
    if path.symlink_metadata()?.permissions().readonly() {
        return Err(io::Error::other("expected writable regular journal"));
    }
    let mut options = OpenOptions::new();
    options.append(true);
    let file = open_direct(path, options)?;
    if file.metadata()?.len() != len as u64 {
        return Err(io::Error::other("journal size changed"));
    }
    Ok(file)
}

fn json_line(value: &impl Serialize, code: &'static str) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| SignedPolicyError::new(code))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn read_policy(path: &Path) -> Result<Vec<u8>> {
    read(path, MAX_POLICY_BYTES).map_err(|err| {
        SignedPolicyError::new(if err.kind() == io::ErrorKind::InvalidData {
            "policy_too_large"
        } else {
            "policy_unreadable"
        })
    })
}

pub(super) fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    const MAX: usize = 1024;
    let error = || SignedPolicyError::new("policy_signing_private_key_unreadable");
    let file = open_regular(path).map_err(|_| error())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if file.metadata().map_err(|_| error())?.permissions().mode() & 0o077 != 0 {
            return Err(error());
        }
    }
    let mut data = Zeroizing::new(Vec::with_capacity(MAX + 1));
    file.take(MAX as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| error())?;
    if data.len() > MAX {
        return Err(error());
    }
    Ok(data)
}

pub(super) fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    open_regular(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "byte limit exceeded",
        ));
    }
    Ok(buf)
}

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    open_direct(path, options)
}

fn open_direct(path: &Path, mut options: OpenOptions) -> io::Result<File> {
    let before = path.symlink_metadata()?;
    if !before.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(
            i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
                .map_err(io::Error::other)?,
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(io::Error::other("file changed during open"));
        }
    }
    Ok(file)
}

fn regular_file(path: &Path) -> io::Result<()> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    Ok(())
}

fn protected_directory(path: &Path) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(io::Error::other("expected directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::other("directory permits group or other writes"));
        }
    }
    Ok(())
}

fn lock(root: &Path, code: &'static str) -> Result<File> {
    let path = root.join(LOCK_FILE);
    let file = (|| {
        protected_directory(root)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let file = open_direct(&path, options)?;
        fs2::FileExt::try_lock_exclusive(&file)?;
        Ok::<_, io::Error>(file)
    })();
    file.map_err(|_| SignedPolicyError::new(code))
}

pub(super) fn create_json(path: &Path, value: &impl Serialize, code: &'static str) -> Result<()> {
    create(path, &json_line(value, code)?, code)
}

pub(super) fn create(path: &Path, bytes: &[u8], code: &'static str) -> Result<()> {
    create_file(path, bytes, 0o600).map_err(|_| SignedPolicyError::new(code))
}

fn create_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
