//! Signature-verified local lifecycle management for GateAegis WASM plugins.
//!
//! A package is a directory containing `manifest.json` and `module.wasm`. Installation verifies
//! the module hash and an Ed25519 signature before writing it to the versioned plugin store.
//! Guest execution remains sandboxed by `WasmPluginRuntime`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::Error;

/// Maximum manifest size accepted by the plugin manager.
pub const MAX_PLUGIN_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum trust-store size accepted by the plugin manager.
pub const MAX_PLUGIN_TRUST_STORE_BYTES: usize = 256 * 1024;
const MANIFEST_FILE: &str = "manifest.json";
const MODULE_FILE: &str = "module.wasm";
const SIGNING_DOMAIN: &str = "gateaegis-plugin-manifest-v1";

/// Signed metadata shipped with one plugin version.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    /// Stable plugin identifier and store directory name.
    pub id: String,
    /// Immutable plugin version.
    pub version: String,
    /// Lowercase hexadecimal SHA-256 digest of module.wasm.
    pub module_sha256: String,
    /// Trust-store key identifier used to verify signature.
    pub signing_key_id: String,
    /// Lowercase hexadecimal Ed25519 signature over the signing payload.
    pub signature: String,
}

/// An operator-trusted Ed25519 public key.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginTrustKey {
    /// Stable operator-selected identifier.
    pub id: String,
    /// Lowercase hexadecimal Ed25519 public key bytes.
    pub public_key: String,
}

/// Persisted plugin trust store.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginTrustStore {
    /// Trusted signing keys.
    #[serde(default)]
    pub keys: Vec<PluginTrustKey>,
}

/// Result of verifying one installed plugin version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PluginVerification {
    /// Plugin identifier.
    pub id: String,
    /// Verified version.
    pub version: String,
    /// Module path used by the verifier.
    pub module_path: PathBuf,
    /// Verified module SHA-256 digest.
    pub module_sha256: String,
    /// Accepted signing key identifier.
    pub signing_key_id: String,
    /// Whether this is the active version.
    pub current: bool,
}

/// One installed version discovered in the store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PluginVersionInfo {
    /// Plugin identifier.
    pub id: String,
    /// Version directory name.
    pub version: String,
    /// Whether this version is active.
    pub current: bool,
}

/// Install a verified package and select its version as current.
pub fn install_package(
    package_dir: &Path,
    store_root: &Path,
    trust_store_path: &Path,
    replace: bool,
) -> Result<PluginVerification, Error> {
    let manifest = read_manifest(&package_dir.join(MANIFEST_FILE))?;
    validate_component(&manifest.id, "plugin id")?;
    validate_component(&manifest.version, "plugin version")?;
    validate_component(&manifest.signing_key_id, "signing key id")?;
    let module = read_limited(
        &package_dir.join(MODULE_FILE),
        crate::wasm_plugin::MAX_WASM_MODULE_BYTES,
    )?;
    verify_manifest(&manifest, &module, trust_store_path)?;
    crate::wasm_plugin::WasmPluginRuntime::from_bytes(
        manifest.id.clone(),
        &crate::wasm_plugin::WasmPluginConfig::default(),
        &module,
    )?;

    let plugin_dir = store_root.join(&manifest.id);
    let version_dir = plugin_dir.join(&manifest.version);
    if version_dir.exists()
        && replace
        && read_current(store_root, &manifest.id)?.as_deref() == Some(&manifest.version)
    {
        return Err(Error::ConfigValidation(
            "cannot replace the active plugin version; install a new version first".into(),
        ));
    }
    if version_dir.exists() && !replace {
        return Err(Error::ConfigValidation(format!(
            "plugin '{}' version '{}' is already installed (use --replace to overwrite)",
            manifest.id, manifest.version
        )));
    }
    fs::create_dir_all(&plugin_dir).map_err(|source| Error::Io {
        context: format!("creating plugin directory '{}'", plugin_dir.display()),
        source,
    })?;
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| Error::ConfigParse(format!("serializing plugin manifest: {err}")))?;
    let staging = plugin_dir.join(format!(".{}.staging-{}", manifest.version, unique_suffix()));
    fs::create_dir(&staging).map_err(|source| Error::Io {
        context: format!("creating plugin staging directory '{}'", staging.display()),
        source,
    })?;
    let stage_result = (|| -> Result<(), Error> {
        atomic_write(&staging.join(MODULE_FILE), &module)?;
        atomic_write(&staging.join(MANIFEST_FILE), &json)?;
        if version_dir.exists() {
            let backup =
                plugin_dir.join(format!(".{}.backup-{}", manifest.version, unique_suffix()));
            fs::rename(&version_dir, &backup).map_err(|source| Error::Io {
                context: format!(
                    "staging existing plugin version '{}'",
                    version_dir.display()
                ),
                source,
            })?;
            if let Err(source) = fs::rename(&staging, &version_dir) {
                let _ = fs::rename(&backup, &version_dir);
                return Err(Error::Io {
                    context: format!("publishing plugin version '{}'", version_dir.display()),
                    source,
                });
            }
            fs::remove_dir_all(&backup).map_err(|source| Error::Io {
                context: format!(
                    "removing replaced plugin version backup '{}'",
                    backup.display()
                ),
                source,
            })?;
        } else {
            fs::rename(&staging, &version_dir).map_err(|source| Error::Io {
                context: format!("publishing plugin version '{}'", version_dir.display()),
                source,
            })?;
        }
        Ok(())
    })();
    if stage_result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    stage_result?;
    write_current(store_root, &manifest.id, &manifest.version)?;
    Ok(PluginVerification {
        id: manifest.id,
        version: manifest.version,
        module_path: version_dir.join(MODULE_FILE),
        module_sha256: manifest.module_sha256,
        signing_key_id: manifest.signing_key_id,
        current: true,
    })
}

/// Verify an installed version, or the active version when version is None.
pub fn verify_installed(
    store_root: &Path,
    trust_store_path: &Path,
    id: &str,
    version: Option<&str>,
) -> Result<PluginVerification, Error> {
    read_verified_module(store_root, trust_store_path, id, version)
        .map(|(verification, _)| verification)
}

/// Verify an installed plugin and return the exact bytes that were hashed and signed.
///
/// Callers that are about to compile the module should use this API instead of verifying a path
/// and opening it again; returning the verified bytes closes the replacement window between hash
/// verification and WASM compilation.
pub fn read_verified_module(
    store_root: &Path,
    trust_store_path: &Path,
    id: &str,
    version: Option<&str>,
) -> Result<(PluginVerification, Vec<u8>), Error> {
    validate_component(id, "plugin id")?;
    let current = read_current(store_root, id)?;
    let selected = match version {
        Some(version) => version,
        None => current.as_deref().ok_or_else(|| {
            Error::ConfigValidation(format!("plugin '{id}' has no active version"))
        })?,
    };
    validate_component(selected, "plugin version")?;
    let version_dir = store_root.join(id).join(selected);
    let manifest = read_manifest(&version_dir.join(MANIFEST_FILE))?;
    if manifest.id != id || manifest.version != selected {
        return Err(Error::ConfigValidation(format!(
            "plugin manifest identity mismatch for '{id}/{selected}'"
        )));
    }
    let module = read_limited(
        &version_dir.join(MODULE_FILE),
        crate::wasm_plugin::MAX_WASM_MODULE_BYTES,
    )?;
    verify_manifest(&manifest, &module, trust_store_path)?;
    Ok((
        PluginVerification {
            id: id.to_string(),
            version: selected.to_string(),
            module_path: version_dir.join(MODULE_FILE),
            module_sha256: manifest.module_sha256,
            signing_key_id: manifest.signing_key_id,
            current: current.as_deref() == Some(selected),
        },
        module,
    ))
}

/// Switch the active pointer to an already installed and trusted version.
pub fn rollback(
    store_root: &Path,
    trust_store_path: &Path,
    id: &str,
    version: &str,
) -> Result<PluginVerification, Error> {
    let verified = verify_installed(store_root, trust_store_path, id, Some(version))?;
    write_current(store_root, id, version)?;
    Ok(PluginVerification {
        current: true,
        ..verified
    })
}

/// List installed versions for a plugin without executing or trusting them.
pub fn list_versions(store_root: &Path, id: &str) -> Result<Vec<PluginVersionInfo>, Error> {
    validate_component(id, "plugin id")?;
    let current = read_current(store_root, id)?;
    let dir = store_root.join(id);
    let entries = fs::read_dir(&dir).map_err(|source| Error::Io {
        context: format!("listing plugin versions in '{}'", dir.display()),
        source,
    })?;
    let mut versions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            context: format!("reading plugin version entry in '{}'", dir.display()),
            source,
        })?;
        let is_dir = entry
            .file_type()
            .map_err(|source| Error::Io {
                context: format!("reading plugin version entry type in '{}'", dir.display()),
                source,
            })?
            .is_dir();
        if is_dir {
            let version = entry.file_name().to_string_lossy().into_owned();
            if validate_component(&version, "plugin version").is_err() {
                continue;
            }
            versions.push(PluginVersionInfo {
                id: id.to_string(),
                current: current.as_deref() == Some(version.as_str()),
                version,
            });
        }
    }
    versions.sort_by(|a, b| a.version.cmp(&b.version));
    Ok(versions)
}

/// Add or replace a trusted signing key.
pub fn trust_add(path: &Path, key: PluginTrustKey) -> Result<(), Error> {
    validate_component(&key.id, "signing key id")?;
    let raw = decode_hex::<32>(&key.public_key, "Ed25519 public key")?;
    VerifyingKey::from_bytes(&raw).map_err(|err| {
        Error::ConfigValidation(format!("invalid Ed25519 public key '{}': {err}", key.id))
    })?;
    let normalized = PluginTrustKey {
        id: key.id,
        public_key: hex_encode(&raw),
    };
    let mut store = read_trust_store(path)?;
    store.keys.retain(|existing| existing.id != normalized.id);
    store.keys.push(normalized);
    store.keys.sort_by(|a, b| a.id.cmp(&b.id));
    write_trust_store(path, &store)
}

/// Remove a trusted key.
pub fn trust_remove(path: &Path, id: &str) -> Result<(), Error> {
    validate_component(id, "signing key id")?;
    let mut store = read_trust_store(path)?;
    let before = store.keys.len();
    store.keys.retain(|key| key.id != id);
    if before == store.keys.len() {
        return Err(Error::ConfigValidation(format!(
            "trusted key '{id}' was not found"
        )));
    }
    write_trust_store(path, &store)
}

/// Read the trust store, returning an empty store when no file exists.
pub fn trust_list(path: &Path) -> Result<PluginTrustStore, Error> {
    read_trust_store(path)
}

fn read_manifest(path: &Path) -> Result<PluginManifest, Error> {
    let bytes = read_limited(path, MAX_PLUGIN_MANIFEST_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        Error::ConfigParse(format!(
            "invalid plugin manifest '{}': {err}",
            path.display()
        ))
    })
}

fn verify_manifest(
    manifest: &PluginManifest,
    module: &[u8],
    trust_store_path: &Path,
) -> Result<(), Error> {
    let digest = Sha256::digest(module);
    let expected = decode_hex::<32>(&manifest.module_sha256, "module SHA-256")?;
    if digest.as_slice() != expected {
        return Err(Error::ConfigValidation(format!(
            "plugin '{}' version '{}' module hash does not match manifest",
            manifest.id, manifest.version
        )));
    }
    let signature_bytes = decode_hex::<64>(&manifest.signature, "plugin signature")?;
    let store = read_trust_store(trust_store_path)?;
    let Some(key) = store
        .keys
        .iter()
        .find(|key| key.id == manifest.signing_key_id)
    else {
        return Err(Error::ConfigValidation(format!(
            "plugin '{}' signer '{}' is not trusted",
            manifest.id, manifest.signing_key_id
        )));
    };
    let public_key = decode_hex::<32>(&key.public_key, "Ed25519 public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|err| {
        Error::ConfigValidation(format!("invalid trusted Ed25519 key '{}': {err}", key.id))
    })?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify_strict(&signing_payload(manifest), &signature)
        .map_err(|_| {
            Error::ConfigValidation("plugin manifest signature verification failed".into())
        })
}

fn signing_payload(manifest: &PluginManifest) -> Vec<u8> {
    let module_hash = decode_hex::<32>(&manifest.module_sha256, "module SHA-256").map_or_else(
        |_| manifest.module_sha256.to_ascii_lowercase(),
        |bytes| hex_encode(&bytes),
    );
    format!(
        "{SIGNING_DOMAIN}\n{}\n{}\n{}\n{}\n",
        manifest.id, manifest.version, manifest.signing_key_id, module_hash
    )
    .into_bytes()
}

fn read_trust_store(path: &Path) -> Result<PluginTrustStore, Error> {
    if !path.exists() {
        return Ok(PluginTrustStore::default());
    }
    let bytes = read_limited(path, MAX_PLUGIN_TRUST_STORE_BYTES)?;
    let store: PluginTrustStore = serde_json::from_slice(&bytes).map_err(|err| {
        Error::ConfigParse(format!(
            "invalid plugin trust store '{}': {err}",
            path.display()
        ))
    })?;
    let mut ids = std::collections::HashSet::new();
    for key in &store.keys {
        validate_component(&key.id, "signing key id")?;
        let raw = decode_hex::<32>(&key.public_key, "Ed25519 public key")?;
        VerifyingKey::from_bytes(&raw).map_err(|err| {
            Error::ConfigValidation(format!("invalid Ed25519 public key '{}': {err}", key.id))
        })?;
        if !ids.insert(key.id.as_str()) {
            return Err(Error::ConfigValidation(format!(
                "duplicate signing key '{}' in trust store",
                key.id
            )));
        }
    }
    Ok(store)
}

fn write_trust_store(path: &Path, store: &PluginTrustStore) -> Result<(), Error> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| Error::Io {
            context: format!(
                "creating plugin trust store directory '{}'",
                parent.display()
            ),
            source,
        })?;
    }
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|err| Error::ConfigParse(format!("serializing plugin trust store: {err}")))?;
    atomic_write(path, &bytes)
}

fn write_current(root: &Path, id: &str, version: &str) -> Result<(), Error> {
    validate_component(id, "plugin id")?;
    validate_component(version, "plugin version")?;
    let dir = root.join(id);
    fs::create_dir_all(&dir).map_err(|source| Error::Io {
        context: format!("creating plugin pointer directory '{}'", dir.display()),
        source,
    })?;
    atomic_write(&dir.join("current"), format!("{version}\n").as_bytes())
}

fn read_current(root: &Path, id: &str) -> Result<Option<String>, Error> {
    let path = root.join(id).join("current");
    match fs::read_to_string(&path) {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() {
                Ok(None)
            } else {
                validate_component(value, "plugin version")?;
                Ok(Some(value.to_string()))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Io {
            context: format!("reading active plugin pointer '{}'", path.display()),
            source,
        }),
    }
}

fn read_limited(path: &Path, max_bytes: usize) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|source| Error::Io {
        context: format!("stat '{}'", path.display()),
        source,
    })?;
    let meta = file.metadata().map_err(|source| Error::Io {
        context: format!("reading metadata for '{}'", path.display()),
        source,
    })?;
    if !meta.is_file() {
        return Err(Error::ConfigValidation(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(Error::ConfigValidation(format!(
            "'{}' exceeds the {} byte limit",
            path.display(),
            max_bytes
        )));
    }
    let mut bytes = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| Error::Io {
            context: format!("read '{}'", path.display()),
            source,
        })?;
    if bytes.len() > max_bytes {
        return Err(Error::ConfigValidation(format!(
            "'{}' exceeds the {} byte limit",
            path.display(),
            max_bytes
        )));
    }
    Ok(bytes)
}

fn validate_component(value: &str, label: &str) -> Result<(), Error> {
    if value.is_empty()
        || value.len() > 128
        || value == "."
        || value == ".."
        || value.eq_ignore_ascii_case("current")
        || value.starts_with('.')
        || value.ends_with('.')
        || value.contains(['/', '\\'])
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || is_windows_reserved_component(value)
        || value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(Error::ConfigValidation(format!(
            "{label} must be one safe path component"
        )));
    }
    Ok(())
}

fn is_windows_reserved_component(value: &str) -> bool {
    let base = value
        .split('.')
        .next()
        .unwrap_or(value)
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], Error> {
    if value.len() != N * 2 {
        return Err(Error::ConfigValidation(format!(
            "{label} must contain exactly {} hexadecimal characters",
            N * 2
        )));
    }
    let mut out = [0u8; N];
    let mut bytes = value.as_bytes().iter().copied();
    for output in &mut out {
        let high_byte = bytes.next().ok_or_else(|| {
            Error::ConfigValidation(format!("{label} contains incomplete hexadecimal data"))
        })?;
        let low_byte = bytes.next().ok_or_else(|| {
            Error::ConfigValidation(format!("{label} contains incomplete hexadecimal data"))
        })?;
        let high = hex_value(high_byte).ok_or_else(|| {
            Error::ConfigValidation(format!("{label} contains non-hexadecimal data"))
        })?;
        let low = hex_value(low_byte).ok_or_else(|| {
            Error::ConfigValidation(format!("{label} contains non-hexadecimal data"))
        })?;
        *output = (high << 4) | low;
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    format!(
        "{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| Error::Io {
        context: format!("creating atomic-write parent '{}'", parent.display()),
        source,
    })?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("plugin");
    let temp = parent.join(format!(".{name}.tmp-{}", unique_suffix()));
    let result = (|| -> Result<(), Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|source| Error::Io {
                context: format!("creating temporary file '{}'", temp.display()),
                source,
            })?;
        file.write_all(bytes).map_err(|source| Error::Io {
            context: format!("writing temporary file '{}'", temp.display()),
            source,
        })?;
        file.sync_all().map_err(|source| Error::Io {
            context: format!("syncing temporary file '{}'", temp.display()),
            source,
        })?;
        drop(file);
        // Atomic replacement is supported on Windows too. Never unlink the
        // previous pointer or trust store when the rename fails.
        fs::rename(&temp, path).map_err(|source| Error::Io {
            context: format!("publishing '{}'", path.display()),
            source,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn write_package(
        package_dir: &Path,
        id: &str,
        version: &str,
        module: &[u8],
        signing_key: &SigningKey,
    ) {
        fs::create_dir_all(package_dir).expect("package directory");
        fs::write(package_dir.join(MODULE_FILE), module).expect("module");
        let mut manifest = PluginManifest {
            id: id.to_string(),
            version: version.to_string(),
            module_sha256: hex_encode(&Sha256::digest(module)),
            signing_key_id: "test-key".to_string(),
            signature: String::new(),
        };
        manifest.signature = hex_encode(&signing_key.sign(&signing_payload(&manifest)).to_bytes());
        fs::write(
            package_dir.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest).expect("manifest json"),
        )
        .expect("manifest");
    }

    #[test]
    fn install_verify_rollback_and_tamper_detection() {
        use crate::wasm_plugin::{
            WasmCapability, WasmPluginConfig, WasmPluginRuntime, validate_wasm_plugin_config,
        };
        let root =
            std::env::temp_dir().join(format!("gateaegis-plugin-manager-{}", unique_suffix()));
        let package = root.join("package");
        let store = root.join("store");
        let trust = root.join("trust.json");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        trust_add(
            &trust,
            PluginTrustKey {
                id: "test-key".into(),
                public_key: hex_encode(key.verifying_key().as_bytes()),
            },
        )
        .expect("trust key");

        let valid =
            wat::parse_str(r#"(module (func (export "on_request") (result i32) i32.const 0))"#)
                .expect("wasm");
        write_package(&package, "sample", "1.0.0", &valid, &key);
        let first = install_package(&package, &store, &trust, false).expect("install first");
        assert_eq!(first.version, "1.0.0");
        assert!(verify_installed(&store, &trust, "sample", None).is_ok());

        assert!(install_package(&package, &store, &trust, true).is_err());
        let mut cfg = WasmPluginConfig {
            plugin_store: Some(store.clone()),
            plugin_trust_store: Some(trust.clone()),
            ..WasmPluginConfig::default()
        };
        let load = |cfg: &WasmPluginConfig| WasmPluginRuntime::load("sample".into(), cfg, None);
        assert!(load(&cfg).expect("signed plugin").is_cache_unsafe());
        assert!(WasmPluginRuntime::load("sample".into(), &cfg, Some(&valid)).is_err());
        cfg.cache_pure = true;
        assert!(!load(&cfg).expect("read-only").is_cache_unsafe());
        cfg.allowed_capabilities
            .push(WasmCapability::ShortCircuitResponse);
        assert!(validate_wasm_plugin_config("sample", &cfg, false).is_err());
        cfg.allowed_capabilities.clear();
        write_package(&package, "sample", "2.0.0", b"invalid", &key);
        assert!(install_package(&package, &store, &trust, false).is_err());
        write_package(&package, "sample", "2.0.0", &valid, &key);
        install_package(&package, &store, &trust, false).expect("install second");
        assert_eq!(
            read_current(&store, "sample")
                .expect("current read")
                .as_deref(),
            Some("2.0.0")
        );
        rollback(&store, &trust, "sample", "1.0.0").expect("rollback");
        fs::create_dir(store.join("sample").join(".incomplete")).expect("staging directory");
        let versions = list_versions(&store, "sample").expect("list versions");
        assert_eq!(versions.len(), 2);
        assert!(versions.iter().any(|v| v.version == "1.0.0" && v.current));

        fs::write(
            store.join("sample").join("1.0.0").join(MODULE_FILE),
            b"tampered",
        )
        .expect("tamper module");
        assert!(verify_installed(&store, &trust, "sample", Some("1.0.0")).is_err());
        assert!(load(&cfg).is_err());
        rollback(&store, &trust, "sample", "2.0.0").expect("recover");
        assert!(load(&cfg).is_ok());
        trust_remove(&trust, "test-key").expect("revoke");
        assert!(load(&cfg).is_err());
        fs::remove_dir_all(&root).expect("remove test directory");
    }

    #[test]
    fn rejects_unsafe_path_components() {
        assert!(validate_component("../escape", "id").is_err());
        assert!(validate_component("CON", "id").is_err());
        assert!(validate_component("safe_plugin", "id").is_ok());
    }
}
