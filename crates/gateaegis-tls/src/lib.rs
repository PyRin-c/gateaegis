//! Pure-Rust PQC TLS policy, dynamic SNI certificate resolution, preflight diagnostics,
//! and `quantaegis-rustls` integration for GateAegis.

#![forbid(unsafe_code)]

pub mod ja4;
pub mod pbes2;
pub mod quic_bridge;

use core::fmt;
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use quantaegis_rustls::{
    Capabilities, OsSecureRandom, PolicyKeyShareSelector, TlsPolicy, apply_policy_to_server_config,
    capabilities, client_config_with_roots, client_config_with_roots_and_client_auth,
    provider_with_policy, server_config_with_cert_resolver,
    server_config_with_cert_resolver_and_client_auth,
};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CipherSuite, NamedGroup, RootCertStore, ServerConfig, ServerConnection, SignatureAlgorithm,
    SignatureScheme,
};
pub use rustls::{ClientConfig, ClientConnection, ProtocolVersion};
use rustls_pki_types::pem::PemObject;
pub use rustls_pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub use ja4::{
    ClientHelloFingerprint, ClientHelloPreread, MAX_JA4_CLIENT_HELLO_BYTES, PrereadScanStatus,
    expected_tls_record_len, parse_client_hello_ja4, parse_client_hello_preread,
    scan_client_hello_preread,
};
pub use pbes2::{
    decrypt_encrypted_pkcs8_der, decrypt_encrypted_pkcs8_pem, encrypt_pkcs8_der_to_pem_pbes2,
    is_encrypted_pkcs8_pem, load_password_file,
};

/// Conservative TCP Initial Congestion Window (IW10 = 10 * 1460 bytes).
pub const TCP_IW10_BYTES: usize = 14_600;

/// RFC 9000 §8.1 QUIC 3x anti-amplification budget for a minimal 1,200-byte Initial datagram.
pub const QUIC_AMPLIFICATION_LIMIT_BYTES: usize = 3_600;

/// ALPN protocol token for RFC 8737 ACME `tls-alpn-01` validation.
pub const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

pub use quic_bridge::{
    QuicCongestionControl, QuicHandshakeData, QuicRetryTokenKey, QuicTransportTuning,
    build_quic_client_config, build_quic_endpoint_config, build_quic_retry_token_key,
    build_quic_server_config, build_quic_server_config_with_crls,
    build_quic_server_config_with_options,
};

/// Error returned by `gateaegis-tls` operations.
///
/// Never embeds raw private-key material or session secrets.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Underlying `quantaegis-rustls` policy or TLS configuration error.
    Provider(quantaegis_rustls::Error),
    /// Invalid or contradictory GateAegis TLS policy configuration.
    InvalidPolicy(String),
    /// Failed to read certificate or private key file from disk.
    Io {
        /// Human-readable context describing which file failed.
        context: String,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
    /// PEM/DER parsing failed for a certificate chain or private key.
    InvalidPem(String),
    /// Certificate chain and private key did not match or failed preflight signing.
    KeyCertMismatch(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(err) => write!(f, "TLS provider error: {err}"),
            Self::InvalidPolicy(msg) => write!(f, "invalid TLS policy: {msg}"),
            Self::Io { context, source } => write!(f, "TLS I/O error ({context}): {source}"),
            Self::InvalidPem(msg) => write!(f, "invalid PEM/DER material: {msg}"),
            Self::KeyCertMismatch(msg) => {
                write!(f, "certificate/key preflight check failed: {msg}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<quantaegis_rustls::Error> for Error {
    fn from(err: quantaegis_rustls::Error) -> Self {
        Self::Provider(err)
    }
}

/// Named GateAegis TLS security profile matching `quantaegis-rustls`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProfileKind {
    /// Prioritizes RFC 10024 PQ/T hybrid key exchange while permitting classical fallbacks.
    #[default]
    Compatible,
    /// Requires RFC 10024 PQ/T hybrid key exchange and 256-bit AEAD suites (TLS 1.3 only).
    HybridRequired,
    /// Requires Category 3+ PQC/hybrid key exchange and ML-DSA-65/87 authentication only.
    PqcStrict,
}

/// Minimum permitted TLS protocol version.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub enum MinTlsVersion {
    /// TLS 1.3 only (default and strongly recommended).
    #[default]
    #[serde(rename = "1.3")]
    Tls13,
    /// Opt-in safe TLS 1.2 (`ECDHE` + `AEAD` only) alongside TLS 1.3 under `compatible` only.
    #[serde(rename = "1.2")]
    Tls12,
}

/// Declarative TLS policy specification loaded from `gateaegis.toml` or constructed in Rust.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsPolicySpec {
    /// Named security profile.
    #[serde(default)]
    pub policy: TlsProfileKind,
    /// Minimum TLS protocol version (`"1.3"` default; `"1.2"` allowed only under `compatible`).
    #[serde(default)]
    pub min_version: MinTlsVersion,
    /// Explicitly permits Pure-Rust RSA (`2048..=4096`-bit) server signing keys for Nginx
    /// migration under `compatible` / `hybrid_required` (forbidden under `pqc_strict`).
    #[serde(default)]
    pub allow_rsa_signing: bool,
}

impl TlsPolicySpec {
    /// Signature verifiers for checking certificate paths under this listener's TLS policy.
    pub fn certificate_verifiers(
        &self,
    ) -> Result<rustls::crypto::WebPkiSupportedAlgorithms, Error> {
        Ok(provider_with_policy(&self.to_tcp_policy()?)?.signature_verification_algorithms)
    }

    /// Converts this specification into a validated TCP-TLS [`TlsPolicy`].
    pub fn to_tcp_policy(&self) -> Result<TlsPolicy, Error> {
        let mut policy = match self.policy {
            TlsProfileKind::Compatible => TlsPolicy::compatible(),
            TlsProfileKind::HybridRequired => TlsPolicy::hybrid_required(),
            TlsProfileKind::PqcStrict => TlsPolicy::pqc_strict(),
        };

        if self.allow_rsa_signing {
            policy = policy.with_rsa_signing(true);
        }
        if matches!(self.min_version, MinTlsVersion::Tls12) {
            policy = policy.with_tls12_compatible(true);
        }

        policy.validate()?;
        Ok(policy)
    }

    /// Converts this specification into a validated QUIC (HTTP/3) [`TlsPolicy`].
    ///
    /// Fails closed if `min_version = "1.2"` is requested because QUIC (RFC 9001) strictly
    /// requires TLS 1.3.
    pub fn to_quic_policy(&self) -> Result<TlsPolicy, Error> {
        if matches!(self.min_version, MinTlsVersion::Tls12) {
            return Err(Error::InvalidPolicy(
                "QUIC listeners require min_version = \"1.3\"".into(),
            ));
        }

        let mut policy = match self.policy {
            TlsProfileKind::Compatible => TlsPolicy::compatible(),
            TlsProfileKind::HybridRequired => TlsPolicy::hybrid_required(),
            TlsProfileKind::PqcStrict => TlsPolicy::pqc_strict(),
        };

        if self.allow_rsa_signing {
            policy = policy.with_rsa_signing(true);
        }
        policy = policy.for_quic();
        policy.validate()?;
        Ok(policy)
    }

    /// Returns `Ok(())` if a loaded signing key of `alg` is permitted by this policy specification.
    pub fn check_key_algorithm(&self, alg: KeyAlgorithmClass) -> Result<(), Error> {
        match self.policy {
            TlsProfileKind::PqcStrict => {
                if matches!(alg, KeyAlgorithmClass::MlDsa65 | KeyAlgorithmClass::MlDsa87) {
                    Ok(())
                } else {
                    Err(Error::InvalidPolicy(format!(
                        "certificate key algorithm {alg:?} is forbidden under pqc_strict (ML-DSA-65/87 required)"
                    )))
                }
            }
            TlsProfileKind::Compatible | TlsProfileKind::HybridRequired => {
                if alg == KeyAlgorithmClass::Rsa && !self.allow_rsa_signing {
                    Err(Error::InvalidPolicy(
                        "RSA certificate signing key requires `allow_rsa_signing = true` on the TLS profile".into(),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Returns secret-free cryptographic capabilities for the TCP-TLS policy.
    pub fn capabilities(&self) -> Result<Capabilities, Error> {
        let policy = self.to_tcp_policy()?;
        Ok(capabilities(&policy)?)
    }
}

/// High-level classification of a loaded server signing key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAlgorithmClass {
    /// Post-quantum ML-DSA-44 (NIST Category 2).
    MlDsa44,
    /// Post-quantum ML-DSA-65 (NIST Category 3).
    MlDsa65,
    /// Post-quantum ML-DSA-87 (NIST Category 5).
    MlDsa87,
    /// Classical Ed25519.
    Ed25519,
    /// Classical ECDSA (P-256 or P-384).
    Ecdsa,
    /// Classical RSA (`2048..=4096` bits, opt-in migration mode).
    Rsa,
    /// Unknown / other algorithm.
    Other,
}

impl KeyAlgorithmClass {
    /// Returns `true` if this signing key is post-quantum (ML-DSA).
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Selection priority when multiple certificates (e.g. ML-DSA + ECDSA/RSA) are registered
    /// for the same SNI host: prefers ML-DSA-87 > ML-DSA-65 > Ed25519 > ECDSA > RSA > ML-DSA-44.
    pub const fn dual_cert_priority(self) -> u8 {
        match self {
            Self::MlDsa87 => 6,
            Self::MlDsa65 => 5,
            Self::Ed25519 => 4,
            Self::Ecdsa => 3,
            Self::Rsa => 2,
            Self::MlDsa44 => 1,
            Self::Other => 0,
        }
    }

    /// Returns an estimated TLS 1.3 `CertificateVerify` signature size in bytes.
    pub const fn estimated_signature_bytes(self) -> usize {
        match self {
            Self::MlDsa44 => 2_420,
            Self::MlDsa65 => 3_309,
            Self::MlDsa87 => 4_627,
            Self::Ed25519 => 64,
            Self::Ecdsa => 104,
            Self::Rsa => 512,
            Self::Other => 256,
        }
    }
}

/// Severity of a preflight certificate / TLS diagnostic item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticSeverity {
    /// Informational note.
    Info,
    /// Non-fatal operational or migration warning.
    Warning,
}

/// Structured preflight diagnostic emitted during certificate/policy loading (`gateaegis check`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertDiagnostic {
    /// Diagnostic severity.
    pub severity: DiagnosticSeverity,
    /// Stable machine-readable code.
    pub code: &'static str,
    /// Human-readable explanation and remediation guidance.
    pub message: String,
}

/// Metadata retained alongside a loaded certificate for observability and preflight checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateMetadata {
    /// Logical certificate identifier.
    pub id: String,
    /// Detected signing key algorithm class.
    pub key_algorithm: KeyAlgorithmClass,
    /// Number of certificates in the presented chain.
    pub chain_len: usize,
    /// Total DER byte size of the presented certificate chain.
    pub chain_der_bytes: usize,
    /// Estimated TLS 1.3 server first-flight wire size (`ServerHello` + certs + `CertificateVerify`).
    pub estimated_server_flight_bytes: usize,
    /// Preflight diagnostics (IW10 size warnings, RSA/TLS 1.2 migration hints, etc.).
    pub diagnostics: Vec<CertDiagnostic>,
}

/// A validated `rustls::sign::CertifiedKey` paired with its secret-free [`CertificateMetadata`].
#[derive(Clone, Debug)]
pub struct LoadedCertificate {
    /// Ready-to-serve `rustls` certified key.
    pub certified_key: Arc<CertifiedKey>,
    /// Observability and preflight diagnostic metadata.
    pub metadata: CertificateMetadata,
}

impl LoadedCertificate {
    /// Validates a DER-encoded RFC 6960 OCSP response (`responseStatus == successful (0)`) and
    /// attaches it to this certificate's [`CertifiedKey`] for TLS OCSP stapling.
    pub fn with_ocsp_staple(mut self, ocsp_der: Vec<u8>) -> Result<Self, Error> {
        validate_ocsp_response_der(&ocsp_der)?;
        Arc::make_mut(&mut self.certified_key).ocsp = Some(ocsp_der);
        Ok(self)
    }
}

/// Validates that `der` is a well-formed RFC 6960 `OCSPResponse` with
/// `responseStatus == successful (0)` and non-empty `responseBytes`.
pub fn validate_ocsp_response_der(der: &[u8]) -> Result<(), Error> {
    let (top_tag, top_val, top_rest) =
        read_der_tlv(der).ok_or_else(|| Error::InvalidPem("malformed OCSP response DER".into()))?;
    if top_tag != 0x30 || !top_rest.is_empty() {
        return Err(Error::InvalidPem(
            "OCSP response must be a DER SEQUENCE".into(),
        ));
    }
    let (status_tag, status_val, after_status) = read_der_tlv(top_val)
        .ok_or_else(|| Error::InvalidPem("OCSP response missing responseStatus".into()))?;
    if status_tag != 0x0a || status_val != [0x00] {
        return Err(Error::InvalidPem(
            "OCSP response must carry responseStatus = successful (0)".into(),
        ));
    }
    let (ctx_tag, ctx_val, ctx_rest) = read_der_tlv(after_status)
        .ok_or_else(|| Error::InvalidPem("OCSP response missing responseBytes [0]".into()))?;
    if ctx_tag != 0xa0 || ctx_val.is_empty() || !ctx_rest.is_empty() {
        return Err(Error::InvalidPem(
            "OCSP response contains invalid responseBytes wrapper".into(),
        ));
    }
    let (rb_tag, _, rb_rest) = read_der_tlv(ctx_val)
        .ok_or_else(|| Error::InvalidPem("OCSP responseBytes must be a SEQUENCE".into()))?;
    if rb_tag != 0x30 || !rb_rest.is_empty() {
        return Err(Error::InvalidPem(
            "OCSP responseBytes inner structure invalid".into(),
        ));
    }
    Ok(())
}

/// Loads and structurally validates a DER-encoded RFC 6960 OCSP staple response file from disk.
pub fn load_ocsp_staple_from_file(path: &Path) -> Result<Vec<u8>, Error> {
    let der = std::fs::read(path).map_err(|source| Error::Io {
        context: format!("reading OCSP staple '{}'", path.display()),
        source,
    })?;
    validate_ocsp_response_der(&der)?;
    Ok(der)
}

/// Loads one or more PEM- or DER-encoded X.509 CRLs (`ssl_crl`) from disk.
pub fn load_crls_from_pem_file(
    path: &Path,
) -> Result<Vec<CertificateRevocationListDer<'static>>, Error> {
    let raw = std::fs::read(path).map_err(|source| Error::Io {
        context: format!("reading CRL file '{}'", path.display()),
        source,
    })?;
    let mut crls = Vec::new();
    for item in CertificateRevocationListDer::pem_slice_iter(&raw) {
        let crl = item.map_err(|err| {
            Error::InvalidPem(format!("invalid CRL in '{}': {err}", path.display()))
        })?;
        crls.push(crl);
    }
    if crls.is_empty() {
        // Also accept a single raw DER X.509 CRL if no PEM markers were present.
        if let Some((0x30, _, rest)) = read_der_tlv(&raw)
            && rest.is_empty()
        {
            crls.push(CertificateRevocationListDer::from(raw));
        } else {
            return Err(Error::InvalidPem(format!(
                "CRL file '{}' contains no valid X.509 CRLs",
                path.display()
            )));
        }
    }
    Ok(crls)
}

/// Loads, validates, and runs preflight pairwise signing checks on a PEM certificate chain and
/// private key read from filesystem paths.
pub fn load_certificate_from_files(
    id: impl Into<String>,
    cert_path: &Path,
    key_path: &Path,
    policy_spec: &TlsPolicySpec,
) -> Result<LoadedCertificate, Error> {
    load_certificate_from_files_with_options(id, cert_path, key_path, None, None, policy_spec)
}

/// Loads, validates, and runs preflight pairwise signing checks on a PEM certificate chain and
/// private key (optionally PBES2-encrypted via `password_file`) plus optional DER OCSP staple.
pub fn load_certificate_from_files_with_options(
    id: impl Into<String>,
    cert_path: &Path,
    key_path: &Path,
    password_file: Option<&Path>,
    ocsp_staple_file: Option<&Path>,
    policy_spec: &TlsPolicySpec,
) -> Result<LoadedCertificate, Error> {
    let cert_pem = std::fs::read(cert_path).map_err(|source| Error::Io {
        context: format!("reading certificate '{}'", cert_path.display()),
        source,
    })?;
    let key_pem = Zeroizing::new(std::fs::read(key_path).map_err(|source| Error::Io {
        context: format!("reading private key '{}'", key_path.display()),
        source,
    })?);
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| Error::InvalidPem(format!("certificate PEM parse error: {err}")))?;
    if cert_chain.is_empty() {
        return Err(Error::InvalidPem(
            "certificate PEM contains no certificates".into(),
        ));
    }

    drop(cert_pem);
    let key_der = if pbes2::is_encrypted_pkcs8_pem(&key_pem) {
        let Some(pw_path) = password_file else {
            return Err(Error::InvalidPem(format!(
                "private key '{}' is encrypted; configure `private_key_password_file`",
                key_path.display()
            )));
        };
        let passphrases = pbes2::load_password_file(pw_path)?;
        pbes2::decrypt_encrypted_pkcs8_pem(&key_pem, &passphrases)?
    } else {
        PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|err| Error::InvalidPem(format!("private key PEM parse error: {err}")))?
    };

    drop(key_pem);
    let loaded = load_certificate_from_der(id, cert_chain, key_der, policy_spec)?;
    if let Some(ocsp_path) = ocsp_staple_file {
        let ocsp_der = load_ocsp_staple_from_file(ocsp_path)?;
        loaded.with_ocsp_staple(ocsp_der)
    } else {
        Ok(loaded)
    }
}

/// Loads, validates, and runs preflight pairwise signing checks on PEM-encoded certificate chain
/// and private key bytes.
pub fn load_certificate_from_pem_bytes(
    id: impl Into<String>,
    cert_pem: &[u8],
    key_pem: &[u8],
    policy_spec: &TlsPolicySpec,
) -> Result<LoadedCertificate, Error> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| Error::InvalidPem(format!("certificate PEM parse error: {err}")))?;
    if cert_chain.is_empty() {
        return Err(Error::InvalidPem(
            "certificate PEM contains no certificates".into(),
        ));
    }

    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| Error::InvalidPem(format!("private key PEM parse error: {err}")))?;

    load_certificate_from_der(id, cert_chain, key_der, policy_spec)
}

/// Loads, validates, and runs preflight pairwise signing checks on DER-encoded certificate chain
/// and private key material.
#[allow(clippy::too_many_lines)]
pub fn load_certificate_from_der(
    id: impl Into<String>,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    policy_spec: &TlsPolicySpec,
) -> Result<LoadedCertificate, Error> {
    if cert_chain.is_empty() {
        return Err(Error::InvalidPem("certificate chain is empty".into()));
    }

    let policy = policy_spec.to_tcp_policy()?;
    let provider = provider_with_policy(&policy)?;
    let signing_key = provider.key_provider.load_private_key(key_der).map_err(|err| {
        if !policy_spec.allow_rsa_signing && matches!(policy_spec.policy, TlsProfileKind::Compatible | TlsProfileKind::HybridRequired) {
            Error::KeyCertMismatch(format!(
                "failed to load private key ({err}); if migrating an existing Nginx RSA key, enable `allow_rsa_signing = true` on the TLS profile or reissue an ECDSA/Ed25519/ML-DSA certificate"
            ))
        } else {
            Error::KeyCertMismatch(format!("failed to load private key: {err}"))
        }
    })?;

    let (key_algorithm, preflight_scheme) = detect_key_algorithm(signing_key.as_ref());
    let certified_key = CertifiedKey::new(cert_chain, signing_key);

    // 1. Standard rustls SPKI match check (detects mismatches when `public_key()` is present;
    //    `InconsistentKeys::Unknown` is expected for PKCS#8 v1 `expandedKey`-only ML-DSA keys
    //    and is covered by active dummy signing below).
    match certified_key.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(err) => {
            return Err(Error::KeyCertMismatch(format!(
                "leaf certificate public key does not match private key: {err}"
            )));
        }
    }

    // 2. Active preflight dummy signing AND cryptographic verification against the leaf X.509
    //    certificate's SubjectPublicKeyInfo (catches mismatched PKCS#8 v1 `expandedKey`-only
    //    ML-DSA keys and corrupted leaf X.509 DER before live traffic).
    verify_preflight_signature(&certified_key, &provider, preflight_scheme)?;

    // 3. Under `PqcStrict`, verify every certificate in the chain (leaf + intermediates) uses
    //    Category 3+ ML-DSA-65/87 SPKI and signature algorithms (catches classical/ML-DSA-44
    //    intermediates before live traffic).
    let id: String = id.into();
    if policy_spec.policy == TlsProfileKind::PqcStrict {
        for (idx, cert) in certified_key.cert.iter().enumerate() {
            if !cert_is_mldsa_cat3_plus(cert.as_ref()) {
                return Err(Error::InvalidPolicy(format!(
                    "certificate chain entry[{idx}] for '{id}' does not use Category 3+ ML-DSA-65/87 under PqcStrict"
                )));
            }
        }
    }

    let chain_len = certified_key.cert.len();
    let chain_der_bytes: usize = certified_key.cert.iter().map(|c| c.as_ref().len()).sum();
    // Estimate ServerHello (~1,250 B with X25519MLKEM768) + EncryptedExtensions + Certs + CertVerify + Finished.
    let kx_overhead: usize = 1_350;
    let estimated_server_flight_bytes =
        kx_overhead + chain_der_bytes + key_algorithm.estimated_signature_bytes() + 128;

    let mut diagnostics = Vec::new();
    if key_algorithm == KeyAlgorithmClass::Rsa {
        diagnostics.push(CertDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "RSA_MIGRATION_KEY",
            message: "RSA server signing key active for Nginx migration; migrate to ECDSA P-256, Ed25519, or ML-DSA-65/87 when ready for lower handshake CPU cost and PqcStrict compatibility".into(),
        });
    }
    if matches!(policy_spec.min_version, MinTlsVersion::Tls12) {
        diagnostics.push(CertDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "TLS12_COMPAT_ENABLED",
            message: "Safe TLS 1.2 fallback (ECDHE+AEAD only) is enabled; monitor TLS 1.2 connection metrics and raise `min_version = \"1.3\"` once legacy clients are retired".into(),
        });
    }
    if estimated_server_flight_bytes > TCP_IW10_BYTES {
        diagnostics.push(CertDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "SERVER_FLIGHT_EXCEEDS_IW10",
            message: format!(
                "estimated TLS server first flight ({estimated_server_flight_bytes} B) exceeds TCP IW10 ({TCP_IW10_BYTES} B), which may add +1 RTT on new connections; ensure no unnecessary root CA is bundled in the chain"
            ),
        });
    }
    let has_bundled_root_ca = chain_len >= 3
        || certified_key
            .cert
            .iter()
            .skip(1)
            .any(|c| cert_is_self_signed_ca(c.as_ref()));
    if has_bundled_root_ca {
        diagnostics.push(CertDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "CHAIN_POSSIBLY_INCLUDES_ROOT_CA",
            message: format!(
                "certificate chain for '{id}' contains {chain_len} certificates ({chain_der_bytes} B) including a self-signed or deep root CA; remove unnecessary root CA certificates to reduce TLS/QUIC Server Flight size"
            ),
        });
    }
    if let Some(not_after) = extract_x509_not_after_unix(certified_key.cert[0].as_ref()) {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if now_unix >= not_after {
            diagnostics.push(CertDiagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "CERTIFICATE_EXPIRED",
                message: format!(
                    "leaf certificate for '{id}' is already expired (notAfter unix={not_after}); renew immediately"
                ),
            });
        }
    }

    Ok(LoadedCertificate {
        certified_key: Arc::new(certified_key),
        metadata: CertificateMetadata {
            id,
            key_algorithm,
            chain_len,
            chain_der_bytes,
            estimated_server_flight_bytes,
            diagnostics,
        },
    })
}

fn verify_preflight_signature(
    certified_key: &CertifiedKey,
    provider: &rustls::crypto::CryptoProvider,
    preflight_scheme: SignatureScheme,
) -> Result<(), Error> {
    const PREFLIGHT_MSG: &[u8] = b"gateaegis-preflight-signing-check";

    let parsed_leaf = rustls::server::ParsedCertificate::try_from(&certified_key.cert[0])
        .map_err(|err| Error::InvalidPem(format!("invalid leaf X.509 certificate DER: {err}")))?;
    let spki_der = parsed_leaf.subject_public_key_info();
    let (spki_alg_id, raw_public_key) = split_spki_alg_and_public_key(spki_der.as_ref())
        .ok_or_else(|| Error::InvalidPem("malformed leaf SubjectPublicKeyInfo DER".into()))?;

    let signer = certified_key
        .key
        .choose_scheme(&[preflight_scheme])
        .ok_or_else(|| {
            Error::KeyCertMismatch(format!(
                "loaded private key refused expected preflight scheme {preflight_scheme:?}"
            ))
        })?;
    let sig = signer.sign(PREFLIGHT_MSG).map_err(|err| {
        Error::KeyCertMismatch(format!("preflight dummy signature failed: {err}"))
    })?;
    if sig.is_empty() {
        return Err(Error::KeyCertMismatch(
            "preflight dummy signature produced empty output".into(),
        ));
    }

    let (_, candidate_verifiers) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == preflight_scheme)
        .ok_or_else(|| {
            Error::KeyCertMismatch(format!(
                "preflight scheme {preflight_scheme:?} is disallowed by active TLS policy"
            ))
        })?;
    let verified = candidate_verifiers
        .iter()
        .filter(|alg| alg.public_key_alg_id().as_ref() == spki_alg_id)
        .any(|alg| {
            alg.verify_signature(raw_public_key, PREFLIGHT_MSG, &sig)
                .is_ok()
        });
    if !verified {
        return Err(Error::KeyCertMismatch(
            "preflight signature failed verification against leaf certificate public key (key/certificate mismatch)".into(),
        ));
    }
    Ok(())
}

fn detect_key_algorithm(
    key: &dyn rustls::sign::SigningKey,
) -> (KeyAlgorithmClass, SignatureScheme) {
    let candidates = [
        (KeyAlgorithmClass::MlDsa65, SignatureScheme::ML_DSA_65),
        (KeyAlgorithmClass::MlDsa87, SignatureScheme::ML_DSA_87),
        (KeyAlgorithmClass::MlDsa44, SignatureScheme::ML_DSA_44),
        (KeyAlgorithmClass::Ed25519, SignatureScheme::ED25519),
        (
            KeyAlgorithmClass::Ecdsa,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        (
            KeyAlgorithmClass::Ecdsa,
            SignatureScheme::ECDSA_NISTP384_SHA384,
        ),
        (KeyAlgorithmClass::Rsa, SignatureScheme::RSA_PSS_SHA256),
    ];

    for (class, scheme) in candidates {
        if key.choose_scheme(&[scheme]).is_some() {
            return (class, scheme);
        }
    }

    match key.algorithm() {
        SignatureAlgorithm::RSA => (KeyAlgorithmClass::Rsa, SignatureScheme::RSA_PSS_SHA256),
        SignatureAlgorithm::ECDSA => (
            KeyAlgorithmClass::Ecdsa,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        SignatureAlgorithm::ED25519 => (KeyAlgorithmClass::Ed25519, SignatureScheme::ED25519),
        _ => (KeyAlgorithmClass::Other, SignatureScheme::ED25519),
    }
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let num_octets = usize::from(first_len & 0x7f);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return None;
        }
        let (len_bytes, after_len) = rest.split_at(num_octets);
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None;
        }
        (len, after_len)
    };
    if rest.len() < len {
        return None;
    }
    let (value, trailing) = rest.split_at(len);
    Some((tag, value, trailing))
}

/// Extracts `(algorithm_identifier_inner_bytes, raw_public_key_bytes)` from a DER-encoded
/// X.509 `SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }`.
fn split_spki_alg_and_public_key(spki_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (outer_tag, outer_val, outer_rest) = read_der_tlv(spki_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (alg_tag, alg_inner, after_alg) = read_der_tlv(outer_val)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bits_tag, bits_val, bits_rest) = read_der_tlv(after_alg)?;
    if bits_tag != 0x03 || !bits_rest.is_empty() {
        return None;
    }
    let (&unused_bits, raw_pk) = bits_val.split_first()?;
    if unused_bits != 0 || raw_pk.is_empty() {
        return None;
    }
    Some((alg_inner, raw_pk))
}

/// Validates a bracketed IPv6 HTTP authority host or a DNS server name (exact or wildcard
/// `*.example.com` where the parent contains at least two labels).
///
/// Rejects empty names, whitespace/control characters, leading/consecutive dots, TLD wildcards
/// (`*.com`), and multi-wildcard patterns (`*.*.example.com`).
pub fn validate_server_name(raw: &str) -> Result<String, Error> {
    normalized_server_name(raw).map(Cow::into_owned)
}

fn lowercase_ascii(value: &str) -> Cow<'_, str> {
    if value.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

fn normalized_server_name(raw: &str) -> Result<Cow<'_, str>, Error> {
    if let Some(literal) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip = literal
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| Error::InvalidPolicy("invalid IPv6 host".into()))?;
        return Ok(Cow::Owned(format!("[{ip}]")));
    }
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(Error::InvalidPolicy(format!(
            "invalid server_name '{raw}': must not be empty or contain whitespace/control chars"
        )));
    }

    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.contains("..") {
        return Err(Error::InvalidPolicy(format!(
            "invalid server_name '{raw}': malformed dot placement"
        )));
    }

    let normalized = lowercase_ascii(trimmed);
    if let Some(parent) = normalized.strip_prefix("*.") {
        if parent.contains('*') || !parent.contains('.') {
            return Err(Error::InvalidPolicy(format!(
                "invalid wildcard server_name '{raw}': wildcard must be single-label over at least two parent labels (e.g. '*.example.com')"
            )));
        }
        validate_dns_labels(parent, raw)?;
    } else {
        if normalized.contains('*') {
            return Err(Error::InvalidPolicy(format!(
                "invalid server_name '{raw}': '*' is only permitted as leftmost wildcard label '*.'"
            )));
        }
        validate_dns_labels(&normalized, raw)?;
    }

    Ok(normalized)
}

fn validate_dns_labels(host: &str, original: &str) -> Result<(), Error> {
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidPolicy(format!(
                "invalid server_name '{original}': empty or oversized DNS label"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::InvalidPolicy(format!(
                "invalid server_name '{original}': illegal character in DNS label"
            )));
        }
    }
    Ok(())
}

/// Immutable SNI lookup table swapped atomically inside [`GateAegisCertResolver`].
///
/// Supports **dual / multi-algorithm certificates per host** (e.g. ML-DSA-65/87 + ECDSA/Ed25519 +
/// RSA on the exact same SNI hostname), dynamically selecting the highest-priority certificate
/// compatible with each client's offered TLS `signature_algorithms`!
#[derive(Clone, Debug, Default)]
pub struct SniCertTable {
    exact: HashMap<String, Vec<LoadedCertificate>>,
    wildcard: HashMap<String, Vec<LoadedCertificate>>,
    default_certs: Vec<LoadedCertificate>,
    strict_sni: bool,
}

impl SniCertTable {
    /// Creates an empty SNI table. When `strict_sni` is `true`, unknown or absent SNI values are
    /// rejected during the TLS handshake instead of falling back to a default certificate.
    pub fn new(strict_sni: bool) -> Self {
        Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
            default_certs: Vec::new(),
            strict_sni,
        }
    }

    /// Registers a certificate for one or more validated DNS hostnames (exact or single-label
    /// `*.example.com`).
    ///
    /// Permits dual/multi-algorithm certificates (distinct [`KeyAlgorithmClass`], e.g. ML-DSA-65
    /// alongside ECDSA/RSA) on the same host, while failing closed on malformed hostnames or
    /// duplicate `(host, key_algorithm)` registrations.
    pub fn insert(
        &mut self,
        server_names: &[String],
        cert: &LoadedCertificate,
    ) -> Result<(), Error> {
        if server_names.is_empty() {
            return Err(Error::InvalidPolicy(
                "certificate must declare at least one server_name".into(),
            ));
        }

        let mut normalized_names = Vec::with_capacity(server_names.len());
        for name in server_names {
            normalized_names.push(validate_server_name(name)?);
        }

        let alg = cert.metadata.key_algorithm;
        for normalized in &normalized_names {
            if let Some(suffix) = normalized.strip_prefix("*.") {
                if self
                    .wildcard
                    .get(suffix)
                    .is_some_and(|list| list.iter().any(|c| c.metadata.key_algorithm == alg))
                {
                    return Err(Error::InvalidPolicy(format!(
                        "duplicate wildcard SNI entry '*.{suffix}' for key algorithm {alg:?} on listener"
                    )));
                }
            } else if self
                .exact
                .get(normalized)
                .is_some_and(|list| list.iter().any(|c| c.metadata.key_algorithm == alg))
            {
                return Err(Error::InvalidPolicy(format!(
                    "duplicate exact SNI entry '{normalized}' for key algorithm {alg:?} on listener"
                )));
            }
        }

        if !self
            .default_certs
            .iter()
            .any(|c| c.metadata.key_algorithm == alg)
        {
            self.default_certs.push(cert.clone());
            self.default_certs.sort_by(|a, b| {
                b.metadata
                    .key_algorithm
                    .dual_cert_priority()
                    .cmp(&a.metadata.key_algorithm.dual_cert_priority())
            });
        }
        for normalized in normalized_names {
            let bucket = if let Some(suffix) = normalized.strip_prefix("*.") {
                self.wildcard.entry(suffix.to_string()).or_default()
            } else {
                self.exact.entry(normalized).or_default()
            };
            bucket.push(cert.clone());
            bucket.sort_by(|a, b| {
                b.metadata
                    .key_algorithm
                    .dual_cert_priority()
                    .cmp(&a.metadata.key_algorithm.dual_cert_priority())
            });
        }
        Ok(())
    }

    /// Sets an explicit default certificate used only when `strict_sni` is `false`.
    pub fn set_default(&mut self, cert: LoadedCertificate) {
        self.default_certs.clear();
        self.default_certs.push(cert);
    }

    /// Returns all registered certificates matching `host` strictly (without `default_certs`
    /// fallback), ordered by dual-certificate algorithm preference.
    pub fn lookup_strict_all(&self, host: &str) -> Option<&[LoadedCertificate]> {
        if host.contains('*') {
            return None;
        }
        let normalized = normalized_server_name(host).ok()?;
        if let Some(certs) = self.exact.get(normalized.as_ref())
            && !certs.is_empty()
        {
            return Some(certs.as_slice());
        }
        if let Some((first_label, parent)) = normalized.split_once('.')
            && !first_label.is_empty()
            && parent.contains('.')
            && let Some(certs) = self.wildcard.get(parent)
            && !certs.is_empty()
        {
            return Some(certs.as_slice());
        }
        None
    }

    /// Strictly resolves the primary (highest-priority) [`LoadedCertificate`] for `host` without
    /// falling back to `default_certs`.
    pub fn lookup_strict(&self, host: &str) -> Option<&LoadedCertificate> {
        self.lookup_strict_all(host).and_then(|list| list.first())
    }

    /// Resolves the highest-priority [`LoadedCertificate`] for `sni` compatible with
    /// `offered_schemes` (dual-certificate algorithm negotiation: e.g. ML-DSA for PQC clients,
    /// ECDSA/Ed25519/RSA for classical clients).
    pub fn lookup_for_client_hello(
        &self,
        sni: Option<&str>,
        offered_schemes: &[SignatureScheme],
    ) -> Option<&LoadedCertificate> {
        self.lookup_for_client_hello_with_tls13(sni, offered_schemes, true)
    }

    /// Resolves the highest-priority [`LoadedCertificate`] for `sni` compatible with
    /// `offered_schemes`, skipping TLS 1.3-only ML-DSA certificates when the client did not offer
    /// any TLS 1.3 cipher suites (TLS 1.2 fallback).
    pub fn lookup_for_client_hello_with_tls13(
        &self,
        sni: Option<&str>,
        offered_schemes: &[SignatureScheme],
        offers_tls13: bool,
    ) -> Option<&LoadedCertificate> {
        let candidates: &[LoadedCertificate] = if let Some(raw_sni) = sni
            && let Some(list) = self.lookup_strict_all(raw_sni)
        {
            list
        } else if self.strict_sni {
            return None;
        } else if !self.default_certs.is_empty() {
            self.default_certs.as_slice()
        } else {
            return None;
        };

        let is_eligible = |c: &LoadedCertificate| -> bool {
            offers_tls13
                || !matches!(
                    c.metadata.key_algorithm,
                    KeyAlgorithmClass::MlDsa44
                        | KeyAlgorithmClass::MlDsa65
                        | KeyAlgorithmClass::MlDsa87
                )
        };

        if offered_schemes.is_empty() {
            return candidates
                .iter()
                .find(|c| is_eligible(c))
                .or_else(|| candidates.first());
        }
        candidates
            .iter()
            .find(|c| {
                is_eligible(c) && c.certified_key.key.choose_scheme(offered_schemes).is_some()
            })
            .or_else(|| candidates.iter().find(|c| is_eligible(c)))
            .or_else(|| candidates.first())
    }

    /// Resolves the primary [`LoadedCertificate`] for `sni`.
    pub fn lookup(&self, sni: Option<&str>) -> Option<&LoadedCertificate> {
        self.lookup_for_client_hello(sni, &[])
    }
}

/// Emits a QUIC anti-amplification diagnostic when `enable_http3 = true`, `quic_require_retry = false`,
/// and the certificate's estimated Server Flight exceeds the RFC 9000 §8.1 3x amplification budget.
pub fn check_quic_flight_diagnostic(
    listener_id: &str,
    meta: &CertificateMetadata,
    quic_require_retry: bool,
) -> Option<CertDiagnostic> {
    if !quic_require_retry && meta.estimated_server_flight_bytes > QUIC_AMPLIFICATION_LIMIT_BYTES {
        Some(CertDiagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "QUIC_AMPLIFICATION_RETRY_RECOMMENDED",
            message: format!(
                "HTTP/3 listener '{listener_id}' certificate '{}' estimated Server Flight ({} B) exceeds RFC 9000 3x amplification limit ({QUIC_AMPLIFICATION_LIMIT_BYTES} B); consider setting `quic_require_retry = true` or minimizing certificate chain length",
                meta.id, meta.estimated_server_flight_bytes
            ),
        })
    } else {
        None
    }
}

/// Builds a `rustls::sign::CertifiedKey` for an ephemeral RFC 8737 `tls-alpn-01` challenge
/// certificate whose critical `id-pe-acmeIdentifier` extension is intentionally rejected by
/// standard WebPKI certificate parsers.
pub fn build_acme_alpn_certified_key(
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, Error> {
    let policy = TlsPolicySpec::default().to_tcp_policy()?;
    let provider = provider_with_policy(&policy)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|err| Error::KeyCertMismatch(format!("failed to load ACME ALPN key: {err}")))?;
    Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
}

/// Shared lock-free registry of active RFC 8737 `tls-alpn-01` challenge certificates keyed by
/// normalized lowercase DNS hostname.
#[derive(Debug, Default)]
pub struct AcmeTlsAlpnRegistry {
    certs: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
}

impl AcmeTlsAlpnRegistry {
    /// Creates an empty `tls-alpn-01` challenge certificate registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active `tls-alpn-01` validation certificate for `domain` atomically (`rcu`).
    pub fn insert(&self, domain: &str, cert: &Arc<CertifiedKey>) {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.certs.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(key.clone(), Arc::clone(cert));
            next
        });
    }

    /// Removes the `tls-alpn-01` validation certificate for `domain` atomically (`rcu`).
    pub fn remove(&self, domain: &str) {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.certs.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(&key);
            next
        });
    }

    /// Resolves an active `tls-alpn-01` validation certificate for `sni`.
    pub fn lookup(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        let key = lowercase_ascii(sni.trim().trim_end_matches('.'));
        self.certs.load().get(key.as_ref()).cloned()
    }
}

/// Lock-free, reloadable multi-host SNI [`ResolvesServerCert`] implementation backed by [`ArcSwap`].
///
/// Always pass this resolver into [`build_tcp_server_config`] or [`build_quic_server_config`] so
/// `quantaegis-rustls` applies all policy invariants; perform hot certificate reloads exclusively
/// via [`Self::replace_table`] (or by constructing a new `ServerConfig` per reload generation).
#[derive(Debug)]
pub struct GateAegisCertResolver {
    table: ArcSwap<SniCertTable>,
    acme_alpn: Option<Arc<AcmeTlsAlpnRegistry>>,
}

impl GateAegisCertResolver {
    /// Creates a new resolver initialized with `table`.
    pub fn new(table: SniCertTable) -> Self {
        Self {
            table: ArcSwap::from_pointee(table),
            acme_alpn: None,
        }
    }

    /// Attaches an [`AcmeTlsAlpnRegistry`] so TLS handshakes negotiating ALPN `"acme-tls/1"`
    /// resolve active RFC 8737 validation certificates without exposing regular site certificates.
    #[must_use]
    pub fn with_acme_alpn_registry(mut self, registry: Arc<AcmeTlsAlpnRegistry>) -> Self {
        self.acme_alpn = Some(registry);
        self
    }

    /// Returns a point-in-time immutable [`Arc<SniCertTable>`] snapshot (used to avoid
    /// mid-handshake TOCTOU metadata drift if [`Self::replace_table`] is called concurrently).
    pub fn snapshot_table(&self) -> Arc<SniCertTable> {
        self.table.load_full()
    }

    /// Atomically publishes a newly validated [`SniCertTable`] for subsequent TLS handshakes.
    pub fn replace_table(&self, next: SniCertTable) {
        self.table.store(Arc::new(next));
    }

    /// Looks up the secret-free [`CertificateMetadata`] for a given SNI hostname (applying the
    /// listener's `strict_sni` / `default_cert` rule).
    pub fn metadata_for_sni(&self, sni: Option<&str>) -> Option<CertificateMetadata> {
        let guard = self.table.load();
        guard.lookup(sni).map(|loaded| loaded.metadata.clone())
    }

    /// Strictly looks up [`CertificateMetadata`] for `host` without `default_cert` fallback.
    pub fn strict_metadata_for_host(&self, host: &str) -> Option<CertificateMetadata> {
        let guard = self.table.load();
        guard
            .lookup_strict(host)
            .map(|loaded| loaded.metadata.clone())
    }

    /// For SNI-less connections, reject a dedicated host unless the connection's
    /// certificate is one of its candidates. Read just one table generation.
    pub fn host_has_distinct_certificate(&self, host: &str, cert_id: Option<&str>) -> bool {
        let guard = self.table.load();
        guard
            .lookup_strict_all(host)
            .is_some_and(|list| !list.iter().any(|c| Some(c.metadata.id.as_str()) == cert_id))
    }

    /// Returns `true` if `host` is strictly covered by a certificate matching `cert_id`
    /// (supports dual-certificate hosts where either ML-DSA or classical cert was served).
    pub fn host_matches_certificate_id(&self, host: &str, cert_id: &str) -> bool {
        let guard = self.table.load();
        guard
            .lookup_strict_all(host)
            .is_some_and(|list| list.iter().any(|c| c.metadata.id == cert_id))
    }
}

impl ResolvesServerCert for GateAegisCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // RFC 8737 §3 & §4 strict TLS-ALPN-01 isolation (C-2):
        // - If `acme-tls/1` is present alongside ANY other ALPN protocol (e.g. `["h2", "acme-tls/1"]`),
        //   FAIL CLOSED (`None`) so HTTP/2 or HTTP/1.1 can NEVER be negotiated over an ephemeral
        //   self-signed challenge certificate and `acme-tls/1` can NEVER present a regular site cert.
        // - Only when `acme-tls/1` is the SOLE offered ALPN protocol do we resolve the challenge cert.
        if let Some(alpns) = client_hello.alpn() {
            let mut count = 0usize;
            let mut has_acme = false;
            for proto in alpns {
                count += 1;
                if proto == ACME_TLS_ALPN_PROTOCOL {
                    has_acme = true;
                }
            }
            if has_acme {
                if count != 1 {
                    return None;
                }
                let sni = client_hello.server_name()?;
                return self.acme_alpn.as_ref()?.lookup(sni);
            }
        }

        let offers_tls13 = client_hello
            .cipher_suites()
            .iter()
            .any(|cs| matches!(u16::from(*cs), 0x1301..=0x1305));
        let guard = self.table.load();
        guard
            .lookup_for_client_hello_with_tls13(
                client_hello.server_name(),
                client_hello.signature_schemes(),
                offers_tls13,
            )
            .map(|loaded| Arc::clone(&loaded.certified_key))
    }
}

/// Builds a policy-enforced TCP-TLS [`ServerConfig`] backed by `quantaegis-rustls` and `resolver`.
///
/// Configures ALPN protocols (e.g. `b"h2"`, `b"http/1.1"`) and guarantees that
/// `quantaegis-rustls`'s policy invariants are never bypassed.
pub fn build_tcp_server_config(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, Error> {
    let policy = policy_spec.to_tcp_policy()?;
    let mut config = server_config_with_cert_resolver(&policy, resolver)?;
    config.alpn_protocols = alpn_protocols;
    Ok(config)
}

/// Builds a policy-enforced TCP-TLS [`ServerConfig`] with mandatory mutual TLS (client
/// certificate authentication) against `client_ca_roots`.
pub fn build_tcp_server_config_with_client_auth(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    client_ca_roots: &[CertificateDer<'static>],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, Error> {
    build_tcp_server_config_with_client_auth_and_crls(
        policy_spec,
        resolver,
        client_ca_roots,
        &[],
        alpn_protocols,
    )
}

/// Builds a policy-enforced TCP-TLS [`ServerConfig`] with mandatory mutual TLS against
/// `client_ca_roots` and optional RFC 5280 X.509 CRLs (`ssl_crl`) verified under the active
/// `quantaegis-rustls` [`TlsPolicy`].
pub fn build_tcp_server_config_with_client_auth_and_crls(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    client_ca_roots: &[CertificateDer<'static>],
    client_crls: &[CertificateRevocationListDer<'static>],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ServerConfig, Error> {
    let roots = build_root_store(client_ca_roots)?;
    let policy = policy_spec.to_tcp_policy()?;
    if client_crls.is_empty() {
        let mut config =
            server_config_with_cert_resolver_and_client_auth(&policy, roots, resolver)?;
        config.alpn_protocols = alpn_protocols;
        return Ok(config);
    }

    let provider = Arc::new(provider_with_policy(&policy)?);
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .with_crls(client_crls.iter().cloned())
            .build()
            .map_err(|err| {
                Error::InvalidPolicy(format!("failed to build mTLS CRL verifier: {err}"))
            })?;
    let versions: &[&rustls::SupportedProtocolVersion] =
        if matches!(policy_spec.min_version, MinTlsVersion::Tls12) {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|err| Error::InvalidPolicy(format!("protocol version error: {err}")))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    apply_policy_to_server_config(&policy, &mut config)?;
    config.alpn_protocols = alpn_protocols;
    Ok(config)
}

/// Pre-validated client identity (certificate chain + private key) for upstream mutual TLS.
#[derive(Debug)]
pub struct ClientIdentity {
    /// End-entity and intermediate certificate chain in DER form.
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// Matching private key in DER form.
    pub private_key: PrivateKeyDer<'static>,
    /// Classified public-key algorithm of the leaf certificate.
    pub key_algorithm: KeyAlgorithmClass,
}

impl ClientIdentity {
    /// Clones the client identity explicitly for multi-use builders.
    #[must_use]
    pub fn clone_identity(&self) -> Self {
        Self {
            cert_chain: self.cert_chain.clone(),
            private_key: self.private_key.clone_key(),
            key_algorithm: self.key_algorithm,
        }
    }
}

/// Cryptographic SHA-256 fingerprints identifying an upstream TLS/mTLS trust boundary for
/// generation-aware connection pool isolation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UpstreamTlsFingerprint {
    /// SHA-256 digest covering the TLS policy specification and trust root store.
    pub tls_profile_hash: [u8; 32],
    /// SHA-256 digest covering the client certificate chain (all zeroes when mTLS is disabled).
    pub client_cert_hash: [u8; 32],
}

/// Loads one or more DER-encoded X.509 trust anchor certificates from a PEM bundle file.
///
/// Fails closed if the file cannot be read or contains zero valid certificates.
pub fn load_trust_roots_from_pem_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let pem_bytes = std::fs::read(path).map_err(|source| Error::Io {
        context: format!("reading trust bundle '{}'", path.display()),
        source,
    })?;
    let mut roots = Vec::new();
    for item in CertificateDer::pem_slice_iter(&pem_bytes) {
        let cert = item.map_err(|err| {
            Error::InvalidPem(format!(
                "invalid certificate in trust bundle '{}': {err}",
                path.display()
            ))
        })?;
        roots.push(cert);
    }
    if roots.is_empty() {
        return Err(Error::InvalidPem(format!(
            "trust bundle '{}' contains no certificates",
            path.display()
        )));
    }
    Ok(roots)
}

/// Loads and preflight-verifies an upstream mTLS [`ClientIdentity`] from PEM files.
pub fn load_client_identity_from_files(
    cert_path: &Path,
    key_path: &Path,
    policy_spec: &TlsPolicySpec,
) -> Result<ClientIdentity, Error> {
    let cert_bytes = std::fs::read(cert_path).map_err(|source| Error::Io {
        context: format!("reading client certificate '{}'", cert_path.display()),
        source,
    })?;
    let key_bytes = Zeroizing::new(std::fs::read(key_path).map_err(|source| Error::Io {
        context: format!("reading client private key '{}'", key_path.display()),
        source,
    })?);
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = item.map_err(|err| {
            Error::InvalidPem(format!(
                "invalid PEM client certificate '{}': {err}",
                cert_path.display()
            ))
        })?;
        certs.push(cert);
    }
    drop(cert_bytes);
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|err| {
        Error::InvalidPem(format!(
            "invalid PEM client private key '{}': {err}",
            key_path.display()
        ))
    })?;
    drop(key_bytes);
    load_client_identity_from_der(certs, key, policy_spec)
}

/// Preflight-verifies an in-memory upstream mTLS [`ClientIdentity`] against `policy_spec`.
pub fn load_client_identity_from_der(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    policy_spec: &TlsPolicySpec,
) -> Result<ClientIdentity, Error> {
    let loaded = load_certificate_from_der(
        "upstream-client-identity",
        cert_chain.clone(),
        private_key.clone_key(),
        policy_spec,
    )?;
    policy_spec.check_key_algorithm(loaded.metadata.key_algorithm)?;
    Ok(ClientIdentity {
        cert_chain,
        private_key,
        key_algorithm: loaded.metadata.key_algorithm,
    })
}

/// Parses and validates an upstream TLS SNI target (DNS hostname or IP literal).
pub fn parse_sni_server_name(raw: &str) -> Result<ServerName<'static>, Error> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(Error::InvalidPolicy(
            "upstream SNI server_name must not be empty".into(),
        ));
    }
    let owned = trimmed.to_string();
    ServerName::try_from(owned)
        .map_err(|_| Error::InvalidPolicy(format!("invalid upstream SNI server_name '{raw}'")))
}

/// Normalizes an upstream SNI string into a canonical HTTP `Host` / `:authority` token
/// (lowercased DNS name without trailing dot, or bracketed canonical IPv6 literal `[...]`).
pub fn normalize_sni_for_http_authority(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        format!("[{v6}]")
    } else if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        v4.to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Fills `buf` with cryptographically secure OS randomness (used for L2 cache AEAD nonces/keys
/// and admin bearer tokens without adding extra RNG dependencies).
pub fn fill_os_random(buf: &mut [u8]) -> Result<(), Error> {
    OsSecureRandom::fill_bytes(buf)
        .map_err(|_| Error::InvalidPolicy("OS cryptographic random number generator failed".into()))
}

/// Computes a deterministic SHA-256 fingerprint over a listener's complete cryptographic identity
/// (`policy_spec`, `strict_sni`, all loaded certificate chains & SNI bindings, and optional mTLS
/// client CA roots).
///
/// When a hot reload preserves this 32-byte digest unchanged, GateAegis retains the existing
/// `Arc<ServerConfig>` and its session `Ticketer` to prevent PQC full-handshake storms.
pub fn compute_listener_crypto_identity(
    policy_spec: &TlsPolicySpec,
    strict_sni: bool,
    certs: &[(&[String], &LoadedCertificate)],
    client_ca_roots: Option<&[CertificateDer<'static>]>,
) -> [u8; 32] {
    compute_listener_crypto_identity_with_crls(policy_spec, strict_sni, certs, client_ca_roots, &[])
}

/// Computes a deterministic SHA-256 fingerprint over a listener's complete cryptographic identity
/// including certificates, OCSP staples, mTLS CA roots, and CRL revocation lists.
pub fn compute_listener_crypto_identity_with_crls(
    policy_spec: &TlsPolicySpec,
    strict_sni: bool,
    certs: &[(&[String], &LoadedCertificate)],
    client_ca_roots: Option<&[CertificateDer<'static>]>,
    client_crls: &[CertificateRevocationListDer<'static>],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let policy_tag = match policy_spec.policy {
        TlsProfileKind::Compatible => b"compatible".as_slice(),
        TlsProfileKind::HybridRequired => b"hybrid_required".as_slice(),
        TlsProfileKind::PqcStrict => b"pqc_strict".as_slice(),
    };
    let ver_tag = match policy_spec.min_version {
        MinTlsVersion::Tls13 => b"1.3".as_slice(),
        MinTlsVersion::Tls12 => b"1.2".as_slice(),
    };
    hasher.update(policy_tag);
    hasher.update(b"|");
    hasher.update(ver_tag);
    hasher.update(if policy_spec.allow_rsa_signing {
        b"|rsa1"
    } else {
        b"|rsa0"
    });
    hasher.update(if strict_sni { b"|sni1" } else { b"|sni0" });

    for (names, loaded) in certs {
        hasher.update(b"|cert:");
        hasher.update((names.len() as u64).to_be_bytes());
        for name in *names {
            let norm = lowercase_ascii(name.trim().trim_end_matches('.'));
            hasher.update((norm.len() as u64).to_be_bytes());
            hasher.update(norm.as_bytes());
        }
        hasher.update((loaded.certified_key.cert.len() as u64).to_be_bytes());
        for der in &loaded.certified_key.cert {
            hasher.update((der.as_ref().len() as u64).to_be_bytes());
            hasher.update(der.as_ref());
        }
        if let Some(ocsp) = &loaded.certified_key.ocsp {
            hasher.update(b"|ocsp:");
            hasher.update((ocsp.len() as u64).to_be_bytes());
            hasher.update(ocsp.as_slice());
        } else {
            hasher.update(b"|ocsp:none");
        }
    }

    if let Some(roots) = client_ca_roots {
        hasher.update(b"|mtls:");
        hasher.update((roots.len() as u64).to_be_bytes());
        for root in roots {
            hasher.update((root.as_ref().len() as u64).to_be_bytes());
            hasher.update(root.as_ref());
        }
    } else {
        hasher.update(b"|mtls:none");
    }

    hasher.update(b"|crls:");
    hasher.update((client_crls.len() as u64).to_be_bytes());
    for crl in client_crls {
        hasher.update((crl.as_ref().len() as u64).to_be_bytes());
        hasher.update(crl.as_ref());
    }

    hasher.finalize().into()
}

/// Validates that every DER certificate in `roots_der` parses cleanly into a rustls
/// [`RootCertStore`] (used by preflight checks so `gateaegis check` agrees with `gateaegis run`).
pub fn validate_trust_roots(roots_der: &[CertificateDer<'static>]) -> Result<(), Error> {
    let _ = build_root_store(roots_der)?;
    Ok(())
}

fn build_root_store(roots_der: &[CertificateDer<'static>]) -> Result<RootCertStore, Error> {
    if roots_der.is_empty() {
        return Err(Error::InvalidPolicy(
            "TLS trust root store must contain at least one valid certificate".into(),
        ));
    }
    let mut store = RootCertStore::empty();
    for cert in roots_der {
        store
            .add(CertificateDer::from(cert.as_ref()))
            .map_err(|err| {
                Error::InvalidPem(format!("failed to add trust root certificate: {err}"))
            })?;
    }
    if store.is_empty() {
        return Err(Error::InvalidPolicy(
            "TLS trust root store has zero usable certificates".into(),
        ));
    }
    Ok(store)
}

fn compute_upstream_tls_fingerprint(
    policy_spec: &TlsPolicySpec,
    trust_roots_der: &[CertificateDer<'static>],
    client_identity: Option<&ClientIdentity>,
) -> UpstreamTlsFingerprint {
    let mut profile_hasher = Sha256::new();
    let policy_tag = match policy_spec.policy {
        TlsProfileKind::Compatible => b"compatible".as_slice(),
        TlsProfileKind::HybridRequired => b"hybrid_required".as_slice(),
        TlsProfileKind::PqcStrict => b"pqc_strict".as_slice(),
    };
    let ver_tag = match policy_spec.min_version {
        MinTlsVersion::Tls13 => b"1.3".as_slice(),
        MinTlsVersion::Tls12 => b"1.2".as_slice(),
    };
    profile_hasher.update(policy_tag);
    profile_hasher.update(b"|");
    profile_hasher.update(ver_tag);
    profile_hasher.update(if policy_spec.allow_rsa_signing {
        b"|rsa1"
    } else {
        b"|rsa0"
    });
    for root in trust_roots_der {
        profile_hasher.update((root.as_ref().len() as u64).to_be_bytes());
        profile_hasher.update(root.as_ref());
    }
    let tls_profile_hash: [u8; 32] = profile_hasher.finalize().into();

    let client_cert_hash: [u8; 32] = if let Some(id) = client_identity {
        let mut cert_hasher = Sha256::new();
        for cert in &id.cert_chain {
            cert_hasher.update((cert.as_ref().len() as u64).to_be_bytes());
            cert_hasher.update(cert.as_ref());
        }
        cert_hasher.finalize().into()
    } else {
        [0u8; 32]
    };

    UpstreamTlsFingerprint {
        tls_profile_hash,
        client_cert_hash,
    }
}

/// Builds a policy-enforced TCP-TLS [`ClientConfig`] for upstream connections (optionally with
/// mutual TLS client identity) and returns its cryptographic [`UpstreamTlsFingerprint`] for
/// connection pool trust-boundary isolation.
pub fn build_tcp_client_config(
    policy_spec: &TlsPolicySpec,
    trust_roots_der: &[CertificateDer<'static>],
    client_identity: Option<&ClientIdentity>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<(ClientConfig, UpstreamTlsFingerprint), Error> {
    let roots = build_root_store(trust_roots_der)?;
    let policy = policy_spec.to_tcp_policy()?;
    let fingerprint =
        compute_upstream_tls_fingerprint(policy_spec, trust_roots_der, client_identity);

    let mut config = if let Some(identity) = client_identity {
        policy_spec.check_key_algorithm(identity.key_algorithm)?;
        client_config_with_roots_and_client_auth(
            &policy,
            roots,
            identity.cert_chain.clone(),
            identity.private_key.clone_key(),
        )?
    } else {
        client_config_with_roots(&policy, roots)?
    };
    config.alpn_protocols = alpn_protocols;
    Ok((config, fingerprint))
}

/// Classification of an observed peer X.509 certificate chain for accurate PQC posture reporting.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PeerChainPosture {
    /// No peer certificate chain was presented.
    #[default]
    None,
    /// Every certificate in the presented chain uses FIPS 204 ML-DSA public keys and signatures.
    PurePostQuantum,
    /// Chain mixes post-quantum ML-DSA and classical algorithms.
    MixedClassicalAndPq,
    /// Every certificate in the presented chain uses classical algorithms only.
    ClassicalOnly,
}

/// Inspects every certificate in a peer chain (both SPKI OID and outer `signatureAlgorithm` OID)
/// to determine whether the chain is pure ML-DSA PQC, mixed, or classical.
pub fn classify_peer_certificates(certs: Option<&[CertificateDer<'_>]>) -> PeerChainPosture {
    let Some(chain) = certs else {
        return PeerChainPosture::None;
    };
    if chain.is_empty() {
        return PeerChainPosture::None;
    }

    let mut saw_pq = false;
    let mut saw_classical = false;
    for cert in chain {
        if let Some((spki_is_pq, sig_is_pq)) = inspect_x509_pq_oids(cert.as_ref()) {
            if spki_is_pq && sig_is_pq {
                saw_pq = true;
            } else if spki_is_pq || sig_is_pq {
                saw_pq = true;
                saw_classical = true;
            } else {
                saw_classical = true;
            }
        } else {
            // Fail-closed: unparseable OIDs are never reported as pure post-quantum.
            saw_classical = true;
        }
    }

    match (saw_pq, saw_classical) {
        (true, false) => PeerChainPosture::PurePostQuantum,
        (true, true) => PeerChainPosture::MixedClassicalAndPq,
        (false, true) => PeerChainPosture::ClassicalOnly,
        (false, false) => PeerChainPosture::None,
    }
}

/// FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 DER OID value bytes (`2.16.840.1.101.3.4.3.17..19`).
const OID_MLDSA_44: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_MLDSA_65: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_MLDSA_87: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

fn is_mldsa_alg_id(alg_inner: &[u8]) -> bool {
    let Some((tag, oid, rest)) = read_der_tlv(alg_inner) else {
        return false;
    };
    // RFC 9881 §3 mandates AlgorithmIdentifier parameters MUST be absent for ML-DSA.
    tag == 0x06
        && rest.is_empty()
        && (oid == OID_MLDSA_44 || oid == OID_MLDSA_65 || oid == OID_MLDSA_87)
}

fn is_mldsa_cat3_plus_alg_id(alg_inner: &[u8]) -> bool {
    let Some((tag, oid, rest)) = read_der_tlv(alg_inner) else {
        return false;
    };
    tag == 0x06 && rest.is_empty() && (oid == OID_MLDSA_65 || oid == OID_MLDSA_87)
}

fn cert_is_mldsa_cat3_plus(cert_der: &[u8]) -> bool {
    let Some((spki_alg, sig_alg)) = extract_x509_spki_and_sig_algs(cert_der) else {
        return false;
    };
    is_mldsa_cat3_plus_alg_id(spki_alg) && is_mldsa_cat3_plus_alg_id(sig_alg)
}

/// Parses an X.509 Certificate DER structure to inspect `(spki_is_mldsa, sig_alg_is_mldsa)` while
/// verifying RFC 5280 §4.1.1.2 consistency between `tbsCertificate.signature` and outer
/// `Certificate.signatureAlgorithm`.
fn inspect_x509_pq_oids(cert_der: &[u8]) -> Option<(bool, bool)> {
    let (spki_alg_inner, sig_alg_inner) = extract_x509_spki_and_sig_algs(cert_der)?;
    Some((
        is_mldsa_alg_id(spki_alg_inner),
        is_mldsa_alg_id(sig_alg_inner),
    ))
}

fn extract_x509_spki_and_sig_algs(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (outer_tag, outer_val, outer_rest) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_val, after_tbs) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let (sig_alg_tag, sig_alg_inner, _) = read_der_tlv(after_tbs)?;
    if sig_alg_tag != 0x30 {
        return None;
    }

    // TBSCertificate ::= SEQUENCE {
    //   [0] version OPTIONAL,
    //   serialNumber,
    //   signature,
    //   issuer,
    //   validity,
    //   subject,
    //   subjectPublicKeyInfo, ...
    // }
    let mut cursor = tbs_val;
    let (first_tag, _, rest_after_first) = read_der_tlv(cursor)?;
    if first_tag == 0xa0 {
        cursor = rest_after_first;
    }
    // 1. serialNumber
    let (_, _, after_serial) = read_der_tlv(cursor)?;
    // 2. tbsCertificate.signature (MUST match outer Certificate.signatureAlgorithm per RFC 5280)
    let (tbs_sig_tag, tbs_sig_inner, after_tbs_sig) = read_der_tlv(after_serial)?;
    if tbs_sig_tag != 0x30 || tbs_sig_inner != sig_alg_inner {
        return None;
    }
    cursor = after_tbs_sig;
    // Skip issuer, validity, subject (3 elements).
    for _ in 0..3 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    // Next element is subjectPublicKeyInfo.
    let (spki_tag, spki_val, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    let (spki_alg_tag, spki_alg_inner, _) = read_der_tlv(spki_val)?;
    if spki_alg_tag != 0x30 {
        return None;
    }

    Some((spki_alg_inner, sig_alg_inner))
}

/// Returns `true` if a DER-encoded X.509 certificate appears self-signed (`issuer == subject`
/// inside `TBSCertificate`), enabling accurate Root CA bundling detection even on 2-cert chains
/// (L-1).
fn cert_is_self_signed_ca(cert_der: &[u8]) -> bool {
    let Some((outer_tag, outer_val, outer_rest)) = read_der_tlv(cert_der) else {
        return false;
    };
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return false;
    }
    let Some((tbs_tag, tbs_val, _)) = read_der_tlv(outer_val) else {
        return false;
    };
    if tbs_tag != 0x30 {
        return false;
    }
    let mut cursor = tbs_val;
    let Some((first_tag, _, rest_after_first)) = read_der_tlv(cursor) else {
        return false;
    };
    if first_tag == 0xa0 {
        cursor = rest_after_first;
    }
    // Skip serialNumber, signature.
    let Some((_, _, after_serial)) = read_der_tlv(cursor) else {
        return false;
    };
    let Some((_, _, after_sig)) = read_der_tlv(after_serial) else {
        return false;
    };
    // issuer, validity, subject
    let Some((issuer_tag, issuer_val, after_issuer)) = read_der_tlv(after_sig) else {
        return false;
    };
    let Some((_, _, after_validity)) = read_der_tlv(after_issuer) else {
        return false;
    };
    let Some((subj_tag, subj_val, _)) = read_der_tlv(after_validity) else {
        return false;
    };
    issuer_tag == 0x30 && subj_tag == 0x30 && !issuer_val.is_empty() && issuer_val == subj_val
}

/// Pure-Rust DER parser extracting `tbsCertificate.validity.notAfter` as Unix timestamp seconds.
pub fn extract_x509_not_after_unix(cert_der: &[u8]) -> Option<u64> {
    let (outer_tag, outer_val, outer_rest) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut cursor = tbs_val;
    let (first_tag, _, rest_after_first) = read_der_tlv(cursor)?;
    if first_tag == 0xa0 {
        cursor = rest_after_first;
    }
    // Skip serialNumber, signature, issuer.
    for _ in 0..3 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    let (val_tag, val_body, _) = read_der_tlv(cursor)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, _) = read_der_tlv(after_not_before)?;
    let s = core::str::from_utf8(na_bytes).ok()?;
    parse_asn1_time_unix(na_tag, s)
}

/// Parses an ASN.1 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) UTC string safely without
/// panicking on non-ASCII bytes (M-1).
pub fn parse_asn1_time_unix(tag: u8, s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    // Guarantee every byte is an ASCII digit before indexing slices (prevents UTF-8 boundary
    // panics and rejects leading '+' signs).
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest): (i64, &str) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[0..2].parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        0x18 if s.len() == 14 => (s[0..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u64 = rest[4..6].parse().ok()?;
    let min: u64 = rest[6..8].parse().ok()?;
    let sec: u64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let secs = u64::try_from(days).ok()? * 86_400 + hour * 3600 + min * 60 + sec;
    Some(secs)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let total = era * 146_097 + doe - 719_468;
    (total >= 0).then_some(total)
}

/// Extracts all lowercased DNS `dNSName` entries from an X.509 certificate's `subjectAltName`
/// extension (`2.5.29.17`) for SAN-coverage checks on persisted ACME and static certificates.
pub fn extract_x509_san_dns_names(cert_der: &[u8]) -> Option<Vec<String>> {
    let mut names = Vec::new();
    visit_san_names(cert_der, 0x82, |name| {
        if let Ok(name) = core::str::from_utf8(name) {
            names.push(name.trim().trim_end_matches('.').to_ascii_lowercase());
        }
    })?;
    Some(names)
}

/// Extracts all `uniformResourceIdentifier` (`[6] IMPLICIT IA5String`, tag `0x86`) entries from
/// an X.509 certificate's `subjectAltName` extension (`2.5.29.17`) for SPIFFE / SPIRE X.509-SVID
/// verification.
pub fn extract_x509_san_uris(cert_der: &[u8]) -> Option<Vec<String>> {
    let mut uris = Vec::new();
    visit_san_names(cert_der, 0x86, |uri| {
        if let Ok(uri) = core::str::from_utf8(uri) {
            uris.push(uri.to_string());
        }
    })?;
    Some(uris)
}

fn visit_san_names<'a>(
    cert_der: &'a [u8],
    name_tag: u8,
    mut visit: impl FnMut(&'a [u8]),
) -> Option<()> {
    const OID_SAN: [u8; 3] = [0x55, 0x1d, 0x11]; // 2.5.29.17
    let (outer_tag, outer_val, outer_rest) = read_der_tlv(cert_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_val, _) = read_der_tlv(outer_val)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut cursor = tbs_val;
    let (first_tag, _, rest_after_first) = read_der_tlv(cursor)?;
    if first_tag == 0xa0 {
        cursor = rest_after_first;
    }
    // Skip serial, sig, issuer, validity, subject, spki (6 elements).
    for _ in 0..6 {
        let (_, _, next) = read_der_tlv(cursor)?;
        cursor = next;
    }
    // Scan optional fields for `[3] EXPLICIT Extensions` (`0xa3`).
    while !cursor.is_empty() {
        let (tag, val, next) = read_der_tlv(cursor)?;
        cursor = next;
        if tag == 0xa3 {
            let (seq_tag, mut exts, _) = read_der_tlv(val)?;
            if seq_tag != 0x30 {
                return None;
            }
            while !exts.is_empty() {
                let (ext_tag, ext_body, next_ext) = read_der_tlv(exts)?;
                exts = next_ext;
                if ext_tag != 0x30 {
                    continue;
                }
                let (oid_tag, oid_val, after_oid) = read_der_tlv(ext_body)?;
                if oid_tag != 0x06 || oid_val != OID_SAN {
                    continue;
                }
                let (t1, v1, after_t1) = read_der_tlv(after_oid)?;
                let oct_val = if t1 == 0x01 {
                    let (t2, v2, _) = read_der_tlv(after_t1)?;
                    if t2 != 0x04 {
                        continue;
                    }
                    v2
                } else if t1 == 0x04 {
                    v1
                } else {
                    continue;
                };
                let (gn_seq_tag, mut gn_cursor, _) = read_der_tlv(oct_val)?;
                if gn_seq_tag != 0x30 {
                    continue;
                }
                while !gn_cursor.is_empty() {
                    let (gn_tag, gn_val, next_gn) = read_der_tlv(gn_cursor)?;
                    gn_cursor = next_gn;
                    if gn_tag == name_tag {
                        visit(gn_val);
                    }
                }
            }
        }
    }
    Some(())
}

/// Validates a SPIFFE ID (`spiffe://<trust-domain>/<workload-path>`) according to the SPIFFE
/// specification and returns `(trust_domain, workload_path)` on success.
pub fn validate_spiffe_id(raw: &str) -> Result<(&str, &str), Error> {
    if raw.len() > 2048 || raw.contains('?') || raw.contains('#') {
        return Err(Error::InvalidPolicy(format!(
            "invalid SPIFFE ID '{raw}': exceeds 2048 bytes or contains query/fragment"
        )));
    }
    let Some(rest) = raw.strip_prefix("spiffe://") else {
        return Err(Error::InvalidPolicy(format!(
            "invalid SPIFFE ID '{raw}': must start with 'spiffe://'"
        )));
    };
    let (trust_domain, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if trust_domain.is_empty()
        || trust_domain.len() > 255
        || !trust_domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(Error::InvalidPolicy(format!(
            "invalid SPIFFE trust domain '{trust_domain}'"
        )));
    }
    if !path.is_empty() {
        if path.ends_with('/') {
            return Err(Error::InvalidPolicy(format!(
                "invalid SPIFFE ID '{raw}': path must not end with '/'"
            )));
        }
        for seg in path.split('/').skip(1) {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(Error::InvalidPolicy(format!(
                    "invalid SPIFFE ID '{raw}': illegal path segment '{seg}'"
                )));
            }
        }
    }
    Ok((trust_domain, path))
}

/// Extracts and validates the SPIFFE X.509-SVID URI SAN from a verified peer certificate chain.
///
/// Per the SPIFFE X.509-SVID specification, returns `Some(spiffe_id)` ONLY when the leaf
/// certificate contains **exactly one** URI SAN and that URI is a valid `spiffe://` identifier.
pub fn extract_verified_spiffe_id(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    let leaf = certs?.first()?;
    // Borrow the first URI. Still visit the entire extension set so additional
    // URIs or a late parse error cannot turn into a successful identity.
    let mut first = None;
    let mut multiple = false;
    visit_san_names(leaf.as_ref(), 0x86, |uri| {
        if first.is_some() {
            multiple = true;
        } else {
            first = Some(uri);
        }
    })?;
    let candidate = core::str::from_utf8(first?).ok()?;
    if multiple || candidate.len() > 2048 {
        return None;
    }
    validate_spiffe_id(candidate).ok()?;
    Some(candidate.to_owned())
}

/// Evaluates whether a verified `spiffe_id` satisfies declarative SPIFFE authorization lists
/// (`allowed_trust_domains` and/or exact or prefix-wildcard `allowed_ids` such as
/// `spiffe://example.org/ns/prod/*`).
pub fn spiffe_id_matches_policy(
    spiffe_id: &str,
    allowed_trust_domains: &[String],
    allowed_ids: &[String],
) -> bool {
    let Ok((trust_domain, _)) = validate_spiffe_id(spiffe_id) else {
        return false;
    };
    if !allowed_trust_domains.is_empty()
        && !allowed_trust_domains
            .iter()
            .any(|td| td.eq_ignore_ascii_case(trust_domain))
    {
        return false;
    }
    if !allowed_ids.is_empty() {
        let matched = allowed_ids.iter().any(|pattern| {
            if let Some(prefix) = pattern.strip_suffix("/*") {
                spiffe_id
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
            } else {
                spiffe_id == pattern
            }
        });
        if !matched {
            return false;
        }
    }
    true
}

/// Three-way cryptographic classification of the negotiated TLS key exchange group.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KxClass {
    /// RFC 10024 PQ/T hybrid key exchange (e.g. `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`).
    Hybrid,
    /// Pure post-quantum key exchange (`MLKEM768`, `MLKEM1024`).
    PurePostQuantum,
    /// Classical-only key exchange (e.g. `X25519`, `SECP256R1`, `SECP384R1`).
    #[default]
    Classical,
}

impl KxClass {
    /// Canonical lowercase Prometheus label value (`"hybrid"`, `"pure_pq"`, `"classical"`).
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::PurePostQuantum => "pure_pq",
            Self::Classical => "classical",
        }
    }
}

/// Classifies a negotiated [`NamedGroup`] into `Hybrid`, `PurePostQuantum`, or `Classical`.
pub fn classify_kx_group(group: Option<NamedGroup>) -> KxClass {
    let Some(g) = group else {
        return KxClass::Classical;
    };
    if !PolicyKeyShareSelector::is_post_quantum_or_hybrid(g) {
        return KxClass::Classical;
    }
    match u16::from(g) {
        0x0200..=0x0202 => KxClass::PurePostQuantum,
        _ => KxClass::Hybrid,
    }
}

/// Secret-free summary of the negotiated TLS parameters for a completed server connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedTlsInfo {
    /// Negotiated TLS protocol version (`TLSv1_3` or `TLSv1_2`).
    pub protocol_version: Option<ProtocolVersion>,
    /// Negotiated key exchange group (for TLS 1.3; `None` if unavailable).
    pub key_exchange_group: Option<NamedGroup>,
    /// Three-way key exchange classification (`Hybrid`, `PurePostQuantum`, `Classical`).
    pub kx_class: KxClass,
    /// Whether the negotiated key exchange group is post-quantum or PQ/T hybrid.
    pub is_post_quantum_kx: bool,
    /// Negotiated cipher suite.
    pub cipher_suite: Option<CipherSuite>,
    /// Negotiated ALPN protocol (e.g. `"h2"` or `"http/1.1"`).
    pub alpn: Option<String>,
    /// Client-indicated SNI hostname, if present.
    pub server_name: Option<String>,
    /// Server certificate algorithm selected for this SNI, if known.
    pub server_cert_algorithm: Option<KeyAlgorithmClass>,
    /// Logical certificate ID selected for this SNI (supports HTTP/2 `421` coalescing checks).
    pub certificate_id: Option<String>,
    /// Post-quantum posture of the peer client certificate chain (for inbound mTLS).
    pub peer_chain_posture: PeerChainPosture,
    /// Verified SPIFFE X.509-SVID URI SAN from the peer client certificate, if present.
    pub peer_spiffe_id: Option<String>,
    /// `FoxIO` JA4 TLS `ClientHello` fingerprint, when captured on TCP TLS connections.
    pub ja4: Option<String>,
    /// Whether the client's `ClientHello` advertised PQ/hybrid key exchange groups.
    pub client_offered_pqc_kx: bool,
    /// Whether the client's `ClientHello` advertised FIPS 204 ML-DSA signature schemes.
    pub client_offered_mldsa: bool,
}

impl NegotiatedTlsInfo {
    /// Extracts secret-free negotiated TLS telemetry from an active [`ServerConnection`].
    pub fn from_server_connection(
        conn: &ServerConnection,
        resolver: Option<&GateAegisCertResolver>,
    ) -> Self {
        let sni = conn.server_name().map(str::to_string);
        let kx = conn
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name);
        let kx_class = classify_kx_group(kx);
        let is_post_quantum_kx = kx_class != KxClass::Classical;
        let cipher_suite = conn.negotiated_cipher_suite().map(|s| s.suite());
        let alpn = conn
            .alpn_protocol()
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .map(str::to_string);
        let table = resolver.map(|res| res.table.load());
        let cert_meta = table.as_ref().and_then(|tbl| tbl.lookup(sni.as_deref()));
        let server_cert_algorithm = cert_meta.map(|cert| cert.metadata.key_algorithm);
        let certificate_id = cert_meta.map(|cert| cert.metadata.id.clone());
        drop(table);
        let peer_chain_posture = classify_peer_certificates(conn.peer_certificates());
        let peer_spiffe_id = extract_verified_spiffe_id(conn.peer_certificates());

        Self {
            protocol_version: conn.protocol_version(),
            key_exchange_group: kx,
            kx_class,
            is_post_quantum_kx,
            cipher_suite,
            alpn,
            server_name: sni,
            server_cert_algorithm,
            certificate_id,
            peer_chain_posture,
            peer_spiffe_id,
            ja4: None,
            client_offered_pqc_kx: false,
            client_offered_mldsa: false,
        }
    }

    /// Attaches a parsed JA4 + PQC [`ClientHelloFingerprint`] onto this connection summary.
    pub fn apply_client_hello_fingerprint(&mut self, fp: ClientHelloFingerprint) {
        self.ja4 = Some(fp.ja4);
        self.client_offered_pqc_kx = fp.client_offered_pqc_kx;
        self.client_offered_mldsa = fp.client_offered_mldsa;
    }
}

/// Secret-free summary of the negotiated TLS parameters for an outbound upstream connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedClientTlsInfo {
    /// Negotiated TLS protocol version.
    pub protocol_version: Option<ProtocolVersion>,
    /// Negotiated key exchange group.
    pub key_exchange_group: Option<NamedGroup>,
    /// Three-way key exchange classification (`Hybrid`, `PurePostQuantum`, `Classical`).
    pub kx_class: KxClass,
    /// Whether the negotiated key exchange group is post-quantum or PQ/T hybrid.
    pub is_post_quantum_kx: bool,
    /// Negotiated cipher suite.
    pub cipher_suite: Option<CipherSuite>,
    /// Negotiated ALPN protocol.
    pub alpn: Option<String>,
    /// Post-quantum posture of the upstream server certificate chain.
    pub peer_chain_posture: PeerChainPosture,
    /// Verified SPIFFE X.509-SVID URI SAN from the upstream server certificate, if present.
    pub peer_spiffe_id: Option<String>,
}

impl NegotiatedClientTlsInfo {
    /// Extracts secret-free negotiated TLS telemetry from an active [`ClientConnection`].
    pub fn from_client_connection(conn: &ClientConnection) -> Self {
        let kx = conn
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name);
        let kx_class = classify_kx_group(kx);
        let is_post_quantum_kx = kx_class != KxClass::Classical;
        let cipher_suite = conn.negotiated_cipher_suite().map(|s| s.suite());
        let alpn = conn
            .alpn_protocol()
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .map(str::to_string);
        let peer_chain_posture = classify_peer_certificates(conn.peer_certificates());
        let peer_spiffe_id = extract_verified_spiffe_id(conn.peer_certificates());

        Self {
            protocol_version: conn.protocol_version(),
            key_exchange_group: kx,
            kx_class,
            is_post_quantum_kx,
            cipher_suite,
            alpn,
            peer_chain_posture,
            peer_spiffe_id,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use quantaegis_rustls::OsSecureRandom;
    use rcgen::{
        CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm as RcAlg,
        SigningKey as RcSigningKey,
    };

    struct TestEd25519 {
        signing: ed25519_dalek::SigningKey,
        pub_raw: [u8; 32],
    }

    impl TestEd25519 {
        fn generate() -> Self {
            let mut seed = [0u8; 32];
            OsSecureRandom::fill_bytes(&mut seed).expect("rng");
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            let pub_raw = signing.verifying_key().to_bytes();
            Self { signing, pub_raw }
        }

        fn pkcs8(&self) -> PrivateKeyDer<'static> {
            const PREFIX: [u8; 16] = [
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ];
            let mut der = Vec::with_capacity(48);
            der.extend_from_slice(&PREFIX);
            der.extend_from_slice(&self.signing.to_bytes());
            PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(der))
        }
    }

    impl PublicKeyData for TestEd25519 {
        fn der_bytes(&self) -> &[u8] {
            &self.pub_raw
        }

        fn algorithm(&self) -> &'static RcAlg {
            &PKCS_ED25519
        }
    }

    impl RcSigningKey for TestEd25519 {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            Ok(self.signing.sign(msg).to_bytes().to_vec())
        }
    }

    #[test]
    fn policy_spec_enforces_strict_boundaries() {
        let strict_tls12 = TlsPolicySpec {
            policy: TlsProfileKind::PqcStrict,
            min_version: MinTlsVersion::Tls12,
            allow_rsa_signing: false,
        };
        assert!(strict_tls12.to_tcp_policy().is_err());

        let strict_rsa = TlsPolicySpec {
            policy: TlsProfileKind::PqcStrict,
            min_version: MinTlsVersion::Tls13,
            allow_rsa_signing: true,
        };
        assert!(strict_rsa.to_tcp_policy().is_err());

        let compat_migration = TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            min_version: MinTlsVersion::Tls12,
            allow_rsa_signing: true,
        };
        assert!(compat_migration.to_tcp_policy().is_ok());
        assert!(compat_migration.to_quic_policy().is_err());
        assert!(strict_tls12.to_quic_policy().is_err());
    }

    #[test]
    fn sni_table_matches_exact_wildcard_and_rejects_invalid_patterns() {
        let key = TestEd25519::generate();
        let mut params =
            CertificateParams::new(vec!["*.example.com".to_string(), "example.com".to_string()])
                .expect("params");
        params.serial_number = Some(SerialNumber::from(1u64));
        let cert = params.self_signed(&key).expect("cert");

        let loaded = load_certificate_from_der(
            "site",
            vec![cert.der().clone()],
            key.pkcs8(),
            &TlsPolicySpec::default(),
        )
        .expect("load cert");
        assert_eq!(loaded.metadata.key_algorithm, KeyAlgorithmClass::Ed25519);

        let mut table = SniCertTable::new(true);
        assert!(table.insert(&["*.com".to_string()], &loaded).is_err());
        assert!(
            table
                .insert(&["*.*.example.com".to_string()], &loaded)
                .is_err()
        );
        assert!(
            table
                .insert(&[".example.com".to_string()], &loaded)
                .is_err()
        );
        assert!(table.insert(&[String::new()], &loaded).is_err());

        table
            .insert(
                &["example.com".to_string(), "*.example.com".to_string()],
                &loaded,
            )
            .expect("valid insert");
        assert!(table.insert(&["example.com".to_string()], &loaded).is_err());

        assert!(table.lookup(Some("example.com")).is_some());
        assert!(table.lookup(Some("api.example.com")).is_some());
        assert!(table.lookup(Some(".example.com")).is_none());
        assert!(table.lookup(Some("deep.sub.example.com")).is_none());
        assert!(table.lookup(Some("other.test")).is_none());
        assert!(table.lookup(None).is_none());
        assert!(matches!(
            normalized_server_name("api.example.com."),
            Ok(Cow::Borrowed("api.example.com"))
        ));
        assert!(matches!(
            normalized_server_name("Api.Example.COM."),
            Ok(Cow::Owned(_))
        ));
        assert!(table.lookup(Some("Api.EXAMPLE.com.")).is_some());
        for bad in [
            "api.example.com..",
            "*.example.com",
            "a b.example.com",
            "a..example.com",
        ] {
            assert!(table.lookup_strict_all(bad).is_none());
        }
        // Exercise a non-primary ID without requiring another key generation.
        let mut second = loaded.clone();
        second.metadata.id = "second".into();
        table
            .exact
            .get_mut("example.com")
            .expect("exact")
            .push(second);
        let resolver = GateAegisCertResolver::new(table);
        assert!(!resolver.host_has_distinct_certificate("example.com", Some("second")));
        assert!(resolver.host_has_distinct_certificate("api.example.com", None));
        assert!(resolver.host_has_distinct_certificate("example.com", Some("other")));
        assert!(!resolver.host_has_distinct_certificate("API.EXAMPLE.COM.", Some("site")));
        assert!(!resolver.host_has_distinct_certificate("unbound.test", None));
        resolver.replace_table(SniCertTable::new(false));
        assert!(!resolver.host_has_distinct_certificate("api.example.com", None));
        let acme = AcmeTlsAlpnRegistry::new();
        acme.insert("Example.com", &loaded.certified_key);
        assert!(Arc::ptr_eq(
            &loaded.certified_key,
            &acme.lookup("example.com.").expect("registered ACME domain")
        ));
        acme.remove("EXAMPLE.COM.");
        assert!(acme.lookup("example.com").is_none());
    }

    #[test]
    fn ocsp_attaches_in_place_only_to_unique_keys() {
        let key = TestEd25519::generate();
        let mut params = CertificateParams::new(vec!["example.com".to_string()]).expect("params");
        params.serial_number = Some(SerialNumber::from(3_u64));
        let cert = params.self_signed(&key).expect("cert");
        let loaded = load_certificate_from_der(
            "ocsp",
            vec![cert.der().clone()],
            key.pkcs8(),
            &TlsPolicySpec::default(),
        )
        .expect("load");
        let staple = vec![0x30, 0x07, 0x0a, 0x01, 0, 0xa0, 2, 0x30, 0];
        let shared = loaded
            .clone()
            .with_ocsp_staple(staple.clone())
            .expect("staple shared");
        assert!(loaded.certified_key.ocsp.is_none());
        assert_eq!(shared.certified_key.ocsp.as_ref(), Some(&staple));
        let ptr = Arc::as_ptr(&loaded.certified_key);
        let updated = loaded.with_ocsp_staple(staple).expect("unique");
        assert_eq!(Arc::as_ptr(&updated.certified_key), ptr);
        assert!(updated.with_ocsp_staple(vec![1, 2]).is_err());
    }

    #[test]
    fn san_visits_all_entries_and_accepts_only_one_spiffe_uri() {
        let key = TestEd25519::generate();
        let id = "spiffe://example.com/workload";
        for count in [0, 1, 2, 12] {
            let mut san = CertificateParams::new(vec!["ExAmPle.com".to_string()]).expect("params");
            san.serial_number = Some(SerialNumber::from(17_u64));
            for _ in 0..count {
                san.subject_alt_names
                    .push(rcgen::SanType::URI(id.try_into().expect("URI")));
            }
            let cert = san.self_signed(&key).expect("cert");
            let certs = [cert.der().clone()];
            let der = cert.der().as_ref();
            assert_eq!(
                extract_x509_san_dns_names(der).expect("dns"),
                ["example.com"]
            );
            assert_eq!(extract_x509_san_uris(der).expect("uris"), vec![id; count]);
            assert_eq!(
                extract_verified_spiffe_id(Some(&certs)).as_deref(),
                (count == 1).then_some(id)
            );
            assert!(extract_x509_san_uris(&der[..der.len() - 1]).is_none());
            if count == 2 {
                // Only the identity path counts undecodable URI tags as well.
                let mut mixed = der.to_vec();
                let start = mixed
                    .windows(id.len())
                    .position(|w| w == id.as_bytes())
                    .expect("uri");
                mixed[start] = 0xff;
                assert_eq!(extract_x509_san_uris(&mixed).expect("text URIs"), [id]);
                assert!(extract_verified_spiffe_id(Some(&[CertificateDer::from(mixed)])).is_none());
            }
        }
    }

    #[test]
    fn expanded_key_only_mldsa65_mismatch_fails_leaf_spki_preflight() {
        use quantaegis_ml_dsa::MlDsa65;

        let mut seed_a = [0u8; 32];
        let mut seed_b = [0u8; 32];
        OsSecureRandom::fill_bytes(&mut seed_a).expect("seed a");
        OsSecureRandom::fill_bytes(&mut seed_b).expect("seed b");
        if seed_a == seed_b {
            seed_b[0] ^= 0xff;
        }
        let (vk_a, _) = MlDsa65::from_seed(&seed_a);
        let (_, sk_b) = MlDsa65::from_seed(&seed_b);

        let oid_mldsa65 = [0x60u8, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
        let cert_a = build_minimal_mldsa_cert(&oid_mldsa65, vk_a.as_bytes());
        let sk_b_bytes = sk_b.expose_bytes();
        let pkcs8_v1_expanded = build_pkcs8_v1_expanded(&oid_mldsa65, sk_b_bytes);

        let strict_spec = TlsPolicySpec {
            policy: TlsProfileKind::PqcStrict,
            min_version: MinTlsVersion::Tls13,
            allow_rsa_signing: false,
        };
        let err = load_certificate_from_der(
            "mldsa-mismatch",
            vec![CertificateDer::from(cert_a)],
            PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                pkcs8_v1_expanded,
            )),
            &strict_spec,
        );
        assert!(
            matches!(err, Err(Error::KeyCertMismatch(_))),
            "expandedKey-only ML-DSA-65 mismatch MUST be caught by leaf public-key preflight verification"
        );
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 6);
        out.push(tag);
        let len = value.len();
        if len < 0x80 {
            out.push(u8::try_from(len).expect("len"));
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).expect("len"));
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn build_pkcs8_v1_expanded(oid: &[u8], expanded: &[u8]) -> Vec<u8> {
        let ver = der_tlv(0x02, &[0x00]);
        let oid_tlv = der_tlv(0x06, oid);
        let alg_id = der_seq(&[&oid_tlv]);
        let inner_oct = der_tlv(0x04, expanded);
        let pk_oct = der_tlv(0x04, &inner_oct);
        der_seq(&[&ver, &alg_id, &pk_oct])
    }

    fn build_minimal_mldsa_cert(oid: &[u8], pk_bytes: &[u8]) -> Vec<u8> {
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let oid_tlv = der_tlv(0x06, oid);
        let alg_id = der_seq(&[&oid_tlv]);
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(0x0c, b"mldsa-test.example");
        let name = der_seq(&[&der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]))]);
        let not_before = der_tlv(0x17, b"260101000000Z");
        let not_after = der_tlv(0x17, b"350101000000Z");
        let validity = der_seq(&[&not_before, &not_after]);
        let mut pk_bits = Vec::with_capacity(pk_bytes.len() + 1);
        pk_bits.push(0x00);
        pk_bits.extend_from_slice(pk_bytes);
        let spki = der_seq(&[&alg_id, &der_tlv(0x03, &pk_bits)]);
        let tbs = der_seq(&[&version, &serial, &alg_id, &name, &validity, &name, &spki]);
        let dummy_sig = der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03]);
        der_seq(&[&tbs, &alg_id, &dummy_sig])
    }

    #[test]
    fn mismatched_cert_and_key_fails_preflight() {
        let key_a = TestEd25519::generate();
        let key_b = TestEd25519::generate();
        let mut params = CertificateParams::new(vec!["mismatch.example".to_string()]).expect("p");
        params.serial_number = Some(SerialNumber::from(2u64));
        let cert_a = params.self_signed(&key_a).expect("cert");

        let err = load_certificate_from_der(
            "mismatch",
            vec![cert_a.der().clone()],
            key_b.pkcs8(),
            &TlsPolicySpec::default(),
        );
        assert!(matches!(err, Err(Error::KeyCertMismatch(_))));
    }
}
