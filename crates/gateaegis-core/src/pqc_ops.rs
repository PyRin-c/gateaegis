//! Secret-free PQC/TLS operational inventory and migration reporting.
//!
//! This module deliberately operates on the validated configuration and public TLS metadata.
//! Private keys, passwords, trust-bundle bytes, and certificate contents are never copied into a
//! report. A missing file or an ACME certificate that has not been issued yet is represented as
//! `unknown`, so readiness reports do not turn an observation gap into a false compliance claim.

use gateaegis_tls::{
    KeyAlgorithmClass, MinTlsVersion, TlsPolicySpec, TlsProfileKind, extract_x509_not_after_unix,
    load_certificate_from_files_with_options,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

use crate::config::{CertificateSource, Config, ListenerProtocol};
use crate::error::Error;
use crate::proxy::UpstreamScheme;

/// A bounded snapshot of the live counters relevant to PQC migration.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcLiveMetrics {
    /// Total successful TLS handshakes that negotiated a PQ/hybrid group.
    pub pqc_kx_connections: u64,
    /// Successful TLS handshakes that negotiated a hybrid group.
    pub hybrid_kx_connections: u64,
    /// Successful TLS handshakes that negotiated a pure post-quantum group.
    pub pure_pq_kx_connections: u64,
    /// Successful TLS handshakes that negotiated a classical group.
    pub classical_kx_connections: u64,
    /// `ClientHellos` advertising PQ/hybrid groups.
    pub client_offered_pqc_kx: u64,
    /// `ClientHellos` advertising ML-DSA signature schemes.
    pub client_offered_mldsa: u64,
    /// Established upstream mTLS connections that negotiated a PQC path.
    pub upstream_pqc_mtls_connections: u64,
    /// Whether the source metrics were available and parseable.
    pub available: bool,
    /// Whether the bounded parser had to skip input or a line.
    pub truncated: bool,
}

/// Static TLS policy inventory item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcProfileInventory {
    /// Profile identifier.
    pub id: String,
    /// Policy name (`compatible`, `hybrid_required`, or `pqc_strict`).
    pub policy: String,
    /// Minimum protocol version.
    pub min_version: String,
    /// Whether a classical RSA signing key is explicitly allowed.
    pub rsa_signing_allowed: bool,
    /// Operational posture of key exchange.
    pub key_exchange_posture: String,
    /// Posture finding, when the profile weakens the migration target.
    pub finding: Option<String>,
}

/// Public certificate inventory item. Paths are reduced to their source kind only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcCertificateInventory {
    /// Logical certificate identifier.
    pub id: String,
    /// SNI names served by the certificate.
    pub server_names: Vec<String>,
    /// `files` or `acme`.
    pub source_kind: String,
    /// Public signing-key classification, or `unknown` when the material is unavailable.
    pub key_algorithm: String,
    /// Presented chain length when the certificate could be loaded.
    pub chain_len: Option<usize>,
    /// Leaf expiration timestamp in Unix seconds when it could be parsed.
    pub not_after_unix: Option<u64>,
    /// `ready`, `classical`, `unsupported`, `expired`, `unknown`, or `invalid`.
    pub status: String,
    /// Secret-free preflight diagnostics.
    pub findings: Vec<String>,
}

/// Public upstream TLS inventory item. Endpoint addresses are intentionally omitted.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcUpstreamInventory {
    /// Upstream cluster identifier.
    pub id: String,
    /// `http` or `https`.
    pub scheme: String,
    /// Whether the upstream TLS SNI is configured.
    pub sni_configured: bool,
    /// Referenced TLS profile, if any.
    pub tls_profile: Option<String>,
    /// Whether a trust bundle is configured.
    pub trust_bundle_configured: bool,
    /// Whether an mTLS client identity is configured.
    pub client_identity_configured: bool,
    /// Public signing key class for the client certificate, if inspected.
    pub client_key_algorithm: Option<String>,
    /// Client leaf expiration in Unix seconds, if available.
    pub client_not_after_unix: Option<u64>,
    /// Whether SPIFFE authorization is configured.
    pub spiffe_policy_configured: bool,
    /// `ready`, `classical`, or `unknown`.
    pub status: String,
    /// Secret-free findings.
    pub findings: Vec<String>,
}

/// Public downstream listener inventory item.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcListenerInventory {
    /// Listener identifier.
    pub id: String,
    /// `http` or `https`.
    pub protocol: String,
    /// Referenced profile, if any.
    pub tls_profile: Option<String>,
    /// Whether HTTP/3 is enabled.
    pub http3: bool,
    /// Whether TCP `ClientHello` offer collection is enabled.
    pub offer_collection: bool,
    /// Whether inbound mTLS is configured.
    pub mtls: bool,
    /// `ready`, `classical`, or `unknown`.
    pub status: String,
    /// Secret-free findings.
    pub findings: Vec<String>,
}

/// Full report shared by the CLI, CI, and library consumers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqcOpsReport {
    /// Report mode (`readiness`, `inventory`, `migration_plan`, or `compliance_report`).
    pub mode: String,
    /// Overall scope and readiness of TLS services.
    pub status: String,
    /// Static policy profiles.
    pub profiles: Vec<PqcProfileInventory>,
    /// Public certificate inventory.
    pub certificates: Vec<PqcCertificateInventory>,
    /// Downstream listeners.
    pub listeners: Vec<PqcListenerInventory>,
    /// HTTPS upstream clusters.
    pub upstreams: Vec<PqcUpstreamInventory>,
    /// Optional bounded live counters.
    pub live: PqcLiveMetrics,
    /// Stable findings and remediation actions.
    pub findings: Vec<String>,
    /// Migration actions ordered by urgency.
    pub actions: Vec<String>,
}

/// Creates an operational report from a parsed configuration and optional Prometheus text.
#[allow(clippy::too_many_lines)]
pub fn build_pqc_report(
    config: &Config,
    mode: &str,
    metrics: Option<&str>,
) -> Result<PqcOpsReport, Error> {
    config.validate()?;
    if !matches!(
        mode,
        "readiness" | "inventory" | "migration_plan" | "compliance_report"
    ) {
        return Err(Error::ConfigValidation(format!(
            "unknown PQC report mode '{mode}'"
        )));
    }
    let live = metrics.map(parse_live_metrics).unwrap_or_default();

    let mut profiles = config
        .tls_profiles
        .iter()
        .map(|(id, profile)| {
            let (policy, posture) = match profile.policy {
                TlsProfileKind::Compatible => {
                    ("compatible", "hybrid_preferred_with_classical_fallback")
                }
                TlsProfileKind::HybridRequired => ("hybrid_required", "hybrid_required"),
                TlsProfileKind::PqcStrict => ("pqc_strict", "pure_pq_or_hybrid_strict"),
            };
            let mut finding = None;
            if matches!(profile.min_version, MinTlsVersion::Tls12) {
                finding = Some(
                    "TLS 1.2 compatibility is enabled; migrate to TLS 1.3-only when clients permit"
                        .to_string(),
                );
            } else if matches!(profile.policy, TlsProfileKind::Compatible) {
                finding = Some(
                    "classical key exchange fallback remains available under compatible policy"
                        .to_string(),
                );
            }
            PqcProfileInventory {
                id: id.clone(),
                policy: policy.to_string(),
                min_version: match profile.min_version {
                    MinTlsVersion::Tls12 => "1.2",
                    MinTlsVersion::Tls13 => "1.3",
                }
                .to_string(),
                rsa_signing_allowed: profile.allow_rsa_signing,
                key_exchange_posture: posture.to_string(),
                finding,
            }
        })
        .collect::<Vec<_>>();
    profiles.sort_by(|left, right| left.id.cmp(&right.id));

    let mut certificates = config
        .certificates
        .iter()
        .map(|cert| inspect_certificate(config, cert))
        .collect::<Vec<_>>();
    certificates.sort_by(|left, right| left.id.cmp(&right.id));

    let mut listeners = config
        .listeners
        .iter()
        .map(|listener| {
            if listener.protocol != ListenerProtocol::Https {
                return PqcListenerInventory {
                    id: listener.id.clone(),
                    protocol: "http".into(),
                    tls_profile: None,
                    http3: false,
                    offer_collection: false,
                    mtls: false,
                    status: "not_applicable".into(),
                    findings: Vec::new(),
                };
            }
            let profile = listener
                .tls_profile
                .as_ref()
                .and_then(|name| config.tls_profiles.get(name));
            let mut findings = Vec::new();
            let profile_status = match profile {
                None => {
                    findings.push("TLS profile is missing or unknown".into());
                    "unknown"
                }
                Some(p)
                    if !p.allow_rsa_signing
                        && matches!(
                            p.policy,
                            TlsProfileKind::PqcStrict | TlsProfileKind::HybridRequired
                        ) =>
                {
                    "ready"
                }
                Some(p) => {
                    findings.push("policy permits classical fallback or RSA signing".into());
                    if matches!(p.min_version, MinTlsVersion::Tls12) {
                        findings.push("TLS 1.2 compatibility is enabled".into());
                    }
                    "classical"
                }
            };
            let attached_certificates = certificates.iter().filter(|certificate| {
                listener.certificates.is_empty()
                    || listener.certificates.iter().any(|id| id == &certificate.id)
            });
            let certificate_statuses = attached_certificates
                .map(|certificate| certificate.status.as_str())
                .collect::<Vec<_>>();
            let status = if listener
                .client_auth_trust_bundle
                .as_ref()
                .is_some_and(|path| !valid_bundle(path))
            {
                findings.push("client authentication trust bundle failed preflight".into());
                "unknown"
            } else if certificate_statuses.is_empty()
                || certificate_statuses.iter().any(|status| {
                    matches!(*status, "unknown" | "invalid" | "unsupported" | "expired")
                })
            {
                findings.push(
                    "one or more attached certificates are unknown or failed preflight".into(),
                );
                "unknown"
            } else if certificate_statuses.contains(&"classical") {
                findings
                    .push("one or more attached certificates use classical signing keys".into());
                "classical"
            } else {
                profile_status
            };
            PqcListenerInventory {
                id: listener.id.clone(),
                protocol: "https".into(),
                tls_profile: listener.tls_profile.clone(),
                http3: listener.enable_http3,
                offer_collection: listener.enable_ja4,
                mtls: listener.client_auth_trust_bundle.is_some(),
                status: status.into(),
                findings,
            }
        })
        .collect::<Vec<_>>();
    listeners.sort_by(|left, right| left.id.cmp(&right.id));

    let mut upstreams = config
        .upstreams
        .iter()
        .filter(|up| up.scheme == UpstreamScheme::Https)
        .map(|up| inspect_upstream(config, up))
        .collect::<Vec<_>>();
    upstreams.sort_by(|left, right| left.id.cmp(&right.id));

    let mut findings = Vec::new();
    let mut actions = Vec::new();
    for p in &profiles {
        if let Some(f) = &p.finding {
            findings.push(format!("profile '{}': {f}", p.id));
            actions.push(format!(
                "review TLS profile '{}' and move to pqc_strict after client compatibility testing",
                p.id
            ));
        }
    }
    for cert in &certificates {
        findings.extend(
            cert.findings
                .iter()
                .map(|f| format!("certificate '{}': {f}", cert.id)),
        );
        if matches!(
            cert.status.as_str(),
            "classical" | "unsupported" | "expired"
        ) {
            actions.push(format!(
                "reissue certificate '{}' with ML-DSA-65 or ML-DSA-87, then preflight the rotation",
                cert.id
            ));
        } else if matches!(cert.status.as_str(), "unknown" | "invalid") {
            actions.push(format!(
                "resolve certificate '{}' preflight material and rerun the rotation audit",
                cert.id
            ));
        }
    }
    for up in &upstreams {
        findings.extend(
            up.findings
                .iter()
                .map(|f| format!("upstream '{}': {f}", up.id)),
        );
        match up.status.as_str() {
            "classical" => actions.push(format!(
                "review HTTPS upstream '{}' and move its TLS profile to pqc_strict after peer compatibility testing",
                up.id
            )),
            "unknown" => actions.push(format!(
                "configure and preflight HTTPS upstream '{}' SNI, trust bundle, and TLS profile",
                up.id
            )),
            _ => {}
        }
    }
    for listener in &listeners {
        findings.extend(
            listener
                .findings
                .iter()
                .map(|f| format!("listener '{}': {f}", listener.id)),
        );
        match listener.status.as_str() {
            "classical" => actions.push(format!(
                "review HTTPS listener '{}' and move its TLS profile to pqc_strict after client compatibility testing",
                listener.id
            )),
            "unknown" => actions.push(format!(
                "resolve HTTPS listener '{}' profile and certificate preflight before rotation",
                listener.id
            )),
            _ => {}
        }
    }
    if listeners
        .iter()
        .any(|l| l.protocol == "https" && !l.offer_collection)
    {
        findings.push("ClientHello collection is disabled on at least one listener. Zero observed offers do not imply lack of client support.".into());
    }
    if live.available && live.classical_kx_connections > 0 {
        findings.push(format!("{} classical negotiations observed since counter reset. These counts span configuration generations.",live.classical_kx_connections));
        actions.insert(
            0,
            "test affected clients on a canary before removing classical fallback".into(),
        );
    }
    if !live.available {
        findings.push("live negotiated-counter metrics were not supplied; readiness is based on configuration only".into());
    }
    if live.truncated {
        findings.push(
            "live metrics input exceeded the bounded parser limit; the snapshot may be incomplete"
                .into(),
        );
    }
    let hard_unknown = certificates.iter().any(|c| {
        matches!(
            c.status.as_str(),
            "unknown" | "invalid" | "unsupported" | "expired"
        )
    }) || listeners.iter().any(|l| l.status == "unknown")
        || upstreams.iter().any(|u| u.status == "unknown");
    let classical = profiles
        .iter()
        .any(|p| p.policy == "compatible" || p.min_version == "1.2" || p.rsa_signing_allowed)
        || certificates.iter().any(|c| c.status == "classical")
        || listeners.iter().any(|l| l.status == "classical")
        || upstreams.iter().any(|u| u.status == "classical");
    let tls_present = listeners.iter().any(|l| l.protocol == "https") || !upstreams.is_empty();
    let status = if !tls_present {
        findings.push("no HTTP TLS termination or HTTPS upstream is configured".into());
        "not_applicable"
    } else if hard_unknown {
        "not_ready"
    } else if classical {
        "partial"
    } else {
        "ready"
    };
    if mode == "inventory" {
        actions.clear();
    } else if mode == "migration_plan" && tls_present {
        actions.push("preflight staged certificates and deploy one canary".into());
        actions.push("compare handshake and error counters for the same observation window before expanding the rollout".into());
    }
    Ok(PqcOpsReport {
        mode: mode.to_string(),
        status: status.to_string(),
        profiles,
        certificates,
        listeners,
        upstreams,
        live,
        findings,
        actions,
    })
}

fn valid_bundle(path: &std::path::Path) -> bool {
    gateaegis_tls::load_trust_roots_from_pem_file(path)
        .and_then(|roots| gateaegis_tls::validate_trust_roots(&roots))
        .is_ok()
}

fn now_unix() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn inspect_upstream(config: &Config, up: &crate::config::UpstreamConfig) -> PqcUpstreamInventory {
    let mut findings = Vec::new();
    let profile = up
        .tls_profile
        .as_ref()
        .and_then(|name| config.tls_profiles.get(name));
    let mut invalid = false;
    let mut classical = false;
    let mut algorithm = None;
    let mut expires = None;
    if up.sni_server_name.is_none()
        || !up.trust_bundle.as_ref().is_some_and(|p| valid_bundle(p))
        || profile.is_none()
    {
        findings.push("HTTPS upstream SNI, profile or trust bundle failed preflight".into());
        invalid = true;
    }
    if profile
        .is_some_and(|p| p.allow_rsa_signing || matches!(p.policy, TlsProfileKind::Compatible))
    {
        findings.push("upstream profile permits classical fallback".into());
        classical = true;
    }
    match (&up.client_certificate, &up.client_private_key, profile) {
        (None, None, _) => {}
        (Some(cert), Some(key), Some(policy)) => {
            if let Ok(identity) = gateaegis_tls::load_client_identity_from_files(cert, key, policy)
            {
                algorithm = Some(key_algorithm_name(identity.key_algorithm).into());
                expires = identity
                    .cert_chain
                    .first()
                    .and_then(|der| extract_x509_not_after_unix(der.as_ref()));
                if expires
                    .zip(now_unix())
                    .is_none_or(|(expiry, now)| expiry <= now)
                {
                    invalid = true;
                    findings.push("client leaf expiration is unknown or in the past".into());
                }
                if !identity.key_algorithm.is_post_quantum() {
                    classical = true;
                    findings.push("client identity uses a classical signing key".into());
                }
            } else {
                findings.push("client identity failed preflight".into());
                invalid = true;
            }
        }
        _ => {
            findings.push("client identity configuration is incomplete".into());
            invalid = true;
        }
    }
    PqcUpstreamInventory {
        id: up.id.clone(),
        scheme: "https".into(),
        sni_configured: up.sni_server_name.is_some(),
        tls_profile: up.tls_profile.clone(),
        trust_bundle_configured: up.trust_bundle.is_some(),
        client_identity_configured: up.client_certificate.is_some()
            && up.client_private_key.is_some(),
        client_key_algorithm: algorithm,
        client_not_after_unix: expires,
        spiffe_policy_configured: !up.allowed_spiffe_ids.is_empty()
            || !up.allowed_spiffe_trust_domains.is_empty(),
        status: if invalid {
            "unknown"
        } else if classical {
            "classical"
        } else {
            "ready"
        }
        .into(),
        findings,
    }
}

fn tls_policy_rank(policy: &TlsPolicySpec) -> (u8, u8, u8) {
    let kind = match policy.policy {
        TlsProfileKind::Compatible => 0,
        TlsProfileKind::HybridRequired => 1,
        TlsProfileKind::PqcStrict => 2,
    };
    let min_version = match policy.min_version {
        MinTlsVersion::Tls12 => 0,
        MinTlsVersion::Tls13 => 1,
    };
    let rsa_signing = u8::from(!policy.allow_rsa_signing);
    (kind, min_version, rsa_signing)
}

fn strictest_certificate_policy(config: &Config, cert_id: &str) -> (TlsPolicySpec, usize) {
    let policies = config
        .listeners
        .iter()
        .filter(|listener| {
            listener.protocol == ListenerProtocol::Https
                && (listener.certificates.is_empty()
                    || listener.certificates.iter().any(|id| id == cert_id))
        })
        .filter_map(|listener| {
            listener
                .tls_profile
                .as_ref()
                .and_then(|id| config.tls_profiles.get(id))
        })
        .collect::<Vec<_>>();
    let count = policies.len();
    let selected = policies
        .into_iter()
        .max_by_key(|policy| tls_policy_rank(policy))
        .cloned()
        .unwrap_or_default();
    (selected, count)
}

#[allow(clippy::too_many_lines)]
fn inspect_certificate(
    config: &Config,
    cert: &crate::config::CertificateConfig,
) -> PqcCertificateInventory {
    let mut result = PqcCertificateInventory {
        id: cert.id.clone(),
        server_names: cert.server_names.clone(),
        source_kind: match cert.source {
            CertificateSource::Files { .. } => "files",
            CertificateSource::Acme { .. } => "acme",
        }
        .into(),
        key_algorithm: "unknown".into(),
        chain_len: None,
        not_after_unix: None,
        status: "unknown".into(),
        findings: Vec::new(),
    };
    let (policy, policy_count) = strictest_certificate_policy(config, &cert.id);
    if policy_count > 1 {
        result.findings.push(format!(
            "certificate is shared by {policy_count} HTTPS listener policies; strictest policy was used for preflight"
        ));
    }
    match &cert.source {
        CertificateSource::Files {
            certificate,
            private_key,
            private_key_password_file,
            ocsp_staple_file,
        } => {
            if !certificate.is_file() || !private_key.is_file() {
                result
                    .findings
                    .push("certificate or private-key file is unavailable".into());
                return result;
            }
            match load_certificate_from_files_with_options(
                &cert.id,
                certificate,
                private_key,
                private_key_password_file.as_deref(),
                ocsp_staple_file.as_deref(),
                &policy,
            ) {
                Ok(loaded) => {
                    result.key_algorithm = key_algorithm_name(loaded.metadata.key_algorithm).into();
                    result.chain_len = Some(loaded.metadata.chain_len);
                    result.not_after_unix = extract_x509_not_after_unix(
                        loaded
                            .certified_key
                            .cert
                            .first()
                            .map(std::convert::AsRef::as_ref)
                            .unwrap_or_default(),
                    );
                    result.status = if result.not_after_unix.is_none() || now_unix().is_none() {
                        result
                            .findings
                            .push("unable to determine leaf expiration".into());
                        "unknown"
                    } else if result.not_after_unix <= now_unix() {
                        result.findings.push("leaf certificate has expired".into());
                        "expired"
                    } else if loaded.metadata.key_algorithm.is_post_quantum() {
                        "ready"
                    } else if matches!(loaded.metadata.key_algorithm, KeyAlgorithmClass::Other) {
                        "unsupported"
                    } else {
                        "classical"
                    }
                    .into();
                    result.findings.extend(
                        loaded
                            .metadata
                            .diagnostics
                            .iter()
                            .map(|d| d.code.to_string()),
                    );
                    if result.status == "classical" {
                        result
                            .findings
                            .push("certificate signing key is classical".into());
                    } else if result.status == "unsupported" {
                        result.findings.push(
                            "certificate signing key algorithm is unsupported by the PQC inventory"
                                .into(),
                        );
                    }
                }
                Err(_err) => {
                    result.status = "invalid".into();
                    result.findings.push(
                        "certificate preflight failed; inspect gateaegis check diagnostics".into(),
                    );
                }
            }
        }
        CertificateSource::Acme { provider } => {
            result.findings.push(format!("ACME certificate is managed by provider '{provider}'; inspect issued material before claiming PQC readiness"));
        }
    }
    result
}

fn key_algorithm_name(alg: KeyAlgorithmClass) -> &'static str {
    match alg {
        KeyAlgorithmClass::MlDsa44 => "ml_dsa_44",
        KeyAlgorithmClass::MlDsa65 => "ml_dsa_65",
        KeyAlgorithmClass::MlDsa87 => "ml_dsa_87",
        KeyAlgorithmClass::Ed25519 => "ed25519",
        KeyAlgorithmClass::Ecdsa => "ecdsa",
        KeyAlgorithmClass::Rsa => "rsa",
        KeyAlgorithmClass::Other => "other",
    }
}

const MAX_LIVE_METRICS_BYTES: usize = 1_048_576;
const MAX_LIVE_METRIC_LINE_BYTES: usize = 16_384;

fn parse_counter_value(raw: &str) -> Option<u64> {
    if let Ok(value) = raw.parse::<u64>() {
        return Some(value);
    }
    let (integral, decimal) = raw.split_once('.')?;
    if decimal.is_empty() || !decimal.bytes().all(|b| b == b'0') {
        return None;
    }
    integral.parse().ok()
}

// The server emits fixed ASCII label names. Skip quoted commas and escaped
// characters, and reject ambiguous duplicate labels rather than double-counting.
fn metric_has_label(name: &str, key: &str, expected: &str) -> bool {
    let Some((_, mut labels)) = name.strip_suffix('}').and_then(|n| n.split_once('{')) else {
        return false;
    };
    let mut matched = None;
    while !labels.is_empty() {
        let Some((name, rest)) = labels.split_once("=\"") else {
            return false;
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        let mut escaped = false;
        let Some(end) = rest.bytes().position(|b| {
            if escaped {
                escaped = false;
                return false;
            }
            if b == b'\\' {
                escaped = true;
                return false;
            }
            b == b'"'
        }) else {
            return false;
        };
        if name == key && matched.replace(&rest[..end] == expected).is_some() {
            return false;
        }
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            break;
        }
        let Some(next) = tail.strip_prefix(',') else {
            return false;
        };
        labels = next.trim_start();
    }
    matched == Some(true)
}

/// Parses only fixed metric names and labels with bounded input and no user-controlled state.
pub fn parse_live_metrics(text: &str) -> PqcLiveMetrics {
    let mut out = PqcLiveMetrics::default();
    let mut consumed = 0usize;
    let snapshot = &text.as_bytes()[..text.len().min(MAX_LIVE_METRICS_BYTES)];
    out.truncated = text.len() > snapshot.len();
    for bytes in snapshot.split_inclusive(|b| *b == b'\n') {
        consumed += bytes.len();
        if out.truncated && consumed == snapshot.len() && !bytes.ends_with(b"\n") {
            break;
        }
        let Ok(line) = std::str::from_utf8(bytes) else {
            continue;
        };
        if line.len() > MAX_LIVE_METRIC_LINE_BYTES {
            out.truncated = true;
            continue;
        }
        let line = line.trim();
        let boundary = line
            .rfind('}')
            .map(|i| i + 1)
            .or_else(|| line.find(char::is_whitespace));
        let Some(idx) = boundary else {
            continue;
        };
        let (name, rest) = line.split_at(idx);
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let mut parts = rest.split_whitespace();
        if name.starts_with('#') {
            continue;
        }
        let Some(value) = parts.next().and_then(parse_counter_value) else {
            continue;
        };
        let base = name.split('{').next().unwrap_or(name);
        match base {
            "gateaegis_tls_kx_class_total" if metric_has_label(name, "class", "pqc") => {
                out.pqc_kx_connections = out.pqc_kx_connections.saturating_add(value);
            }
            "gateaegis_tls_kx_class_total" if metric_has_label(name, "class", "hybrid") => {
                out.hybrid_kx_connections = out.hybrid_kx_connections.saturating_add(value);
            }
            "gateaegis_tls_kx_class_total" if metric_has_label(name, "class", "pure_pq") => {
                out.pure_pq_kx_connections = out.pure_pq_kx_connections.saturating_add(value);
            }
            "gateaegis_tls_kx_class_total" if metric_has_label(name, "class", "classical") => {
                out.classical_kx_connections = out.classical_kx_connections.saturating_add(value);
            }
            "gateaegis_tls_ja4_client_offers_total"
                if metric_has_label(name, "capability", "pqc_kx") =>
            {
                out.client_offered_pqc_kx = out.client_offered_pqc_kx.saturating_add(value);
            }
            "gateaegis_tls_ja4_client_offers_total"
                if metric_has_label(name, "capability", "mldsa") =>
            {
                out.client_offered_mldsa = out.client_offered_mldsa.saturating_add(value);
            }
            "gateaegis_upstream_pqc_mtls_connections_total"
                if !name.contains('{') || name.ends_with('}') =>
            {
                out.upstream_pqc_mtls_connections =
                    out.upstream_pqc_mtls_connections.saturating_add(value);
            }
            _ => continue,
        }
        out.available = true;
    }
    if !out.truncated && consumed < text.len() {
        out.truncated = true;
    }
    out
}

/// Renders a compact, stable human-readable report without secret-bearing paths.
pub fn render_human(report: &PqcOpsReport) -> String {
    let mut out = format!("PQC TLS {}: {}\n", report.mode, report.status);
    let _ = writeln!(
        out,
        "profiles={} certificates={} HTTPS listeners={} HTTPS upstreams={}",
        report.profiles.len(),
        report.certificates.len(),
        report
            .listeners
            .iter()
            .filter(|l| l.protocol == "https")
            .count(),
        report.upstreams.len()
    );
    for p in &report.profiles {
        let _ = writeln!(
            out,
            "profile {} policy={} min={} posture={}",
            p.id, p.policy, p.min_version, p.key_exchange_posture
        );
    }
    for c in &report.certificates {
        let _ = writeln!(
            out,
            "certificate {} source={} algorithm={} status={}",
            c.id, c.source_kind, c.key_algorithm, c.status
        );
    }
    for l in &report.listeners {
        if l.protocol == "https" {
            let _ = writeln!(
                out,
                "listener {} profile={:?} http3={} mtls={} status={}",
                l.id, l.tls_profile, l.http3, l.mtls, l.status
            );
        }
    }
    for u in &report.upstreams {
        let _ = writeln!(
            out,
            "upstream {} profile={:?} sni={} trust_bundle={} mtls={} status={}",
            u.id,
            u.tls_profile,
            u.sni_configured,
            u.trust_bundle_configured,
            u.client_identity_configured,
            u.status
        );
    }
    if report.live.available {
        let _ = writeln!(
            out,
            "live pqc={} hybrid={} pure_pq={} classical={} offered_pqc={} offered_mldsa={} upstream_pqc_mtls={}",
            report.live.pqc_kx_connections,
            report.live.hybrid_kx_connections,
            report.live.pure_pq_kx_connections,
            report.live.classical_kx_connections,
            report.live.client_offered_pqc_kx,
            report.live.client_offered_mldsa,
            report.live.upstream_pqc_mtls_connections
        );
    } else {
        out.push_str("live metrics=unavailable\n");
    }
    for finding in &report.findings {
        let _ = writeln!(out, "finding: {finding}");
    }
    for action in &report.actions {
        let _ = writeln!(out, "action: {action}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ListenerConfig};

    #[test]
    fn live_parser_is_bounded_and_ignores_labels() {
        let mut input = "# HELP gateaegis_tls_kx_class_total test\n".to_string();
        input.push_str(&"gateaegis_unknown_metric 1\n".repeat(5000));
        input.push_str(
            "gateaegis_tls_kx_class_total{class=\"pqc\",secret=\"x\"} 7\n\
             gateaegis_tls_kx_class_total{class=\"hybrid\"} 2.0\n\
             gateaegis_tls_kx_class_total{class=\"pure_pq\"} 3\n\
             gateaegis_tls_kx_class_total{class=\"classical\"} 4\n\
             gateaegis_tls_ja4_client_offers_total{capability=\"pqc_kx\"} 5\n\
             gateaegis_tls_ja4_client_offers_total{capability=\"mldsa\"} 6\n\
             gateaegis_upstream_pqc_mtls_connections_total 3\n",
        );
        let report = parse_live_metrics(&input);
        assert!(report.available);
        assert!(!report.truncated);
        assert_eq!(report.pqc_kx_connections, 7);
        assert_eq!(report.hybrid_kx_connections, 2);
        assert_eq!(report.pure_pq_kx_connections, 3);
        assert_eq!(report.classical_kx_connections, 4);
        assert_eq!(report.client_offered_pqc_kx, 5);
        assert_eq!(report.client_offered_mldsa, 6);
        assert_eq!(report.upstream_pqc_mtls_connections, 3);
        let named = parse_live_metrics(
            r#"gateaegis_tls_kx_class_total{other="a,b c",class="hybrid"} 4
gateaegis_tls_kx_class_total{class="hybrid",class="pure_pq"} 987
gateaegis_upstream_pqc_mtls_connections_total{upstream="local"} 5"#,
        );
        assert_eq!(named.hybrid_kx_connections, 4);
        assert_eq!(named.pure_pq_kx_connections, 0);
        assert_eq!(named.upstream_pqc_mtls_connections, 5);
    }

    #[test]
    fn migration_plan_does_not_treat_unreadable_upstream_roots_as_ready() -> Result<(), Error> {
        let cfg = Config::from_toml_str(
            r#"
[[listeners]]
id="local"
protocol="http"
bind="127.0.0.1:8080"
[tls_profiles.origin]
policy="pqc_strict"
[[upstreams]]
id="origin"
scheme="https"
sni_server_name="origin.example.test"
tls_profile="origin"
trust_bundle="sensitive-marker-nonexistent.pem"
endpoints=[{addr="192.0.2.1:443"}]
"#,
        )?;
        let report = build_pqc_report(
            &cfg,
            "migration_plan",
            Some("gateaegis_tls_kx_class_total{class=\"classical\"} 7\n"),
        )?;
        assert_eq!(report.status, "not_ready");
        assert_eq!(report.upstreams[0].status, "unknown");
        assert!(report.actions.iter().any(|a| a.contains("canary")));
        assert!(!render_human(&report).contains("sensitive-marker"));
        assert_eq!(
            build_pqc_report(&cfg, "inventory", None)?.actions,
            Vec::<String>::new()
        );
        Ok(())
    }

    #[test]
    fn truncated_counter_is_discarded() {
        let mut text = "x".repeat(MAX_LIVE_METRICS_BYTES - 3);
        text.push_str("\n42more");
        let live = parse_live_metrics(&text);
        assert!(!live.available && live.truncated);
    }

    #[test]
    fn http_only_config_is_out_of_scope() -> Result<(), Error> {
        let mut config = Config::default();
        config.listeners.push(ListenerConfig {
            id: "local".into(),
            ..ListenerConfig::default()
        });
        let report = build_pqc_report(&config, "readiness", None)?;
        assert_eq!(report.status, "not_applicable");
        assert!(!render_human(&report).contains("private_key"));
        Ok(())
    }
}
