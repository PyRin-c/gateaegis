//! 100% Pure-Rust `quinn-proto` / `quinn` cryptographic bridge backed by `quantaegis-rustls`
//! (Policy B: zero `ring`, zero `aws-lc-rs`, zero native C cryptography, `#![forbid(unsafe_code)]`).
//!
//! # Security Invariants
//! - All QUIC TLS handshakes derive their policy via [`TlsPolicySpec::to_quic_policy`] (`TLS 1.3`
//!   only, `0-RTT` disabled, RFC 10024 PQ/T hybrid key exchange prioritized or mandated).
//! - Immediately upon handshake completion (`!conn.is_handshaking()`), every QUIC session invokes
//!   [`quantaegis_rustls::verify_quic_connection_policy`] inside [`quinn_proto::crypto::Session::read_handshake`],
//!   failing closed with a TLS handshake failure alert before any 1-RTT application data can flow.
//! - Stateless reset tokens (`HmacKey`), Retry/Address-Validation tokens (`HandshakeTokenKey`),
//!   and RFC 9001 §5.8 Retry Integrity Tags are implemented in Pure Safe Rust (`sha2`, `aes-gcm`)
//!   with zeroized key material.

use std::any::Any;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as AeadKeyInit};
use bytes::BytesMut;
use quantaegis_rustls::{
    QUIC_INITIAL_SUITE, TlsPolicy, apply_policy_to_server_config, provider_with_policy,
    quic_client_config_with_roots, quic_client_config_with_roots_and_client_auth,
    quic_server_config_with_cert_resolver, quic_server_config_with_cert_resolver_and_client_auth,
    verify_quic_connection_policy,
};
use quinn_proto::congestion::BbrConfig;
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey,
    KeyPair, Keys, PacketKey, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode, VarInt};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName};
use rustls::quic::{
    Connection as RustlsQuicConnection, HeaderProtectionKey, KeyChange,
    PacketKey as RustlsPacketKey, Secrets, Suite, Version as QuicVersion,
};
use rustls::server::WebPkiClientVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ClientIdentity, Error, GateAegisCertResolver, NegotiatedTlsInfo, SniCertTable, TlsPolicySpec,
    UpstreamTlsFingerprint, build_root_store, classify_kx_group, classify_peer_certificates,
    compute_upstream_tls_fingerprint, extract_verified_spiffe_id, fill_os_random,
};

/// RFC 9001 §5.8 QUIC v1 Retry Integrity Key (`AES-128-GCM`).
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
/// RFC 9001 §5.8 QUIC v1 Retry Integrity Nonce (`96-bit`).
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// QUIC v1-draft Retry Integrity Key.
const RETRY_INTEGRITY_KEY_DRAFT: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b, 0xe1,
];
/// QUIC v1-draft Retry Integrity Nonce.
const RETRY_INTEGRITY_NONCE_DRAFT: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];

const TLS_ALERT_HANDSHAKE_FAILURE: u8 = 40;

/// Pure-Rust QUIC congestion control algorithm selector (`quinn-proto`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicCongestionControl {
    /// Loss-based CUBIC congestion control (Quinn default).
    #[default]
    Cubic,
    /// Bottleneck Bandwidth and Round-trip propagation time (BBR) congestion control.
    /// Recommended for video streaming and lossy mobile/Wi-Fi paths to minimize rebuffering
    /// and bufferbloat.
    Bbr,
}

/// Optional QUIC / HTTP/3 transport tuning parameters for high-BDP and video streaming workloads.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuicTransportTuning {
    /// QUIC congestion control algorithm (`cubic` or `bbr`; default `cubic`).
    #[serde(default)]
    pub congestion_control: QuicCongestionControl,
    /// Optional per-connection send window in bytes (valid range `65_536..=134_217_728`).
    #[serde(default)]
    pub send_window: Option<u64>,
    /// Optional per-connection receive window in bytes (valid range `65_536..=134_217_728`).
    #[serde(default)]
    pub receive_window: Option<u64>,
    /// Optional per-stream receive window in bytes (valid range `65_536..=67_108_864`).
    #[serde(default)]
    pub stream_receive_window: Option<u64>,
    /// Enable QUIC Path MTU Discovery (DPLPMTUD; default `true`).
    #[serde(default = "default_true")]
    pub enable_mtu_discovery: bool,
    /// Optional RFC 9221 QUIC unreliable datagram receive buffer size in bytes (enables QUIC
    /// datagrams for `WebTransport` / `MoQ` low-latency media frames).
    #[serde(default)]
    pub datagram_receive_buffer_size: Option<usize>,
    /// Optional RFC 9221 QUIC unreliable datagram send buffer size in bytes.
    #[serde(default)]
    pub datagram_send_buffer_size: Option<usize>,
    /// Register native Media over QUIC (`moq-00`) ALPN alongside `h3` on this QUIC listener
    /// (default `false`).
    #[serde(default)]
    pub moq_alpn: bool,
    /// Allowed `MoQ` namespaces that QUIC clients are authorized to publish to (default empty =
    /// fail-closed deny all client publishes; use `["*"]` only for trusted internal listeners).
    #[serde(default)]
    pub moq_publish_namespaces: Vec<String>,
    /// Allowed `MoQ` namespaces that QUIC clients are authorized to subscribe to (default empty =
    /// fail-closed deny all client subscribes; use `["*"]` to allow public subscriptions).
    #[serde(default)]
    pub moq_subscribe_namespaces: Vec<String>,
    /// Require verified client mTLS certificate authentication for `MoQ` publish streams
    /// (default `false`).
    #[serde(default)]
    pub moq_require_mtls_for_publish: bool,
    /// Optional SPIFFE URI allowlist restricting which authenticated mTLS client identities may
    /// publish to `MoQ` tracks on this listener (non-empty automatically enforces mTLS + exact
    /// SPIFFE URI match; H12).
    #[serde(default)]
    pub moq_publish_spiffe_ids: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for QuicTransportTuning {
    fn default() -> Self {
        Self {
            congestion_control: QuicCongestionControl::Cubic,
            send_window: None,
            receive_window: None,
            stream_receive_window: None,
            enable_mtu_discovery: true,
            datagram_receive_buffer_size: None,
            datagram_send_buffer_size: None,
            moq_alpn: false,
            moq_publish_namespaces: Vec::new(),
            moq_subscribe_namespaces: Vec::new(),
            moq_require_mtls_for_publish: false,
            moq_publish_spiffe_ids: Vec::new(),
        }
    }
}

/// Secret-free negotiated TLS/PQC handshake metadata exposed via `quinn::Connection::handshake_data`.
#[derive(Clone, Debug)]
pub struct QuicHandshakeData {
    /// Complete negotiated TLS/PQC telemetry matching TCP-TLS [`NegotiatedTlsInfo`].
    pub tls_info: NegotiatedTlsInfo,
}

/// Builds a Pure-Rust [`quinn::EndpointConfig`] initialized with a CSPRNG 64-byte stateless reset
/// HMAC-SHA256 key.
pub fn build_quic_endpoint_config() -> Result<quinn::EndpointConfig, Error> {
    let mut reset_key = Zeroizing::new([0u8; 64]);
    fill_os_random(&mut *reset_key)?;
    let hmac = Arc::new(PureRustHmacSha256Key { key: reset_key });
    Ok(quinn::EndpointConfig::new(hmac))
}

/// Shared Pure-Rust QUIC Retry / Address-Validation token key (`Arc<dyn HandshakeTokenKey>`)
/// that can be preserved across non-forced certificate reloads so in-flight Retry tokens remain
/// valid (M-2).
pub type QuicRetryTokenKey = Arc<dyn HandshakeTokenKey>;

/// Generates a fresh CSPRNG 256-bit Pure-Rust [`QuicRetryTokenKey`] for QUIC Retry and
/// Address-Validation token encryption.
pub fn build_quic_retry_token_key() -> Result<QuicRetryTokenKey, Error> {
    let mut token_prk = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut *token_prk)?;
    Ok(Arc::new(PureRustHandshakeTokenKey { prk: token_prk }))
}

/// Builds a policy-enforced Pure-Rust [`quinn::ServerConfig`] backed by `quantaegis-rustls`,
/// `resolver`, optional mutual TLS client CA roots, optional preserved [`QuicRetryTokenKey`],
/// and bounded transport limits.
///
/// # Security Note
/// Callers embedding this configuration directly with `quinn` MUST await full 1-RTT handshake
/// completion (`Connecting::await`) rather than calling `into_0rtt()` so
/// `verify_quic_connection_policy` and optional mTLS client certificate authentication complete
/// before any 1-RTT application data is sent or accepted (F-06 / H-5).
#[allow(clippy::too_many_arguments)]
pub fn build_quic_server_config(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    client_ca_roots: Option<&[CertificateDer<'static>]>,
    alpn_protocols: Vec<Vec<u8>>,
    max_concurrent_bidi_streams: u32,
    idle_timeout: Duration,
    existing_token_key: Option<QuicRetryTokenKey>,
) -> Result<(quinn::ServerConfig, QuicRetryTokenKey), Error> {
    build_quic_server_config_with_crls(
        policy_spec,
        resolver,
        client_ca_roots,
        &[],
        alpn_protocols,
        max_concurrent_bidi_streams,
        idle_timeout,
        existing_token_key,
    )
}

/// Builds a policy-enforced Pure-Rust [`quinn::ServerConfig`] with optional mutual TLS CA roots
/// and RFC 5280 X.509 CRLs (`ssl_crl`).
#[allow(clippy::too_many_arguments)]
pub fn build_quic_server_config_with_crls(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    client_ca_roots: Option<&[CertificateDer<'static>]>,
    client_crls: &[CertificateRevocationListDer<'static>],
    alpn_protocols: Vec<Vec<u8>>,
    max_concurrent_bidi_streams: u32,
    idle_timeout: Duration,
    existing_token_key: Option<QuicRetryTokenKey>,
) -> Result<(quinn::ServerConfig, QuicRetryTokenKey), Error> {
    build_quic_server_config_with_options(
        policy_spec,
        resolver,
        client_ca_roots,
        client_crls,
        alpn_protocols,
        max_concurrent_bidi_streams,
        idle_timeout,
        existing_token_key,
        &QuicTransportTuning::default(),
    )
}

/// Builds a policy-enforced Pure-Rust [`quinn::ServerConfig`] with optional mutual TLS CA roots,
/// RFC 5280 X.509 CRLs (`ssl_crl`), and explicit [`QuicTransportTuning`] (e.g. Pure-Rust BBR
/// congestion control and high-BDP flow-control windows for video streaming).
#[allow(clippy::too_many_arguments)]
pub fn build_quic_server_config_with_options(
    policy_spec: &TlsPolicySpec,
    resolver: Arc<GateAegisCertResolver>,
    client_ca_roots: Option<&[CertificateDer<'static>]>,
    client_crls: &[CertificateRevocationListDer<'static>],
    alpn_protocols: Vec<Vec<u8>>,
    max_concurrent_bidi_streams: u32,
    idle_timeout: Duration,
    existing_token_key: Option<QuicRetryTokenKey>,
    tuning: &QuicTransportTuning,
) -> Result<(quinn::ServerConfig, QuicRetryTokenKey), Error> {
    let policy = policy_spec.to_quic_policy()?;
    let cloned_resolver = Arc::clone(&resolver);
    let dyn_resolver: Arc<dyn rustls::server::ResolvesServerCert> = cloned_resolver;
    let mut rustls_cfg = if let Some(roots_der) = client_ca_roots {
        let roots = build_root_store(roots_der)?;
        if client_crls.is_empty() {
            quic_server_config_with_cert_resolver_and_client_auth(&policy, roots, dyn_resolver)?
        } else {
            let provider = Arc::new(provider_with_policy(&policy)?);
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .with_crls(client_crls.iter().cloned())
                    .build()
                    .map_err(|err| {
                        Error::InvalidPolicy(format!(
                            "failed to build QUIC mTLS CRL verifier: {err}"
                        ))
                    })?;
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|err| Error::InvalidPolicy(format!("QUIC protocol version error: {err}")))?
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(dyn_resolver);
            apply_policy_to_server_config(&policy, &mut cfg)?;
            cfg
        }
    } else {
        quic_server_config_with_cert_resolver(&policy, dyn_resolver)?
    };
    rustls_cfg.alpn_protocols = alpn_protocols;
    // Explicitly enforce 0-RTT disabled for QUIC replay & policy safety.
    rustls_cfg.max_early_data_size = 0;

    let token_key = match existing_token_key {
        Some(k) => k,
        None => build_quic_retry_token_key()?,
    };

    let crypto = Arc::new(QuantAegisQuicServerConfig {
        inner: Arc::new(rustls_cfg),
        policy,
        resolver,
        initial: QUIC_INITIAL_SUITE,
    });

    let mut server_cfg = quinn::ServerConfig::new(crypto, Arc::clone(&token_key));
    server_cfg.retry_token_lifetime(Duration::from_secs(15));
    server_cfg.max_incoming(2048);
    server_cfg.incoming_buffer_size(256 * 1024);
    server_cfg.incoming_buffer_size_total(16 * 1024 * 1024);

    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(VarInt::from_u32(max_concurrent_bidi_streams.max(1)));
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    if let Ok(idle) = quinn::IdleTimeout::try_from(idle_timeout) {
        transport.max_idle_timeout(Some(idle));
    }
    if tuning.congestion_control == QuicCongestionControl::Bbr {
        transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    }
    if let Some(w) = tuning.send_window {
        transport.send_window(w);
    }
    if let Some(w) = tuning.receive_window
        && let Ok(v) = VarInt::try_from(w)
    {
        transport.receive_window(v);
    }
    if let Some(w) = tuning.stream_receive_window
        && let Ok(v) = VarInt::try_from(w)
    {
        transport.stream_receive_window(v);
    }
    if !tuning.enable_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    if let Some(dg_rx) = tuning.datagram_receive_buffer_size {
        transport.datagram_receive_buffer_size(Some(dg_rx));
    } else if tuning.moq_alpn {
        // Default 64 KiB datagram receive buffer when MoQ ALPN is enabled.
        transport.datagram_receive_buffer_size(Some(64 * 1024));
    }
    if let Some(dg_tx) = tuning.datagram_send_buffer_size {
        transport.datagram_send_buffer_size(dg_tx);
    }
    server_cfg.transport_config(Arc::new(transport));

    Ok((server_cfg, token_key))
}

/// Builds a policy-enforced Pure-Rust [`quinn::ClientConfig`] backed by `quantaegis-rustls`
/// (with optional mTLS client identity) and returns its [`UpstreamTlsFingerprint`].
pub fn build_quic_client_config(
    policy_spec: &TlsPolicySpec,
    trust_roots_der: &[CertificateDer<'static>],
    client_identity: Option<&ClientIdentity>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<(quinn::ClientConfig, UpstreamTlsFingerprint), Error> {
    let roots = build_root_store(trust_roots_der)?;
    let policy = policy_spec.to_quic_policy()?;
    let fingerprint =
        compute_upstream_tls_fingerprint(policy_spec, trust_roots_der, client_identity);

    let mut rustls_cfg = if let Some(identity) = client_identity {
        policy_spec.check_key_algorithm(identity.key_algorithm)?;
        quic_client_config_with_roots_and_client_auth(
            &policy,
            roots,
            identity.cert_chain.clone(),
            identity.private_key.clone_key(),
        )?
    } else {
        quic_client_config_with_roots(&policy, roots)?
    };
    rustls_cfg.alpn_protocols = alpn_protocols;
    rustls_cfg.enable_early_data = false;

    let crypto = Arc::new(QuantAegisQuicClientConfig {
        inner: Arc::new(rustls_cfg),
        policy,
        initial: QUIC_INITIAL_SUITE,
    });
    let mut client_cfg = quinn::ClientConfig::new(crypto);
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
        transport.max_idle_timeout(Some(idle));
    }
    client_cfg.transport_config(Arc::new(transport));

    Ok((client_cfg, fingerprint))
}

struct QuantAegisQuicServerConfig {
    inner: Arc<rustls::ServerConfig>,
    policy: TlsPolicy,
    resolver: Arc<GateAegisCertResolver>,
    initial: Suite,
}

impl crypto::ServerConfig for QuantAegisQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let version = interpret_version(version)?;
        Ok(derive_initial_keys(
            version,
            *dst_cid,
            Side::Server,
            &self.initial,
        ))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let Ok(version) = interpret_version(version) else {
            return [0u8; 16];
        };
        compute_retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let Ok(version) = interpret_version(version) else {
            return Box::new(FailedQuicSession {
                reason: "unsupported QUIC version".into(),
            });
        };
        // Snapshot the immutable `SniCertTable` at session start so mid-handshake `replace_table`
        // calls cannot drift `certificate_id` metadata (H-5).
        let table_snapshot = self.resolver.snapshot_table();
        match rustls::quic::ServerConnection::new(
            Arc::clone(&self.inner),
            version,
            encode_transport_params(params),
        ) {
            Ok(conn) => Box::new(QuantAegisQuicSession {
                version,
                policy: self.policy.clone(),
                table_snapshot: Some(table_snapshot),
                got_handshake_data: false,
                policy_verified: false,
                next_secrets: None,
                inner: RustlsQuicConnection::Server(conn),
                suite: self.initial,
            }),
            Err(err) => Box::new(FailedQuicSession {
                reason: format!("failed to initialize QUIC TLS server session: {err}"),
            }),
        }
    }
}

struct QuantAegisQuicClientConfig {
    inner: Arc<rustls::ClientConfig>,
    policy: TlsPolicy,
    initial: Suite,
}

impl crypto::ClientConfig for QuantAegisQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let version = interpret_version(version)?;
        let sni = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let conn = rustls::quic::ClientConnection::new(
            Arc::clone(&self.inner),
            version,
            sni,
            encode_transport_params(params),
        )
        .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;

        Ok(Box::new(QuantAegisQuicSession {
            version,
            policy: self.policy.clone(),
            table_snapshot: None,
            got_handshake_data: false,
            policy_verified: false,
            next_secrets: None,
            inner: RustlsQuicConnection::Client(conn),
            suite: self.initial,
        }))
    }
}

struct QuantAegisQuicSession {
    version: QuicVersion,
    policy: TlsPolicy,
    table_snapshot: Option<Arc<SniCertTable>>,
    got_handshake_data: bool,
    policy_verified: bool,
    next_secrets: Option<Secrets>,
    inner: RustlsQuicConnection,
    suite: Suite,
}

impl QuantAegisQuicSession {
    fn side(&self) -> Side {
        match self.inner {
            RustlsQuicConnection::Client(_) => Side::Client,
            RustlsQuicConnection::Server(_) => Side::Server,
        }
    }

    fn build_tls_info(&self) -> NegotiatedTlsInfo {
        let sni = match &self.inner {
            RustlsQuicConnection::Server(s) => s.server_name().map(str::to_string),
            RustlsQuicConnection::Client(_) => None,
        };
        let kx = self
            .inner
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name);
        let kx_class = classify_kx_group(kx);
        let is_post_quantum_kx = kx_class != crate::KxClass::Classical;
        let cipher_suite = self.inner.negotiated_cipher_suite().map(|s| s.suite());
        let alpn = self
            .inner
            .alpn_protocol()
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .map(str::to_string);
        let cert_meta = self
            .table_snapshot
            .as_deref()
            .and_then(|tbl| tbl.lookup(sni.as_deref()))
            .map(|loaded| &loaded.metadata);
        let server_cert_algorithm = cert_meta.map(|meta| meta.key_algorithm);
        let certificate_id = cert_meta.map(|meta| meta.id.clone());
        let peer_chain_posture = classify_peer_certificates(self.inner.peer_certificates());
        let peer_spiffe_id = extract_verified_spiffe_id(self.inner.peer_certificates());

        NegotiatedTlsInfo {
            protocol_version: self.inner.protocol_version(),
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
}

impl Session for QuantAegisQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        derive_initial_keys(self.version, *dst_cid, side, &self.suite)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(QuicHandshakeData {
            tls_info: self.build_tls_info(),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|certs| -> Box<dyn Any> {
            Box::new(
                certs
                    .iter()
                    .map(|c| c.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        // 0-RTT is intentionally disabled across all GateAegis QUIC policies.
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.inner {
            RustlsQuicConnection::Client(_) => Some(false),
            RustlsQuicConnection::Server(_) => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        // Remain in handshaking state until `verify_quic_connection_policy` has succeeded (H-5).
        self.inner.is_handshaking() || !self.policy_verified
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        #[allow(deprecated)]
        self.inner.read_hs(buf).map_err(|err| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: err.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("QUIC TLS error: {err}"),
                }
            }
        })?;

        // Enforce `quantaegis_rustls::verify_quic_connection_policy` immediately upon handshake
        // completion BEFORE exposing `HandshakeDataReady` or permitting 1-RTT traffic (F-06 / H-5).
        if !self.inner.is_handshaking() && !self.policy_verified {
            verify_quic_connection_policy(&self.policy, &self.inner).map_err(|err| {
                TransportError {
                    code: TransportErrorCode::crypto(TLS_ALERT_HANDSHAKE_FAILURE),
                    frame: None,
                    reason: format!("QUIC TLS policy verification failed: {err}"),
                }
            })?;
            self.policy_verified = true;
        }

        // Only signal `HandshakeDataReady` after policy verification completes so callers never
        // observe unverified/incomplete `QuicHandshakeData` (H-5).
        if !self.got_handshake_data && self.policy_verified {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(self.side(), &mut io::Cursor::new(buf)) {
                Ok(params) => Ok(Some(params)),
                Err(err) => Err(err.into()),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };

        Some(Keys {
            header: KeyPair {
                local: Box::new(HeaderKeyAdapter(keys.local.header)),
                remote: Box::new(HeaderKeyAdapter(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(PacketKeyAdapter(keys.local.packet)),
                remote: Box::new(PacketKeyAdapter(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(PacketKeyAdapter(keys.local)),
            remote: Box::new(PacketKeyAdapter(keys.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        verify_retry_tag(self.version, orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }
}

/// Fail-closed QUIC session returned only if internal TLS initialization ever fails inside the
/// infallible `ServerConfig::start_session` trait method.
struct FailedQuicSession {
    reason: String,
}

impl Session for FailedQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        derive_initial_keys(QuicVersion::V1, *dst_cid, side, &QUIC_INITIAL_SUITE)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        true
    }

    fn read_handshake(&mut self, _buf: &[u8]) -> Result<bool, TransportError> {
        Err(TransportError {
            code: TransportErrorCode::crypto(TLS_ALERT_HANDSHAKE_FAILURE),
            frame: None,
            reason: self.reason.clone(),
        })
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(None)
    }

    fn write_handshake(&mut self, _buf: &mut Vec<u8>) -> Option<Keys> {
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        None
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

struct HeaderKeyAdapter(Box<dyn HeaderProtectionKey>);

impl HeaderKey for HeaderKeyAdapter {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_len = self.0.sample_len();
        if pn_offset == 0 || packet.len() < pn_offset.saturating_add(4).saturating_add(sample_len) {
            return;
        }
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        if pn_offset > pn_end {
            return;
        }
        let _ = self.0.decrypt_in_place(
            &sample[..sample_len],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        );
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_len = self.0.sample_len();
        if pn_offset == 0 || packet.len() < pn_offset.saturating_add(4).saturating_add(sample_len) {
            packet.zeroize();
            return;
        }
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        if pn_offset > pn_end {
            packet.zeroize();
            return;
        }
        if self
            .0
            .encrypt_in_place(
                &sample[..sample_len],
                &mut first[0],
                &mut rest[pn_offset - 1..pn_end],
            )
            .is_err()
        {
            packet.zeroize();
        }
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct PacketKeyAdapter(Box<dyn RustlsPacketKey>);

impl PacketKey for PacketKeyAdapter {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let tag_len = self.0.tag_len();
        if buf.len() < header_len.saturating_add(tag_len) {
            buf.zeroize();
            return;
        }
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let payload_len = payload_tag.len() - tag_len;
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_len);
        if let Ok(tag) = self.0.encrypt_in_place(packet, header, payload) {
            tag_storage.copy_from_slice(tag.as_ref());
        } else {
            payload.zeroize();
            tag_storage.zeroize();
        }
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let plain_len = plain.len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 stateless reset key.
struct PureRustHmacSha256Key {
    key: Zeroizing<[u8; 64]>,
}

impl HmacKey for PureRustHmacSha256Key {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mac = hmac_sha256(self.key.as_ref(), data);
        if signature_out.len() == mac.len() {
            signature_out.copy_from_slice(&mac);
        }
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let expected = hmac_sha256(self.key.as_ref(), data);
        if constant_time_eq(&expected, signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

/// Pure-Rust RFC 5869 HKDF-SHA256 Retry/Address-Validation token key deriving per-token
/// AES-256-GCM keys.
struct PureRustHandshakeTokenKey {
    prk: Zeroizing<[u8; 32]>,
}

impl HandshakeTokenKey for PureRustHandshakeTokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        // Single-block RFC 5869 HKDF-Expand: T(1) = HMAC-SHA256(PRK, info || 0x01) -> 32 bytes.
        let mut info = Vec::with_capacity(random_bytes.len() + 1);
        info.extend_from_slice(random_bytes);
        info.push(0x01);
        let mut okm = Zeroizing::new(hmac_sha256(self.prk.as_ref(), &info));
        if let Ok(cipher) = Aes256Gcm::new_from_slice(&*okm) {
            Box::new(PureRustTokenAeadKey { cipher })
        } else {
            okm.zeroize();
            Box::new(FailClosedTokenAeadKey)
        }
    }
}

struct PureRustTokenAeadKey {
    cipher: Aes256Gcm,
}

impl AeadKey for PureRustTokenAeadKey {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        // Each `PureRustTokenAeadKey` is derived via HKDF from fresh per-token random bytes,
        // matching `quinn-proto`'s `HandshakeTokenKey` contract where a fixed zero nonce is unique
        // per derived key.
        let zero_nonce = aes_gcm::Nonce::from([0u8; 12]);
        let tag = self
            .cipher
            .encrypt_inout_detached(&zero_nonce, additional_data, data.as_mut_slice().into())
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(tag.as_slice());
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if data.len() < 16 {
            return Err(CryptoError);
        }
        let plain_len = data.len() - 16;
        let (ciphertext, tag_slice) = data.split_at_mut(plain_len);
        let tag_arr: [u8; 16] = (&*tag_slice).try_into().map_err(|_| CryptoError)?;
        let zero_nonce = aes_gcm::Nonce::from([0u8; 12]);
        self.cipher
            .decrypt_inout_detached(
                &zero_nonce,
                additional_data,
                ciphertext.into(),
                (&tag_arr).into(),
            )
            .map_err(|_| CryptoError)?;
        Ok(&mut data[..plain_len])
    }
}

struct FailClosedTokenAeadKey;

impl AeadKey for FailClosedTokenAeadKey {
    fn seal(&self, _data: &mut Vec<u8>, _additional_data: &[u8]) -> Result<(), CryptoError> {
        Err(CryptoError)
    }

    fn open<'a>(
        &self,
        _data: &'a mut [u8],
        _additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        Err(CryptoError)
    }
}

fn compute_retry_tag(version: QuicVersion, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    let (nonce_bytes, key_bytes) = retry_constants(version);
    let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
    pseudo.push(u8::try_from(orig_dst_cid.len()).unwrap_or(0));
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(packet);

    let Ok(cipher) = Aes128Gcm::new_from_slice(&key_bytes) else {
        return [0u8; 16];
    };
    let nonce = aes_gcm::Nonce::from(nonce_bytes);
    let mut empty = [];
    match cipher.encrypt_inout_detached(&nonce, &pseudo, empty.as_mut_slice().into()) {
        Ok(tag) => {
            let mut out = [0u8; 16];
            out.copy_from_slice(tag.as_slice());
            out
        }
        Err(_) => [0u8; 16],
    }
}

fn verify_retry_tag(
    version: QuicVersion,
    orig_dst_cid: &ConnectionId,
    header: &[u8],
    payload: &[u8],
) -> bool {
    let Some(tag_offset) = payload.len().checked_sub(16) else {
        return false;
    };
    let (body, tag_slice) = payload.split_at(tag_offset);
    let Ok(tag_arr) = <[u8; 16]>::try_from(tag_slice) else {
        return false;
    };

    let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + body.len());
    pseudo.push(u8::try_from(orig_dst_cid.len()).unwrap_or(0));
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(header);
    pseudo.extend_from_slice(body);

    let (nonce_bytes, key_bytes) = retry_constants(version);
    let Ok(cipher) = Aes128Gcm::new_from_slice(&key_bytes) else {
        return false;
    };
    let nonce = aes_gcm::Nonce::from(nonce_bytes);
    let mut empty = [];
    cipher
        .decrypt_inout_detached(
            &nonce,
            &pseudo,
            empty.as_mut_slice().into(),
            (&tag_arr).into(),
        )
        .is_ok()
}

fn retry_constants(version: QuicVersion) -> ([u8; 12], [u8; 16]) {
    match version {
        QuicVersion::V1Draft => (RETRY_INTEGRITY_NONCE_DRAFT, RETRY_INTEGRITY_KEY_DRAFT),
        _ => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
    }
}

fn derive_initial_keys(
    version: QuicVersion,
    dst_cid: ConnectionId,
    side: Side,
    suite: &Suite,
) -> Keys {
    let rustls_side = match side {
        Side::Client => rustls::Side::Client,
        Side::Server => rustls::Side::Server,
    };
    let keys = suite.keys(&dst_cid, rustls_side, version);
    Keys {
        header: KeyPair {
            local: Box::new(HeaderKeyAdapter(keys.local.header)),
            remote: Box::new(HeaderKeyAdapter(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(PacketKeyAdapter(keys.local.packet)),
            remote: Box::new(PacketKeyAdapter(keys.remote.packet)),
        },
    }
}

fn encode_transport_params(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

fn interpret_version(version: u32) -> Result<QuicVersion, UnsupportedVersion> {
    match version {
        0xff00_001d..=0xff00_0020 => Ok(QuicVersion::V1Draft),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(QuicVersion::V1),
        _ => Err(UnsupportedVersion),
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 with stack-zeroized padded key blocks.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn retry_tag_and_token_aead_roundtrip_pure_rust() {
        let orig_cid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let header = b"retry-hdr";
        let token = b"retry-token-body";
        let mut packet = Vec::new();
        packet.extend_from_slice(header);
        packet.extend_from_slice(token);
        let tag = compute_retry_tag(QuicVersion::V1, &orig_cid, &packet);

        let mut payload = token.to_vec();
        payload.extend_from_slice(&tag);
        assert!(verify_retry_tag(
            QuicVersion::V1,
            &orig_cid,
            header,
            &payload
        ));
        payload[0] ^= 0x01;
        assert!(!verify_retry_tag(
            QuicVersion::V1,
            &orig_cid,
            header,
            &payload
        ));

        let prk = PureRustHandshakeTokenKey {
            prk: Zeroizing::new([0x42u8; 32]),
        };
        let aead = prk.aead_from_hkdf(b"per-token-salt-16b");
        let mut buf = b"address-validation-token".to_vec();
        aead.seal(&mut buf, b"aad").expect("seal");
        let opened = aead.open(&mut buf, b"aad").expect("open");
        assert_eq!(opened, b"address-validation-token");
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_case_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac, expected);
    }
}
