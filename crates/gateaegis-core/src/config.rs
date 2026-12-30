//! Strictly typed, fail-closed GateAegis configuration schema (`gateaegis.toml`).
//!
//! All structs enforce `#[serde(deny_unknown_fields)]` so typos never silently disable limits or
//! security controls.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use gateaegis_platform::{AdminEndpoint, SocketOptionsConfig};
use gateaegis_tls::{
    CertDiagnostic, DiagnosticSeverity, QuicTransportTuning, TlsPolicySpec, TlsProfileKind,
    check_quic_flight_diagnostic, load_certificate_from_files_with_options,
    load_client_identity_from_files, load_crls_from_pem_file, load_trust_roots_from_pem_file,
    validate_spiffe_id, validate_trust_roots,
};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::access_log::AccessLogConfig;
use crate::acl::{
    AddHeaderConfig, CompiledAccessList, CompiledRewriteRule, ConnLimitConfig, CookieFlagRule,
    ErrorPageTarget, ExpiresConfig, IpAccessRule, RewritePrefixRule, RewriteRuleConfig,
    compile_bounded_regex,
};
use crate::acme::{AcmeChallengeType, AcmeProviderConfig, acme_cert_paths};
use crate::adaptive::AdaptiveTrafficConfig;
use crate::api_access::ApiAccess;
use crate::auth::{
    AuthBasicConfig, AuthJwtConfig, AuthRequestConfig, SecureLinkConfig, SignedCookieConfig,
};
use crate::cache::{CacheL2WritePolicy, RouteCacheRules};
use crate::compression::{CompressionConfig, SubFilterConfig};
use crate::fastcgi::{FastCgiEndpoint, validate_safe_fs_segment};
use crate::gateway::{MemcachedUpstreamConfig, ScgiUpstreamConfig, UwsgiUpstreamConfig};
use crate::http_sec::IpNet;
use crate::lb::{CircuitBreakerConfig, ConsistentHashKey, LbPolicyKind, OutlierDetectionConfig};
use crate::media::MediaStreamingConfig;
use crate::proxy::{HealthCheckConfig, RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use crate::proxy_protocol::ProxyProtocolVersion;
use crate::rate_limit::{RateLimitConfig, RateLimitKey};
use crate::static_files::{AutoIndexFormat, StaticFileMount, StaticMountSpec};
use crate::stream::{
    StreamListenerConfig, StreamProtocol, StreamUpstreamConfig, validate_stream_config,
};
use crate::telemetry::TelemetryConfig;
use crate::traffic::{
    CompiledStickyCookie, CompiledTrafficEngine, CorsConfig, GeoConfig, MapConfig, MirrorConfig,
    SplitClientsConfig, StickyCookieConfig, ValidReferersConfig, validate_cors_config,
};
use crate::wasm_plugin::{WasmPluginConfig, validate_wasm_plugin_config};

/// Top-level GateAegis configuration document.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Optional glob patterns of additional TOML config fragments to include relative to the
    /// directory of this configuration file (e.g. `["conf.d/*.toml"]`).
    #[serde(default)]
    pub include: Vec<String>,
    /// Global server lifecycle settings.
    #[serde(default)]
    pub server: ServerConfigSection,
    /// Optional administrative control plane endpoint.
    #[serde(default)]
    pub admin: Option<AdminEndpoint>,
    /// OpenTelemetry W3C `TraceContext` propagation and async OTLP/HTTP JSON span export.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// Bounded resource limits (zero unbounded defaults).
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Named TLS security profiles.
    #[serde(default)]
    pub tls_profiles: BTreeMap<String, TlsPolicySpec>,
    /// Named ACME automatic certificate providers (`[acme.<id>]`).
    #[serde(default)]
    pub acme: BTreeMap<String, AcmeProviderConfig>,
    /// Network listeners (HTTP / HTTPS / HTTP/3).
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    /// TLS certificates bound to server names (SNI).
    #[serde(default)]
    pub certificates: Vec<CertificateConfig>,
    /// Declarative HTTP/HTTPS reverse proxy upstream clusters.
    #[serde(default)]
    pub upstreams: Vec<UpstreamConfig>,
    /// Declarative FastCGI (PHP-FPM) upstreams.
    #[serde(default)]
    pub fastcgi_upstreams: Vec<FastCgiUpstreamConfig>,
    /// Declarative uWSGI (Python/WSGI) upstreams (`[[uwsgi_upstreams]]`).
    #[serde(default)]
    pub uwsgi_upstreams: Vec<UwsgiUpstreamConfig>,
    /// Declarative SCGI 1.0 upstreams (`[[scgi_upstreams]]`).
    #[serde(default)]
    pub scgi_upstreams: Vec<ScgiUpstreamConfig>,
    /// Declarative Memcached ASCII cache upstreams (`[[memcached_upstreams]]`).
    #[serde(default)]
    pub memcached_upstreams: Vec<MemcachedUpstreamConfig>,
    /// Named RFC 9111 L1/L2 hierarchical HTTP caches (`[caches.<id>]`).
    #[serde(default)]
    pub caches: BTreeMap<String, CacheConfig>,
    /// Named GCRA rate limit policies (`[rate_limits.<id>]`).
    #[serde(default)]
    pub rate_limits: BTreeMap<String, RateLimitConfig>,
    /// Named bounded concurrent request limiters (`[conn_limits.<id>]`, Nginx `limit_conn`).
    #[serde(default)]
    pub conn_limits: BTreeMap<String, ConnLimitConfig>,
    /// Named Nginx-style `map` variable transformation tables (`[maps.<var_name>]`).
    #[serde(default)]
    pub maps: BTreeMap<String, MapConfig>,
    /// Named CIDR-based `geo` variable classification tables (`[geos.<var_name>]`).
    #[serde(default)]
    pub geos: BTreeMap<String, GeoConfig>,
    /// Named deterministic hash-based A/B & canary split tables (`[split_clients.<var_name>]`).
    #[serde(default)]
    pub split_clients: BTreeMap<String, SplitClientsConfig>,
    /// Named Pure-Rust sandboxed WASM plugins (`[wasm_plugins.<id>]`).
    #[serde(default)]
    pub wasm_plugins: BTreeMap<String, WasmPluginConfig>,
    /// Declarative routing rules.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    /// Declarative L4 TCP/UDP stream upstream clusters (`[[stream_upstreams]]`).
    #[serde(default)]
    pub stream_upstreams: Vec<StreamUpstreamConfig>,
    /// Declarative L4 TCP/UDP stream listeners (`[[stream_listeners]]`).
    #[serde(default)]
    pub stream_listeners: Vec<StreamListenerConfig>,
}

/// Global server lifecycle settings.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfigSection {
    /// Publication windows by explicit route ID and exact HTTP method.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub publication: crate::publication::Publication,
    /// Optional admission and resource policy for protected inference routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<crate::inference::InferenceConfig>,
    /// Optional bounded buffering by explicit ordinary HTTP proxy route ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proxy_buffers: BTreeMap<String, ProxyBufferPolicy>,
    /// Maximum graceful drain timeout in milliseconds during shutdown.
    #[serde(default = "default_graceful_shutdown_timeout_ms")]
    pub graceful_shutdown_timeout_ms: u64,
    /// Trusted downstream proxy CIDRs permitted to supply `Forwarded` / `X-Forwarded-*`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Global structured HTTP access log configuration (applies to all routes unless overridden).
    #[serde(default)]
    pub access_log: Option<AccessLogConfig>,
    /// Optional persistent management audit journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<crate::audit_log::AuditLogConfig>,
    /// Optional bounded log for local security policy decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_log: Option<crate::security_log::SecurityLogConfig>,
    /// Global ordered IP/CIDR `allow`/`deny` rules evaluated before route-level rules.
    #[serde(default)]
    pub access_rules: Vec<IpAccessRule>,
    /// Per-route, per-method role policies. Configured routes allow only listed methods.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub api_access: ApiAccess,
    /// Global declarative response headers appended to matching responses.
    #[serde(default)]
    pub add_headers: Vec<AddHeaderConfig>,
    /// Global custom error pages keyed by HTTP status code string (e.g. `"404"`, `"500"`).
    #[serde(default)]
    pub error_pages: BTreeMap<String, ErrorPageTarget>,
    /// Opt-in failure handling by explicit route ID and HTTP method.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub continuity: crate::continuity::ContinuityConfig,
    /// Global dynamic response compression settings (`zstd` / `br` / `gzip`) for proxy, FastCGI,
    /// and generated responses.
    #[serde(default)]
    pub compression: CompressionConfig,
    /// Global custom file-extension (lowercase, without leading `.`) -> MIME type map (Nginx `types`).
    #[serde(default)]
    pub mime_types: BTreeMap<String, String>,
    /// Global default MIME type when extension is unknown (Nginx `default_type`).
    #[serde(default)]
    pub default_type: Option<String>,
    /// Optional support receipts for selected, explicitly named routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipts: Option<crate::receipts::ReceiptsConfig>,
}

impl Default for ServerConfigSection {
    fn default() -> Self {
        Self {
            publication: BTreeMap::new(),
            inference: None,
            proxy_buffers: BTreeMap::new(),
            graceful_shutdown_timeout_ms: default_graceful_shutdown_timeout_ms(),
            trusted_proxies: Vec::new(),
            access_log: None,
            audit_log: None,
            security_log: None,
            access_rules: Vec::new(),
            api_access: BTreeMap::new(),
            add_headers: Vec::new(),
            error_pages: BTreeMap::new(),
            continuity: BTreeMap::new(),
            compression: CompressionConfig::default(),
            mime_types: BTreeMap::new(),
            default_type: None,
            receipts: None,
        }
    }
}

/// Complete-message buffering for selected ordinary HTTP proxy routes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyBufferPolicy {
    /// Collect a finite client upload before dispatch to the upstream.
    pub request: Option<HttpBufferLimit>,
    /// Collect a finite origin response before sending downstream headers.
    pub response: Option<HttpBufferLimit>,
}

/// A byte cap and total time allowed to read one buffered HTTP message body.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpBufferLimit {
    /// The maximum body bytes held in this buffer.
    pub max_bytes: usize,
    /// The whole collection deadline in milliseconds.
    pub timeout_ms: u64,
}

/// Mandatory bounded resource limits.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Maximum concurrent TCP connections across the server.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum concurrent in-flight TLS handshakes across the server.
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes: usize,
    /// Dedicated crypto handshake pool threads (`0` = inline on main Tokio workers; `> 0` = isolated
    /// dedicated Tokio handshake runtime to prevent PQC handshake head-of-line blocking).
    #[serde(default)]
    pub handshake_pool_threads: usize,
    /// Timeout for completing a single TLS handshake in milliseconds.
    #[serde(default = "default_tls_handshake_timeout_ms")]
    pub tls_handshake_timeout_ms: u64,
    /// Timeout for reading HTTP request headers in milliseconds.
    #[serde(default = "default_header_read_timeout_ms")]
    pub header_read_timeout_ms: u64,
    /// Idle connection timeout in milliseconds.
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// Maximum total HTTP header list size in bytes.
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Maximum HTTP request body size in bytes (enforced on both `Content-Length` and streams).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum concurrent HTTP/2 streams per connection.
    #[serde(default = "default_h2_max_concurrent_streams")]
    pub h2_max_concurrent_streams: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            max_handshakes: default_max_handshakes(),
            handshake_pool_threads: 0,
            tls_handshake_timeout_ms: default_tls_handshake_timeout_ms(),
            header_read_timeout_ms: default_header_read_timeout_ms(),
            idle_timeout_ms: default_idle_timeout_ms(),
            max_header_bytes: default_max_header_bytes(),
            max_body_bytes: default_max_body_bytes(),
            h2_max_concurrent_streams: default_h2_max_concurrent_streams(),
        }
    }
}

/// Optional HTTP/2 flow-control and framing tuning for high-BDP and video streaming workloads.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Http2TuningConfig {
    /// Enable Hyper/h2 automatic BDP-based adaptive flow-control window sizing (default `false`).
    /// When `true`, Hyper dynamically sizes stream and connection receive windows automatically.
    #[serde(default)]
    pub adaptive_window: bool,
    /// Optional initial per-stream HTTP/2 flow-control window in bytes (`65_535..=33_554_432`;
    /// default `262_144` when `adaptive_window = false`).
    #[serde(default)]
    pub initial_stream_window_size: Option<u32>,
    /// Optional initial connection-level HTTP/2 flow-control window in bytes
    /// (`65_535..=134_217_728`; default `1_048_576` when `adaptive_window = false`).
    #[serde(default)]
    pub initial_connection_window_size: Option<u32>,
    /// Optional maximum HTTP/2 DATA frame payload size in bytes (`16_384..=16_777_215`;
    /// default `16_384`; `32_768..=65_536` recommended for video delivery).
    #[serde(default)]
    pub max_frame_size: Option<u32>,
    /// Optional per-connection HTTP/2 send buffer cap in bytes (`16_384..=16_777_216`;
    /// default `262_144`).
    #[serde(default)]
    pub max_send_buf_size: Option<usize>,
}

impl Http2TuningConfig {
    /// Effective initial stream window size (default `256 KiB`).
    pub const fn effective_initial_stream_window_size(&self) -> u32 {
        match self.initial_stream_window_size {
            Some(v) => v,
            None => 256 * 1024,
        }
    }

    /// Effective initial connection window size (default `1 MiB`).
    pub const fn effective_initial_connection_window_size(&self) -> u32 {
        match self.initial_connection_window_size {
            Some(v) => v,
            None => 1024 * 1024,
        }
    }

    /// Effective max HTTP/2 frame size (default `16 KiB`).
    pub const fn effective_max_frame_size(&self) -> u32 {
        match self.max_frame_size {
            Some(v) => v,
            None => 16_384,
        }
    }

    /// Effective HTTP/2 send buffer size (default `256 KiB`).
    pub const fn effective_max_send_buf_size(&self) -> usize {
        match self.max_send_buf_size {
            Some(v) => v,
            None => 256 * 1024,
        }
    }

    /// Validates all configured HTTP/2 transport bounds to prevent memory exhaustion `DoS`.
    pub fn validate(&self, context: &str) -> Result<(), Error> {
        if let Some(v) = self.initial_stream_window_size
            && !(65_535..=33_554_432).contains(&v)
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.http2.initial_stream_window_size must be in 65535..=33554432, got {v}"
            )));
        }
        if let Some(v) = self.initial_connection_window_size
            && !(65_535..=134_217_728).contains(&v)
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.http2.initial_connection_window_size must be in 65535..=134217728, got {v}"
            )));
        }
        if let Some(v) = self.max_frame_size
            && !(16_384..=16_777_215).contains(&v)
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.http2.max_frame_size must be in 16384..=16777215, got {v}"
            )));
        }
        if let Some(v) = self.max_send_buf_size
            && !(16_384..=16_777_216).contains(&v)
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.http2.max_send_buf_size must be in 16384..=16777216, got {v}"
            )));
        }
        Ok(())
    }
}

fn validate_quic_tuning(context: &str, tuning: &QuicTransportTuning) -> Result<(), Error> {
    if let Some(w) = tuning.send_window
        && !(65_536..=134_217_728).contains(&w)
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.quic.send_window must be in 65536..=134217728, got {w}"
        )));
    }
    if let Some(w) = tuning.receive_window
        && !(65_536..=134_217_728).contains(&w)
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.quic.receive_window must be in 65536..=134217728, got {w}"
        )));
    }
    if let Some(w) = tuning.stream_receive_window
        && !(65_536..=67_108_864).contains(&w)
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.quic.stream_receive_window must be in 65536..=67108864, got {w}"
        )));
    }
    if let Some(dg) = tuning.datagram_receive_buffer_size
        && !(1_200..=16_777_216).contains(&dg)
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.quic.datagram_receive_buffer_size must be in 1200..=16777216, got {dg}"
        )));
    }
    if let Some(dg) = tuning.datagram_send_buffer_size
        && !(1_200..=16_777_216).contains(&dg)
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.quic.datagram_send_buffer_size must be in 1200..=16777216, got {dg}"
        )));
    }
    for ns in tuning
        .moq_publish_namespaces
        .iter()
        .chain(tuning.moq_subscribe_namespaces.iter())
    {
        if ns.trim().is_empty() || ns.len() > 128 || ns.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(Error::ConfigValidation(format!(
                "{context}.quic contains invalid MoQ namespace '{ns}'"
            )));
        }
    }
    for spiffe in &tuning.moq_publish_spiffe_ids {
        if !spiffe.starts_with("spiffe://")
            || spiffe.len() > 256
            || spiffe.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.quic.moq_publish_spiffe_ids contains invalid SPIFFE ID '{spiffe}'"
            )));
        }
    }
    Ok(())
}

/// Listener transport protocol.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    /// Explicit plaintext HTTP/1.1 (typically for HTTPS redirect or internal networks).
    Http,
    /// TLS-terminated HTTPS (HTTP/1.1 + HTTP/2 over TLS 1.3 or opt-in safe TLS 1.2).
    Https,
}

/// Network listener specification.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct ListenerConfig {
    /// Unique listener identifier.
    pub id: String,
    /// Socket address to bind (`ip:port`; port `0` allowed for ephemeral test binds).
    pub bind: SocketAddr,
    /// Explicit protocol (`http` or `https`).
    pub protocol: ListenerProtocol,
    /// Referenced TLS profile name (required when `protocol = "https"`).
    #[serde(default)]
    pub tls_profile: Option<String>,
    /// Reject connections whose SNI does not match any configured certificate (default `true`).
    #[serde(default = "default_strict_sni")]
    pub strict_sni: bool,
    /// Certificate IDs attached to this listener (empty means all configured certificates).
    #[serde(default)]
    pub certificates: Vec<String>,
    /// Optional PEM trust bundle enabling mandatory inbound mutual TLS (client authentication).
    #[serde(default)]
    pub client_auth_trust_bundle: Option<PathBuf>,
    /// Optional PEM X.509 Certificate Revocation List (CRL) files checked during inbound mTLS
    /// handshakes (Nginx `ssl_crl` equivalent; requires `client_auth_trust_bundle`).
    #[serde(default)]
    pub client_auth_crl_files: Vec<PathBuf>,
    /// Enable Pure-Rust HTTP/3 (QUIC over UDP) alongside TCP HTTPS on this listener.
    #[serde(default)]
    pub enable_http3: bool,
    /// Require RFC 9000 QUIC Retry address validation before completing handshakes (recommended
    /// when serving large ML-DSA certificate flights over HTTP/3).
    #[serde(default)]
    pub quic_require_retry: bool,
    /// Expect `HAProxy` PROXY protocol v1 or v2 header on accepted TCP connections (strictly
    /// restricted to peers matching `server.trusted_proxies`, fail-closed otherwise).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Optional Unix domain socket path for client traffic listening alongside TCP (Unix only).
    #[serde(default)]
    pub unix_bind: Option<PathBuf>,
    /// Optional Unix file mode (octal, e.g. `0o660`) applied to `unix_bind` socket.
    #[serde(default)]
    pub unix_mode: Option<u32>,
    /// Low-level TCP socket tuning (`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`).
    ///
    /// Applied when GateAegis binds a fresh TCP listener socket; sockets inherited via systemd
    /// `LISTEN_FDS` preserve the socket options configured by the service manager.
    #[serde(default)]
    pub socket_options: SocketOptionsConfig,
    /// Optional HTTP/2 flow-control and framing tuning (`adaptive_window`, window sizes, frame size).
    #[serde(default)]
    pub http2: Http2TuningConfig,
    /// Optional QUIC / HTTP/3 transport tuning (`congestion_control = "bbr"`, flow-control windows).
    #[serde(default)]
    pub quic: QuicTransportTuning,
    /// Enable non-destructive TLS `ClientHello` JA4 + PQC capability fingerprinting (HTTPS only).
    #[serde(default)]
    pub enable_ja4: bool,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            client_auth_crl_files: Vec::new(),
            enable_http3: false,
            quic_require_retry: false,
            proxy_protocol: false,
            unix_bind: None,
            unix_mode: None,
            socket_options: SocketOptionsConfig::default(),
            http2: Http2TuningConfig::default(),
            quic: QuicTransportTuning::default(),
            enable_ja4: false,
        }
    }
}

/// Source of a TLS certificate chain and private key.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CertificateSource {
    /// PEM files on local storage.
    Files {
        /// Path to PEM certificate chain.
        certificate: PathBuf,
        /// Path to PEM private key (unencrypted or RFC 8018 PKCS#8 PBES2 encrypted).
        private_key: PathBuf,
        /// Optional passphrase file for encrypted PKCS#8 PEM private keys (`ssl_password_file`).
        #[serde(default)]
        private_key_password_file: Option<PathBuf>,
        /// Optional DER-encoded `OCSPResponse` staple file (`ssl_stapling_file`).
        #[serde(default)]
        ocsp_staple_file: Option<PathBuf>,
    },
    /// Automatic certificate issuance and renewal via a configured `[acme.<provider>]`.
    Acme {
        /// Referenced ACME provider identifier in `[acme]`.
        provider: String,
    },
}

/// Certificate entry bound to one or more SNI server names.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// Unique certificate identifier.
    pub id: String,
    /// Hostnames or single-label wildcards (`*.example.com`) matched via SNI.
    pub server_names: Vec<String>,
    /// Certificate material source.
    pub source: CertificateSource,
}

/// Action taken when a declarative route matches.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteAction {
    /// Delegate to the configured [`crate::ProxyHandler`].
    #[default]
    Default,
    /// Redirect plaintext HTTP requests to HTTPS (`301`, `302`, `307`, or `308`).
    RedirectHttps {
        /// HTTP redirect status code (default `308`).
        #[serde(default = "default_redirect_status")]
        status: u16,
    },
    /// Redirect matching requests to an arbitrary target URL or path (`return 301/302/303/307/308`).
    ///
    /// `location` supports `$scheme`, `$host`, `$http_host`, `$uri`, `$args`, and `$request_uri`.
    Redirect {
        /// HTTP redirect status code (`301`, `302`, `303`, `307`, or `308`; default `302`).
        #[serde(default = "default_temp_redirect_status")]
        status: u16,
        /// Target URL or relative path template.
        location: String,
    },
    /// Return a fixed static response (useful for health endpoints and maintenance pages).
    FixedResponse {
        /// HTTP status code (e.g. `200`, `503`).
        status: u16,
        /// Response body UTF-8 text.
        #[serde(default)]
        body: String,
        /// Content-Type header value (default `"text/plain; charset=utf-8"`).
        #[serde(default = "default_content_type")]
        content_type: String,
    },
    /// Reverse proxy matching requests to a named upstream cluster (`[[upstreams]]`).
    Proxy {
        /// Target upstream cluster identifier.
        upstream: String,
        /// Optional named RFC 9111 L1/L2 cache (`[caches.<id>]`) sitting in front of this upstream.
        #[serde(default)]
        cache: Option<String>,
    },
    /// Serve static files from a capability-confined (`cap-std`) directory root.
    StaticFiles {
        /// Document root directory.
        root: PathBuf,
        /// Directory index filename (default `"index.html"`).
        #[serde(default = "default_static_index")]
        index: String,
        /// Serve pre-compressed `.zst` / `.br` / `.gz` sibling files (default `true`).
        #[serde(default = "default_true")]
        precompressed: bool,
        /// Enable Pure-Rust dynamic `zstd` / `br` / `gzip` compression (default `true`).
        #[serde(default = "default_true")]
        dynamic_compression: bool,
        /// Directory listing format when no index file exists (`off` | `html` | `json`).
        #[serde(default)]
        autoindex: AutoIndexFormat,
        /// Per-route extension -> MIME type overrides merged over `server.mime_types`.
        #[serde(default)]
        mime_types: BTreeMap<String, String>,
        /// Per-route fallback MIME type overriding `server.default_type`.
        #[serde(default)]
        default_type: Option<String>,
    },
    /// Dispatch matching requests to a named FastCGI (PHP-FPM) upstream (`[[fastcgi_upstreams]]`).
    FastCgi {
        /// Target FastCGI upstream identifier.
        upstream: String,
        /// Document root directory confining `SCRIPT_FILENAME`.
        root: PathBuf,
        /// Optional directory index filename (e.g. `"index.php"`).
        #[serde(default)]
        index: Option<String>,
        /// Split `/script.php/extra` into `SCRIPT_NAME` + `PATH_INFO` (default `true`).
        #[serde(default = "default_true")]
        split_path_info: bool,
        /// When `true`, additionally verify `SCRIPT_FILENAME` exists as a regular file inside
        /// `root` using OS capability-confined opens (`cap-std`) before dispatching to PHP-FPM,
        /// blocking symlink escapes and TOCTOU on shared local storage (default `false` for
        /// remote TCP PHP-FPM containers where GateAegis cannot inspect the backend filesystem).
        #[serde(default)]
        verify_local_root: bool,
        /// Optional named RFC 9111 L1/L2 cache (`[caches.<id>]`) sitting in front of FastCGI
        /// (Nginx `fastcgi_cache` equivalent).
        #[serde(default)]
        cache: Option<String>,
    },
    /// Dispatch matching requests to a named uWSGI upstream (`[[uwsgi_upstreams]]`).
    Uwsgi {
        /// Target uWSGI upstream identifier.
        upstream: String,
        /// uWSGI wire protocol `modifier1` byte (default `0` = Python WSGI).
        #[serde(default)]
        modifier1: u8,
        /// uWSGI wire protocol `modifier2` byte (default `0`).
        #[serde(default)]
        modifier2: u8,
        /// Additional uWSGI parameters supporting `$var` expansion (Nginx `uwsgi_param`).
        #[serde(default)]
        params: BTreeMap<String, String>,
        /// Optional named RFC 9111 L1/L2 cache (`[caches.<id>]`) sitting in front of uWSGI
        /// (Nginx `uwsgi_cache` equivalent).
        #[serde(default)]
        cache: Option<String>,
    },
    /// Dispatch matching requests to a named SCGI 1.0 upstream (`[[scgi_upstreams]]`).
    Scgi {
        /// Target SCGI upstream identifier.
        upstream: String,
        /// Additional SCGI parameters supporting `$var` expansion (Nginx `scgi_param`).
        #[serde(default)]
        params: BTreeMap<String, String>,
        /// Optional named RFC 9111 L1/L2 cache (`[caches.<id>]`) sitting in front of SCGI
        /// (Nginx `scgi_cache` equivalent).
        #[serde(default)]
        cache: Option<String>,
    },
    /// Serve matching `GET`/`HEAD` requests directly from a named Memcached upstream
    /// (`[[memcached_upstreams]]`), returning `404` on miss for `error_page 404` fallback chaining.
    Memcached {
        /// Target Memcached upstream identifier.
        upstream: String,
        /// Key template supporting `$var` expansion (default `"$request_uri"`).
        #[serde(default = "default_memcached_key_template")]
        key_template: String,
        /// Default `Content-Type` header on cache hit (default `"application/octet-stream"`).
        #[serde(default = "default_memcached_content_type")]
        default_content_type: String,
        /// Optional bitmask matched against Memcached item flags to emit `Content-Encoding: gzip`
        /// (Nginx `memcached_gzip_flag` equivalent).
        #[serde(default)]
        gzip_flag: Option<u32>,
    },
}

fn default_memcached_key_template() -> String {
    "$request_uri".to_string()
}

fn default_memcached_content_type() -> String {
    "application/octet-stream".to_string()
}

/// Declarative RFC 9111 hierarchical L1 (memory) + L2 (disk) HTTP cache configuration.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// L1 in-memory maximum byte capacity (default 64 MiB).
    #[serde(default = "default_cache_memory_max_bytes")]
    pub memory_max_bytes: usize,
    /// Optional L2 persistent disk cache directory.
    #[serde(default)]
    pub disk_dir: Option<PathBuf>,
    /// L2 disk maximum byte capacity (default 1 GiB).
    #[serde(default = "default_cache_disk_max_bytes")]
    pub disk_max_bytes: u64,
    /// Maximum cached object size in bytes (default 10 MiB).
    #[serde(default = "default_cache_max_object_bytes")]
    pub max_object_bytes: usize,
    /// Enable non-shared-safe Collapsed Forwarding (default `true`).
    #[serde(default = "default_true")]
    pub collapsed_forwarding: bool,
    /// Enable Read-While-Writer streaming fan-out so concurrent followers receive video/live chunks
    /// as soon as they arrive from origin without waiting for EOF (default `true`).
    #[serde(default = "default_true")]
    pub read_while_writer: bool,
    /// Policy governing when cached entries are persisted to L2 disk (`always`, `never`, or
    /// `min_uses`; default `always`).
    #[serde(default)]
    pub l2_write_policy: CacheL2WritePolicy,
    /// Maximum secondary `Vary` variants retained per Primary Key (default `8`).
    #[serde(default = "default_max_vary_variants")]
    pub max_vary_variants: usize,
    /// Encrypt L2 disk cache files at rest using Pure-Rust ChaCha20-Poly1305 (default `false`).
    #[serde(default)]
    pub encrypt_l2_at_rest: bool,
    /// Optional path to a 32-byte raw or 64-character hex symmetric key file so encrypted L2
    /// cache entries persist across process restarts (requires `encrypt_l2_at_rest = true`).
    /// When omitted, an ephemeral OS-CSPRNG key is generated per process boot.
    #[serde(default)]
    pub l2_key_file: Option<PathBuf>,
    /// Optional HTTP upstream used for cache misses and revalidations (origin shield).
    /// Cache keys remain scoped to the route's selected upstream.
    #[serde(default)]
    pub origin_shield_upstream: Option<String>,
    /// Optional operator-owned absolute directory for durable cross-process purge events.
    /// Every process sharing this cache must point at the same local/shared directory.
    #[serde(default)]
    pub distributed_purge_dir: Option<PathBuf>,
}

/// Endpoint entry inside an HTTP/HTTPS upstream cluster.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamEndpointConfig {
    /// Target `ip:port` or `hostname:port`.
    pub addr: String,
    /// Relative load balancing weight (`>= 1`; default `1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Only receive traffic when all primary (non-backup) endpoints are unavailable (Nginx `backup`).
    #[serde(default)]
    pub backup: bool,
    /// Administratively exclude from traffic until re-enabled via reload or Admin API (Nginx `down`).
    #[serde(default)]
    pub down: bool,
    /// Linearly ramp effective weight from `1` up to `weight` over this duration in milliseconds
    /// after startup or health recovery (`0` disables slow start).
    #[serde(default)]
    pub slow_start_ms: u64,
}

/// Declarative HTTP/HTTPS reverse proxy upstream cluster (`[[upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Unique upstream cluster identifier.
    pub id: String,
    /// Transport scheme (`http` or `https`).
    #[serde(default)]
    pub scheme: UpstreamScheme,
    /// Explicit TLS SNI server name (required for `https` upstreams).
    #[serde(default)]
    pub sni_server_name: Option<String>,
    /// Referenced TLS profile name (required for `https` upstreams).
    #[serde(default)]
    pub tls_profile: Option<String>,
    /// PEM trust anchor bundle verifying the upstream server certificate.
    #[serde(default)]
    pub trust_bundle: Option<PathBuf>,
    /// Optional client certificate PEM file for upstream mutual TLS (mTLS).
    #[serde(default)]
    pub client_certificate: Option<PathBuf>,
    /// Optional client private key PEM file for upstream mutual TLS (mTLS).
    #[serde(default)]
    pub client_private_key: Option<PathBuf>,
    /// Permit private/loopback/link-local IP addresses (default `false` for SSRF defense).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Additional explicitly allowed outbound CIDRs when `allow_private_ips` is `false`.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Load balancing algorithm.
    #[serde(default)]
    pub lb_policy: LbPolicyKind,
    /// Consistent-hash key extractor (used when `lb_policy = "consistent_hash"`).
    #[serde(default)]
    pub consistent_hash_key: ConsistentHashKey,
    /// Desired upstream HTTP version (`h1`, `h2`, `auto`, `h3`, or `prefer_h3`).
    #[serde(default)]
    pub http_version: UpstreamHttpVersion,
    /// Optional upstream HTTP/2 flow-control and framing tuning (`adaptive_window`, window sizes).
    #[serde(default)]
    pub http2: Http2TuningConfig,
    /// Connection dial timeout in milliseconds (default `2000`).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Response header timeout in milliseconds (default `15000`).
    #[serde(default = "default_response_header_timeout_ms")]
    pub response_header_timeout_ms: u64,
    /// Streaming/SSE/WebSocket idle timeout in milliseconds (default `60000`).
    #[serde(default = "default_stream_idle_timeout_ms")]
    pub stream_idle_timeout_ms: u64,
    /// Maximum concurrent connections per endpoint (default `128`).
    #[serde(default = "default_max_conns_per_endpoint")]
    pub max_connections_per_endpoint: usize,
    /// Maximum queued requests waiting for an endpoint connection slot (default `256`).
    #[serde(default = "default_max_pending_requests")]
    pub max_pending_requests: usize,
    /// Retry and retry-budget settings.
    #[serde(default)]
    pub retry: RetryPolicyConfig,
    /// Optional adaptive concurrency, SLO feedback, priority queue, and deadline policy.
    #[serde(default)]
    pub adaptive: AdaptiveTrafficConfig,
    /// Optional active HTTP health check settings.
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Passive outlier ejection threshold (`0` disables; default `3`).
    #[serde(default = "default_passive_unhealthy_threshold")]
    pub passive_unhealthy_threshold: u32,
    /// Passive outlier ejection cooldown in milliseconds (default `10000`).
    #[serde(default = "default_passive_eject_ms")]
    pub passive_eject_ms: u64,
    /// Maximum percentage (`0..=100`, default `100`) of endpoints in this cluster that may be
    /// passively ejected simultaneously (panic protection against cascading cluster-wide ejection).
    #[serde(default = "default_max_ejection_percent")]
    pub max_ejection_percent: u8,
    /// When `true`, return `503 Service Unavailable` instead of failing open if all active-healthy
    /// endpoints are currently passively ejected (default `false`).
    #[serde(default)]
    pub ejection_fail_closed: bool,
    /// Optional cluster-wide circuit breaker (`Closed` / `Open` / `HalfOpen` + concurrency cap).
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Optional per-endpoint statistical outlier detection (rolling error rate & relative latency).
    #[serde(default)]
    pub outlier_detection: Option<OutlierDetectionConfig>,
    /// Validated outbound DNS cache TTL in milliseconds (default `2000`; Nginx `resolver` TTL).
    #[serde(default = "default_dns_ttl_ms")]
    pub dns_ttl_ms: u64,
    /// Optional RFC 2782 DNS SRV service name (e.g. `"_http._tcp.api.internal"`) for dynamic
    /// backend discovery (requires `dns_server`).
    #[serde(default)]
    pub srv_service: Option<String>,
    /// Optional UDP DNS server socket address queried for `srv_service` records.
    #[serde(default)]
    pub dns_server: Option<SocketAddr>,
    /// DNS SRV background refresh interval in seconds (default `30`).
    #[serde(default = "default_srv_refresh_secs")]
    pub srv_refresh_secs: u64,
    /// Optional HMAC-SHA256 signed sticky session cookie (`sticky cookie`).
    #[serde(default)]
    pub sticky_cookie: Option<StickyCookieConfig>,
    /// Optional outbound `HAProxy` PROXY protocol header version (`v1` or `v2`) written to fresh
    /// upstream TCP connections before TLS or HTTP bytes (Nginx `proxy_protocol on`).
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// Optional SPIFFE trust domains authorized on the upstream server's X.509-SVID URI SAN
    /// (HTTPS upstreams only; e.g. `["mesh.internal"]`).
    #[serde(default)]
    pub allowed_spiffe_trust_domains: Vec<String>,
    /// Optional exact SPIFFE workload IDs authorized on the upstream server's X.509-SVID URI SAN
    /// (HTTPS upstreams only; e.g. `["spiffe://mesh.internal/ns/prod/sa/api"]`).
    #[serde(default)]
    pub allowed_spiffe_ids: Vec<String>,
    /// Target backend endpoints (at least one required unless `srv_service` + `dns_server` are set).
    #[serde(default)]
    pub endpoints: Vec<UpstreamEndpointConfig>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: false,
            allowed_cidrs: Vec::new(),
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::ClientIp,
            http_version: UpstreamHttpVersion::Auto,
            http2: Http2TuningConfig::default(),
            connect_timeout_ms: default_connect_timeout_ms(),
            response_header_timeout_ms: default_response_header_timeout_ms(),
            stream_idle_timeout_ms: default_stream_idle_timeout_ms(),
            max_connections_per_endpoint: default_max_conns_per_endpoint(),
            max_pending_requests: default_max_pending_requests(),
            retry: RetryPolicyConfig::default(),
            adaptive: AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: default_passive_unhealthy_threshold(),
            passive_eject_ms: default_passive_eject_ms(),
            max_ejection_percent: default_max_ejection_percent(),
            ejection_fail_closed: false,
            circuit_breaker: None,
            outlier_detection: None,
            dns_ttl_ms: default_dns_ttl_ms(),
            srv_service: None,
            dns_server: None,
            srv_refresh_secs: default_srv_refresh_secs(),
            sticky_cookie: None,
            proxy_protocol: None,
            allowed_spiffe_trust_domains: Vec::new(),
            allowed_spiffe_ids: Vec::new(),
            endpoints: Vec::new(),
        }
    }
}

/// Declarative FastCGI (PHP-FPM) upstream (`[[fastcgi_upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FastCgiUpstreamConfig {
    /// Unique FastCGI upstream identifier.
    pub id: String,
    /// Target endpoint (`tcp:host:port`, `unix:/path/to.sock`, or `pipe:\\.\pipe\name`).
    pub endpoint: String,
    /// Permit private/loopback IPs for `tcp:` endpoints (default `false` for SSRF defense).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Additional explicitly allowed outbound CIDRs for `tcp:` endpoints.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Connect timeout in milliseconds (default `2000`).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// FastCGI execution/response timeout in milliseconds (default `30000`).
    #[serde(default = "default_fastcgi_response_timeout_ms")]
    pub response_timeout_ms: u64,
    /// Maximum concurrent FastCGI connections/requests (default `64`).
    #[serde(default = "default_fastcgi_max_connections")]
    pub max_connections: usize,
    /// Reuse persistent FastCGI connections (`FCGI_KEEP_CONN`; default `true`).
    #[serde(default = "default_true")]
    pub keep_conn: bool,
    /// Maximum CGI response header size in bytes (default `16384`).
    #[serde(default = "default_max_header_bytes")]
    pub max_response_header_bytes: usize,
    /// Maximum CGI response body size in bytes (default `67108864` = 64 MiB).
    #[serde(default = "default_fastcgi_max_body_bytes")]
    pub max_response_body_bytes: usize,
}

/// Virtual-server and HTTP behavior carried by an nginx migration.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // Independent nginx on/off directives.
pub struct NginxRouteConfig {
    /// Virtual server identifier shared by its locations and host aliases.
    pub server: String,
    /// Primary server name, used when the request supplies no host.
    #[serde(default)]
    pub server_name: String,
    /// Select this server for unrecognized hosts on the route's listener.
    #[serde(default)]
    pub default_server: bool,
    /// Server context used when no location matches.
    #[serde(default)]
    pub fallback: bool,
    /// Run the server return before matching locations.
    #[serde(default)]
    pub server_return: bool,
    /// Literal index names searched after the static action's first index.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub index_fallbacks: Vec<String>,
    /// Use the migrated nginx MIME table and gzip-only static representation negotiation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub static_representations: bool,
    /// Effective migrated `client_max_body_size`, capped by the server-wide limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    /// Default proxy Host, taken from the authority in `proxy_pass`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_host: Option<String>,
    /// Apply configured error pages to origin responses.
    #[serde(default)]
    pub proxy_intercept_errors: bool,
    /// Keep local redirects relative.
    #[serde(default)]
    pub relative_redirects: bool,
    /// Omit the listener port in absolute redirects.
    #[serde(default)]
    pub omit_redirect_port: bool,
    /// Use the primary server name in absolute redirects.
    #[serde(default)]
    pub server_name_in_redirect: bool,
}

/// Declarative routing rule.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Optional stable route identifier.
    #[serde(default)]
    pub id: Option<String>,
    /// Target listener identifier.
    pub listener: String,
    /// Expected HTTP `Host` / `:authority` (exact, `*.example.com`, or `*`).
    pub host: String,
    /// Optional virtual-server routing and HTTP behavior from nginx migration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nginx: Option<NginxRouteConfig>,
    /// Exact URL path match (Nginx `location = /path`; highest path priority).
    #[serde(default)]
    pub path_exact: Option<String>,
    /// Priority prefix URL path match that halts regex evaluation when longest (Nginx `location ^~ /prefix`).
    #[serde(default)]
    pub path_prefix_priority: Option<String>,
    /// Case-sensitive regular expression path match (Nginx `location ~ pattern`).
    #[serde(default)]
    pub path_regex: Option<String>,
    /// Case-insensitive regular expression path match (Nginx `location ~* pattern`).
    #[serde(default)]
    pub path_regex_ci: Option<String>,
    /// Longest-prefix URL path match (Nginx `location /prefix`).
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// URL path suffix match (e.g. `".php"`).
    #[serde(default)]
    pub path_suffix: Option<String>,
    /// Optional prefix stripped before forwarding to handlers/upstreams.
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// Treat `StaticFiles.root` as Nginx `alias` (automatically strip matched `path_prefix` /
    /// `path_prefix_priority` before resolving relative to `root`).
    #[serde(default)]
    pub alias: bool,
    /// Ordered `try_files` candidates for `StaticFiles` routes (e.g. `["$uri", "$uri/", "/index.html"]`
    /// or `["$uri", "$uri/", "/index.php?$args"]` or `["$uri", "=404"]`).
    #[serde(default)]
    pub try_files: Vec<String>,
    /// Ordered regex URL rewrite rules (Nginx `rewrite pattern replacement [flag]`).
    #[serde(default)]
    pub rewrites: Vec<RewriteRuleConfig>,
    /// Inject verified `Sec-GateAegis-*` TLS/PQC headers into the request (default `false`).
    #[serde(default)]
    pub propagate_pqc_headers: bool,
    /// Ordered IP/CIDR `allow`/`deny` access rules evaluated after `server.access_rules`.
    #[serde(default)]
    pub access_rules: Vec<IpAccessRule>,
    /// Permitted HTTP methods (Nginx `limit_except` equivalent; empty permits all methods).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Optional named GCRA rate limit policy (`[rate_limits.<id>]`) enforced before route execution.
    #[serde(default)]
    pub rate_limit: Option<String>,
    /// Optional named concurrent connection/request limiter (`[conn_limits.<id>]`, Nginx `limit_conn`).
    #[serde(default)]
    pub conn_limit: Option<String>,
    /// Optional per-response bandwidth cap in bytes/sec (Nginx `limit_rate`).
    #[serde(default)]
    pub limit_rate_bytes_per_sec: Option<u64>,
    /// Initial unthrottled byte allowance before `limit_rate_bytes_per_sec` activates (Nginx `limit_rate_after`).
    #[serde(default)]
    pub limit_rate_after_bytes: u64,
    /// Declarative response headers (Nginx `add_header`).
    #[serde(default)]
    pub add_headers: Vec<AddHeaderConfig>,
    /// Declarative HTTP trailers appended after response body completion (Nginx `add_trailer`).
    #[serde(default)]
    pub add_trailers: Vec<AddHeaderConfig>,
    /// Declarative `Expires` / `Cache-Control` directive (Nginx `expires`).
    #[serde(default)]
    pub expires: Option<ExpiresConfig>,
    /// Upstream request header overrides for `Proxy` routes (Nginx `proxy_set_header`; `""` removes).
    #[serde(default)]
    pub proxy_set_headers: BTreeMap<String, String>,
    /// Upstream response headers stripped before returning to clients (Nginx `proxy_hide_header`).
    #[serde(default)]
    pub proxy_hide_headers: Vec<String>,
    /// Upstream `Location` header prefix rewrites (Nginx `proxy_redirect`).
    #[serde(default)]
    pub proxy_redirect: Vec<RewritePrefixRule>,
    /// Upstream `Set-Cookie` `Domain=` rewrites (Nginx `proxy_cookie_domain`).
    #[serde(default)]
    pub proxy_cookie_domain: Vec<RewritePrefixRule>,
    /// Upstream `Set-Cookie` `Path=` rewrites (Nginx `proxy_cookie_path`).
    #[serde(default)]
    pub proxy_cookie_path: Vec<RewritePrefixRule>,
    /// Upstream `Set-Cookie` flag mutations (Nginx `proxy_cookie_flags`).
    #[serde(default)]
    pub proxy_cookie_flags: Vec<CookieFlagRule>,
    /// Per-route custom error pages keyed by HTTP status code string (`"400"`..=`"599"`),
    /// overriding `server.error_pages`.
    #[serde(default)]
    pub error_pages: BTreeMap<String, ErrorPageTarget>,
    /// Per-route declarative HTTP cache policy overrides (`proxy_cache_valid` / `bypass` /
    /// `no_cache` / custom `cache_key`) applied to cached `Proxy` and `FastCgi` routes.
    #[serde(default)]
    pub cache_rules: RouteCacheRules,
    /// Optional HTTP Basic authentication policy (`auth_basic` / `auth_basic_user_file`).
    #[serde(default)]
    pub auth_basic: Option<AuthBasicConfig>,
    /// Optional external subrequest authentication policy (`auth_request`).
    #[serde(default)]
    pub auth_request: Option<AuthRequestConfig>,
    /// Optional Pure-Rust JWT / JWKS authentication policy (`auth_jwt`).
    #[serde(default)]
    pub auth_jwt: Option<AuthJwtConfig>,
    /// Optional signed expiring URL verification policy (`secure_link`).
    #[serde(default)]
    pub secure_link: Option<SecureLinkConfig>,
    /// Optional prefix-scoped signed streaming cookie authorization (`signed_cookie`).
    #[serde(default)]
    pub signed_cookie: Option<SignedCookieConfig>,
    /// Optional media-ready CORS & Resource-Timing policy (`cors`).
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    /// Optional media streaming intelligence (`CMCD`/`CMSD`, RFC 9218 priority, MP4 seek).
    #[serde(default)]
    pub media: MediaStreamingConfig,
    /// Optional SPIFFE trust domains required on inbound mTLS client X.509-SVID URI SANs
    /// (e.g. `["mesh.internal"]`). Non-empty enforces mTLS client SPIFFE verification (`403`).
    #[serde(default)]
    pub allowed_spiffe_trust_domains: Vec<String>,
    /// Optional exact SPIFFE workload IDs required on inbound mTLS client X.509-SVID URI SANs
    /// (e.g. `["spiffe://mesh.internal/ns/prod/sa/frontend"]`).
    #[serde(default)]
    pub allowed_spiffe_ids: Vec<String>,
    /// Optional per-route dynamic response compression override (`zstd` / `br` / `gzip`).
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    /// Optional response body substitution rules (`sub_filter`).
    #[serde(default)]
    pub sub_filter: SubFilterConfig,
    /// RFC 8297 `103 Early Hints` `Link` preload values emitted on `2xx` responses (and as wire
    /// `103` frames on HTTP/3).
    #[serde(default)]
    pub early_hints: Vec<String>,
    /// Optional hotlink protection policy (`valid_referers`).
    #[serde(default)]
    pub valid_referers: Option<ValidReferersConfig>,
    /// Optional bounded fire-and-forget asynchronous traffic mirroring (`mirror`).
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    /// Optional custom variable name (populated by `[maps]`, `[geos]`, or `[split_clients]`, e.g.
    /// `"backend_pool"` or `"$backend_pool"`) whose non-empty runtime value dynamically overrides
    /// `RouteAction::Proxy.upstream` for canary / A-B routing.
    #[serde(default)]
    pub upstream_var: Option<String>,
    /// Ordered sandboxed WASM plugin identifiers (`[wasm_plugins.<id>]`) executed on matching
    /// requests and responses after core security, ACL, Auth, and Rate-Limit checks.
    #[serde(default)]
    pub wasm_plugins: Vec<String>,
    /// Optional per-route upstream response header timeout override in milliseconds
    /// (useful for LL-HLS blocking playlist reloads `_HLS_msn`/`_HLS_part` without lengthening
    /// timeouts on general API routes).
    ///
    /// Valid only on `RouteAction::Proxy` routes and applies to HTTP/1.1, HTTP/2, and gRPC
    /// proxied requests (WebSocket upgrades continue to use the upstream's default handshake
    /// timeout, and FastCGI routes use `FastCgiUpstreamConfig.response_timeout_ms`).
    #[serde(default)]
    pub response_header_timeout_ms: Option<u64>,
    /// Optional per-route access log override (set `enabled = false` for Nginx `access_log off`).
    #[serde(default)]
    pub access_log: Option<AccessLogConfig>,
    /// Action executed when this route matches.
    #[serde(default)]
    pub action: RouteAction,
}

/// Preflight check report returned by [`Config::preflight_check`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PreflightReport {
    /// Non-fatal operational/migration diagnostics collected across TLS profiles and certificates.
    pub diagnostics: Vec<CertDiagnostic>,
}

const fn default_graceful_shutdown_timeout_ms() -> u64 {
    30_000
}
const fn default_max_connections() -> usize {
    10_000
}
const fn default_max_handshakes() -> usize {
    256
}
const fn default_tls_handshake_timeout_ms() -> u64 {
    5_000
}
const fn default_header_read_timeout_ms() -> u64 {
    10_000
}
const fn default_idle_timeout_ms() -> u64 {
    60_000
}
const fn default_max_header_bytes() -> usize {
    16_384
}
const fn default_max_body_bytes() -> usize {
    10 * 1024 * 1024
}
const fn default_h2_max_concurrent_streams() -> u32 {
    128
}
const fn default_strict_sni() -> bool {
    true
}
const fn default_redirect_status() -> u16 {
    308
}
const fn default_temp_redirect_status() -> u16 {
    302
}
fn default_content_type() -> String {
    "text/plain; charset=utf-8".to_string()
}
const fn default_true() -> bool {
    true
}
const fn default_weight() -> u32 {
    1
}
const fn default_connect_timeout_ms() -> u64 {
    2_000
}
const fn default_response_header_timeout_ms() -> u64 {
    15_000
}
const fn default_stream_idle_timeout_ms() -> u64 {
    60_000
}
const fn default_max_conns_per_endpoint() -> usize {
    128
}
const fn default_max_pending_requests() -> usize {
    256
}
const fn default_passive_unhealthy_threshold() -> u32 {
    3
}
const fn default_passive_eject_ms() -> u64 {
    10_000
}
const fn default_max_ejection_percent() -> u8 {
    100
}
const fn default_dns_ttl_ms() -> u64 {
    2_000
}
const fn default_srv_refresh_secs() -> u64 {
    30
}
const fn default_fastcgi_response_timeout_ms() -> u64 {
    30_000
}
const fn default_fastcgi_max_connections() -> usize {
    64
}
const fn default_fastcgi_max_body_bytes() -> usize {
    64 * 1024 * 1024
}
fn default_static_index() -> String {
    "index.html".to_string()
}
const fn default_cache_memory_max_bytes() -> usize {
    64 * 1024 * 1024
}
const fn default_cache_disk_max_bytes() -> u64 {
    1024 * 1024 * 1024
}
const fn default_cache_max_object_bytes() -> usize {
    10 * 1024 * 1024
}
const fn default_max_vary_variants() -> usize {
    8
}

/// Partial TOML fragment loaded via top-level `include = [...]` globs.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFragment {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    tls_profiles: BTreeMap<String, TlsPolicySpec>,
    #[serde(default)]
    acme: BTreeMap<String, AcmeProviderConfig>,
    #[serde(default)]
    listeners: Vec<ListenerConfig>,
    #[serde(default)]
    certificates: Vec<CertificateConfig>,
    #[serde(default)]
    upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    fastcgi_upstreams: Vec<FastCgiUpstreamConfig>,
    #[serde(default)]
    uwsgi_upstreams: Vec<UwsgiUpstreamConfig>,
    #[serde(default)]
    scgi_upstreams: Vec<ScgiUpstreamConfig>,
    #[serde(default)]
    memcached_upstreams: Vec<MemcachedUpstreamConfig>,
    #[serde(default)]
    caches: BTreeMap<String, CacheConfig>,
    #[serde(default)]
    rate_limits: BTreeMap<String, RateLimitConfig>,
    #[serde(default)]
    conn_limits: BTreeMap<String, ConnLimitConfig>,
    #[serde(default)]
    maps: BTreeMap<String, MapConfig>,
    #[serde(default)]
    geos: BTreeMap<String, GeoConfig>,
    #[serde(default)]
    split_clients: BTreeMap<String, SplitClientsConfig>,
    #[serde(default)]
    wasm_plugins: BTreeMap<String, WasmPluginConfig>,
    #[serde(default)]
    routes: Vec<RouteConfig>,
    #[serde(default)]
    stream_upstreams: Vec<StreamUpstreamConfig>,
    #[serde(default)]
    stream_listeners: Vec<StreamListenerConfig>,
}

const MAX_INCLUDE_DEPTH: usize = 16;

/// Disk input budget for one load, including the root and every repeated inclusion.
/// This limits source data, not the heap used by TOML, compiled rules or certificates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigFileLimits {
    /// Maximum total bytes across the entire include tree.
    pub max_bytes: usize,
    /// Maximum total files scheduled in one load (root included).
    pub max_files: usize,
}

impl Default for ConfigFileLimits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_files: 4096,
        }
    }
}

struct ConfigLoader {
    remaining_bytes: usize,
    remaining_files: usize,
    ancestors: HashSet<PathBuf>,
}

fn file_limit_error() -> Error {
    Error::ConfigValidation(
        "config file count exceeds the load budget (including root and repeated includes)".into(),
    )
}

impl ConfigLoader {
    fn read(&mut self, path: &Path) -> Result<String, Error> {
        let io_error = |source| Error::Io {
            context: format!("reading config '{}'", path.display()),
            source,
        };
        let too_large = || {
            Error::ConfigValidation(format!(
                "config '{}' exceeds the remaining source byte budget ({})",
                path.display(),
                self.remaining_bytes
            ))
        };
        let file = std::fs::File::open(path).map_err(io_error)?;
        let limit = self.remaining_bytes as u64;
        let hint = file.metadata().map_or(0, |m| m.len());
        if hint > limit {
            return Err(too_large());
        }
        // Metadata is only a hint. Bound the read even if the file grows.
        let capacity = usize::try_from(hint.min(8 * 1024 * 1024)).unwrap_or(0);
        let mut text = String::with_capacity(capacity + 1);
        file.take(limit.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(io_error)?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(text.len())
            .ok_or_else(too_large)?;
        Ok(text)
    }
}

fn merge_entries<T>(
    target: &mut BTreeMap<String, T>,
    source: BTreeMap<String, T>,
    kind: &str,
    path: &Path,
) -> Result<(), Error> {
    use std::collections::btree_map::Entry;
    for (k, v) in source {
        match target.entry(k) {
            Entry::Vacant(slot) => {
                slot.insert(v);
            }
            Entry::Occupied(slot) => {
                return Err(Error::ConfigValidation(format!(
                    "duplicate {kind} '{}' included from '{}'",
                    slot.key(),
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// SHA-256 identity of the exact bytes of a single-file configuration.
pub fn config_digest(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    crate::signed_policy::encode_hex(&Sha256::digest(data))
}

impl Config {
    /// Returns an informational estimate based on maximum concurrency. This is
    /// separate from preflight diagnostics so an error-free report can stay empty.
    pub fn capacity_diagnostic(&self) -> CertDiagnostic {
        let limits = &self.limits;
        let connections = limits.max_connections as u128;
        let streams = connections * u128::from(limits.h2_max_concurrent_streams);
        let headers = streams
            .checked_mul(u128::from(
                u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX),
            ))
            .map_or_else(|| "exceeds u128".to_owned(), |n| n.to_string());
        let max_ja4 = if self.listeners.iter().any(|l| l.enable_ja4) {
            limits.max_connections.min(limits.max_handshakes) as u128
                * gateaegis_tls::MAX_JA4_CLIENT_HELLO_BYTES as u128
        } else {
            0
        };
        CertDiagnostic {
            severity: DiagnosticSeverity::Info,
            code: "CONFIGURED_CAPACITY",
            message: format!(
                "configured limits, not reserved memory or RSS: {connections} connections, {} handshakes, {streams} potential H2 streams, {headers} bytes if every H2 stream reaches the header limit, {max_ja4} bytes for concurrent JA4 prefixes",
                limits.max_handshakes
            ),
        }
    }

    /// Parses and semantically validates a TOML configuration string (does not expand `include`
    /// globs since no filesystem base path is available; reject non-empty `include` in string mode
    /// or use [`Self::load_file`]).
    pub fn from_toml_str(src: &str) -> Result<Self, Error> {
        let cfg: Self = toml::from_str(src).map_err(|err| Error::ConfigParse(err.to_string()))?;
        if !cfg.include.is_empty() {
            return Err(Error::ConfigValidation(
                "`include` requires loading from disk via Config::load_file".into(),
            ));
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads, parses, recursively expands `include` globs (with cycle detection and bounded depth),
    /// and semantically validates a `gateaegis.toml` file from disk.
    pub fn load_file(path: &Path) -> Result<Self, Error> {
        Self::load_file_with_limits(path, ConfigFileLimits::default())
    }

    /// Loads and validates a configuration under an explicit aggregate source budget.
    pub fn load_file_with_limits(path: &Path, limits: ConfigFileLimits) -> Result<Self, Error> {
        Self::load_file_with_source(path, limits).map(|(config, _)| config)
    }

    pub(crate) fn load_file_with_source(
        path: &Path,
        limits: ConfigFileLimits,
    ) -> Result<(Self, Option<String>), Error> {
        let mut loader = ConfigLoader {
            remaining_files: limits
                .max_files
                .checked_sub(1)
                .ok_or_else(file_limit_error)?,
            remaining_bytes: limits.max_bytes,
            ancestors: HashSet::new(),
        };
        let content = loader.read(path)?;
        let mut cfg: Self =
            toml::from_str(&content).map_err(|err| Error::ConfigParse(err.to_string()))?;
        let source = cfg
            .include
            .is_empty()
            .then(|| config_digest(content.as_bytes()));
        drop(content);
        if !cfg.include.is_empty() {
            let base_dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let canonical_root = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            loader.ancestors.insert(canonical_root);
            let root_includes = std::mem::take(&mut cfg.include);
            for pattern in &root_includes {
                cfg.load_include_pattern(base_dir, pattern, &mut loader, 1)?;
            }
        }
        cfg.validate()?;
        Ok((cfg, source))
    }

    fn load_include_pattern(
        &mut self,
        base_dir: &Path,
        pattern: &str,
        loader: &mut ConfigLoader,
        depth: usize,
    ) -> Result<(), Error> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(Error::ConfigValidation(format!(
                "config `include` exceeded maximum recursion depth ({MAX_INCLUDE_DEPTH}) at '{pattern}'"
            )));
        }
        let matched_files = expand_include_glob(base_dir, pattern, loader.remaining_files)?;
        // Reserve all siblings now. Nested glob expansion cannot oversubscribe the same budget.
        loader.remaining_files = loader
            .remaining_files
            .checked_sub(matched_files.len())
            .ok_or_else(file_limit_error)?;
        for file_path in matched_files {
            let canonical = std::fs::canonicalize(&file_path).unwrap_or_else(|_| file_path.clone());
            if !loader.ancestors.insert(canonical.clone()) {
                return Err(Error::ConfigValidation(format!(
                    "config `include` cycle or duplicate file detected: '{}'",
                    file_path.display()
                )));
            }
            let src = loader.read(&file_path)?;
            let frag: ConfigFragment = toml::from_str(&src)
                .map_err(|err| Error::ConfigParse(format!("{}: {err}", file_path.display())))?;
            drop(src);
            self.merge_fragment(&file_path, frag, loader, depth)?;
            loader.ancestors.remove(&canonical);
        }
        Ok(())
    }

    fn merge_fragment(
        &mut self,
        file_path: &Path,
        frag: ConfigFragment,
        loader: &mut ConfigLoader,
        depth: usize,
    ) -> Result<(), Error> {
        merge_entries(
            &mut self.tls_profiles,
            frag.tls_profiles,
            "tls_profile",
            file_path,
        )?;
        merge_entries(&mut self.acme, frag.acme, "acme provider", file_path)?;
        merge_entries(&mut self.caches, frag.caches, "cache", file_path)?;
        merge_entries(
            &mut self.rate_limits,
            frag.rate_limits,
            "rate_limit",
            file_path,
        )?;
        merge_entries(
            &mut self.conn_limits,
            frag.conn_limits,
            "conn_limit",
            file_path,
        )?;
        merge_entries(&mut self.maps, frag.maps, "map", file_path)?;
        merge_entries(&mut self.geos, frag.geos, "geo", file_path)?;
        merge_entries(
            &mut self.split_clients,
            frag.split_clients,
            "split_clients",
            file_path,
        )?;
        merge_entries(
            &mut self.wasm_plugins,
            frag.wasm_plugins,
            "wasm_plugin",
            file_path,
        )?;
        self.listeners.extend(frag.listeners);
        self.certificates.extend(frag.certificates);
        self.upstreams.extend(frag.upstreams);
        self.fastcgi_upstreams.extend(frag.fastcgi_upstreams);
        self.uwsgi_upstreams.extend(frag.uwsgi_upstreams);
        self.scgi_upstreams.extend(frag.scgi_upstreams);
        self.memcached_upstreams.extend(frag.memcached_upstreams);
        self.routes.extend(frag.routes);
        self.stream_upstreams.extend(frag.stream_upstreams);
        self.stream_listeners.extend(frag.stream_listeners);

        let frag_dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for nested in &frag.include {
            self.load_include_pattern(frag_dir, nested, loader, depth + 1)?;
        }
        Ok(())
    }

    /// Parses all configured `server.trusted_proxies` CIDRs.
    pub fn parsed_trusted_proxies(&self) -> Result<Vec<IpNet>, Error> {
        self.server
            .trusted_proxies
            .iter()
            .map(|cidr| IpNet::parse(cidr).map_err(Error::ConfigValidation))
            .collect()
    }

    /// Performs semantic validation without touching certificate files on disk.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_with_in_memory_overrides(&HashSet::new(), &HashSet::new(), &HashSet::new())
    }

    /// Performs semantic validation while permitting listeners to reference programmatic in-memory
    /// certificate IDs registered via [`crate::server::ServerBuilder::with_in_memory_certificate`]
    /// (H-7).
    pub fn validate_with_extra_cert_ids(
        &self,
        extra_cert_ids: &HashSet<&str>,
    ) -> Result<(), Error> {
        self.validate_with_in_memory_overrides(extra_cert_ids, &HashSet::new(), &HashSet::new())
    }

    /// Performs semantic validation while permitting programmatic in-memory certificate IDs and
    /// in-memory WASM plugin module IDs registered on [`crate::server::ServerBuilder`].
    pub fn validate_with_in_memory(
        &self,
        extra_cert_ids: &HashSet<&str>,
        extra_wasm_ids: &HashSet<&str>,
    ) -> Result<(), Error> {
        self.validate_with_in_memory_overrides(extra_cert_ids, extra_wasm_ids, &HashSet::new())
    }

    /// Performs semantic validation while permitting programmatic in-memory certificates,
    /// in-memory WASM plugin module IDs, AND in-memory listener client CA bundles (registered via
    /// [`crate::server::ServerBuilder::with_in_memory_listener_client_ca`]).
    pub fn validate_with_in_memory_overrides(
        &self,
        extra_cert_ids: &HashSet<&str>,
        extra_wasm_ids: &HashSet<&str>,
        extra_client_ca_listeners: &HashSet<&str>,
    ) -> Result<(), Error> {
        let mut method_rules = crate::method_rules::Rules::default();
        if let Some(admin) = &self.admin {
            admin.validate()?;
        }

        let _ = self.parsed_trusted_proxies()?;
        self.validate_server_section()?;
        for (id, methods) in &self.server.publication {
            method_rules.register(
                id,
                methods.iter().map(|(method, policy)| {
                    (
                        method.as_str(),
                        crate::method_rules::Roles {
                            header: policy.role_header.as_deref(),
                            preview: policy.preview_role.as_deref(),
                            allowed: None,
                        },
                    )
                }),
            )?;
        }
        self.validate_telemetry()?;
        for (id, methods) in &self.server.api_access {
            method_rules.register(
                id,
                methods.iter().map(|(method, policy)| {
                    (
                        method.as_str(),
                        crate::method_rules::Roles {
                            header: Some(policy.role_header.as_str()),
                            preview: None,
                            allowed: Some(&policy.roles),
                        },
                    )
                }),
            )?;
        }
        self.validate_limits()?;
        self.validate_tls_profiles()?;
        self.validate_acme_providers()?;
        let mut cert_ids = self.validate_certificates()?;
        cert_ids.extend(extra_cert_ids.iter().copied());
        let listener_ids = self.validate_listeners(&cert_ids, extra_client_ca_listeners)?;
        let upstream_ids = self.validate_upstreams()?;
        let fastcgi_ids = self.validate_fastcgi_upstreams()?;
        let uwsgi_ids = self.validate_uwsgi_upstreams()?;
        let scgi_ids = self.validate_scgi_upstreams()?;
        let memcached_ids = self.validate_memcached_upstreams()?;
        self.validate_caches_and_rate_limits(&upstream_ids)?;
        for (pid, pcfg) in &self.wasm_plugins {
            validate_wasm_plugin_config(pid, pcfg, extra_wasm_ids.contains(pid.as_str()))?;
        }
        let _ = CompiledTrafficEngine::compile(&self.geos, &self.maps, &self.split_clients)?;
        self.validate_routes(
            &listener_ids,
            &upstream_ids,
            &fastcgi_ids,
            &uwsgi_ids,
            &scgi_ids,
            &memcached_ids,
        )?;
        if let Some(inference) = &self.server.inference {
            inference.validate(self)?;
        }
        self.validate_proxy_buffers()?;
        let tls_profile_names: HashSet<&str> =
            self.tls_profiles.keys().map(String::as_str).collect();
        let wasm_plugin_ids: HashSet<&str> = self.wasm_plugins.keys().map(String::as_str).collect();
        validate_stream_config(
            &self.stream_upstreams,
            &self.stream_listeners,
            &tls_profile_names,
            &cert_ids,
            &listener_ids,
            &wasm_plugin_ids,
        )?;

        Ok(())
    }

    fn validate_proxy_buffers(&self) -> Result<(), Error> {
        for (id, policy) in &self.server.proxy_buffers {
            let Some(route) = self.routes.iter().find(|r| r.id.as_deref() == Some(id)) else {
                return Err(Error::ConfigParse(format!(
                    "server.proxy_buffers.{id} must reference an explicit route ID"
                )));
            };
            if !matches!(route.action, RouteAction::Proxy { .. })
                || self
                    .server
                    .inference
                    .as_ref()
                    .is_some_and(|c| c.routes.contains_key(id))
            {
                return Err(Error::ConfigParse(format!(
                    "server.proxy_buffers.{id} applies to ordinary HTTP proxy routes only"
                )));
            }
            if policy.request.is_none() && policy.response.is_none() {
                return Err(Error::ConfigParse(format!(
                    "server.proxy_buffers.{id} requires a request or response limit"
                )));
            }
            for (direction, limit) in [("request", policy.request), ("response", policy.response)] {
                if let Some(limit) = limit
                    && (!(1..=crate::body::MAX_HTTP_BUFFER_BYTES).contains(&limit.max_bytes)
                        || !(1..=3_600_000).contains(&limit.timeout_ms))
                {
                    return Err(Error::ConfigParse(format!(
                        "server.proxy_buffers.{id}.{direction} requires max_bytes from 1 to 67108864 and timeout_ms from 1 to 3600000"
                    )));
                }
            }
        }
        for route in &self.routes {
            if let Some(limit) = route.nginx.as_ref().and_then(|cfg| cfg.max_body_bytes)
                && !(1..=crate::body::MAX_HTTP_BUFFER_BYTES).contains(&limit)
            {
                return Err(Error::ConfigParse(
                    "routes.nginx.max_body_bytes must be from 1 to 67108864".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_server_section(&self) -> Result<(), Error> {
        crate::publication::validate(self)?;
        let _ = CompiledAccessList::compile(&self.server.access_rules)?;
        crate::api_access::validate(self)?;
        validate_add_headers("server.add_headers", &self.server.add_headers)?;
        validate_error_pages("server.error_pages", &self.server.error_pages)?;
        crate::continuity::validate(self)?;
        if let Some(log) = &self.server.access_log {
            validate_access_log("server.access_log", log)?;
        }
        crate::security_log::validate_destinations(self)?;
        validate_compression("server.compression", &self.server.compression)?;
        if let Some(receipts) = &self.server.receipts {
            receipts.validate(&self.routes)?;
        }
        Ok(())
    }

    fn validate_telemetry(&self) -> Result<(), Error> {
        let t = &self.telemetry;
        if t.sample_permille > 1000 {
            return Err(Error::ConfigValidation(format!(
                "telemetry.sample_permille {} must be in 0..=1000",
                t.sample_permille
            )));
        }
        if !t.enabled {
            return Ok(());
        }
        if t.service_name.trim().is_empty() {
            return Err(Error::ConfigValidation(
                "telemetry.service_name must not be empty when telemetry.enabled = true".into(),
            ));
        }
        if t.max_queue_size < 16 {
            return Err(Error::ConfigValidation(
                "telemetry.max_queue_size must be >= 16".into(),
            ));
        }
        if let Some(ep) = &t.otlp_endpoint {
            if !ep.starts_with("http://") && !ep.starts_with("https://") {
                return Err(Error::ConfigValidation(format!(
                    "telemetry.otlp_endpoint '{ep}' must start with 'http://' or 'https://'"
                )));
            }
            if ep.starts_with("https://") && t.trust_bundle.is_none() {
                return Err(Error::ConfigValidation(
                    "HTTPS telemetry.otlp_endpoint requires telemetry.trust_bundle (Pure-Rust Policy B)"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_acme_providers(&self) -> Result<(), Error> {
        for (id, prov) in &self.acme {
            if id.trim().is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(Error::ConfigValidation(format!(
                    "acme provider id '{id}' must be non-empty and contain only [A-Za-z0-9_-]"
                )));
            }
            if !prov.directory_url.starts_with("https://")
                && !prov.directory_url.starts_with("http://")
            {
                return Err(Error::ConfigValidation(format!(
                    "acme.{id}.directory_url must start with 'https://' or 'http://'"
                )));
            }
            if prov.contact_email.trim().is_empty() || !prov.contact_email.contains('@') {
                return Err(Error::ConfigValidation(format!(
                    "acme.{id}.contact_email must be a valid email address"
                )));
            }
            if prov.storage_dir.as_os_str().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "acme.{id}.storage_dir must not be empty"
                )));
            }
            if prov.renew_before_days == 0 {
                return Err(Error::ConfigValidation(format!(
                    "acme.{id}.renew_before_days must be >= 1"
                )));
            }
            if let Some(hook) = &prov.dns01_webhook_url {
                if !hook.starts_with("https://") && !hook.starts_with("http://") {
                    return Err(Error::ConfigValidation(format!(
                        "acme.{id}.dns01_webhook_url must start with 'https://' or 'http://'"
                    )));
                }
                if hook.starts_with("https://") && prov.trust_bundle.is_none() {
                    return Err(Error::ConfigValidation(format!(
                        "HTTPS acme.{id}.dns01_webhook_url requires acme.{id}.trust_bundle (Pure-Rust Policy B)"
                    )));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn validate_caches_and_rate_limits(&self, upstream_ids: &HashSet<&str>) -> Result<(), Error> {
        let mut seen_disk_dirs: std::collections::HashMap<PathBuf, String> =
            std::collections::HashMap::new();
        for (id, cache) in &self.caches {
            if id.trim().is_empty() {
                return Err(Error::ConfigValidation("cache id must not be empty".into()));
            }
            if cache.memory_max_bytes < 4096 || cache.max_object_bytes < 1024 {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' requires memory_max_bytes >= 4096 and max_object_bytes >= 1024"
                )));
            }
            if !(1..=32).contains(&cache.max_vary_variants) {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' max_vary_variants must be between 1 and 32"
                )));
            }
            if cache.l2_key_file.is_some() && !cache.encrypt_l2_at_rest {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' specifies l2_key_file without encrypt_l2_at_rest = true"
                )));
            }
            if cache.l2_key_file.is_some() && cache.disk_dir.is_none() {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' specifies l2_key_file without disk_dir"
                )));
            }
            if let Some(shield) = &cache.origin_shield_upstream
                && !upstream_ids.contains(shield.as_str())
            {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' origin_shield_upstream references unknown upstream '{shield}'"
                )));
            }
            if let Some(dir) = &cache.distributed_purge_dir {
                if !dir.is_absolute() {
                    return Err(Error::ConfigValidation(format!(
                        "cache '{id}' distributed_purge_dir must be absolute"
                    )));
                }
                let metadata = std::fs::symlink_metadata(dir).map_err(|source| Error::Io {
                    context: format!(
                        "checking cache '{id}' distributed_purge_dir '{}'",
                        dir.display()
                    ),
                    source,
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(Error::ConfigValidation(format!(
                        "cache '{id}' distributed_purge_dir must be an existing non-symlink directory"
                    )));
                }
            }
            if let CacheL2WritePolicy::MinUses { min_uses } = cache.l2_write_policy
                && min_uses == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "cache '{id}' l2_write_policy.min_uses must be >= 1"
                )));
            }
            if let Some(dir) = &cache.disk_dir {
                // On Windows, Win32 path parsing silently strips trailing ASCII dots and spaces
                // from path components (so `alias.` and `alias` collide on creation). Reject such
                // ambiguous segments explicitly during config validation.
                #[cfg(windows)]
                for comp in dir.components() {
                    if let std::path::Component::Normal(seg) = comp {
                        let s = seg.to_string_lossy();
                        if s.ends_with('.') || s.ends_with(' ') {
                            return Err(Error::ConfigValidation(format!(
                                "cache '{id}' disk_dir '{}' contains a Windows-ambiguous segment ending with '.' or ' '",
                                dir.display()
                            )));
                        }
                    }
                }
                let norm = crate::cache::canonical_dir_key(dir);
                if let Some(prev_id) = seen_disk_dirs.insert(norm, id.clone()) {
                    return Err(Error::ConfigValidation(format!(
                        "caches '{prev_id}' and '{id}' must not share the same disk_dir '{}'",
                        dir.display()
                    )));
                }
            }
        }
        for (id, rl) in &self.rate_limits {
            if id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "rate_limit id must not be empty".into(),
                ));
            }
            if rl.requests_per_second == 0 || rl.burst == 0 || rl.max_entries < 64 {
                return Err(Error::ConfigValidation(format!(
                    "rate_limit '{id}' requires requests_per_second >= 1, burst >= 1, and max_entries >= 64"
                )));
            }
            if let RateLimitKey::Header { name } = &rl.key
                && (name.trim().is_empty()
                    || http::HeaderName::from_bytes(name.as_bytes()).is_err())
            {
                return Err(Error::ConfigValidation(format!(
                    "rate_limit '{id}' header key '{name}' is not a valid HTTP header name"
                )));
            }
        }
        for (id, cl) in &self.conn_limits {
            if id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "conn_limit id must not be empty".into(),
                ));
            }
            if cl.max_concurrent == 0 || cl.max_entries < 64 {
                return Err(Error::ConfigValidation(format!(
                    "conn_limit '{id}' requires max_concurrent >= 1 and max_entries >= 64"
                )));
            }
            if !(400..=599).contains(&cl.status) || http::StatusCode::from_u16(cl.status).is_err() {
                return Err(Error::ConfigValidation(format!(
                    "conn_limit '{id}' status {} must be in 400..=599",
                    cl.status
                )));
            }
            if let RateLimitKey::Header { name } = &cl.key
                && (name.trim().is_empty()
                    || http::HeaderName::from_bytes(name.as_bytes()).is_err())
            {
                return Err(Error::ConfigValidation(format!(
                    "conn_limit '{id}' header key '{name}' is not a valid HTTP header name"
                )));
            }
        }
        Ok(())
    }

    fn validate_limits(&self) -> Result<(), Error> {
        validate_permit_count("limits.max_connections", self.limits.max_connections)?;
        validate_permit_count("limits.max_handshakes", self.limits.max_handshakes)?;
        if self.server.graceful_shutdown_timeout_ms == 0 {
            return Err(Error::ConfigValidation(
                "server.graceful_shutdown_timeout_ms must be greater than 0".into(),
            ));
        }
        if self.limits.max_connections == 0 {
            return Err(Error::ConfigValidation(
                "limits.max_connections must be greater than 0".into(),
            ));
        }
        if self.limits.max_handshakes == 0 {
            return Err(Error::ConfigValidation(
                "limits.max_handshakes must be greater than 0".into(),
            ));
        }
        if self.limits.tls_handshake_timeout_ms == 0 {
            return Err(Error::ConfigValidation(
                "limits.tls_handshake_timeout_ms must be greater than 0".into(),
            ));
        }
        if self.limits.header_read_timeout_ms == 0 {
            return Err(Error::ConfigValidation(
                "limits.header_read_timeout_ms must be greater than 0".into(),
            ));
        }
        if self.limits.idle_timeout_ms == 0 || self.limits.idle_timeout_ms >= (1u64 << 62) {
            return Err(Error::ConfigValidation(
                "limits.idle_timeout_ms must be between 1 and 2^62 - 1".into(),
            ));
        }
        if self.limits.max_header_bytes < 8192 {
            return Err(Error::ConfigValidation(
                "limits.max_header_bytes must be at least 8192".into(),
            ));
        }
        if self.limits.max_body_bytes == 0 {
            return Err(Error::ConfigValidation(
                "limits.max_body_bytes must be greater than 0".into(),
            ));
        }
        if self.limits.h2_max_concurrent_streams == 0 {
            return Err(Error::ConfigValidation(
                "limits.h2_max_concurrent_streams must be greater than 0".into(),
            ));
        }
        Ok(())
    }

    fn validate_tls_profiles(&self) -> Result<(), Error> {
        for (name, profile) in &self.tls_profiles {
            profile.to_tcp_policy().map_err(|err| {
                Error::ConfigValidation(format!("tls_profiles.{name} is invalid: {err}"))
            })?;
        }
        Ok(())
    }

    fn validate_certificates(&self) -> Result<HashSet<&str>, Error> {
        let mut cert_ids = HashSet::with_capacity(self.certificates.len());
        for cert in &self.certificates {
            if cert.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "certificate id must not be empty".into(),
                ));
            }
            if !cert_ids.insert(cert.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate certificate id '{}'",
                    cert.id
                )));
            }
            if cert.server_names.is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "certificate '{}' must declare at least one server_name",
                    cert.id
                )));
            }
            for name in &cert.server_names {
                gateaegis_tls::validate_server_name(name).map_err(|err| {
                    Error::ConfigValidation(format!(
                        "certificate '{}' has invalid server_name: {err}",
                        cert.id
                    ))
                })?;
            }
            if let CertificateSource::Acme { provider } = &cert.source {
                if !cert
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(Error::ConfigValidation(format!(
                        "ACME certificate id '{}' must contain only [A-Za-z0-9_-] to prevent storage filename collisions",
                        cert.id
                    )));
                }
                let Some(prov) = self.acme.get(provider) else {
                    return Err(Error::ConfigValidation(format!(
                        "certificate '{}' references unknown acme provider '{provider}'",
                        cert.id
                    )));
                };
                if cert.server_names.iter().any(|n| n.contains('*'))
                    && prov.challenge != AcmeChallengeType::Dns01
                {
                    return Err(Error::ConfigValidation(format!(
                        "ACME certificate '{}' wildcard server_names require `challenge = \"dns01\"` (HTTP-01 / TLS-ALPN-01 only support exact DNS hostnames)",
                        cert.id
                    )));
                }
            }
        }
        Ok(cert_ids)
    }

    #[allow(clippy::too_many_lines)]
    fn validate_listeners(
        &self,
        cert_ids: &HashSet<&str>,
        extra_client_ca_listeners: &HashSet<&str>,
    ) -> Result<HashSet<&str>, Error> {
        if self.listeners.is_empty() && self.stream_listeners.is_empty() {
            return Err(Error::ConfigValidation(
                "at least one listener or stream_listener must be configured".into(),
            ));
        }

        let mut listener_ids = HashSet::with_capacity(self.listeners.len());
        let mut bound_addrs = HashSet::with_capacity(self.listeners.len());
        let mut fixed_tcp_binds = FixedTcpBinds::default();
        for listener in &self.listeners {
            if listener.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "listener id must not be empty".into(),
                ));
            }
            if !listener_ids.insert(listener.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate listener id '{}'",
                    listener.id
                )));
            }
            if listener.bind.port() != 0 && !bound_addrs.insert(listener.bind) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate listener bind address '{}'",
                    listener.bind
                )));
            }
            fixed_tcp_binds.check(listener.bind, listener.socket_options.reuseport)?;

            if listener.proxy_protocol && self.server.trusted_proxies.is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' enables proxy_protocol = true without server.trusted_proxies (fail-closed against client IP spoofing)",
                    listener.id
                )));
            }
            if listener.socket_options.backlog == Some(0) {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' socket_options.backlog must be >= 1",
                    listener.id
                )));
            }
            if let Some(u) = &listener.unix_bind
                && u.as_os_str().is_empty()
            {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' unix_bind path must not be empty",
                    listener.id
                )));
            }

            if listener.quic.moq_alpn && !listener.enable_http3 {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' sets quic.moq_alpn = true without enable_http3 = true",
                    listener.id
                )));
            }
            let has_client_ca = listener.client_auth_trust_bundle.is_some()
                || extra_client_ca_listeners.contains(listener.id.as_str());
            if listener.quic.moq_require_mtls_for_publish && !has_client_ca {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' sets quic.moq_require_mtls_for_publish = true without client_auth_trust_bundle (or in-memory client CA)",
                    listener.id
                )));
            }
            if !listener.quic.moq_publish_spiffe_ids.is_empty() && !has_client_ca {
                return Err(Error::ConfigValidation(format!(
                    "listener '{}' sets quic.moq_publish_spiffe_ids without client_auth_trust_bundle (or in-memory client CA)",
                    listener.id
                )));
            }
            listener
                .socket_options
                .validate(&format!("listener '{}'", listener.id))
                .map_err(|err| Error::ConfigValidation(err.to_string()))?;
            validate_quic_tuning(&format!("listener '{}'", listener.id), &listener.quic)?;
            listener
                .http2
                .validate(&format!("listener '{}'", listener.id))?;

            match listener.protocol {
                ListenerProtocol::Http => {
                    if listener.tls_profile.is_some() {
                        return Err(Error::ConfigValidation(format!(
                            "plaintext HTTP listener '{}' must not set tls_profile",
                            listener.id
                        )));
                    }
                    if listener.enable_http3 || listener.quic_require_retry {
                        return Err(Error::ConfigValidation(format!(
                            "plaintext HTTP listener '{}' cannot enable HTTP/3 / QUIC",
                            listener.id
                        )));
                    }
                    if !listener.client_auth_crl_files.is_empty() || listener.enable_ja4 {
                        return Err(Error::ConfigValidation(format!(
                            "plaintext HTTP listener '{}' cannot set client_auth_crl_files or enable_ja4",
                            listener.id
                        )));
                    }
                }
                ListenerProtocol::Https => {
                    if !listener.client_auth_crl_files.is_empty()
                        && listener.client_auth_trust_bundle.is_none()
                    {
                        return Err(Error::ConfigValidation(format!(
                            "HTTPS listener '{}' sets client_auth_crl_files without client_auth_trust_bundle",
                            listener.id
                        )));
                    }
                    let Some(profile_name) = &listener.tls_profile else {
                        return Err(Error::ConfigValidation(format!(
                            "HTTPS listener '{}' must reference a tls_profile",
                            listener.id
                        )));
                    };
                    let Some(profile) = self.tls_profiles.get(profile_name) else {
                        return Err(Error::ConfigValidation(format!(
                            "HTTPS listener '{}' references unknown tls_profile '{profile_name}'",
                            listener.id
                        )));
                    };
                    if listener.enable_http3 {
                        profile.to_quic_policy().map_err(|err| {
                            Error::ConfigValidation(format!(
                                "HTTP/3 listener '{}' tls_profile '{profile_name}' is incompatible with QUIC: {err}",
                                listener.id
                            ))
                        })?;
                    }
                    for cert_id in &listener.certificates {
                        if !cert_ids.contains(cert_id.as_str()) {
                            return Err(Error::ConfigValidation(format!(
                                "HTTPS listener '{}' references unknown certificate '{cert_id}'",
                                listener.id
                            )));
                        }
                    }
                    // Reject attaching classical public ACME certificates to `pqc_strict` listeners.
                    if profile.policy == TlsProfileKind::PqcStrict {
                        let attached_acme = self.certificates.iter().any(|c| {
                            matches!(c.source, CertificateSource::Acme { .. })
                                && (listener.certificates.is_empty()
                                    || listener.certificates.contains(&c.id))
                        });
                        if attached_acme {
                            return Err(Error::ConfigValidation(format!(
                                "HTTPS listener '{}' uses pqc_strict (ML-DSA-65/87 only) and cannot use classical ACME certificates",
                                listener.id
                            )));
                        }
                    }
                }
            }
        }
        for listener in &self.stream_listeners {
            if listener.protocol == StreamProtocol::Tcp {
                fixed_tcp_binds.check(listener.bind, listener.socket_options.reuseport)?;
            }
        }
        Ok(listener_ids)
    }

    #[allow(clippy::too_many_lines)]
    fn validate_upstreams(&self) -> Result<HashSet<&str>, Error> {
        let mut ids = HashSet::with_capacity(self.upstreams.len());
        for up in &self.upstreams {
            if up.http_version.uses_quic() {
                let incompatible = if up.scheme != UpstreamScheme::Https {
                    Some("requires scheme = \"https\"")
                } else if up.proxy_protocol.is_some() {
                    Some("does not support outbound PROXY protocol")
                } else if up.health_check.is_some() {
                    Some("does not support TCP-based active health checks")
                } else {
                    None
                };
                if let Some(reason) = incompatible {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' HTTP/3 {reason}",
                        up.id
                    )));
                }
            }
            if up.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "upstream id must not be empty".into(),
                ));
            }
            if !ids.insert(up.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate upstream id '{}'",
                    up.id
                )));
            }
            if up.srv_service.is_some() != up.dns_server.is_some() {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' must set both srv_service and dns_server together",
                    up.id
                )));
            }
            if let Some(svc) = &up.srv_service {
                crate::traffic::encode_dns_srv_query(0, svc)?;
            }
            if up.dns_ttl_ms == 0 || up.srv_refresh_secs == 0 {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' dns_ttl_ms and srv_refresh_secs must be >= 1",
                    up.id
                )));
            }
            if let Some(sc) = &up.sticky_cookie {
                let _ = CompiledStickyCookie::compile(sc)?;
            }
            if up.endpoints.is_empty() && up.srv_service.is_none() {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' must declare at least one endpoint or configure srv_service + dns_server",
                    up.id
                )));
            }
            for ep in &up.endpoints {
                if ep.addr.trim().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' has an empty endpoint addr",
                        up.id
                    )));
                }
                if ep.weight == 0 {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' endpoint '{}' weight must be >= 1",
                        up.id, ep.addr
                    )));
                }
            }
            for cidr in &up.allowed_cidrs {
                IpNet::parse(cidr).map_err(|e| {
                    Error::ConfigValidation(format!(
                        "upstream '{}' invalid allowed_cidrs entry: {e}",
                        up.id
                    ))
                })?;
            }
            validate_permit_count(
                format_args!("upstream '{}'.max_connections_per_endpoint", up.id),
                up.max_connections_per_endpoint,
            )?;
            if up.connect_timeout_ms == 0
                || up.response_header_timeout_ms == 0
                || up.stream_idle_timeout_ms == 0
                || up.max_connections_per_endpoint == 0
                || up.max_pending_requests == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' timeouts and pool limits must be greater than 0",
                    up.id
                )));
            }
            if up.retry.retry_budget_percent > 100 {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' retry_budget_percent must be <= 100",
                    up.id
                )));
            }
            up.adaptive
                .validate(&format!("upstream '{}'", up.id))
                .map_err(Error::ConfigValidation)?;
            if up.adaptive.enabled
                && !up.adaptive.is_observation_only()
                && up.retry.total_timeout_ms == 0
            {
                return Err(Error::ConfigValidation(
                    "adaptive enforcement requires a positive retry total timeout".into(),
                ));
            }
            if up.adaptive.enabled
                && !up.adaptive.is_observation_only()
                && let Some(adaptive_budget) = up.adaptive.retry_budget_percent
                && adaptive_budget > up.retry.retry_budget_percent
            {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' adaptive.retry_budget_percent cannot exceed retry.retry_budget_percent",
                    up.id
                )));
            }
            up.http2.validate(&format!("upstream '{}'", up.id))?;
            if up.max_ejection_percent > 100 {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' max_ejection_percent must be <= 100",
                    up.id
                )));
            }
            if let Some(cb) = &up.circuit_breaker {
                if matches!(cb.max_concurrent_requests, Some(0)) {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' circuit_breaker.max_concurrent_requests must be >= 1",
                        up.id
                    )));
                }
                if !(1..=100).contains(&cb.error_rate_threshold_percent) {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' circuit_breaker.error_rate_threshold_percent must be in 1..=100",
                        up.id
                    )));
                }
                if cb.min_requests == 0
                    || cb.window_ms < 100
                    || cb.open_duration_ms < 100
                    || cb.half_open_max_probes == 0
                {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' circuit_breaker requires min_requests >= 1, half_open_max_probes >= 1, and window_ms/open_duration_ms >= 100",
                        up.id
                    )));
                }
            }
            if let Some(od) = &up.outlier_detection {
                if od.window_ms < 100 || od.min_requests == 0 || od.eject_duration_ms < 100 {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' outlier_detection requires min_requests >= 1 and window_ms/eject_duration_ms >= 100",
                        up.id
                    )));
                }
                if od.error_rate_threshold_percent > 100 {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' outlier_detection.error_rate_threshold_percent must be <= 100",
                        up.id
                    )));
                }
                if od.latency_multiplier_tenths > 0 && od.latency_multiplier_tenths < 10 {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' outlier_detection.latency_multiplier_tenths must be 0 (disabled) or >= 10 (1.0x)",
                        up.id
                    )));
                }
            }
            if up.client_certificate.is_some() != up.client_private_key.is_some() {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' must set both client_certificate and client_private_key together",
                    up.id
                )));
            }
            if (!up.allowed_spiffe_trust_domains.is_empty() || !up.allowed_spiffe_ids.is_empty())
                && up.scheme != UpstreamScheme::Https
            {
                return Err(Error::ConfigValidation(format!(
                    "upstream '{}' SPIFFE authorization requires scheme = \"https\"",
                    up.id
                )));
            }
            validate_spiffe_policy_lists(
                format_args!("upstream '{}'", up.id),
                &up.allowed_spiffe_trust_domains,
                &up.allowed_spiffe_ids,
            )?;
            if up.scheme == UpstreamScheme::Https {
                let Some(profile_name) = &up.tls_profile else {
                    return Err(Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' must reference a tls_profile",
                        up.id
                    )));
                };
                if !self.tls_profiles.contains_key(profile_name) {
                    return Err(Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' references unknown tls_profile '{profile_name}'",
                        up.id
                    )));
                }
                if up.http_version.uses_quic() {
                    self.tls_profiles[profile_name]
                        .to_quic_policy()
                        .map_err(|err| {
                            Error::ConfigValidation(format!(
                                "upstream '{}' HTTP/3 TLS profile: {err}",
                                up.id
                            ))
                        })?;
                }
                let Some(sni) = &up.sni_server_name else {
                    return Err(Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' must declare sni_server_name",
                        up.id
                    )));
                };
                gateaegis_tls::parse_sni_server_name(sni).map_err(|err| {
                    Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' invalid sni_server_name: {err}",
                        up.id
                    ))
                })?;
            }
            if let Some(hc) = &up.health_check {
                if !hc.path.starts_with('/') {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' health_check.path must start with '/'",
                        up.id
                    )));
                }
                let uri = hc.path.parse::<http::Uri>().map_err(|err| {
                    Error::ConfigValidation(format!(
                        "upstream '{}' health_check.path '{}' is not a valid URI: {err}",
                        up.id, hc.path
                    ))
                })?;
                if uri.scheme().is_some() || uri.authority().is_some() {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' health_check.path '{}' must be origin-form without scheme/authority",
                        up.id, hc.path
                    )));
                }
                if hc.interval_ms == 0 || hc.timeout_ms == 0 {
                    return Err(Error::ConfigValidation(format!(
                        "upstream '{}' health_check interval_ms and timeout_ms must be > 0",
                        up.id
                    )));
                }
            }
        }
        Ok(ids)
    }

    fn validate_fastcgi_upstreams(&self) -> Result<HashSet<&str>, Error> {
        let mut ids = HashSet::with_capacity(self.fastcgi_upstreams.len());
        for fcgi in &self.fastcgi_upstreams {
            if fcgi.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "fastcgi_upstream id must not be empty".into(),
                ));
            }
            if !ids.insert(fcgi.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate fastcgi_upstream id '{}'",
                    fcgi.id
                )));
            }
            FastCgiEndpoint::parse(&fcgi.endpoint)?;
            for cidr in &fcgi.allowed_cidrs {
                IpNet::parse(cidr).map_err(|e| {
                    Error::ConfigValidation(format!(
                        "fastcgi_upstream '{}' invalid allowed_cidrs entry: {e}",
                        fcgi.id
                    ))
                })?;
            }
            validate_permit_count(
                format_args!("fastcgi_upstream '{}'.max_connections", fcgi.id),
                fcgi.max_connections,
            )?;
            if fcgi.connect_timeout_ms == 0
                || fcgi.response_timeout_ms == 0
                || fcgi.max_connections == 0
                || fcgi.max_response_header_bytes < 1024
                || fcgi.max_response_body_bytes == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "fastcgi_upstream '{}' limits and timeouts must be positive",
                    fcgi.id
                )));
            }
        }
        Ok(ids)
    }

    fn validate_uwsgi_upstreams(&self) -> Result<HashSet<&str>, Error> {
        let mut ids = HashSet::with_capacity(self.uwsgi_upstreams.len());
        for up in &self.uwsgi_upstreams {
            if up.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "uwsgi_upstream id must not be empty".into(),
                ));
            }
            if !ids.insert(up.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate uwsgi_upstream id '{}'",
                    up.id
                )));
            }
            FastCgiEndpoint::parse(&up.endpoint)?;
            for cidr in &up.allowed_cidrs {
                IpNet::parse(cidr).map_err(|e| {
                    Error::ConfigValidation(format!(
                        "uwsgi_upstream '{}' invalid allowed_cidrs entry: {e}",
                        up.id
                    ))
                })?;
            }
            validate_permit_count(
                format_args!("uwsgi_upstream '{}'.max_connections", up.id),
                up.max_connections,
            )?;
            if up.connect_timeout_ms == 0
                || up.response_timeout_ms == 0
                || up.max_connections == 0
                || up.max_response_header_bytes < 1024
                || up.max_response_body_bytes == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "uwsgi_upstream '{}' limits and timeouts must be positive",
                    up.id
                )));
            }
        }
        Ok(ids)
    }

    fn validate_scgi_upstreams(&self) -> Result<HashSet<&str>, Error> {
        let mut ids = HashSet::with_capacity(self.scgi_upstreams.len());
        for up in &self.scgi_upstreams {
            if up.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "scgi_upstream id must not be empty".into(),
                ));
            }
            if !ids.insert(up.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate scgi_upstream id '{}'",
                    up.id
                )));
            }
            FastCgiEndpoint::parse(&up.endpoint)?;
            for cidr in &up.allowed_cidrs {
                IpNet::parse(cidr).map_err(|e| {
                    Error::ConfigValidation(format!(
                        "scgi_upstream '{}' invalid allowed_cidrs entry: {e}",
                        up.id
                    ))
                })?;
            }
            validate_permit_count(
                format_args!("scgi_upstream '{}'.max_connections", up.id),
                up.max_connections,
            )?;
            if up.connect_timeout_ms == 0
                || up.response_timeout_ms == 0
                || up.max_connections == 0
                || up.max_response_header_bytes < 1024
                || up.max_response_body_bytes == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "scgi_upstream '{}' limits and timeouts must be positive",
                    up.id
                )));
            }
        }
        Ok(ids)
    }

    fn validate_memcached_upstreams(&self) -> Result<HashSet<&str>, Error> {
        let mut ids = HashSet::with_capacity(self.memcached_upstreams.len());
        for up in &self.memcached_upstreams {
            if up.id.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "memcached_upstream id must not be empty".into(),
                ));
            }
            if !ids.insert(up.id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "duplicate memcached_upstream id '{}'",
                    up.id
                )));
            }
            FastCgiEndpoint::parse(&up.endpoint)?;
            for cidr in &up.allowed_cidrs {
                IpNet::parse(cidr).map_err(|e| {
                    Error::ConfigValidation(format!(
                        "memcached_upstream '{}' invalid allowed_cidrs entry: {e}",
                        up.id
                    ))
                })?;
            }
            validate_permit_count(
                format_args!("memcached_upstream '{}'.max_connections", up.id),
                up.max_connections,
            )?;
            if up.connect_timeout_ms == 0
                || up.response_timeout_ms == 0
                || up.max_connections == 0
                || up.max_response_body_bytes == 0
            {
                return Err(Error::ConfigValidation(format!(
                    "memcached_upstream '{}' limits and timeouts must be positive",
                    up.id
                )));
            }
        }
        Ok(ids)
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn validate_routes(
        &self,
        listener_ids: &HashSet<&str>,
        upstream_ids: &HashSet<&str>,
        fastcgi_ids: &HashSet<&str>,
        uwsgi_ids: &HashSet<&str>,
        scgi_ids: &HashSet<&str>,
        memcached_ids: &HashSet<&str>,
    ) -> Result<(), Error> {
        let mut route_ids: HashSet<Cow<'_, str>> = HashSet::with_capacity(self.routes.len());
        let mut listener_modes = BTreeMap::new();
        let mut nginx_defaults = BTreeMap::new();
        let mut nginx_contexts = HashSet::new();
        for (idx, route) in self.routes.iter().enumerate() {
            let effective_id = match &route.id {
                Some(id) => {
                    if id.trim().is_empty() {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].id must not be empty"
                        )));
                    }
                    Cow::Borrowed(id.as_str())
                }
                None => Cow::Owned(format!("route_{idx}")),
            };
            // Check effective ID (including synthesized `route_{idx}`) to eliminate collisions
            // between explicit IDs and anonymous StaticFiles mounts (H-2).
            if !route_ids.insert(effective_id) {
                let effective_id = route
                    .id
                    .as_ref()
                    .map_or_else(|| format!("route_{idx}"), Clone::clone);
                return Err(Error::ConfigValidation(format!(
                    "duplicate or colliding route id '{effective_id}'"
                )));
            }
            if !listener_ids.contains(route.listener.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] references unknown listener '{}'",
                    route.listener
                )));
            }
            if route.host.trim().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] host must not be empty"
                )));
            }
            let migrated = route.nginx.is_some();
            if listener_modes
                .insert(&route.listener, migrated)
                .is_some_and(|mode| mode != migrated)
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] cannot mix nginx virtual servers and native routes on one listener"
                )));
            }
            if route.host.trim() != "*" {
                let name = if migrated {
                    route.host.strip_prefix("*.").unwrap_or(&route.host)
                } else {
                    &route.host
                };
                gateaegis_tls::validate_server_name(name).map_err(|err| {
                    Error::ConfigValidation(format!("route[{idx}] has invalid host: {err}"))
                })?;
            }
            if let Some(nginx) = &route.nginx {
                let invalid_context = (nginx.fallback || nginx.server_return)
                    && !nginx_contexts.insert((
                        &route.listener,
                        &nginx.server,
                        normalize_route_host(&route.host),
                    ));
                let conflicting_default = nginx.default_server
                    && nginx_defaults
                        .insert(&route.listener, &nginx.server)
                        .is_some_and(|server| server != &nginx.server);
                if nginx.server.trim().is_empty() || invalid_context || conflicting_default {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] has an invalid or conflicting nginx server context/default"
                    )));
                }
                if let Some(host) = &nginx.proxy_host
                    && (host.parse::<http::uri::Authority>().is_err()
                        || host.contains('@')
                        || !matches!(route.action, RouteAction::Proxy { .. }))
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].nginx.proxy_host must be a valid upstream authority on a proxy route"
                    )));
                }
                for index in &nginx.index_fallbacks {
                    crate::fastcgi::validate_safe_fs_segment(index).map_err(|err| {
                        Error::ConfigValidation(format!(
                            "route[{idx}] invalid nginx index candidate: {err}"
                        ))
                    })?;
                }
            }

            let matcher_count = usize::from(route.path_exact.is_some())
                + usize::from(route.path_prefix_priority.is_some())
                + usize::from(route.path_regex.is_some())
                + usize::from(route.path_regex_ci.is_some())
                + usize::from(route.path_prefix.is_some())
                + usize::from(route.path_suffix.is_some());
            if matcher_count > 1 {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] may specify at most one of path_exact, path_prefix_priority, path_regex, path_regex_ci, path_prefix, or path_suffix"
                )));
            }
            if let Some(exact) = &route.path_exact
                && !exact.starts_with('/')
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].path_exact must start with '/'"
                )));
            }
            if let Some(prefix_prio) = &route.path_prefix_priority
                && !prefix_prio.starts_with('/')
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].path_prefix_priority must start with '/'"
                )));
            }
            if let Some(pat) = &route.path_regex {
                let _ = compile_bounded_regex(pat, false)?;
            }
            if let Some(pat) = &route.path_regex_ci {
                let _ = compile_bounded_regex(pat, true)?;
            }
            if let Some(prefix) = &route.path_prefix
                && !prefix.starts_with('/')
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].path_prefix must start with '/'"
                )));
            }
            if let Some(suffix) = &route.path_suffix
                && suffix.is_empty()
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].path_suffix must not be empty"
                )));
            }
            if let Some(strip) = &route.strip_prefix
                && !strip.starts_with('/')
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].strip_prefix must start with '/'"
                )));
            }
            for rw in &route.rewrites {
                let _ = CompiledRewriteRule::compile(rw)?;
            }
            for item in &route.try_files {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].try_files must not contain empty entries"
                    )));
                }
                if let Some(code_str) = trimmed.strip_prefix('=') {
                    let code = code_str.parse::<u16>().map_err(|_| {
                        Error::ConfigValidation(format!(
                            "route[{idx}].try_files invalid status code '{trimmed}'"
                        ))
                    })?;
                    if !(200..=599).contains(&code) || http::StatusCode::from_u16(code).is_err() {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].try_files status {code} must be in 200..=599"
                        )));
                    }
                }
            }
            let _ = CompiledAccessList::compile(&route.access_rules)?;
            for pid in &route.wasm_plugins {
                if !self.wasm_plugins.contains_key(pid) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown wasm_plugin '{pid}'"
                    )));
                }
            }
            for m in &route.allowed_methods {
                if m.trim().is_empty() || http::Method::from_bytes(m.trim().as_bytes()).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].allowed_methods contains invalid HTTP method '{m}'"
                    )));
                }
            }
            if let Some(cl_id) = &route.conn_limit
                && !self.conn_limits.contains_key(cl_id)
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] references unknown conn_limit '{cl_id}'"
                )));
            }
            validate_add_headers(format_args!("route[{idx}].add_headers"), &route.add_headers)?;
            validate_add_headers(
                format_args!("route[{idx}].add_trailers"),
                &route.add_trailers,
            )?;
            for name in route.proxy_set_headers.keys() {
                if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].proxy_set_headers invalid header name '{name}'"
                    )));
                }
            }
            for name in &route.proxy_hide_headers {
                if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].proxy_hide_headers invalid header name '{name}'"
                    )));
                }
            }
            validate_error_pages(format_args!("route[{idx}].error_pages"), &route.error_pages)?;
            if let Some(log) = &route.access_log {
                validate_access_log(format_args!("route[{idx}].access_log"), log)?;
            }
            if let RouteAction::RedirectHttps { status } = route.action
                && !matches!(status, 301 | 302 | 307 | 308)
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] redirect_https status {status} must be 301, 302, 307, or 308"
                )));
            }
            if let RouteAction::Redirect { status, location } = &route.action {
                if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] redirect status {status} must be 301, 302, 303, 307, or 308"
                    )));
                }
                if location.trim().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] redirect location must not be empty"
                    )));
                }
            }
            if let RouteAction::FixedResponse {
                status,
                content_type,
                ..
            } = &route.action
            {
                if !(200..=599).contains(status) || http::StatusCode::from_u16(*status).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] fixed_response status {status} must be a valid final status in 200..=599"
                    )));
                }
                if http::HeaderValue::from_str(content_type).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] fixed_response content_type is not a valid HTTP header value"
                    )));
                }
            }
            if let Some(rl_id) = &route.rate_limit
                && !self.rate_limits.contains_key(rl_id)
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}] references unknown rate_limit '{rl_id}'"
                )));
            }
            if let RouteAction::Proxy { upstream, cache } = &route.action {
                if !upstream_ids.contains(upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown upstream '{upstream}'"
                    )));
                }
                if let Some(cache_id) = cache
                    && !self.caches.contains_key(cache_id)
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown cache '{cache_id}'"
                    )));
                }
            }
            if let RouteAction::StaticFiles { root, index, .. } = &route.action {
                if root.as_os_str().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] static_files root must not be empty"
                    )));
                }
                validate_safe_fs_segment(index).map_err(|err| {
                    Error::ConfigValidation(format!(
                        "route[{idx}] static_files index '{index}' is unsafe: {err}"
                    ))
                })?;
            }
            if let Some(ms) = route.response_header_timeout_ms {
                if !matches!(route.action, RouteAction::Proxy { .. }) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].response_header_timeout_ms is only supported on Proxy routes (FastCGI uses fastcgi_upstreams.response_timeout_ms)"
                    )));
                }
                if !(1..=600_000).contains(&ms) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].response_header_timeout_ms must be in 1..=600000, got {ms}"
                    )));
                }
            }
            if !route.cache_rules.ignore_query_params.is_empty()
                && !route.cache_rules.keep_query_params.is_empty()
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].cache_rules cannot set both ignore_query_params and keep_query_params"
                )));
            }
            if route.cache_rules.key_template.is_some()
                && (!route.cache_rules.ignore_query_params.is_empty()
                    || !route.cache_rules.keep_query_params.is_empty())
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].cache_rules cannot combine key_template with ignore_query_params or keep_query_params (key_template overrides query normalization)"
                )));
            }
            for param in route
                .cache_rules
                .ignore_query_params
                .iter()
                .chain(route.cache_rules.keep_query_params.iter())
            {
                if param.trim().is_empty() || param.contains('&') || param.contains('=') {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].cache_rules contains invalid query parameter name '{param}'"
                    )));
                }
            }
            if let Some(slice_size) = route.cache_rules.slice_size
                && !(64 * 1024..=16 * 1024 * 1024).contains(&slice_size)
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].cache_rules.slice_size must be in 65536..=16777216, got {slice_size}"
                )));
            }
            if let Some(sc) = &route.signed_cookie {
                if sc.secret.is_empty() || sc.cookie_name.trim().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].signed_cookie requires non-empty secret and cookie_name"
                    )));
                }
                if !(400..=599).contains(&sc.expired_status) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].signed_cookie.expired_status must be 400..=599"
                    )));
                }
            }
            if let Some(cors) = &route.cors {
                validate_cors_config(&format!("route[{idx}]"), cors)?;
            }
            route.media.validate(&format!("route[{idx}]"))?;
            for status_key in route.cache_rules.valid_statuses.keys() {
                let valid = status_key.eq_ignore_ascii_case("any")
                    || status_key
                        .parse::<u16>()
                        .is_ok_and(|c| (200..=599).contains(&c));
                if !valid {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].cache_rules.valid_statuses invalid key '{status_key}' (expected 'any' or HTTP status 200..=599)"
                    )));
                }
            }
            if let Some(ab) = &route.auth_basic {
                if ab.users.is_empty() && ab.htpasswd_file.is_none() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_basic requires at least one user or htpasswd_file"
                    )));
                }
                for (user, hash) in &ab.users {
                    if user.trim().is_empty() || user.contains(':') {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_basic invalid username '{user}'"
                        )));
                    }
                    let _ = crate::auth::validate_password_hash_format(hash)?;
                }
                if let Some(hdr) = &ab.user_header {
                    let hname = http::HeaderName::from_bytes(hdr.as_bytes()).map_err(|_| {
                        Error::ConfigValidation(format!(
                            "route[{idx}].auth_basic invalid user_header '{hdr}'"
                        ))
                    })?;
                    if crate::auth::is_reserved_auth_output_header(hname.as_str()) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_basic.user_header '{hdr}' cannot target a reserved protocol or GateAegis header"
                        )));
                    }
                }
            }
            if let Some(ar) = &route.auth_request {
                if !upstream_ids.contains(ar.upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_request references unknown upstream '{}'",
                        ar.upstream
                    )));
                }
                if !ar.uri.starts_with('/') {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_request.uri must start with '/'"
                    )));
                }
                if http::Method::from_bytes(ar.method.trim().as_bytes()).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_request invalid method '{}'",
                        ar.method
                    )));
                }
                for hdr in &ar.copy_headers {
                    let hname = http::HeaderName::from_bytes(hdr.as_bytes()).map_err(|_| {
                        Error::ConfigValidation(format!(
                            "route[{idx}].auth_request invalid copy_headers entry '{hdr}'"
                        ))
                    })?;
                    if crate::auth::is_reserved_auth_output_header(hname.as_str()) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_request.copy_headers '{hdr}' cannot target a reserved protocol or GateAegis header"
                        )));
                    }
                }
            }
            if let Some(jwt) = &route.auth_jwt {
                if jwt.allowed_algorithms.is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_jwt.allowed_algorithms must not be empty"
                    )));
                }
                if jwt.jwks_json.is_none() && jwt.jwks_file.is_none() && jwt.jwks_upstream.is_none()
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].auth_jwt requires jwks_json, jwks_file, or jwks_upstream"
                    )));
                }
                for hdr in jwt.forward_claims.values() {
                    let hname = http::HeaderName::from_bytes(hdr.as_bytes()).map_err(|_| {
                        Error::ConfigValidation(format!(
                            "route[{idx}].auth_jwt invalid forward_claims header '{hdr}'"
                        ))
                    })?;
                    if crate::auth::is_reserved_auth_output_header(hname.as_str()) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_jwt.forward_claims '{hdr}' cannot target a reserved protocol or GateAegis header"
                        )));
                    }
                }
                if let Some(up) = &jwt.jwks_upstream {
                    if !upstream_ids.contains(up.as_str()) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_jwt references unknown jwks_upstream '{up}'"
                        )));
                    }
                    if !jwt.jwks_path.as_deref().is_some_and(|p| p.starts_with('/')) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}].auth_jwt.jwks_path must start with '/'"
                        )));
                    }
                }
            }
            if let Some(sl) = &route.secure_link {
                if sl.secret.is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].secure_link.secret must not be empty"
                    )));
                }
                if sl.sig_param.trim().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].secure_link.sig_param must not be empty"
                    )));
                }
                if !(400..=599).contains(&sl.expired_status)
                    || http::StatusCode::from_u16(sl.expired_status).is_err()
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].secure_link.expired_status {} must be in 400..=599",
                        sl.expired_status
                    )));
                }
                if sl.expires_param.is_some() && !sl.message_template.contains("$expires") {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].secure_link sets expires_param without binding '$expires' in message_template"
                    )));
                }
            }
            validate_spiffe_policy_lists(
                format_args!("route[{idx}]"),
                &route.allowed_spiffe_trust_domains,
                &route.allowed_spiffe_ids,
            )?;
            if let Some(comp) = &route.compression {
                validate_compression(format_args!("route[{idx}].compression"), comp)?;
            }
            for link in &route.early_hints {
                if http::HeaderValue::from_str(link).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].early_hints contains invalid HTTP Link header value"
                    )));
                }
            }
            if let Some(vr) = &route.valid_referers
                && (!(400..=599).contains(&vr.reject_status)
                    || http::StatusCode::from_u16(vr.reject_status).is_err())
            {
                return Err(Error::ConfigValidation(format!(
                    "route[{idx}].valid_referers.reject_status {} must be in 400..=599",
                    vr.reject_status
                )));
            }
            if let Some(mir) = &route.mirror {
                if !upstream_ids.contains(mir.upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].mirror references unknown upstream '{}'",
                        mir.upstream
                    )));
                }
                if !(1..=100).contains(&mir.sample_percent) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].mirror.sample_percent must be in 1..=100"
                    )));
                }
                validate_permit_count(
                    format_args!("route[{idx}].mirror.max_in_flight"),
                    mir.max_in_flight,
                )?;
                if mir.max_in_flight == 0 {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].mirror.max_in_flight must be >= 1"
                    )));
                }
                if let Some(u) = &mir.uri
                    && !u.starts_with('/')
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].mirror.uri must start with '/'"
                    )));
                }
            }
            if let Some(uv) = &route.upstream_var {
                let clean = uv.trim().strip_prefix('$').unwrap_or(uv.trim());
                if clean.is_empty()
                    || !clean
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}].upstream_var '{uv}' must be a valid variable name"
                    )));
                }
            }
            if let RouteAction::FastCgi {
                upstream,
                root,
                index,
                cache,
                ..
            } = &route.action
            {
                if !fastcgi_ids.contains(upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown fastcgi_upstream '{upstream}'"
                    )));
                }
                if root.as_os_str().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] fast_cgi root must not be empty"
                    )));
                }
                if let Some(idx_name) = index {
                    validate_safe_fs_segment(idx_name).map_err(|err| {
                        Error::ConfigValidation(format!(
                            "route[{idx}] fast_cgi index '{idx_name}' is unsafe: {err}"
                        ))
                    })?;
                }
                if let Some(cache_id) = cache
                    && !self.caches.contains_key(cache_id)
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] fast_cgi references unknown cache '{cache_id}'"
                    )));
                }
            }
            if let RouteAction::Uwsgi {
                upstream,
                params,
                cache,
                ..
            } = &route.action
            {
                if !uwsgi_ids.contains(upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown uwsgi_upstream '{upstream}'"
                    )));
                }
                for (k, v) in params {
                    if k.is_empty() || k.bytes().any(|b| b == 0) || v.bytes().any(|b| b == 0) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}] uwsgi param '{k}' must be non-empty without NUL bytes"
                        )));
                    }
                }
                if let Some(cache_id) = cache
                    && !self.caches.contains_key(cache_id)
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] uwsgi references unknown cache '{cache_id}'"
                    )));
                }
            }
            if let RouteAction::Scgi {
                upstream,
                params,
                cache,
            } = &route.action
            {
                if !scgi_ids.contains(upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown scgi_upstream '{upstream}'"
                    )));
                }
                for (k, v) in params {
                    if k.is_empty() || k.bytes().any(|b| b == 0) || v.bytes().any(|b| b == 0) {
                        return Err(Error::ConfigValidation(format!(
                            "route[{idx}] scgi param '{k}' must be non-empty without NUL bytes"
                        )));
                    }
                }
                if let Some(cache_id) = cache
                    && !self.caches.contains_key(cache_id)
                {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] scgi references unknown cache '{cache_id}'"
                    )));
                }
            }
            if let RouteAction::Memcached {
                upstream,
                key_template,
                default_content_type,
                ..
            } = &route.action
            {
                if !memcached_ids.contains(upstream.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] references unknown memcached_upstream '{upstream}'"
                    )));
                }
                if key_template.trim().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] memcached key_template must not be empty"
                    )));
                }
                if http::header::HeaderValue::from_str(default_content_type).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "route[{idx}] memcached default_content_type '{default_content_type}' is not a valid HTTP header value"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Runs full preflight validation including loading every configured certificate file,
    /// running pairwise dummy-signing checks, and collecting PQC/migration diagnostics.
    #[allow(clippy::too_many_lines)]
    pub fn preflight_check(&self) -> Result<PreflightReport, Error> {
        self.validate()?;
        if let Some(config) = &self.server.audit_log {
            config.preflight().map_err(|source| Error::Io {
                context: "checking audit journal and key".into(),
                source,
            })?;
        }
        if let Some(config) = &self.server.security_log {
            config.preflight().map_err(|source| Error::Io {
                context: "checking security log destination".into(),
                source,
            })?;
        }
        let mut diagnostics = Vec::new();

        for listener in &self.listeners {
            if listener.protocol != ListenerProtocol::Https {
                continue;
            }
            let Some(profile_name) = &listener.tls_profile else {
                continue;
            };
            let Some(profile) = self.tls_profiles.get(profile_name) else {
                continue;
            };

            let mut matching_certs = self
                .certificates
                .iter()
                .filter(|c| {
                    listener.certificates.is_empty() || listener.certificates.contains(&c.id)
                })
                .peekable();
            if matching_certs.peek().is_none() {
                return Err(Error::ConfigValidation(format!(
                    "HTTPS listener '{}' has no configured certificates",
                    listener.id
                )));
            }

            let mut sni_table = gateaegis_tls::SniCertTable::new(listener.strict_sni);
            for cert in matching_certs {
                match &cert.source {
                    CertificateSource::Files {
                        certificate,
                        private_key,
                        private_key_password_file,
                        ocsp_staple_file,
                    } => {
                        let loaded = load_certificate_from_files_with_options(
                            &cert.id,
                            certificate,
                            private_key,
                            private_key_password_file.as_deref(),
                            ocsp_staple_file.as_deref(),
                            profile,
                        )?;
                        profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                        // Mirror ServerBuilder's duplicate SNI detection so `check` never disagrees
                        // with `run` (M-4).
                        sni_table.insert(&cert.server_names, &loaded)?;
                        if listener.enable_http3
                            && let Some(qdiag) = check_quic_flight_diagnostic(
                                &listener.id,
                                &loaded.metadata,
                                listener.quic_require_retry,
                            )
                        {
                            diagnostics.push(qdiag);
                        }
                        diagnostics.extend(loaded.metadata.diagnostics);
                    }
                    CertificateSource::Acme { provider } => {
                        if let Some(prov) = self.acme.get(provider) {
                            let (cert_p, key_p) = acme_cert_paths(&prov.storage_dir, &cert.id);
                            if cert_p.exists() && key_p.exists() {
                                let loaded = load_certificate_from_files_with_options(
                                    &cert.id, &cert_p, &key_p, None, None, profile,
                                )?;
                                profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                                sni_table.insert(&cert.server_names, &loaded)?;
                                if listener.enable_http3
                                    && let Some(qdiag) = check_quic_flight_diagnostic(
                                        &listener.id,
                                        &loaded.metadata,
                                        listener.quic_require_retry,
                                    )
                                {
                                    diagnostics.push(qdiag);
                                }
                                diagnostics.extend(loaded.metadata.diagnostics);
                            } else {
                                diagnostics.push(CertDiagnostic {
                                    severity: DiagnosticSeverity::Info,
                                    code: "ACME_PENDING_INITIAL_ISSUANCE",
                                    message: format!(
                                        "ACME certificate '{}' (provider '{provider}') is not yet persisted on disk and will be issued automatically at runtime",
                                        cert.id
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            if let Some(ca_path) = &listener.client_auth_trust_bundle {
                let ca_roots = load_trust_roots_from_pem_file(ca_path)?;
                validate_trust_roots(&ca_roots)?;
            }
            for crl_path in &listener.client_auth_crl_files {
                let _ = load_crls_from_pem_file(crl_path)?;
            }
        }
        if self.telemetry.enabled
            && let Some(tb) = &self.telemetry.trust_bundle
        {
            let roots = load_trust_roots_from_pem_file(tb)?;
            validate_trust_roots(&roots)?;
        }

        // Validate ACME providers & challenge listener readiness.
        let has_plaintext_listener = self
            .listeners
            .iter()
            .any(|l| l.protocol == ListenerProtocol::Http);
        let has_tls_listener = self
            .listeners
            .iter()
            .any(|l| l.protocol == ListenerProtocol::Https);
        let has_non_mtls_tls_listener = self
            .listeners
            .iter()
            .any(|l| l.protocol == ListenerProtocol::Https && l.client_auth_trust_bundle.is_none());
        for (id, prov) in &self.acme {
            if prov.directory_url.starts_with("https://") && prov.trust_bundle.is_none() {
                return Err(Error::ConfigValidation(format!(
                    "HTTPS ACME provider '{id}' must declare `trust_bundle` (Pure-Rust Policy B requires explicit CA trust anchors)"
                )));
            }
            if let Some(bundle) = &prov.trust_bundle {
                let roots = load_trust_roots_from_pem_file(bundle)?;
                validate_trust_roots(&roots)?;
            }
            match prov.challenge {
                AcmeChallengeType::Http01 if !has_plaintext_listener => {
                    diagnostics.push(CertDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "ACME_HTTP01_NO_HTTP_LISTENER",
                        message: format!(
                            "ACME provider '{id}' uses http01 challenge, but no plaintext HTTP listener is configured to serve /.well-known/acme-challenge/*"
                        ),
                    });
                }
                AcmeChallengeType::TlsAlpn01 if !has_tls_listener => {
                    diagnostics.push(CertDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "ACME_TLS_ALPN01_NO_HTTPS_LISTENER",
                        message: format!(
                            "ACME provider '{id}' uses tls_alpn01 challenge, but no HTTPS listener is configured to serve ALPN acme-tls/1"
                        ),
                    });
                }
                AcmeChallengeType::TlsAlpn01 if !has_non_mtls_tls_listener => {
                    diagnostics.push(CertDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "ACME_TLS_ALPN01_MTLS_CONFLICT",
                        message: format!(
                            "ACME provider '{id}' uses tls_alpn01, but all HTTPS listeners enforce mandatory mTLS (`client_auth_trust_bundle`), which will reject ACME validation probes"
                        ),
                    });
                }
                _ => {}
            }
        }

        for up in &self.upstreams {
            if up.scheme != UpstreamScheme::Https {
                continue;
            }
            let Some(profile_name) = &up.tls_profile else {
                continue;
            };
            let Some(profile) = self.tls_profiles.get(profile_name) else {
                continue;
            };
            let Some(bundle) = &up.trust_bundle else {
                return Err(Error::ConfigValidation(format!(
                    "HTTPS upstream '{}' must declare trust_bundle",
                    up.id
                )));
            };
            let roots = load_trust_roots_from_pem_file(bundle)?;
            validate_trust_roots(&roots)?;
            if let (Some(cert_path), Some(key_path)) =
                (&up.client_certificate, &up.client_private_key)
            {
                let _ = load_client_identity_from_files(cert_path, key_path, profile)?;
            }
        }

        // Verify all configured StaticFiles roots open cleanly via `cap-std` (L-2) and validate
        // external auth / L2 cache key files on disk so `gateaegis check` catches operational
        // startup failures before deployment.
        for (cache_id, cache_cfg) in &self.caches {
            if let Some(key_path) = &cache_cfg.l2_key_file {
                let raw = std::fs::read(key_path).map_err(|source| Error::Io {
                    context: format!(
                        "reading cache '{cache_id}' l2_key_file '{}'",
                        key_path.display()
                    ),
                    source,
                })?;
                if raw.len() != 32 {
                    return Err(Error::ConfigValidation(format!(
                        "cache '{cache_id}' l2_key_file '{}' must be exactly 32 raw bytes (found {})",
                        key_path.display(),
                        raw.len()
                    )));
                }
            }
        }
        for route in &self.routes {
            if let Some(ab) = &route.auth_basic {
                let _ = crate::auth::CompiledBasicAuth::compile(ab)?;
            }
            if !route.cache_rules.ignore_query_params.is_empty() {
                let has_edge_auth = route.auth_basic.is_some()
                    || route.auth_jwt.is_some()
                    || route.auth_request.is_some()
                    || route.secure_link.is_some()
                    || route.signed_cookie.is_some();
                if !has_edge_auth {
                    const AUTH_PARAM_HINTS: &[&str] = &[
                        "token",
                        "sig",
                        "signature",
                        "auth",
                        "expires",
                        "exp",
                        "hdnts",
                        "key",
                        "policy",
                        "jwt",
                    ];
                    for p in &route.cache_rules.ignore_query_params {
                        let lower = p.to_ascii_lowercase();
                        if AUTH_PARAM_HINTS.iter().any(|h| lower == *h) {
                            diagnostics.push(CertDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: "cache_ignore_auth_query_param",
                                message: format!(
                                    "route '{}' ignores auth-like query parameter '{p}' in cache keys without edge authentication; upstream authorization will be bypassed on cache HIT",
                                    route.id.as_deref().unwrap_or("unnamed")
                                ),
                            });
                        }
                    }
                }
            }
            if !route.cache_rules.keep_query_params.is_empty() {
                let has_edge_auth = route.auth_basic.is_some()
                    || route.auth_jwt.is_some()
                    || route.auth_request.is_some()
                    || route.secure_link.is_some()
                    || route.signed_cookie.is_some();
                if !has_edge_auth {
                    diagnostics.push(CertDiagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "cache_keep_query_without_edge_auth",
                        message: format!(
                            "route '{}' uses keep_query_params without edge authentication; any auth/token query parameters outside keep_query_params will be omitted from cache keys and bypassed on cache HIT",
                            route.id.as_deref().unwrap_or("unnamed")
                        ),
                    });
                }
            }
            if let Some(jwt) = &route.auth_jwt {
                let _ = crate::auth::CompiledJwtAuth::compile(jwt)?;
            }
            if let RouteAction::StaticFiles {
                root,
                index,
                precompressed,
                dynamic_compression,
                autoindex,
                mime_types,
                default_type,
            } = &route.action
            {
                let mut merged_mimes = self.server.mime_types.clone();
                merged_mimes.extend(mime_types.iter().map(|(k, v)| (k.clone(), v.clone())));
                let _ = StaticFileMount::open(&StaticMountSpec {
                    root: root.clone(),
                    index: index.clone(),
                    precompressed: *precompressed,
                    dynamic_compression: *dynamic_compression,
                    autoindex: *autoindex,
                    mime_types: merged_mimes,
                    default_type: default_type
                        .clone()
                        .or_else(|| self.server.default_type.clone()),
                })?;
            }
        }

        Ok(PreflightReport { diagnostics })
    }
}

/// Tracks fixed TCP binds separately for IPv4 and IPv6. Port zero requests an
/// independent ephemeral allocation and cannot form a fixed-port overlap.
#[derive(Default)]
pub(crate) struct FixedTcpBinds(HashMap<(bool, u16), TcpBindGroup>);

#[derive(Default)]
struct TcpBindGroup {
    wildcard: Option<(SocketAddr, bool)>,
    specific: Option<(SocketAddr, bool)>,
}

impl FixedTcpBinds {
    pub(crate) fn check(&mut self, addr: SocketAddr, reuseport: bool) -> Result<(), Error> {
        if addr.port() == 0 {
            return Ok(());
        }
        // Match the platforms on which the TCP binder actually sets SO_REUSEPORT.
        let reuseport = reuseport
            && cfg!(all(
                unix,
                not(any(target_os = "solaris", target_os = "illumos"))
            ));
        let group = self.0.entry((addr.is_ipv6(), addr.port())).or_default();
        let (entry, conflict) = if addr.ip().is_unspecified() {
            (&mut group.wildcard, group.specific)
        } else {
            (&mut group.specific, group.wildcard)
        };
        if let Some((other, other_reuses)) = conflict
            && !(reuseport && other_reuses)
        {
            return Err(Error::ConfigValidation(format!(
                "overlapping TCP listener binds '{other}' and '{addr}'; use either a wildcard or specific addresses for this address family and port"
            )));
        }
        if entry.is_none() || !reuseport {
            *entry = Some((addr, reuseport));
        }
        Ok(())
    }
}

pub(crate) fn normalize_route_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn validate_permit_count(name: impl std::fmt::Display, count: usize) -> Result<(), Error> {
    let max = tokio::sync::Semaphore::MAX_PERMITS;
    if count > max {
        return Err(Error::ConfigValidation(format!(
            "{name} exceeds the runtime semaphore limit ({max})"
        )));
    }
    Ok(())
}

fn validate_spiffe_policy_lists(
    ctx: impl std::fmt::Display,
    trust_domains: &[String],
    ids: &[String],
) -> Result<(), Error> {
    for td in trust_domains {
        let trimmed = td.trim();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(Error::ConfigValidation(format!(
                "{ctx} contains invalid SPIFFE trust domain '{td}'"
            )));
        }
    }
    for sid in ids {
        validate_spiffe_id(sid).map_err(|err| {
            Error::ConfigValidation(format!("{ctx} contains invalid SPIFFE ID '{sid}': {err}"))
        })?;
    }
    Ok(())
}

fn validate_compression(
    ctx: impl std::fmt::Display,
    comp: &CompressionConfig,
) -> Result<(), Error> {
    if comp.enabled {
        if comp.min_length > comp.max_length {
            return Err(Error::ConfigValidation(format!(
                "{ctx} min_length ({}) must be <= max_length ({})",
                comp.min_length, comp.max_length
            )));
        }
        if comp.algorithms.is_empty() {
            return Err(Error::ConfigValidation(format!(
                "{ctx} enabled=true requires at least one compression algorithm"
            )));
        }
    }
    Ok(())
}

fn validate_add_headers(
    ctx: impl std::fmt::Display,
    headers: &[AddHeaderConfig],
) -> Result<(), Error> {
    for h in headers {
        if h.name.trim().is_empty() || http::HeaderName::from_bytes(h.name.as_bytes()).is_err() {
            return Err(Error::ConfigValidation(format!(
                "{ctx} contains invalid header name '{}'",
                h.name
            )));
        }
    }
    Ok(())
}

fn validate_error_pages(
    ctx: impl std::fmt::Display,
    pages: &BTreeMap<String, ErrorPageTarget>,
) -> Result<(), Error> {
    for (status_str, target) in pages {
        let Ok(status) = status_str.parse::<u16>() else {
            return Err(Error::ConfigValidation(format!(
                "{ctx} status key '{status_str}' must be a valid HTTP status integer in 400..=599"
            )));
        };
        if !(400..=599).contains(&status) || http::StatusCode::from_u16(status).is_err() {
            return Err(Error::ConfigValidation(format!(
                "{ctx} status key {status} must be in 400..=599"
            )));
        }
        match target {
            ErrorPageTarget::Inline {
                content_type,
                status_override,
                ..
            } => {
                if http::HeaderValue::from_str(content_type).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} invalid content_type"
                    )));
                }
                if let Some(ov) = status_override
                    && (!(200..=599).contains(ov) || http::StatusCode::from_u16(*ov).is_err())
                {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} invalid status_override {ov}"
                    )));
                }
            }
            ErrorPageTarget::File {
                path,
                content_type,
                status_override,
            } => {
                if path.as_os_str().is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} file path must not be empty"
                    )));
                }
                if http::HeaderValue::from_str(content_type).is_err() {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} invalid content_type"
                    )));
                }
                if let Some(ov) = status_override
                    && (!(200..=599).contains(ov) || http::StatusCode::from_u16(*ov).is_err())
                {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} invalid status_override {ov}"
                    )));
                }
            }
            ErrorPageTarget::InternalUri {
                uri,
                status_override,
            } => {
                if !uri.starts_with('/') {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} internal uri '{uri}' must start with '/'"
                    )));
                }
                if let Some(ov) = status_override
                    && (!(200..=599).contains(ov) || http::StatusCode::from_u16(*ov).is_err())
                {
                    return Err(Error::ConfigValidation(format!(
                        "{ctx}.{status} invalid status_override {ov}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_access_log(ctx: impl std::fmt::Display, log: &AccessLogConfig) -> Result<(), Error> {
    if let Some(min) = log.min_status
        && !(100..=599).contains(&min)
    {
        return Err(Error::ConfigValidation(format!(
            "{ctx}.min_status {min} must be in 100..=599"
        )));
    }
    log.sink.validate(ctx)
}

/// Expands a config `include` path or wildcard pattern (`*`, `?`) relative to `base_dir`,
/// returning deterministically sorted matching file paths.
fn expand_include_glob(
    base_dir: &Path,
    pattern: &str,
    limit: usize,
) -> Result<Vec<PathBuf>, Error> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(Error::ConfigValidation(
            "config `include` pattern must not be empty".into(),
        ));
    }
    let has_glob = trimmed.contains('*') || trimmed.contains('?');
    let pat_path = Path::new(trimmed);
    let full = if pat_path.is_absolute() {
        pat_path.to_path_buf()
    } else {
        base_dir.join(pat_path)
    };

    if !has_glob {
        if limit == 0 {
            return Err(file_limit_error());
        }
        return Ok(vec![full]);
    }

    let parent = full
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(base_dir);
    let file_pat = full.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        Error::ConfigValidation(format!("invalid `include` glob filename in '{pattern}'"))
    })?;
    if !parent.exists() {
        // Matching Nginx behavior: glob includes whose directory does not exist match 0 files.
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(parent).map_err(|source| Error::Io {
        context: format!("reading include directory '{}'", parent.display()),
        source,
    })?;
    let mut matched = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|source| Error::Io {
            context: format!("iterating include directory '{}'", parent.display()),
            source,
        })?;
        if let Some(name) = entry.file_name().to_str()
            && wildcard_match(file_pat, name)
        {
            let p = entry.path();
            if p.is_file() {
                if matched.len() >= limit {
                    return Err(file_limit_error());
                }
                matched.push(p);
            }
        }
    }
    matched.sort_unstable();
    Ok(matched)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pat_idx, mut txt_idx) = (0usize, 0usize);
    let (mut star_pat, mut star_txt) = (None, 0usize);

    while txt_idx < t.len() {
        if pat_idx < p.len() && (p[pat_idx] == b'?' || p[pat_idx] == t[txt_idx]) {
            pat_idx += 1;
            txt_idx += 1;
        } else if pat_idx < p.len() && p[pat_idx] == b'*' {
            star_pat = Some(pat_idx);
            star_txt = txt_idx;
            pat_idx += 1;
        } else if let Some(sp) = star_pat {
            pat_idx = sp + 1;
            star_txt += 1;
            txt_idx = star_txt;
        } else {
            return false;
        }
    }
    while pat_idx < p.len() && p[pat_idx] == b'*' {
        pat_idx += 1;
    }
    pat_idx == p.len()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn source_budget_counts_siblings_repeated_includes_and_exact_bytes() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ga-config-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).expect("test dir");
        let path = dir.join("main.toml");
        let base =
            "include=['*.part']\n[[listeners]]\nid='a'\nbind='127.0.0.1:0'\nprotocol='http'\n";
        let sub = "include=['empty.toml']\n";
        std::fs::write(&path, base).expect("main");
        for name in ["1.part", "2.part"] {
            std::fs::write(dir.join(name), sub).expect("part");
        }
        std::fs::write(dir.join("empty.toml"), "#").expect("leaf");
        let size = base.len() + 2 * (sub.len() + 1);
        let load = |max_bytes, max_files| {
            Config::load_file_with_limits(
                &path,
                ConfigFileLimits {
                    max_bytes,
                    max_files,
                },
            )
        };
        assert!(load(size, 5).is_ok());
        assert!(
            load(size - 1, 5)
                .expect_err("byte limit")
                .to_string()
                .contains("byte budget")
        );
        for files in 0..5 {
            assert!(
                load(size, files)
                    .expect_err("file count")
                    .to_string()
                    .contains("file count")
            );
        }
        std::fs::remove_dir_all(&dir).expect("clean fixture");
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn runtime_permit_limits_checked_before_construction() {
        let max = tokio::sync::Semaphore::MAX_PERMITS;
        let mut cfg = Config {
            listeners: vec![ListenerConfig {
                id: "a".into(),
                ..ListenerConfig::default()
            }],
            ..Config::default()
        };
        cfg.limits.max_connections = max;
        cfg.limits.max_handshakes = max;
        cfg.limits.max_header_bytes = usize::MAX;
        cfg.limits.h2_max_concurrent_streams = u32::MAX;
        assert_eq!(
            cfg.preflight_check().expect("valid boundary"),
            PreflightReport::default()
        );
        assert!(cfg.capacity_diagnostic().message.contains("not reserved"));
        cfg.limits.max_connections = max + 1;
        assert!(cfg.validate().is_err());
        cfg.limits.max_connections = 1;
        cfg.limits.max_handshakes = max + 1;
        assert!(cfg.validate().is_err());
        cfg.limits = LimitsConfig::default();
        let mut up = UpstreamConfig {
            id: "u".into(),
            max_connections_per_endpoint: max + 1,
            ..UpstreamConfig::default()
        };
        up.endpoints
            .push(toml::from_str("addr='127.0.0.1:80'").expect("ep"));
        cfg.upstreams.push(up);
        assert!(
            cfg.validate()
                .expect_err("proxy")
                .to_string()
                .contains("semaphore")
        );
        cfg.upstreams[0].max_connections_per_endpoint = 1;
        cfg.fastcgi_upstreams
            .push(toml::from_str("id='f'\nendpoint='tcp:127.0.0.1:9000'").expect("fcgi"));
        cfg.fastcgi_upstreams[0].max_connections = max + 1;
        assert!(
            cfg.validate()
                .expect_err("fcgi")
                .to_string()
                .contains("semaphore")
        );
        cfg.fastcgi_upstreams.clear();
        let mut mirror: MirrorConfig = toml::from_str("upstream='u'").expect("mirror");
        mirror.max_in_flight = max + 1;
        cfg.routes.push(RouteConfig {
            listener: "a".into(),
            host: "*".into(),
            mirror: Some(mirror),
            ..RouteConfig::default()
        });
        assert!(
            cfg.validate()
                .expect_err("mirror")
                .to_string()
                .contains("semaphore")
        );
    }

    #[test]
    fn denies_unknown_fields_and_contradictory_policies() {
        let typo_toml = r#"
[limits]
max_conections = 500
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"
"#;
        assert!(matches!(
            Config::from_toml_str(typo_toml),
            Err(Error::ConfigParse(_))
        ));

        let bad_strict = r#"
[tls_profiles.strict]
policy = "pqc_strict"
min_version = "1.2"
[[listeners]]
id = "https"
bind = "127.0.0.1:0"
protocol = "https"
tls_profile = "strict"
"#;
        assert!(matches!(
            Config::from_toml_str(bad_strict),
            Err(Error::ConfigValidation(_))
        ));

        let bad_cidr = r#"
[server]
trusted_proxies = ["999.999.1.1/8"]
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"
"#;
        assert!(matches!(
            Config::from_toml_str(bad_cidr),
            Err(Error::ConfigValidation(_))
        ));
    }

    #[test]
    fn parses_and_validates_adaptive_upstream_policy() {
        let src = r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "api"
allow_private_ips = true
retry = { max_retries = 1, retry_budget_percent = 10 }
endpoints = [{ addr = "127.0.0.1:8080" }]

[upstreams.adaptive]
enabled = true
min_concurrency = 2
initial_concurrency = 2
max_concurrency = 8
target_p99_ms = 200
target_success_rate_percent = 99
queue_capacity = 16
priority_header = "x-gateaegis-priority"
deadline_ms = 500
retry_budget_percent = 5
hedge_delay_ms = 50
max_hedges = 1

[[upstreams]]
id = "jobs"
allow_private_ips = true
endpoints = [{ addr = "127.0.0.1:8081" }]

[upstreams.adaptive]
enabled = true
mode = "observe"
min_concurrency = 1
initial_concurrency = 1
max_concurrency = 2
queue_capacity = 4
"#;

        let cfg = Config::from_toml_str(src).expect("adaptive config");
        assert_eq!(cfg.upstreams.len(), 2);
        let adaptive = &cfg.upstreams[0].adaptive;
        assert!(adaptive.enabled);
        assert_eq!(adaptive.min_concurrency, 2);
        assert_eq!(adaptive.retry_budget_percent, Some(5));
        assert_eq!(adaptive.max_hedges, 1);
        assert!(cfg.upstreams[1].adaptive.is_observation_only());

        let bad = src.replace("retry_budget_percent = 5", "retry_budget_percent = 11");
        assert!(matches!(
            Config::from_toml_str(&bad),
            Err(Error::ConfigValidation(_))
        ));
    }
}
