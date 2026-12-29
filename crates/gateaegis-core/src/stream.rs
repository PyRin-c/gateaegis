//! L4 TCP & UDP Stream Proxy engine (`#![forbid(unsafe_code)]`).
//!
//! Provides production-grade Layer 4 proxying with:
//! - TCP bidirectional forwarding with load balancing (`WeightedRr` / `P2cLeastRequests` /
//!   `PeakEwma` / `ConsistentHash`), SSRF guard, idle timeout, and outbound PROXY protocol v1/v2.
//! - L4 TLS termination (`Compatible` / `HybridRequired` / `PqcStrict` mTLS) forwarding decrypted
//!   plaintext TCP streams to backend endpoints.
//! - Non-destructive TLS `ClientHello` SNI & ALPN passthrough routing (`ssl_preread`) that buffers
//!   up to 16 KiB within a bounded timeout, routes by exact/wildcard SNI and/or ALPN protocol, and
//!   replays the exact untouched `ClientHello` bytes to the chosen backend.
//! - UDP datagram forwarding with a memory-bounded NAT session table, per-session upstream reply
//!   pumps, idle session reaping, and SSRF validation.
//! - L4 IP/CIDR ACLs (`allow`/`deny`), per-listener & per-IP connection/session caps, inbound
//!   trusted-peer-gated PROXY protocol v1/v2, structured JSON stream logging, and graceful drain.

use core::fmt::Write as _;
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use gateaegis_platform::SocketOptionsConfig;
use gateaegis_tls::{
    MAX_JA4_CLIENT_HELLO_BYTES, PrereadScanStatus, parse_client_hello_preread,
    scan_client_hello_preread,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::Error;
use crate::acl::{CompiledAccessList, ConnLimitConfig, ConnLimiter, ConnPermit, IpAccessRule};
use crate::config::UpstreamEndpointConfig;
use crate::http_sec::IpNet;
use crate::lb::{
    ConsistentHashKey, EndpointSpec, LbPolicyKind, LbSelectionKey, LoadBalancer,
    PassiveHealthPolicy, UpstreamPool,
};
use crate::metrics::ServerMetrics;
use crate::proxy_protocol::{
    ProxyProtocolVersion, encode_proxy_protocol_header, read_tcp_proxy_header,
};
use crate::rate_limit::RateLimitKey;
use crate::ssrf::{SsrfPolicy, resolve_and_validate_endpoint};
use crate::wasm_plugin::WasmPluginRuntime;

/// Default per-listener L4 connection / UDP session cap when not explicitly configured.
const DEFAULT_STREAM_MAX_CONNECTIONS: usize = 4096;
/// Default L4 upstream connect timeout in milliseconds.
const DEFAULT_STREAM_CONNECT_TIMEOUT_MS: u64 = 2000;
/// Default L4 stream idle timeout in milliseconds.
const DEFAULT_STREAM_IDLE_TIMEOUT_MS: u64 = 60_000;
/// Default `ssl_preread` `ClientHello` peek timeout in milliseconds.
const DEFAULT_SSL_PREREAD_TIMEOUT_MS: u64 = 3000;
/// Default maximum UDP datagram payload size in bytes.
const DEFAULT_UDP_MAX_DATAGRAM_BYTES: usize = 65_507;
/// Maximum permitted `stream` TCP copy buffer size in bytes.
const STREAM_COPY_BUF_BYTES: usize = 16 * 1024;
/// Maximum allowed `ssl_preread` timeout in milliseconds.
const MAX_SSL_PREREAD_TIMEOUT_MS: u64 = 30_000;

const fn default_stream_connect_timeout_ms() -> u64 {
    DEFAULT_STREAM_CONNECT_TIMEOUT_MS
}

const fn default_stream_idle_timeout_ms() -> u64 {
    DEFAULT_STREAM_IDLE_TIMEOUT_MS
}

const fn default_ssl_preread_timeout_ms() -> u64 {
    DEFAULT_SSL_PREREAD_TIMEOUT_MS
}

const fn default_udp_max_datagram_bytes() -> usize {
    DEFAULT_UDP_MAX_DATAGRAM_BYTES
}

const fn default_passive_threshold() -> u32 {
    3
}

const fn default_passive_eject_ms() -> u64 {
    10_000
}

const fn default_true() -> bool {
    true
}

/// Transport protocol for an L4 stream listener.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamProtocol {
    /// TCP stream proxy (plain forwarding, TLS termination, or `ssl_preread` passthrough).
    #[default]
    Tcp,
    /// UDP datagram proxy with bounded NAT session tracking.
    Udp,
}

/// Declarative L4 stream upstream cluster configuration (`[[stream_upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamUpstreamConfig {
    /// Unique L4 upstream cluster identifier.
    pub id: String,
    /// Load balancing policy (`weighted_rr`, `p2c_least_requests`, `peak_ewma`, `consistent_hash`).
    #[serde(default)]
    pub lb_policy: LbPolicyKind,
    /// Allow dialing private / loopback / link-local IPs (default `false` for SSRF defense).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Explicitly permitted CIDR blocks overriding the private-IP block.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// TCP upstream connect timeout in milliseconds (default `2000`).
    #[serde(default = "default_stream_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Idle timeout in milliseconds for TCP streams or UDP sessions (default `60000`).
    #[serde(default = "default_stream_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    /// Optional outbound `HAProxy` PROXY protocol v1/v2 header sent to TCP upstream backends.
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// Consecutive dial failures before passively ejecting an endpoint (default `3`, `0` disables).
    #[serde(default = "default_passive_threshold")]
    pub passive_unhealthy_threshold: u32,
    /// Cooldown duration in milliseconds for passively ejected endpoints (default `10000`).
    #[serde(default = "default_passive_eject_ms")]
    pub passive_eject_ms: u64,
    /// Backend endpoints in this L4 upstream cluster.
    #[serde(default)]
    pub endpoints: Vec<UpstreamEndpointConfig>,
}

/// Routing rule evaluated during non-destructive TLS `ClientHello` passthrough (`ssl_preread`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRouteRule {
    /// Optional SNI hostname match (exact lowercase hostname or single-label wildcard `*.example.com`).
    #[serde(default)]
    pub sni: Option<String>,
    /// Optional ALPN protocol token match (e.g. `"h2"`, `"http/1.1"`, `"mqtt"`).
    #[serde(default)]
    pub alpn: Option<String>,
    /// Target `[[stream_upstreams]]` identifier when this rule matches.
    pub upstream: String,
}

/// Output sink for structured JSON L4 stream session logs.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamLogSink {
    /// Emit JSON lines to stdout.
    Stdout,
    /// Emit JSON lines to stderr.
    Stderr,
    /// Append JSON lines to a local file.
    File {
        /// Destination log file path.
        path: PathBuf,
    },
}

/// Structured L4 stream session logging configuration.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamLogConfig {
    /// Enable structured stream session logging (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Destination sink for JSON stream log records.
    pub sink: StreamLogSink,
}

/// Declarative L4 TCP/UDP stream listener configuration (`[[stream_listeners]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct StreamListenerConfig {
    /// Unique stream listener identifier.
    pub id: String,
    /// Socket address to bind (`ip:port`; port `0` allowed for ephemeral test binds).
    pub bind: SocketAddr,
    /// Transport protocol (`tcp` or `udp`).
    #[serde(default)]
    pub protocol: StreamProtocol,
    /// Default target `[[stream_upstreams]]` identifier (required unless every connection is
    /// routed via `ssl_preread` rules).
    #[serde(default)]
    pub upstream: Option<String>,
    /// Optional TLS profile name enabling L4 TLS termination on TCP streams (mutually exclusive
    /// with `ssl_preread = true` and `protocol = "udp"`).
    #[serde(default)]
    pub tls_profile: Option<String>,
    /// Reject TLS connections whose SNI does not match any configured certificate (default `true`).
    #[serde(default = "default_true")]
    pub strict_sni: bool,
    /// Certificate IDs attached to this L4 TLS listener (empty means all configured certificates).
    #[serde(default)]
    pub certificates: Vec<String>,
    /// Optional PEM trust bundle enabling mandatory inbound mTLS on this L4 TLS listener.
    #[serde(default)]
    pub client_auth_trust_bundle: Option<PathBuf>,
    /// Optional PEM CRL files checked during inbound mTLS on this L4 TLS listener.
    #[serde(default)]
    pub client_auth_crl_files: Vec<PathBuf>,
    /// Enable non-destructive TLS `ClientHello` SNI/ALPN inspection for passthrough routing (TCP
    /// only; mutually exclusive with `tls_profile`).
    #[serde(default)]
    pub ssl_preread: bool,
    /// Maximum time in milliseconds to wait for the `ClientHello` prefix when `ssl_preread = true`
    /// (default `3000`).
    #[serde(default = "default_ssl_preread_timeout_ms")]
    pub ssl_preread_timeout_ms: u64,
    /// Ordered SNI/ALPN passthrough routing rules evaluated when `ssl_preread = true`.
    #[serde(default)]
    pub routes: Vec<StreamRouteRule>,
    /// Expect inbound `HAProxy` PROXY protocol v1/v2 header on TCP connections (restricted to
    /// `server.trusted_proxies`, fail-closed otherwise).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Ordered L4 IP/CIDR `allow`/`deny` rules evaluated before forwarding.
    #[serde(default)]
    pub access_rules: Vec<IpAccessRule>,
    /// Maximum concurrent TCP connections or active UDP NAT sessions on this listener.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Optional per-client-IP concurrent TCP connection or UDP NAT session cap.
    #[serde(default)]
    pub conn_limit_per_ip: Option<usize>,
    /// Optional idle timeout override in milliseconds for TCP streams or UDP NAT sessions.
    #[serde(default)]
    pub idle_timeout_ms: Option<u64>,
    /// Maximum UDP datagram buffer size in bytes (default `65507`, bounded to `64..=65507`).
    #[serde(default = "default_udp_max_datagram_bytes")]
    pub udp_max_datagram_bytes: usize,
    /// Low-level TCP socket options (`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`).
    #[serde(default)]
    pub socket_options: SocketOptionsConfig,
    /// Optional structured JSON stream session logger.
    #[serde(default)]
    pub access_log: Option<StreamLogConfig>,
    /// Ordered WASM stream hooks executed after ACL and before upstream dialing.
    #[serde(default)]
    pub wasm_plugins: Vec<String>,
}

impl Default for StreamListenerConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: None,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            client_auth_crl_files: Vec::new(),
            ssl_preread: false,
            ssl_preread_timeout_ms: default_ssl_preread_timeout_ms(),
            routes: Vec::new(),
            proxy_protocol: false,
            access_rules: Vec::new(),
            max_connections: None,
            conn_limit_per_ip: None,
            idle_timeout_ms: None,
            udp_max_datagram_bytes: default_udp_max_datagram_bytes(),
            socket_options: SocketOptionsConfig::default(),
            access_log: None,
            wasm_plugins: Vec::new(),
        }
    }
}

/// Information about a bound L4 TCP or UDP stream listener returned by
/// [`crate::ServerHandle::bound_stream_listeners`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundStreamListener {
    /// Configured stream listener identifier.
    pub id: String,
    /// Concrete local bound address (useful when configured with ephemeral port `0`).
    pub local_addr: SocketAddr,
    /// Bound transport protocol (`Tcp` or `Udp`).
    pub protocol: StreamProtocol,
    /// Whether L4 TLS termination is enabled on this listener.
    pub tls_enabled: bool,
    /// Whether non-destructive TLS `ClientHello` passthrough (`ssl_preread`) is enabled.
    pub ssl_preread: bool,
}

/// Structured JSON record emitted upon L4 stream session completion or rejection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StreamLogRecord<'a> {
    /// UNIX epoch timestamp in milliseconds when the session ended.
    pub timestamp_ms: u64,
    /// Stream listener identifier.
    pub listener: &'a str,
    /// Transport protocol (`"tcp"` or `"udp"`).
    pub protocol: &'a str,
    /// Effective client IP address (after trusted PROXY protocol extraction, if enabled).
    pub client_ip: String,
    /// Selected L4 upstream cluster ID, if routed.
    pub upstream: Option<&'a str>,
    /// Selected backend endpoint address, if dialed.
    pub endpoint: Option<&'a str>,
    /// Extracted SNI hostname from `ssl_preread` or TLS termination, if available.
    pub sni: Option<&'a str>,
    /// Extracted first ALPN protocol from `ssl_preread`, if available.
    pub alpn: Option<&'a str>,
    /// Terminal session status (`"ok"`, `"denied"`, `"wasm_denied"`, `"limited"`, `"no_route"`,
    /// `"upstream_error"`, `"tls_error"`, `"timeout"`).
    pub status: &'a str,
    /// Bytes received from client and forwarded to upstream.
    pub bytes_in: u64,
    /// Bytes received from upstream and forwarded to client.
    pub bytes_out: u64,
    /// Total session duration in milliseconds.
    pub duration_ms: u64,
}

/// Validates `[[stream_upstreams]]` and `[[stream_listeners]]` sections inside [`crate::Config`].
#[allow(clippy::too_many_lines)]
pub(crate) fn validate_stream_config(
    upstreams: &[StreamUpstreamConfig],
    listeners: &[StreamListenerConfig],
    tls_profile_names: &HashSet<&str>,
    cert_ids: &HashSet<&str>,
    http_listener_ids: &HashSet<&str>,
    wasm_plugin_ids: &HashSet<&str>,
) -> Result<(), Error> {
    let mut stream_upstream_ids = HashSet::with_capacity(upstreams.len());
    for up in upstreams {
        if up.id.trim().is_empty() {
            return Err(Error::ConfigValidation(
                "stream_upstreams[].id must not be empty".into(),
            ));
        }
        if !stream_upstream_ids.insert(up.id.as_str()) {
            return Err(Error::ConfigValidation(format!(
                "duplicate stream_upstream id '{}'",
                up.id
            )));
        }
        if up.endpoints.is_empty() {
            return Err(Error::ConfigValidation(format!(
                "stream_upstream '{}' must configure at least one endpoint",
                up.id
            )));
        }
        if up.connect_timeout_ms == 0 || up.idle_timeout_ms == 0 {
            return Err(Error::ConfigValidation(format!(
                "stream_upstream '{}' timeouts must be > 0",
                up.id
            )));
        }
        for cidr in &up.allowed_cidrs {
            IpNet::parse(cidr).map_err(Error::ConfigValidation)?;
        }
        for ep in &up.endpoints {
            if ep.addr.trim().is_empty() || !ep.addr.contains(':') {
                return Err(Error::ConfigValidation(format!(
                    "stream_upstream '{}' endpoint '{}' must be host:port or ip:port",
                    up.id, ep.addr
                )));
            }
            if ep.weight == 0 {
                return Err(Error::ConfigValidation(format!(
                    "stream_upstream '{}' endpoint '{}' weight must be >= 1",
                    up.id, ep.addr
                )));
            }
        }
    }

    let mut listener_ids = HashSet::with_capacity(listeners.len());
    for listener in listeners {
        if listener.id.trim().is_empty() {
            return Err(Error::ConfigValidation(
                "stream_listeners[].id must not be empty".into(),
            ));
        }
        for plugin_id in &listener.wasm_plugins {
            if !wasm_plugin_ids.contains(plugin_id.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' references unknown wasm_plugin '{}'",
                    listener.id, plugin_id
                )));
            }
        }
        if !listener_ids.insert(listener.id.as_str())
            || http_listener_ids.contains(listener.id.as_str())
        {
            return Err(Error::ConfigValidation(format!(
                "duplicate listener id '{}'",
                listener.id
            )));
        }
        if let Some(up) = &listener.upstream
            && !stream_upstream_ids.contains(up.as_str())
        {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' references unknown stream_upstream '{}'",
                listener.id, up
            )));
        }
        if listener.upstream.is_none() && (!listener.ssl_preread || listener.routes.is_empty()) {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' must specify `upstream` or enable `ssl_preread = true` with at least one route",
                listener.id
            )));
        }
        if listener.protocol == StreamProtocol::Udp {
            if !listener.wasm_plugins.is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' cannot configure wasm_plugins for UDP; stream hooks are TCP-only",
                    listener.id
                )));
            }
            if listener.tls_profile.is_some() {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' cannot enable `tls_profile` on UDP",
                    listener.id
                )));
            }
            if listener.ssl_preread {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' cannot enable `ssl_preread` on UDP",
                    listener.id
                )));
            }
            if listener.proxy_protocol {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' cannot enable `proxy_protocol` on UDP",
                    listener.id
                )));
            }
            if !(64..=65_507).contains(&listener.udp_max_datagram_bytes) {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' udp_max_datagram_bytes must be within 64..=65507",
                    listener.id
                )));
            }
        }
        if listener.tls_profile.is_some() && listener.ssl_preread {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' cannot enable both `tls_profile` (termination) and `ssl_preread` (passthrough)",
                listener.id
            )));
        }
        if let Some(profile) = &listener.tls_profile
            && !tls_profile_names.contains(profile.as_str())
        {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' references unknown tls_profile '{}'",
                listener.id, profile
            )));
        }
        for cid in &listener.certificates {
            if !cert_ids.contains(cid.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' references unknown certificate '{}'",
                    listener.id, cid
                )));
            }
        }
        if !listener.client_auth_crl_files.is_empty() && listener.client_auth_trust_bundle.is_none()
        {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' client_auth_crl_files requires client_auth_trust_bundle",
                listener.id
            )));
        }
        if listener.ssl_preread
            && (listener.ssl_preread_timeout_ms == 0
                || listener.ssl_preread_timeout_ms > MAX_SSL_PREREAD_TIMEOUT_MS)
        {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' ssl_preread_timeout_ms must be within 1..={MAX_SSL_PREREAD_TIMEOUT_MS}",
                listener.id
            )));
        }
        if !listener.ssl_preread && !listener.routes.is_empty() {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' routes require `ssl_preread = true`",
                listener.id
            )));
        }
        for rule in &listener.routes {
            if !stream_upstream_ids.contains(rule.upstream.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' route references unknown stream_upstream '{}'",
                    listener.id, rule.upstream
                )));
            }
            if rule.sni.is_none() && rule.alpn.is_none() {
                return Err(Error::ConfigValidation(format!(
                    "stream_listener '{}' route must specify at least `sni` or `alpn`",
                    listener.id
                )));
            }
            if let Some(sni) = &rule.sni {
                let s = sni.trim();
                if s.is_empty() || (s.starts_with("*.") && s.len() <= 2) {
                    return Err(Error::ConfigValidation(format!(
                        "stream_listener '{}' has invalid SNI route pattern '{sni}'",
                        listener.id
                    )));
                }
            }
        }
        if matches!(listener.max_connections, Some(0)) {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' max_connections must be >= 1",
                listener.id
            )));
        }
        if matches!(listener.conn_limit_per_ip, Some(0)) {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' conn_limit_per_ip must be >= 1",
                listener.id
            )));
        }
        if matches!(listener.idle_timeout_ms, Some(0)) {
            return Err(Error::ConfigValidation(format!(
                "stream_listener '{}' idle_timeout_ms must be > 0",
                listener.id
            )));
        }
        let _ = CompiledAccessList::compile(&listener.access_rules)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Runtime compilation & data-plane state
// ---------------------------------------------------------------------------

pub(crate) struct StreamUpstreamRuntime {
    pub(crate) pool: UpstreamPool,
    pub(crate) ssrf: SsrfPolicy,
    pub(crate) connect_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) proxy_protocol: Option<ProxyProtocolVersion>,
}

impl StreamUpstreamRuntime {
    fn from_config(cfg: &StreamUpstreamConfig) -> Result<Self, Error> {
        let allowed_cidrs: Vec<IpNet> = cfg
            .allowed_cidrs
            .iter()
            .map(|c| IpNet::parse(c).map_err(Error::ConfigValidation))
            .collect::<Result<Vec<_>, _>>()?;
        let ssrf = SsrfPolicy {
            allow_private_ips: cfg.allow_private_ips,
            allowed_cidrs,
        };
        let specs: Vec<EndpointSpec> = cfg
            .endpoints
            .iter()
            .map(|e| EndpointSpec {
                address: e.addr.clone(),
                weight: e.weight,
                backup: e.backup,
                down: e.down,
                slow_start_ms: e.slow_start_ms,
            })
            .collect();
        let passive = PassiveHealthPolicy {
            unhealthy_threshold: cfg.passive_unhealthy_threshold,
            eject_duration: Duration::from_millis(cfg.passive_eject_ms),
            max_ejection_percent: 100,
            fail_closed: false,
            outlier_detection: None,
        };
        let pool = UpstreamPool::new(cfg.lb_policy, ConsistentHashKey::ClientIp, specs, passive);
        Ok(Self {
            pool,
            ssrf,
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            idle_timeout: Duration::from_millis(cfg.idle_timeout_ms),
            proxy_protocol: cfg.proxy_protocol,
        })
    }
}

#[derive(Clone, Debug)]
enum SniPattern {
    Exact(String),
    WildcardSuffix(String), // ".example.com"
}

impl SniPattern {
    fn parse(raw: &str) -> Self {
        let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(rest) = norm.strip_prefix("*.") {
            Self::WildcardSuffix(format!(".{rest}"))
        } else {
            Self::Exact(norm)
        }
    }

    fn matches(&self, sni: &str) -> bool {
        let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        match self {
            Self::Exact(exact) => host == *exact,
            Self::WildcardSuffix(suffix) => {
                if let Some(prefix) = host.strip_suffix(suffix.as_str()) {
                    !prefix.is_empty() && !prefix.contains('.')
                } else {
                    false
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledStreamRoute {
    sni: Option<SniPattern>,
    alpn: Option<String>,
    upstream: String,
}

impl CompiledStreamRoute {
    fn matches(&self, sni: Option<&str>, alpns: &[String]) -> bool {
        if let Some(pat) = &self.sni {
            let Some(host) = sni else {
                return false;
            };
            if !pat.matches(host) {
                return false;
            }
        }
        if let Some(want_alpn) = &self.alpn
            && !alpns.iter().any(|a| a == want_alpn)
        {
            return false;
        }
        true
    }
}

pub(crate) struct StreamLogger {
    sink: StreamLogSink,
    file_lock: Mutex<()>,
}

impl StreamLogger {
    fn new(cfg: &StreamLogConfig) -> Result<Option<Arc<Self>>, Error> {
        if !cfg.enabled {
            return Ok(None);
        }
        if let StreamLogSink::File { path } = &cfg.sink {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|source| Error::Io {
                    context: format!("creating stream log parent dir '{}'", parent.display()),
                    source,
                })?;
            }
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|source| Error::Io {
                    context: format!("opening stream log file '{}'", path.display()),
                    source,
                })?;
        }
        Ok(Some(Arc::new(Self {
            sink: cfg.sink.clone(),
            file_lock: Mutex::new(()),
        })))
    }

    pub(crate) fn log(&self, rec: &StreamLogRecord<'_>) {
        let Ok(mut line) = serde_json::to_string(rec) else {
            return;
        };
        line.push('\n');
        match &self.sink {
            StreamLogSink::Stdout => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(line.as_bytes());
            }
            StreamLogSink::Stderr => {
                let mut err = std::io::stderr().lock();
                let _ = err.write_all(line.as_bytes());
            }
            StreamLogSink::File { path } => {
                let Ok(_guard) = self.file_lock.lock() else {
                    return;
                };
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let _ = file.write_all(line.as_bytes());
                }
            }
        }
    }
}

pub(crate) struct CompiledStreamListener {
    pub(crate) id: String,
    pub(crate) default_upstream: Option<String>,
    pub(crate) tls_acceptor: Option<TlsAcceptor>,
    pub(crate) ssl_preread: bool,
    pub(crate) ssl_preread_timeout: Duration,
    routes: Vec<CompiledStreamRoute>,
    pub(crate) proxy_protocol: bool,
    pub(crate) acl: CompiledAccessList,
    pub(crate) max_connections: usize,
    pub(crate) conn_limit_per_ip: Option<usize>,
    pub(crate) per_ip_limiter: Option<Arc<ConnLimiter>>,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) udp_max_datagram_bytes: usize,
    pub(crate) logger: Option<Arc<StreamLogger>>,
    pub(crate) wasm_plugins: Vec<String>,
}

/// Immutable per-generation L4 stream data-plane snapshot swapped atomically on reload.
pub(crate) struct StreamDataPlane {
    pub(crate) generation: u64,
    pub(crate) upstreams: HashMap<String, Arc<StreamUpstreamRuntime>>,
    pub(crate) listeners: HashMap<String, Arc<CompiledStreamListener>>,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) wasm_plugins: Arc<HashMap<String, Arc<WasmPluginRuntime>>>,
}

impl StreamDataPlane {
    pub(crate) fn build(
        upstream_cfgs: &[StreamUpstreamConfig],
        listener_cfgs: &[StreamListenerConfig],
        listener_tls: &HashMap<String, TlsAcceptor>,
        trusted_proxies: Vec<IpNet>,
        wasm_plugins: Arc<HashMap<String, Arc<WasmPluginRuntime>>>,
        generation: u64,
        prev: Option<&Self>,
    ) -> Result<Self, Error> {
        let mut upstreams = HashMap::with_capacity(upstream_cfgs.len());
        for cfg in upstream_cfgs {
            upstreams.insert(
                cfg.id.clone(),
                Arc::new(StreamUpstreamRuntime::from_config(cfg)?),
            );
        }

        let mut listeners = HashMap::with_capacity(listener_cfgs.len());
        for lcfg in listener_cfgs {
            let acl = CompiledAccessList::compile(&lcfg.access_rules)?;
            // Preserve active per-IP concurrency counters across reloads when `conn_limit_per_ip`
            // is unchanged so hot reload never resets active per-IP throttling!
            let per_ip_limiter = if let Some(prev_plane) = prev
                && let Some(prev_l) = prev_plane.listeners.get(&lcfg.id)
                && prev_l.conn_limit_per_ip == lcfg.conn_limit_per_ip
            {
                prev_l.per_ip_limiter.clone()
            } else {
                lcfg.conn_limit_per_ip.map(|cap| {
                    Arc::new(ConnLimiter::new(&ConnLimitConfig {
                        max_concurrent: cap,
                        key: RateLimitKey::ClientIp,
                        max_entries: 65_536,
                        status: 503,
                    }))
                })
            };
            let routes = lcfg
                .routes
                .iter()
                .map(|r| CompiledStreamRoute {
                    sni: r.sni.as_deref().map(SniPattern::parse),
                    alpn: r.alpn.clone(),
                    upstream: r.upstream.clone(),
                })
                .collect();
            let logger = lcfg
                .access_log
                .as_ref()
                .map(StreamLogger::new)
                .transpose()?
                .flatten();
            listeners.insert(
                lcfg.id.clone(),
                Arc::new(CompiledStreamListener {
                    id: lcfg.id.clone(),
                    default_upstream: lcfg.upstream.clone(),
                    tls_acceptor: listener_tls.get(&lcfg.id).cloned(),
                    ssl_preread: lcfg.ssl_preread,
                    ssl_preread_timeout: Duration::from_millis(lcfg.ssl_preread_timeout_ms),
                    routes,
                    proxy_protocol: lcfg.proxy_protocol,
                    acl,
                    max_connections: lcfg
                        .max_connections
                        .unwrap_or(DEFAULT_STREAM_MAX_CONNECTIONS),
                    conn_limit_per_ip: lcfg.conn_limit_per_ip,
                    per_ip_limiter,
                    idle_timeout: lcfg.idle_timeout_ms.map(Duration::from_millis),
                    udp_max_datagram_bytes: lcfg.udp_max_datagram_bytes,
                    logger,
                    wasm_plugins: lcfg.wasm_plugins.clone(),
                }),
            );
        }

        Ok(Self {
            generation,
            upstreams,
            listeners,
            trusted_proxies,
            wasm_plugins,
        })
    }

    fn resolve_route<'a>(
        listener: &'a CompiledStreamListener,
        sni: Option<&str>,
        alpns: &[String],
    ) -> Option<(&'a str, bool)> {
        for rule in &listener.routes {
            if rule.matches(sni, alpns) {
                return Some((rule.upstream.as_str(), true));
            }
        }
        listener.default_upstream.as_deref().map(|id| (id, false))
    }
}

/// Shared execution context passed to each spawned L4 stream listener loop.
#[derive(Clone)]
pub(crate) struct StreamListenerContext {
    pub(crate) id: String,
    pub(crate) local_addr: SocketAddr,
    pub(crate) plane: Arc<ArcSwap<StreamDataPlane>>,
    pub(crate) metrics: Arc<ServerMetrics>,
    pub(crate) conn_permits: Arc<Semaphore>,
    pub(crate) handshake_permits: Arc<Semaphore>,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) reload_rx: watch::Receiver<u64>,
    pub(crate) force_cancel: watch::Receiver<bool>,
}

// ---------------------------------------------------------------------------
// TCP Stream Listener Loop
// ---------------------------------------------------------------------------

struct ActiveStreamCountGuard(Arc<AtomicUsize>);

impl Drop for ActiveStreamCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_dynamic_cap(
    counter: &Arc<AtomicUsize>,
    cap: usize,
) -> Option<ActiveStreamCountGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= cap {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveStreamCountGuard(Arc::clone(counter))),
            Err(next) => cur = next,
        }
    }
}

/// Runs a TCP L4 stream listener until `shutdown` fires, draining active streams until
/// `force_cancel` triggers.
pub(crate) async fn run_tcp_stream_listener(
    tcp: TcpListener,
    ctx: StreamListenerContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let active_count = Arc::new(AtomicUsize::new(0));
    let mut active = JoinSet::new();

    loop {
        while active.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = tcp.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(listener = %ctx.id, error = %err, "L4 TCP accept failed");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                let plane = ctx.plane.load();
                let security = ctx.metrics.security("stream_tcp", &ctx.id, plane.generation, Some(peer_addr.ip()));
                let Ok(global_permit) = Arc::clone(&ctx.conn_permits).try_acquire_owned() else {
                    ctx.metrics.inc_connection_shed();
                    security.limit("connection_limit");
                    continue;
                };
                let current_cap = plane.listeners
                    .get(&ctx.id)
                    .map_or(DEFAULT_STREAM_MAX_CONNECTIONS, |l| l.max_connections);
                let Some(listener_guard) = try_acquire_dynamic_cap(&active_count, current_cap) else {
                    ctx.metrics.inc_connection_shed();
                    security.limit("stream_listener_connection_limit");
                    continue;
                };
                ctx.metrics.inc_connection_accepted();
                ctx.metrics.inc_stream_tcp_connections();

                let c = ctx.clone();
                active.spawn(async move {
                    let _g = global_permit;
                    let _l = listener_guard;
                    handle_tcp_stream(stream, peer_addr, c).await;
                });
            }
        }
    }

    let mut cancel_rx = ctx.force_cancel.clone();
    loop {
        if active.is_empty() {
            break;
        }
        tokio::select! {
            _ = active.join_next() => {}
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    active.abort_all();
                    while active.join_next().await.is_some() {}
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_tcp_stream(
    mut client: TcpStream,
    raw_peer: SocketAddr,
    ctx: StreamListenerContext,
) {
    let started = Instant::now();
    let plane = ctx.plane.load_full();
    let Some(listener) = plane.listeners.get(&ctx.id).cloned() else {
        return;
    };

    let security =
        ctx.metrics
            .security("stream_tcp", &ctx.id, plane.generation, Some(raw_peer.ip()));
    let mut effective_peer = raw_peer;
    let mut effective_dst = client.local_addr().unwrap_or(ctx.local_addr);

    // 1. Optional inbound PROXY protocol v1/v2 (strictly restricted to trusted_proxies).
    if listener.proxy_protocol {
        let peer_trusted = plane
            .trusted_proxies
            .iter()
            .any(|net| net.contains(raw_peer.ip()));
        if !peer_trusted {
            ctx.metrics.inc_stream_acl_denied();
            security.deny("proxy_peer_untrusted");
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                raw_peer.ip(),
                None,
                None,
                None,
                None,
                "denied",
                0,
                0,
                started,
            );
            return;
        }
        if let Ok(Ok(hdr)) =
            tokio::time::timeout(Duration::from_secs(3), read_tcp_proxy_header(&mut client)).await
        {
            if let Some(src) = hdr.source {
                effective_peer = src;
            }
            if let Some(dst) = hdr.destination {
                effective_dst = dst;
            }
        } else {
            security.deny("proxy_header_invalid_or_timeout");
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                raw_peer.ip(),
                None,
                None,
                None,
                None,
                "denied",
                0,
                0,
                started,
            );
            return;
        }
    }

    let security = crate::security_log::SecurityContext {
        source_ip: Some(effective_peer.ip()),
        ..security
    };
    // 2. L4 IP ACL check.
    if !listener.acl.is_allowed(effective_peer.ip()) {
        ctx.metrics.inc_stream_acl_denied();
        security.deny("stream_acl");
        emit_stream_log(
            listener.logger.as_deref(),
            &listener.id,
            "tcp",
            effective_peer.ip(),
            None,
            None,
            None,
            None,
            "denied",
            0,
            0,
            started,
        );
        return;
    }

    // 3. Per-IP concurrent L4 connection cap.
    let _ip_permit: Option<ConnPermit> = if let Some(limiter) = &listener.per_ip_limiter {
        let headers = http::HeaderMap::new();
        let Some(permit) = limiter.try_acquire(effective_peer.ip(), &headers) else {
            ctx.metrics.inc_connection_shed();
            security.limit("stream_per_ip_limit");
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                effective_peer.ip(),
                None,
                None,
                None,
                None,
                "limited",
                0,
                0,
                started,
            );
            return;
        };
        Some(permit)
    } else {
        None
    };

    // 4. Branch by mode: TLS termination, ssl_preread passthrough, or plain TCP forwarding.
    if let Some(acceptor) = &listener.tls_acceptor {
        let Ok(hs_permit) = Arc::clone(&ctx.handshake_permits).try_acquire_owned() else {
            ctx.metrics.inc_handshake_shed();
            security.limit("tls_handshake_concurrency_limit");
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                effective_peer.ip(),
                None,
                None,
                None,
                None,
                "limited",
                0,
                0,
                started,
            );
            return;
        };
        let hs_start = Instant::now();
        let tls_res =
            tokio::time::timeout(ctx.tls_handshake_timeout, acceptor.accept(client)).await;
        drop(hs_permit);
        let tls_stream = match tls_res {
            Ok(Ok(s)) => {
                ctx.metrics
                    .observe_tls_handshake_duration(hs_start.elapsed());
                ctx.metrics.inc_handshake_succeeded();
                s
            }
            Ok(Err(err)) => {
                ctx.metrics.inc_handshake_failed();
                security.deny(crate::security_log::tls_rejection(&err));
                emit_stream_log(
                    listener.logger.as_deref(),
                    &listener.id,
                    "tcp",
                    effective_peer.ip(),
                    None,
                    None,
                    None,
                    None,
                    "tls_error",
                    0,
                    0,
                    started,
                );
                return;
            }
            Err(_) => {
                ctx.metrics.inc_handshake_timed_out();
                security.deny("tls_handshake_timeout");
                emit_stream_log(
                    listener.logger.as_deref(),
                    &listener.id,
                    "tcp",
                    effective_peer.ip(),
                    None,
                    None,
                    None,
                    None,
                    "timeout",
                    0,
                    0,
                    started,
                );
                return;
            }
        };
        let sni = tls_stream.get_ref().1.server_name().map(ToOwned::to_owned);
        let alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .and_then(|b| core::str::from_utf8(b).ok())
            .map(ToOwned::to_owned);
        let Some(up_id) = listener.default_upstream.as_deref() else {
            return;
        };
        forward_tcp_to_upstream(
            tls_stream,
            &[],
            &plane,
            &listener,
            up_id,
            effective_peer,
            effective_dst,
            sni.as_deref(),
            alpn.as_deref(),
            &ctx,
            started,
        )
        .await;
        return;
    }

    if listener.ssl_preread {
        let mut prefix = Vec::with_capacity(512);
        let preread =
            match read_client_hello_prefix(&mut client, &mut prefix, listener.ssl_preread_timeout)
                .await
            {
                Ok(parsed) => parsed,
                Err(PrereadAbort::Timeout) => {
                    security.deny("tls_preread_timeout");
                    emit_stream_log(
                        listener.logger.as_deref(),
                        &listener.id,
                        "tcp",
                        effective_peer.ip(),
                        None,
                        None,
                        None,
                        None,
                        "timeout",
                        0,
                        0,
                        started,
                    );
                    return;
                }
                Err(PrereadAbort::Closed) => return,
            };
        let sni = preread.as_ref().and_then(|p| p.sni.as_deref());
        let alpns: &[String] = preread
            .as_ref()
            .map_or(&[], |p| p.alpn_protocols.as_slice());
        let first_alpn = alpns.first().map(String::as_str);

        let Some((up_id, matched_rule)) = StreamDataPlane::resolve_route(&listener, sni, alpns)
        else {
            security.deny("tls_preread_route_missing");
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                effective_peer.ip(),
                None,
                None,
                sni,
                first_alpn,
                "no_route",
                0,
                0,
                started,
            );
            return;
        };
        if matched_rule {
            ctx.metrics.inc_stream_preread_routed();
        }
        forward_tcp_to_upstream(
            client,
            &prefix,
            &plane,
            &listener,
            up_id,
            effective_peer,
            effective_dst,
            sni,
            first_alpn,
            &ctx,
            started,
        )
        .await;
        return;
    }

    // Plain TCP forwarding.
    let Some(up_id) = listener.default_upstream.as_deref() else {
        return;
    };
    forward_tcp_to_upstream(
        client,
        &[],
        &plane,
        &listener,
        up_id,
        effective_peer,
        effective_dst,
        None,
        None,
        &ctx,
        started,
    )
    .await;
}

enum PrereadAbort {
    Timeout,
    Closed,
}

async fn invoke_stream_open_hooks(
    plane: &StreamDataPlane,
    listener: &CompiledStreamListener,
    sni: Option<&str>,
    alpn: Option<&str>,
    client_addr: SocketAddr,
    ctx: &StreamListenerContext,
) -> bool {
    let client_ip = client_addr.ip().to_string();
    for plugin_id in &listener.wasm_plugins {
        let Some(plugin) = plane.wasm_plugins.get(plugin_id) else {
            continue;
        };
        if !plugin.has_on_stream_open() {
            continue;
        }
        ctx.metrics.inc_wasm_invocation();
        match plugin
            .invoke_on_stream_open_async(sni, alpn, &client_ip)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                ctx.metrics.inc_wasm_short_circuit();
                tracing::info!(plugin = %plugin.id(), listener = %listener.id, "WASM stream-open hook rejected connection");
                return false;
            }
            Err(err) => {
                ctx.metrics.inc_wasm_trap();
                tracing::warn!(plugin = %plugin.id(), listener = %listener.id, reason = err.log_code(), "WASM stream-open hook trapped or saturated");
                if !plugin.fail_open() {
                    return false;
                }
            }
        }
    }
    true
}

async fn invoke_stream_close_hooks(
    plane: &StreamDataPlane,
    listener: &CompiledStreamListener,
    sni: Option<&str>,
    alpn: Option<&str>,
    client_addr: SocketAddr,
    status: i32,
    ctx: &StreamListenerContext,
) {
    let client_ip = client_addr.ip().to_string();
    for plugin_id in &listener.wasm_plugins {
        let Some(plugin) = plane.wasm_plugins.get(plugin_id) else {
            continue;
        };
        if !plugin.has_on_stream_close() {
            continue;
        }
        ctx.metrics.inc_wasm_invocation();
        if let Err(err) = plugin
            .invoke_on_stream_close_async(sni, alpn, &client_ip, status)
            .await
        {
            ctx.metrics.inc_wasm_trap();
            tracing::warn!(plugin = %plugin.id(), listener = %listener.id, reason = err.log_code(), "WASM stream-close hook trapped or saturated");
        }
    }
}

async fn read_client_hello_prefix(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Option<gateaegis_tls::ClientHelloPreread>, PrereadAbort> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = [0u8; 2048];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(PrereadAbort::Timeout);
        }
        let max_read = MAX_JA4_CLIENT_HELLO_BYTES
            .saturating_sub(buf.len())
            .min(chunk.len());
        if max_read == 0 {
            return Ok(parse_client_hello_preread(buf));
        }

        let n = match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) => {
                return if buf.is_empty() {
                    Err(PrereadAbort::Closed)
                } else {
                    Ok(parse_client_hello_preread(buf))
                };
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(PrereadAbort::Closed),
            Err(_) => return Err(PrereadAbort::Timeout),
        };
        buf.extend_from_slice(&chunk[..n]);

        match scan_client_hello_preread(buf) {
            PrereadScanStatus::NeedMore => {}
            PrereadScanStatus::Ready(parsed) => return Ok(Some(parsed)),
            PrereadScanStatus::NotTls | PrereadScanStatus::Invalid => return Ok(None),
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn forward_tcp_to_upstream<S>(
    mut downstream: S,
    prefix: &[u8],
    plane: &StreamDataPlane,
    listener: &CompiledStreamListener,
    upstream_id: &str,
    client_addr: SocketAddr,
    dst_addr: SocketAddr,
    sni: Option<&str>,
    alpn: Option<&str>,
    ctx: &StreamListenerContext,
    started: Instant,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(upstream) = plane.upstreams.get(upstream_id) else {
        emit_stream_log(
            listener.logger.as_deref(),
            &listener.id,
            "tcp",
            client_addr.ip(),
            Some(upstream_id),
            None,
            sni,
            alpn,
            "no_route",
            0,
            0,
            started,
        );
        return;
    };

    if !invoke_stream_open_hooks(plane, listener, sni, alpn, client_addr, ctx).await {
        ctx.metrics
            .security(
                "stream_tcp",
                &ctx.id,
                plane.generation,
                Some(client_addr.ip()),
            )
            .deny("stream_plugin_denied");
        emit_stream_log(
            listener.logger.as_deref(),
            &listener.id,
            "tcp",
            client_addr.ip(),
            Some(upstream_id),
            None,
            sni,
            alpn,
            "wasm_denied",
            0,
            0,
            started,
        );
        return;
    }

    let close_status = 'forward: {
        let client_ip_str = client_addr.ip().to_string();
        let key = LbSelectionKey {
            client_ip: &client_ip_str,
            path: sni.unwrap_or("/"),
            header_value: alpn,
        };
        let Some(mut selected) = upstream.pool.select(&key, &[]) else {
            ctx.metrics.inc_upstream_error();
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                client_addr.ip(),
                Some(upstream_id),
                None,
                sni,
                alpn,
                "upstream_error",
                0,
                0,
                started,
            );
            break 'forward 2;
        };

        let ep_addr = selected.address.clone();
        let dial_start = Instant::now();
        let Ok(addrs) = resolve_and_validate_endpoint(&ep_addr, &upstream.ssrf).await else {
            selected.guard.record_outcome(dial_start.elapsed(), false);
            ctx.metrics.inc_upstream_error();
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                client_addr.ip(),
                Some(upstream_id),
                Some(&ep_addr),
                sni,
                alpn,
                "upstream_error",
                0,
                0,
                started,
            );
            break 'forward 2;
        };

        let mut connected: Option<TcpStream> = None;
        for target in addrs {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(upstream.connect_timeout, TcpStream::connect(target)).await
            {
                let _ = stream.set_nodelay(true);
                connected = Some(stream);
                break;
            }
        }
        let Some(mut backend_io) = connected else {
            selected.guard.record_outcome(dial_start.elapsed(), false);
            ctx.metrics.inc_upstream_error();
            emit_stream_log(
                listener.logger.as_deref(),
                &listener.id,
                "tcp",
                client_addr.ip(),
                Some(upstream_id),
                Some(&ep_addr),
                sni,
                alpn,
                "upstream_error",
                0,
                0,
                started,
            );
            break 'forward 2;
        };
        selected.guard.record_outcome(dial_start.elapsed(), true);

        // Optional outbound PROXY protocol header before any application / TLS bytes.
        if let Some(pp_ver) = upstream.proxy_protocol {
            let hdr = encode_proxy_protocol_header(pp_ver, client_addr, dst_addr);
            if backend_io.write_all(&hdr).await.is_err() {
                ctx.metrics.inc_upstream_error();
                emit_stream_log(
                    listener.logger.as_deref(),
                    &listener.id,
                    "tcp",
                    client_addr.ip(),
                    Some(upstream_id),
                    Some(&ep_addr),
                    sni,
                    alpn,
                    "upstream_error",
                    0,
                    0,
                    started,
                );
                break 'forward 2;
            }
        }

        // Replay untouched ClientHello bytes when ssl_preread buffered them.
        let mut bytes_in = 0u64;
        if !prefix.is_empty() {
            if backend_io.write_all(prefix).await.is_err() {
                ctx.metrics.inc_upstream_error();
                emit_stream_log(
                    listener.logger.as_deref(),
                    &listener.id,
                    "tcp",
                    client_addr.ip(),
                    Some(upstream_id),
                    Some(&ep_addr),
                    sni,
                    alpn,
                    "upstream_error",
                    0,
                    0,
                    started,
                );
                break 'forward 2;
            }
            bytes_in = bytes_in.saturating_add(prefix.len() as u64);
        }

        let idle_timeout = listener.idle_timeout.unwrap_or(upstream.idle_timeout);
        let mut cancel_rx = ctx.force_cancel.clone();
        let copy_outcome = copy_bidirectional_with_idle(
            &mut downstream,
            &mut backend_io,
            idle_timeout,
            &mut cancel_rx,
        )
        .await;

        let (status, c2u, u2c) = match copy_outcome {
            CopyOutcome::Completed { c2u, u2c } | CopyOutcome::Cancelled { c2u, u2c } => {
                ("ok", c2u, u2c)
            }
            CopyOutcome::IdleTimeout { c2u, u2c } => ("timeout", c2u, u2c),
            CopyOutcome::Error { c2u, u2c } => ("upstream_error", c2u, u2c),
        };
        bytes_in = bytes_in.saturating_add(c2u);
        let bytes_out = u2c;
        ctx.metrics.add_stream_bytes(bytes_in, bytes_out);

        emit_stream_log(
            listener.logger.as_deref(),
            &listener.id,
            "tcp",
            client_addr.ip(),
            Some(upstream_id),
            Some(&ep_addr),
            sni,
            alpn,
            status,
            bytes_in,
            bytes_out,
            started,
        );
        match status {
            "ok" => 0,
            "timeout" => 1,
            _ => 2,
        }
    };
    invoke_stream_close_hooks(plane, listener, sni, alpn, client_addr, close_status, ctx).await;
}

enum CopyOutcome {
    Completed { c2u: u64, u2c: u64 },
    IdleTimeout { c2u: u64, u2c: u64 },
    Cancelled { c2u: u64, u2c: u64 },
    Error { c2u: u64, u2c: u64 },
}

async fn copy_bidirectional_with_idle<A, B>(
    client: &mut A,
    upstream: &mut B,
    idle_timeout: Duration,
    force_cancel: &mut watch::Receiver<bool>,
) -> CopyOutcome
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let last_activity = Arc::new(AtomicU64::new(0));
    let epoch = Instant::now();
    let touch = |la: &AtomicU64| {
        let ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        la.store(ms, Ordering::Relaxed);
    };

    let c2u_bytes = Arc::new(AtomicU64::new(0));
    let u2c_bytes = Arc::new(AtomicU64::new(0));

    let la1 = Arc::clone(&last_activity);
    let b1 = Arc::clone(&c2u_bytes);
    let pump_c2u = async move {
        let mut buf = vec![0u8; STREAM_COPY_BUF_BYTES];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = uw.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            touch(&la1);
            uw.write_all(&buf[..n]).await?;
            b1.fetch_add(n as u64, Ordering::Relaxed);
            touch(&la1);
        }
    };

    let la2 = Arc::clone(&last_activity);
    let b2 = Arc::clone(&u2c_bytes);
    let pump_u2c = async move {
        let mut buf = vec![0u8; STREAM_COPY_BUF_BYTES];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            touch(&la2);
            cw.write_all(&buf[..n]).await?;
            b2.fetch_add(n as u64, Ordering::Relaxed);
            touch(&la2);
        }
    };

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let check_interval = Duration::from_millis((idle_ms / 4).clamp(50, 1000));
    let la_watch = Arc::clone(&last_activity);
    let idle_fut = async move {
        loop {
            tokio::time::sleep(check_interval).await;
            let now_ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
            let last = la_watch.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= idle_ms {
                return;
            }
        }
    };

    let both = async { tokio::try_join!(pump_c2u, pump_u2c) };

    tokio::select! {
        res = both => {
            let c2u = c2u_bytes.load(Ordering::Relaxed);
            let u2c = u2c_bytes.load(Ordering::Relaxed);
            match res {
                Ok(_) => CopyOutcome::Completed { c2u, u2c },
                Err(_) => CopyOutcome::Error { c2u, u2c },
            }
        }
        () = idle_fut => {
            CopyOutcome::IdleTimeout {
                c2u: c2u_bytes.load(Ordering::Relaxed),
                u2c: u2c_bytes.load(Ordering::Relaxed),
            }
        }
        _ = force_cancel.changed() => {
            CopyOutcome::Cancelled {
                c2u: c2u_bytes.load(Ordering::Relaxed),
                u2c: u2c_bytes.load(Ordering::Relaxed),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UDP Stream Listener Loop (Bounded NAT Session Table)
// ---------------------------------------------------------------------------

struct UdpSessionEntry {
    upstream_socket: Arc<UdpSocket>,
    upstream_id: String,
    endpoint_addr: String,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
    bytes_in: Arc<AtomicU64>,
    bytes_out: Arc<AtomicU64>,
    _ip_permit: Option<ConnPermit>,
    reply_task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSessionEntry {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

/// Runs a UDP L4 stream listener with bounded NAT session tracking and idle reaping.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_udp_stream_listener(
    socket: UdpSocket,
    ctx: StreamListenerContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let client_sock = Arc::new(socket);
    let epoch = Instant::now();
    let max_dgram = ctx
        .plane
        .load()
        .listeners
        .get(&ctx.id)
        .map_or(DEFAULT_UDP_MAX_DATAGRAM_BYTES, |l| l.udp_max_datagram_bytes);
    let mut recv_buf = vec![0u8; max_dgram];
    let mut sessions: HashMap<SocketAddr, UdpSessionEntry> = HashMap::new();
    let mut reap_tick = tokio::time::interval(Duration::from_millis(250));
    reap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut main_reload = ctx.reload_rx.clone();
    let mut main_reload_open = true;

    loop {
        let desired_dgram = ctx
            .plane
            .load()
            .listeners
            .get(&ctx.id)
            .map_or(DEFAULT_UDP_MAX_DATAGRAM_BYTES, |l| l.udp_max_datagram_bytes);
        if recv_buf.len() != desired_dgram {
            recv_buf.resize(desired_dgram, 0);
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            res = main_reload.changed(), if main_reload_open => {
                if res.is_err() {
                    main_reload_open = false;
                }
            }
            _ = reap_tick.tick() => {
                let plane = ctx.plane.load();
                let listener = plane.listeners.get(&ctx.id);
                let now_ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                let default_idle_ms = listener
                    .and_then(|l| l.idle_timeout)
                    .map_or(DEFAULT_STREAM_IDLE_TIMEOUT_MS, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                let mut expired = Vec::new();
                for (peer, sess) in &sessions {
                    let idle_ms = plane
                        .upstreams
                        .get(&sess.upstream_id)
                        .map_or(default_idle_ms, |u| {
                            listener
                                .and_then(|l| l.idle_timeout)
                                .unwrap_or(u.idle_timeout)
                                .as_millis()
                                .try_into()
                                .unwrap_or(u64::MAX)
                        });
                    if sess.reply_task.is_finished()
                        || now_ms.saturating_sub(sess.last_activity_ms.load(Ordering::Relaxed)) >= idle_ms
                    {
                        expired.push(*peer);
                    }
                }
                for peer in expired {
                    if let Some(sess) = sessions.remove(&peer) {
                        let bi = sess.bytes_in.load(Ordering::Relaxed);
                        let bo = sess.bytes_out.load(Ordering::Relaxed);
                        emit_stream_log(
                            listener.and_then(|l| l.logger.as_deref()),
                            &ctx.id,
                            "udp",
                            peer.ip(),
                            Some(&sess.upstream_id),
                            Some(&sess.endpoint_addr),
                            None,
                            None,
                            "ok",
                            bi,
                            bo,
                            sess.started,
                        );
                    }
                }
            }
            recv = client_sock.recv_from(&mut recv_buf) => {
                let (n, peer_addr) = match recv {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(listener = %ctx.id, error = %err, "L4 UDP recv_from failed");
                        continue;
                    }
                };
                let payload = &recv_buf[..n];
                let now_ms = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);

                if sessions
                    .get(&peer_addr)
                    .is_some_and(|sess| sess.reply_task.is_finished())
                    && let Some(dead) = sessions.remove(&peer_addr)
                {
                    let plane = ctx.plane.load();
                    emit_stream_log(
                        plane.listeners.get(&ctx.id).and_then(|l| l.logger.as_deref()),
                        &ctx.id,
                        "udp",
                        peer_addr.ip(),
                        Some(&dead.upstream_id),
                        Some(&dead.endpoint_addr),
                        None,
                        None,
                        "upstream_error",
                        dead.bytes_in.load(Ordering::Relaxed),
                        dead.bytes_out.load(Ordering::Relaxed),
                        dead.started,
                    );
                }

                if let Some(sess) = sessions.get(&peer_addr) {
                    sess.last_activity_ms.store(now_ms, Ordering::Relaxed);
                    if sess.upstream_socket.send(payload).await.is_ok() {
                        sess.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                        ctx.metrics.add_stream_bytes(n as u64, 0);
                    } else {
                        ctx.metrics.inc_upstream_error();
                    }
                    continue;
                }

                let plane = ctx.plane.load_full();
                let Some(listener) = plane.listeners.get(&ctx.id).cloned() else {
                    continue;
                };
                let security = ctx.metrics.security("stream_udp", &ctx.id, plane.generation, Some(peer_addr.ip()));
                if !listener.acl.is_allowed(peer_addr.ip()) {
                    ctx.metrics.inc_stream_acl_denied();
                    security.deny("stream_acl");
                    emit_stream_log(
                        listener.logger.as_deref(),
                        &listener.id,
                        "udp",
                        peer_addr.ip(),
                        None,
                        None,
                        None,
                        None,
                        "denied",
                        0,
                        0,
                        Instant::now(),
                    );
                    continue;
                }
                if sessions.len() >= listener.max_connections {
                    ctx.metrics.inc_connection_shed();
                    security.limit("stream_listener_connection_limit");
                    emit_stream_log(
                        listener.logger.as_deref(),
                        &listener.id,
                        "udp",
                        peer_addr.ip(),
                        None,
                        None,
                        None,
                        None,
                        "limited",
                        0,
                        0,
                        Instant::now(),
                    );
                    continue;
                }
                let ip_permit = if let Some(limiter) = &listener.per_ip_limiter {
                    let headers = http::HeaderMap::new();
                    let Some(p) = limiter.try_acquire(peer_addr.ip(), &headers) else {
                        ctx.metrics.inc_connection_shed();
                        security.limit("stream_per_ip_limit");
                        emit_stream_log(
                            listener.logger.as_deref(),
                            &listener.id,
                            "udp",
                            peer_addr.ip(),
                            None,
                            None,
                            None,
                            None,
                            "limited",
                            0,
                            0,
                            Instant::now(),
                        );
                        continue;
                    };
                    Some(p)
                } else {
                    None
                };

                let Some(up_id) = listener.default_upstream.as_deref() else {
                    continue;
                };
                let Some(upstream) = plane.upstreams.get(up_id) else {
                    continue;
                };
                let peer_ip_str = peer_addr.ip().to_string();
                let key = LbSelectionKey {
                    client_ip: &peer_ip_str,
                    path: "/",
                    header_value: None,
                };
                let Some(mut selected) = upstream.pool.select(&key, &[]) else {
                    ctx.metrics.inc_upstream_error();
                    continue;
                };
                let ep_addr = selected.address.clone();
                let dial_start = Instant::now();
                let Ok(addrs) = resolve_and_validate_endpoint(&ep_addr, &upstream.ssrf).await else {
                    selected.guard.record_outcome(dial_start.elapsed(), false);
                    ctx.metrics.inc_upstream_error();
                    emit_stream_log(
                        listener.logger.as_deref(),
                        &listener.id,
                        "udp",
                        peer_addr.ip(),
                        Some(up_id),
                        Some(&ep_addr),
                        None,
                        None,
                        "upstream_error",
                        0,
                        0,
                        Instant::now(),
                    );
                    continue;
                };
                let Some(&target) = addrs.first() else {
                    selected.guard.record_outcome(dial_start.elapsed(), false);
                    continue;
                };
                let bind_addr: SocketAddr = if target.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
                    selected.guard.record_outcome(dial_start.elapsed(), false);
                    ctx.metrics.inc_upstream_error();
                    continue;
                };
                if up_sock.connect(target).await.is_err() {
                    selected.guard.record_outcome(dial_start.elapsed(), false);
                    ctx.metrics.inc_upstream_error();
                    continue;
                }
                selected.guard.record_outcome(dial_start.elapsed(), true);
                drop(selected);

                let up_sock = Arc::new(up_sock);
                let last_act = Arc::new(AtomicU64::new(now_ms));
                let bytes_in = Arc::new(AtomicU64::new(0));
                let bytes_out = Arc::new(AtomicU64::new(0));

                if up_sock.send(payload).await.is_ok() {
                    bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    ctx.metrics.add_stream_bytes(n as u64, 0);
                } else {
                    ctx.metrics.inc_upstream_error();
                    continue;
                }

                ctx.metrics.inc_stream_udp_sessions();

                let reply_up = Arc::clone(&up_sock);
                let reply_down = Arc::clone(&client_sock);
                let reply_act = Arc::clone(&last_act);
                let reply_bo = Arc::clone(&bytes_out);
                let reply_metrics = Arc::clone(&ctx.metrics);
                let reply_plane = Arc::clone(&ctx.plane);
                let reply_listener_id = ctx.id.clone();
                let mut reply_reload = ctx.reload_rx.clone();
                let mut reply_reload_open = true;
                let mut buf = vec![0u8; listener.udp_max_datagram_bytes];
                let reply_task = tokio::spawn(async move {
                    loop {
                        let desired = reply_plane
                            .load()
                            .listeners
                            .get(&reply_listener_id)
                            .map_or(DEFAULT_UDP_MAX_DATAGRAM_BYTES, |l| l.udp_max_datagram_bytes);
                        if buf.len() != desired {
                            buf.resize(desired, 0);
                        }
                        tokio::select! {
                            biased;
                            res = reply_reload.changed(), if reply_reload_open => {
                                if res.is_err() {
                                    reply_reload_open = false;
                                }
                            }
                            res = reply_up.recv(&mut buf) => {
                                let Ok(rn) = res else {
                                    break;
                                };
                                let ts = u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
                                reply_act.store(ts, Ordering::Relaxed);
                                if reply_down.send_to(&buf[..rn], peer_addr).await.is_ok() {
                                    reply_bo.fetch_add(rn as u64, Ordering::Relaxed);
                                    reply_metrics.add_stream_bytes(0, rn as u64);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                });

                sessions.insert(
                    peer_addr,
                    UdpSessionEntry {
                        upstream_socket: up_sock,
                        upstream_id: up_id.to_string(),
                        endpoint_addr: ep_addr,
                        started: Instant::now(),
                        last_activity_ms: last_act,
                        bytes_in,
                        bytes_out,
                        _ip_permit: ip_permit,
                        reply_task,
                    },
                );
            }
        }
    }

    // Graceful teardown: abort all UDP reply tasks and emit final session logs.
    let plane = ctx.plane.load();
    let logger = plane
        .listeners
        .get(&ctx.id)
        .and_then(|l| l.logger.as_deref());
    for (peer, sess) in sessions.drain() {
        sess.reply_task.abort();
        emit_stream_log(
            logger,
            &ctx.id,
            "udp",
            peer.ip(),
            Some(&sess.upstream_id),
            Some(&sess.endpoint_addr),
            None,
            None,
            "ok",
            sess.bytes_in.load(Ordering::Relaxed),
            sess.bytes_out.load(Ordering::Relaxed),
            sess.started,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_stream_log(
    logger: Option<&StreamLogger>,
    listener: &str,
    protocol: &str,
    client_ip: IpAddr,
    upstream: Option<&str>,
    endpoint: Option<&str>,
    sni: Option<&str>,
    alpn: Option<&str>,
    status: &str,
    bytes_in: u64,
    bytes_out: u64,
    started: Instant,
) {
    let Some(logger) = logger else {
        return;
    };
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let mut ip_str = String::with_capacity(40);
    let _ = write!(ip_str, "{client_ip}");
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    logger.log(&StreamLogRecord {
        timestamp_ms,
        listener,
        protocol,
        client_ip: ip_str,
        upstream,
        endpoint,
        sni: sni.filter(|name| {
            name.len() <= 253
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        }),
        alpn: alpn.map(|value| match value {
            "h2" | "h3" | "http/1.1" | "acme-tls/1" | "moq-00" => value,
            _ => "[redacted]",
        }),
        status,
        bytes_in,
        bytes_out,
        duration_ms,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_pattern_matches_exact_and_single_label_wildcard() {
        let exact = SniPattern::parse("Api.Example.COM.");
        assert!(exact.matches("api.example.com"));
        assert!(exact.matches("API.EXAMPLE.COM."));
        assert!(!exact.matches("sub.api.example.com"));

        let wild = SniPattern::parse("*.example.com");
        assert!(wild.matches("a.example.com"));
        assert!(wild.matches("api.example.com."));
        assert!(!wild.matches("example.com"));
        assert!(!wild.matches("a.b.example.com"));
    }

    #[test]
    fn route_rule_matches_sni_and_alpn_combinations() {
        let rule = CompiledStreamRoute {
            sni: Some(SniPattern::parse("*.svc.test")),
            alpn: Some("h2".into()),
            upstream: "h2_pool".into(),
        };
        assert!(rule.matches(Some("api.svc.test"), &["h2".into(), "http/1.1".into()]));
        assert!(!rule.matches(Some("api.svc.test"), &["http/1.1".into()]));
        assert!(!rule.matches(None, &["h2".into()]));
    }
}
