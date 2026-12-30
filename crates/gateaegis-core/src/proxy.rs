//! Reverse proxy engine with generation-aware bounded connection pooling, H1<->H2 translation,
//! hop-by-hop header sanitization, bounded token-bucket retry budget, SSE streaming idle timeouts,
//! gRPC trailers & `grpc-timeout` support, WebSocket (RFC 6455 & RFC 8441) tunneling,
//! active/passive health checking, SSRF defense, and Pure-Rust PQC mTLS (`quantaegis-rustls`).

mod publication_h2;

use core::fmt::Write as _;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use gateaegis_tls::{
    ClientConfig, NegotiatedClientTlsInfo, PeerChainPosture, ServerName, UpstreamTlsFingerprint,
    spiffe_id_matches_policy,
};
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, TE, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame};
use hyper::ext::Protocol;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant as TokioInstant, Sleep};
use tokio_rustls::TlsConnector;

use crate::Error;
use crate::adaptive::{
    AdaptiveController, AdaptivePermit, AdaptiveRejectReason, AdaptiveStatus, AdaptiveTrafficConfig,
};
use crate::body::{BodyError, GateBody, RequestBody};

pub(crate) fn request_buffer_status(err: &crate::body::BufferError) -> StatusCode {
    use crate::body::BufferError;
    match err {
        BufferError::Busy => StatusCode::SERVICE_UNAVAILABLE,
        BufferError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        BufferError::Timeout => StatusCode::REQUEST_TIMEOUT,
        BufferError::Stream => StatusCode::BAD_REQUEST,
    }
}

fn upload_limit_failure(err: &hyper::Error) -> Option<AttemptError> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(err) = source {
        if matches!(
            err.downcast_ref::<BodyError>(),
            Some(BodyError::BodyTooLarge { .. })
        ) {
            return Some(AttemptError {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                reason: "client request body exceeds configured limit",
                retryable_failure: false,
            });
        }
        source = err.source();
    }
    None
}
use crate::cache::{
    CaptureFinalRequestHeaders, DoNotCacheResponse, PostFilterRequestSnapshot, RouteAuthenticated,
};
use crate::config::Http2TuningConfig;
use crate::continuity::Attempt as ContinuityAttempt;
use crate::handler::{ConnectionInfo, RequestMeta};
use crate::inference::routing::RoutingRequest;
use crate::lb::{
    CircuitBreaker, CircuitBreakerState, CircuitPermit, EndpointSpec, InFlightGuard,
    LbSelectionKey, LoadBalancer, SelectedEndpoint, SelectedTarget, UpstreamEndpointStatus,
    UpstreamMutationOp, UpstreamPool,
};
use crate::metrics::ServerMetrics;
use crate::proxy_protocol::{ProxyProtocolVersion, encode_proxy_protocol_header};
use crate::publication::{Deadline as PublicationDeadline, Rejection as PublicationRejection};
use crate::ssrf::{SsrfPolicy, ValidatedDnsCache};
use crate::traffic::{CompiledStickyCookie, attach_sticky_cookie_if_needed, resolve_dns_srv};

mod h3_client;

/// Per-request preferred endpoint override attached by [`crate::ProxyHandler::upstream_peer`].
#[derive(Clone, Debug)]
pub(crate) struct PreferredEndpointOverride(pub String);

/// Per-request `proxy_set_header` overrides attached via `Request::extensions` so declarative
/// route rules take precedence over default `Host` / `X-Forwarded-*` synthesis.
#[derive(Clone, Debug)]
pub(crate) struct ProxyHeaderOverrides(pub Vec<(HeaderName, Option<HeaderValue>)>);

/// Default upstream authority for a migrated proxy. It forwards the already
/// sanitized request headers without generating additional forwarding fields.
#[derive(Clone, Debug)]
pub(crate) struct NginxProxyHost(pub String);

/// Per-request upstream response header timeout override attached via `Request::extensions`
/// (supports per-route LL-HLS blocking playlist reload wait windows).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyTimeoutOverride(pub Duration);

/// RFC 8297 `103 Early Hints` `Link` headers attached via `Response::extensions` (populated from
/// upstream `103 Early Hints` informational responses and/or declarative route `early_hints`).
#[derive(Clone, Debug, Default)]
pub struct EarlyHintsLinks(pub Vec<HeaderValue>);

/// Request extension opting a proxied request into upstream `103 Early Hints` informational
/// response capture (avoids allocating `Arc<Mutex<Vec>>` + `AnyMap` on ordinary requests; P0-3).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CaptureEarlyHints;

/// Upstream transport scheme.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamScheme {
    /// Plaintext HTTP upstream (for local/internal networks).
    #[default]
    Http,
    /// TLS-encrypted HTTPS upstream (supports `compatible`, `hybrid_required`, and `pqc_strict` mTLS).
    Https,
}

/// Desired HTTP protocol version for talking to an upstream cluster.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamHttpVersion {
    /// HTTP/1.1 only.
    H1,
    /// HTTP/2 only (h2 over TLS ALPN, or h2c prior-knowledge over HTTP).
    H2,
    /// Require HTTP/3 over QUIC for an HTTPS upstream.
    H3,
    /// Prefer HTTP/3, with a single TLS+h2 fallback on a QUIC handshake timeout.
    PreferH3,
    /// Negotiate via TLS ALPN (`h2` preferred over `http/1.1`); HTTP/1.1 for plaintext.
    #[default]
    Auto,
}

impl UpstreamHttpVersion {
    pub(crate) const fn uses_quic(self) -> bool {
        matches!(self, Self::H3 | Self::PreferH3)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum NegotiatedHttpProto {
    Http1,
    Http2,
    Http3,
}

/// Retry and retry-budget parameters protecting upstreams from retry amplification storms.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicyConfig {
    /// Maximum retry attempts after the initial try (`0` disables retries; default `1`).
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Maximum percentage of current requests allowed to be retries (default `20` = 20%).
    #[serde(default = "default_retry_budget_percent")]
    pub retry_budget_percent: u32,
    /// Base backoff in milliseconds before retrying (jittered; default `25`).
    #[serde(default = "default_backoff_base_ms")]
    pub backoff_base_ms: u64,
    /// Total deadline across initial attempt + all retries in milliseconds (default `15000`).
    #[serde(default = "default_total_timeout_ms")]
    pub total_timeout_ms: u64,
}

impl Default for RetryPolicyConfig {
    fn default() -> Self {
        Self {
            max_retries: default_max_retries(),
            retry_budget_percent: default_retry_budget_percent(),
            backoff_base_ms: default_backoff_base_ms(),
            total_timeout_ms: default_total_timeout_ms(),
        }
    }
}

const fn default_max_retries() -> u32 {
    1
}
const fn default_retry_budget_percent() -> u32 {
    20
}
const fn default_backoff_base_ms() -> u64 {
    25
}
const fn default_total_timeout_ms() -> u64 {
    15_000
}

/// Active HTTP health check parameters.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Request path probed via HTTP `GET` (e.g. `"/healthz"`).
    pub path: String,
    /// Probe interval in milliseconds (default `5000`).
    #[serde(default = "default_hc_interval_ms")]
    pub interval_ms: u64,
    /// Single probe timeout in milliseconds (default `1000`).
    #[serde(default = "default_hc_timeout_ms")]
    pub timeout_ms: u64,
    /// Consecutive `2xx`/`3xx` responses required to mark healthy (default `2`).
    #[serde(default = "default_hc_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Consecutive probe failures required to mark unhealthy (default `3`).
    #[serde(default = "default_hc_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
}

const fn default_hc_interval_ms() -> u64 {
    5_000
}
const fn default_hc_timeout_ms() -> u64 {
    1_000
}
const fn default_hc_healthy_threshold() -> u32 {
    2
}
const fn default_hc_unhealthy_threshold() -> u32 {
    3
}

/// Compiled upstream TLS/mTLS runtime material.
#[derive(Clone)]
pub struct UpstreamTlsRuntime {
    /// Policy-enforced HTTP/3 client configuration for QUIC-enabled clusters.
    pub quic_client_config: Option<quinn::ClientConfig>,
    /// Policy-enforced `quantaegis-rustls` client configuration with cluster ALPN (`h2`/`http/1.1`).
    pub client_config: Arc<ClientConfig>,
    /// Dedicated HTTP/1.1-only `ClientConfig` (`alpn = ["http/1.1"]`) for RFC 6455 WebSocket dials
    /// so HTTP/1.1 upgrades never speak H1 over an ALPN-`h2` stream.
    pub h1_client_config: Arc<ClientConfig>,
    /// Validated SNI hostname sent during TLS handshake.
    pub sni: ServerName<'static>,
    /// Normalized canonical HTTP authority string (lowercased DNS or bracketed `[IPv6]`).
    pub authority_str: String,
    /// Cryptographic SHA-256 fingerprint isolating pool trust boundaries.
    pub fingerprint: UpstreamTlsFingerprint,
    /// Whether this upstream requires mutual TLS client authentication.
    pub has_client_cert: bool,
}

/// Generation-aware connection pool key isolating every trust boundary.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PoolKey {
    /// Validated concrete upstream socket address.
    pub origin: SocketAddr,
    /// Plaintext HTTP vs TLS HTTPS.
    pub scheme: UpstreamScheme,
    /// Canonical TLS SNI authority string (empty for plaintext).
    pub sni: String,
    /// SHA-256 digest of TLS policy + trust roots (zeroes for plaintext).
    pub tls_profile_hash: [u8; 32],
    /// SHA-256 digest of mTLS client cert chain (zeroes if no client cert).
    pub client_cert_hash: [u8; 32],
    /// Negotiated HTTP protocol version (`Http1` or `Http2`).
    http_version: NegotiatedHttpProto,
    /// Configuration reload generation counter.
    pub config_generation: u64,
}

// Limits are per upstream runtime, across concrete DNS answers. Overflow skips
// caching, never request admission. No preallocation for unused origins.
const MAX_IDLE_H1: usize = 256;
const MAX_POOLED_H2: usize = 256;
const POOL_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
// Only cold surplus connections are eligible for early release. Leave the
// newest few at the full idle TTL and allow more time for expensive TLS dials.
const IDLE_RESERVE: usize = 4;
#[derive(Clone, Copy)]
pub(crate) struct IdleGrace {
    pub(crate) initial: Duration,
    recurring: Duration,
}
pub(crate) const BURST_GRACE: IdleGrace = IdleGrace {
    initial: Duration::from_secs(10),
    recurring: Duration::from_secs(30),
};
const TLS_BURST_GRACE: IdleGrace = IdleGrace {
    initial: Duration::from_secs(30),
    recurring: Duration::MAX, // Repeated TLS demand gets the full idle TTL.
};

/// One lazy timer per used upstream, never one per connection or request.
#[derive(Default)]
pub(crate) struct PoolMaintenance(OnceLock<tokio::task::JoinHandle<()>>);

impl PoolMaintenance {
    pub(crate) fn start<T: Send + Sync + 'static>(&self, owner: &Arc<T>, sweep: fn(&T, Instant)) {
        self.0.get_or_init(|| {
            let weak = Arc::downgrade(owner);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(POOL_SWEEP_INTERVAL).await;
                    let Some(runtime) = weak.upgrade() else { break };
                    sweep(&runtime, Instant::now());
                }
            })
        });
    }
}

impl Drop for PoolMaintenance {
    fn drop(&mut self) {
        if let Some(task) = self.0.get() {
            task.abort();
        }
    }
}

type H1Sender = hyper::client::conn::http1::SendRequest<RequestBody>;
type H2Sender = hyper::client::conn::http2::SendRequest<RequestBody>;

#[derive(Default)]
struct H1Pool {
    queues: HashMap<PoolKey, IdleQueue<H1Sender>>,
    idle: usize,
}

struct IdleConn<T> {
    connection: T,
    inserted_at: Instant,
}

/// Exclusively owned idle connections in check-in order. Active connections
/// are outside this queue. The owner serializes all operations with its pool lock.
pub(crate) struct IdleQueue<T> {
    entries: VecDeque<IdleConn<T>>,
    excess_since: Option<Instant>,
}

impl<T> Default for IdleQueue<T> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            excess_since: None,
        }
    }
}

impl<T> IdleQueue<T> {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn checkin(&mut self, connection: T, now: Instant) {
        self.entries.push_back(IdleConn {
            connection,
            inserted_at: now,
        });
    }

    pub(crate) fn checkout(
        &mut self,
        now: Instant,
        idle_ttl: Duration,
        ready: impl Fn(&T) -> bool,
    ) -> Option<T> {
        // Check-ins are ordered by time. Retire expired entries from the front
        // before choosing the newest ready connection to keep the active set hot.
        while self
            .entries
            .front()
            .is_some_and(|entry| now.duration_since(entry.inserted_at) >= idle_ttl)
        {
            self.entries.pop_front();
        }
        while let Some(entry) = self.entries.pop_back() {
            if ready(&entry.connection) {
                return Some(entry.connection);
            }
        }
        None
    }

    pub(crate) fn sweep(
        &mut self,
        now: Instant,
        idle_ttl: Duration,
        grace: IdleGrace,
        closed: impl Fn(&T) -> bool,
    ) {
        // Discard invalid entries first so they never consume the warm reserve.
        self.entries.retain(|entry| {
            now.duration_since(entry.inserted_at) < idle_ttl && !closed(&entry.connection)
        });
        if self.len() <= IDLE_RESERVE {
            self.excess_since = None;
            return;
        }
        // An entry returned after we first observed surplus indicates fresh
        // demand. Give just that newer cohort longer to be reused. Once a
        // sweep observes no surplus, the next burst starts a fresh window.
        let first = *self.excess_since.get_or_insert(now);
        while self.entries.len() > IDLE_RESERVE
            && self.entries.front().is_some_and(|entry| {
                let limit = if entry.inserted_at > first {
                    grace.recurring
                } else {
                    grace.initial
                };
                now.duration_since(entry.inserted_at) >= limit
            })
        {
            self.entries.pop_front();
        }
    }
}

struct H2PoolEntry {
    sender: H2Sender,
    // Only the pool holds this token when no request or response is in flight.
    active: Arc<()>,
    idle_since: Option<Instant>,
}

impl H2PoolEntry {
    fn expired(&mut self, now: Instant, ttl: Duration) -> bool {
        if Arc::strong_count(&self.active) > 1 {
            self.idle_since = None;
            return false;
        }
        self.sender.is_closed() || now.duration_since(*self.idle_since.get_or_insert(now)) >= ttl
    }
}

enum PoolLease {
    H1(Arc<UpstreamRuntime>, PoolKey, H1Sender),
    H2 { _active: Arc<()> },
}

impl PoolLease {
    fn finish(self) {
        if let Self::H1(runtime, key, sender) = self {
            runtime.checkin_h1(key, sender);
        }
    }
}

/// Bounded token-bucket retry budget (in milli-tokens) preventing unbounded credit banking and
/// retry amplification storms during sudden upstream outages.
struct RetryBudget {
    /// Milli-tokens deposited per incoming request (`budget_percent * 10`, e.g. 20% = 200).
    deposit_per_req: u64,
    /// Hard token ceiling (`100_000` milli-tokens = 100 retries max banked).
    max_capacity: u64,
    /// Current available milli-tokens (1 retry costs `1_000` milli-tokens).
    tokens: AtomicU64,
}

impl RetryBudget {
    const RETRY_COST_MILLI: u64 = 1_000;
    const MAX_BANKED_RETRIES: u64 = 100;

    fn new(budget_percent: u32) -> Self {
        let clamped = u64::from(budget_percent.min(100));
        let initial = if clamped == 0 {
            0
        } else {
            // Small initial reserve (3 retries) so low-traffic clusters can fail over immediately.
            3 * Self::RETRY_COST_MILLI
        };
        Self {
            deposit_per_req: clamped * 10,
            max_capacity: Self::MAX_BANKED_RETRIES * Self::RETRY_COST_MILLI,
            tokens: AtomicU64::new(initial),
        }
    }

    fn record_request(&self) {
        if self.deposit_per_req == 0 {
            return;
        }
        let mut cur = self.tokens.load(Ordering::Acquire);
        while cur < self.max_capacity {
            let next = cur
                .saturating_add(self.deposit_per_req)
                .min(self.max_capacity);
            match self
                .tokens
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_consume_retry(&self) -> bool {
        if self.deposit_per_req == 0 {
            return false;
        }
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_sub(Self::RETRY_COST_MILLI) else {
                return false;
            };
            match self
                .tokens
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

type RetiredAdmissions = HashMap<Arc<str>, Weak<EndpointAdmission>>;

struct Retirement {
    key: Arc<str>,
    registry: Weak<Mutex<RetiredAdmissions>>,
}

/// Per-endpoint bounded admission controller (`max_connections_per_endpoint` + `max_pending_requests`).
struct EndpointAdmission {
    conn_sem: Arc<Semaphore>,
    pending: AtomicUsize,
    max_pending: usize,
    retirement: OnceLock<Box<Retirement>>,
}

impl Drop for EndpointAdmission {
    fn drop(&mut self) {
        // WebSocket-only clusters need not have an idle-pool sweeper. Never
        // block here: a table writer may be dropping its own old snapshot.
        if let Some(retired) = self.retirement.get()
            && let Some(registry) = retired.registry.upgrade()
            && let Ok(mut entries) = registry.try_lock()
            && entries
                .get(&retired.key)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            entries.remove(&retired.key);
            if entries.is_empty() || entries.len() < entries.capacity() / 4 {
                entries.shrink_to_fit();
            }
        }
    }
}

// Keep the admission alive across body streaming and upgraded tunnels. A
// semaphore permit alone would let the weak registry expire too early.
struct EndpointPermit {
    _permit: OwnedSemaphorePermit,
    _admission: Arc<EndpointAdmission>,
}

impl EndpointAdmission {
    fn new(max_conns: usize, max_pending: usize) -> Self {
        Self {
            conn_sem: Arc::new(Semaphore::new(max_conns.max(1))),
            pending: AtomicUsize::new(0),
            max_pending: max_pending.max(1),
            retirement: OnceLock::new(),
        }
    }

    async fn acquire(self: Arc<Self>, timeout: Duration) -> Result<EndpointPermit, &'static str> {
        struct PendingGuard<'a>(&'a AtomicUsize);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let prev_pending = self.pending.fetch_add(1, Ordering::AcqRel);
        if prev_pending >= self.max_pending {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            return Err("upstream pending request queue is full");
        }
        let pending_guard = PendingGuard(&self.pending);

        let result =
            tokio::time::timeout(timeout, Arc::clone(&self.conn_sem).acquire_owned()).await;
        drop(pending_guard);
        match result {
            Ok(Ok(permit)) => Ok(EndpointPermit {
                _permit: permit,
                _admission: self,
            }),
            Ok(Err(_)) => Err("upstream connection pool closed"),
            Err(_) => Err("timed out waiting for upstream connection slot"),
        }
    }
}

/// Compiled runtime engine for a single declarative upstream cluster.
pub struct UpstreamRuntime {
    /// Configured upstream identifier.
    pub id: String,
    /// Scheme (`http` or `https`).
    pub scheme: UpstreamScheme,
    /// Desired upstream HTTP version.
    pub http_version: UpstreamHttpVersion,
    /// Upstream HTTP/2 flow-control and framing tuning.
    pub http2: Http2TuningConfig,
    /// Optional TLS/mTLS runtime material.
    pub tls: Option<UpstreamTlsRuntime>,
    /// Outbound DNS rebinding & SSRF policy.
    pub ssrf: SsrfPolicy,
    /// Load balancer and endpoint health state.
    pub pool: Arc<UpstreamPool>,
    /// Connection dial timeout.
    pub connect_timeout: Duration,
    /// Timeout waiting for upstream response headers.
    pub response_header_timeout: Duration,
    /// Per-chunk idle timeout for SSE / streaming responses and WebSocket tunnels.
    pub stream_idle_timeout: Duration,
    /// Maximum idle time for H1 connections and observed idle H2 senders.
    pub idle_pool_ttl: Duration,
    /// Maximum idle pooled H1 connections kept per [`PoolKey`].
    pub max_idle_per_key: usize,
    /// Retry configuration.
    pub retry: RetryPolicyConfig,
    /// Optional per-cluster adaptive concurrency and SLO controller.
    pub adaptive: Option<Arc<AdaptiveController>>,
    /// Optional active health check configuration.
    pub health_check: Option<HealthCheckConfig>,
    /// Configuration generation (prevents reusing stale connections across reloads).
    pub config_generation: u64,
    /// Optional compiled HMAC-SHA256 sticky session cookie policy.
    pub sticky_cookie: Option<CompiledStickyCookie>,
    /// Optional RFC 2782 DNS SRV discovery tuple `(service_name, dns_server, refresh_interval)`.
    pub srv_discovery: Option<(String, SocketAddr, Duration)>,
    /// Optional outbound `HAProxy` PROXY protocol header version written before TLS/HTTP bytes.
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// Optional SPIFFE trust domains authorized on the upstream server X.509-SVID.
    pub allowed_spiffe_trust_domains: Vec<String>,
    /// Optional exact SPIFFE workload IDs authorized on the upstream server X.509-SVID.
    pub allowed_spiffe_ids: Vec<String>,
    /// Optional cluster-wide circuit breaker protecting this upstream from cascading overload.
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    /// Optional library-injected custom [`LoadBalancer`] overriding [`Self::pool`] selection.
    pub custom_lb: Option<Arc<dyn LoadBalancer>>,
    max_connections_per_endpoint: usize,
    max_pending_requests: usize,
    dns_cache: ValidatedDnsCache,
    retry_budget: RetryBudget,
    admissions: ArcSwap<HashMap<String, Arc<EndpointAdmission>>>,
    // Serializes admission table writers only. Weak references bridge removal
    // and re-addition while an old reader, waiter, or stream still owns a slot.
    retired_admissions: Arc<Mutex<RetiredAdmissions>>,
    maintenance: PoolMaintenance,
    h1_pool: Mutex<H1Pool>,
    h2_pool: Mutex<HashMap<PoolKey, H2PoolEntry>>,
    /// Per-key single-flight dial mutexes preventing cold-start H2 thundering-herd handshakes.
    h2_dial_locks: Mutex<HashMap<PoolKey, Arc<tokio::sync::Mutex<()>>>>,
    h3_pool: Option<h3_client::Pool>,
}

/// Builder inputs for constructing an [`UpstreamRuntime`].
pub struct UpstreamRuntimeSpec {
    /// Upstream identifier.
    pub id: String,
    /// Transport scheme.
    pub scheme: UpstreamScheme,
    /// Desired HTTP version.
    pub http_version: UpstreamHttpVersion,
    /// Upstream HTTP/2 flow-control and framing tuning.
    pub http2: Http2TuningConfig,
    /// Optional compiled TLS/mTLS configuration.
    pub tls: Option<UpstreamTlsRuntime>,
    /// SSRF & DNS rebinding defense policy.
    pub ssrf: SsrfPolicy,
    /// Load balancer pool.
    pub pool: Arc<UpstreamPool>,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Response header timeout.
    pub response_header_timeout: Duration,
    /// Streaming / SSE / WebSocket idle timeout.
    pub stream_idle_timeout: Duration,
    /// Max concurrent connections per endpoint.
    pub max_connections_per_endpoint: usize,
    /// Max queued requests per endpoint.
    pub max_pending_requests: usize,
    /// Validated DNS cache TTL (default 2s).
    pub dns_ttl: Duration,
    /// Retry policy & budget.
    pub retry: RetryPolicyConfig,
    /// Optional adaptive traffic policy.
    pub adaptive: AdaptiveTrafficConfig,
    /// Optional active health check configuration.
    pub health_check: Option<HealthCheckConfig>,
    /// Optional compiled HMAC-SHA256 sticky cookie policy.
    pub sticky_cookie: Option<CompiledStickyCookie>,
    /// Optional DNS SRV discovery tuple `(service_name, dns_server, refresh_interval)`.
    pub srv_discovery: Option<(String, SocketAddr, Duration)>,
    /// Optional outbound `HAProxy` PROXY protocol version.
    pub proxy_protocol: Option<ProxyProtocolVersion>,
    /// Optional SPIFFE trust domains authorized on the upstream server X.509-SVID.
    pub allowed_spiffe_trust_domains: Vec<String>,
    /// Optional exact SPIFFE workload IDs authorized on the upstream server X.509-SVID.
    pub allowed_spiffe_ids: Vec<String>,
    /// Optional cluster-wide circuit breaker protecting this upstream cluster.
    pub circuit_breaker: Option<Arc<CircuitBreaker>>,
    /// Optional custom [`LoadBalancer`] implementation registered via [`crate::ServerBuilder::with_load_balancer`].
    pub custom_lb: Option<Arc<dyn LoadBalancer>>,
    /// Configuration generation ID.
    pub config_generation: u64,
}

impl UpstreamRuntime {
    /// Creates a new [`UpstreamRuntime`] from its validated specification.
    pub fn new(spec: UpstreamRuntimeSpec) -> Self {
        let mut admissions_map = HashMap::new();
        for ep in spec.pool.endpoints().iter() {
            admissions_map.insert(
                ep.address.clone(),
                Arc::new(EndpointAdmission::new(
                    spec.max_connections_per_endpoint,
                    spec.max_pending_requests,
                )),
            );
        }
        let mut retry = spec.retry;
        if spec.adaptive.enabled
            && !spec.adaptive.is_observation_only()
            && let Some(budget) = spec.adaptive.retry_budget_percent
        {
            retry.retry_budget_percent = retry.retry_budget_percent.min(budget);
        }
        let retry_budget = RetryBudget::new(retry.retry_budget_percent);
        let adaptive = spec
            .adaptive
            .enabled
            .then(|| AdaptiveController::new(spec.adaptive));
        Self {
            id: spec.id,
            scheme: spec.scheme,
            http_version: spec.http_version,
            http2: spec.http2,
            tls: spec.tls,
            ssrf: spec.ssrf,
            pool: spec.pool,
            connect_timeout: spec.connect_timeout,
            response_header_timeout: spec.response_header_timeout,
            stream_idle_timeout: spec.stream_idle_timeout,
            idle_pool_ttl: Duration::from_secs(60),
            max_idle_per_key: spec.max_connections_per_endpoint.clamp(1, 32),
            retry,
            adaptive,
            health_check: spec.health_check,
            config_generation: spec.config_generation,
            sticky_cookie: spec.sticky_cookie,
            srv_discovery: spec.srv_discovery,
            proxy_protocol: spec.proxy_protocol,
            allowed_spiffe_trust_domains: spec.allowed_spiffe_trust_domains,
            allowed_spiffe_ids: spec.allowed_spiffe_ids,
            circuit_breaker: spec.circuit_breaker,
            custom_lb: spec.custom_lb,
            max_connections_per_endpoint: spec.max_connections_per_endpoint,
            max_pending_requests: spec.max_pending_requests,
            dns_cache: ValidatedDnsCache::new(spec.dns_ttl.max(Duration::from_millis(100))),
            retry_budget,
            admissions: ArcSwap::from_pointee(admissions_map),
            retired_admissions: Arc::default(),
            maintenance: PoolMaintenance::default(),
            h1_pool: Mutex::new(H1Pool::default()),
            h2_pool: Mutex::new(HashMap::new()),
            h2_dial_locks: Mutex::new(HashMap::new()),
            h3_pool: spec.http_version.uses_quic().then(h3_client::Pool::default),
        }
    }

    fn admission_for(&self, address: &str) -> Arc<EndpointAdmission> {
        if let Some(adm) = self.admissions.load().get(address) {
            return Arc::clone(adm);
        }
        let mut retired = self
            .retired_admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.admissions.load();
        if let Some(adm) = current.get(address) {
            return Arc::clone(adm);
        }
        retired.retain(|_, entry| entry.strong_count() != 0);
        let adm = self.restore_admission(&mut retired, address);
        if self.pool.endpoints().iter().any(|ep| ep.address == address) {
            let mut next = (**current).clone();
            next.insert(address.to_owned(), adm.clone());
            self.admissions.store(Arc::new(next));
        } else {
            // Selection can predate a removal. Do not republish a stale address.
            self.retire_admission(&mut retired, address, &adm);
        }
        adm
    }

    fn retire_admission(
        &self,
        retired: &mut RetiredAdmissions,
        address: &str,
        adm: &Arc<EndpointAdmission>,
    ) {
        let retirement = adm.retirement.get_or_init(|| {
            Box::new(Retirement {
                key: Arc::from(address),
                registry: Arc::downgrade(&self.retired_admissions),
            })
        });
        retired.insert(retirement.key.clone(), Arc::downgrade(adm));
    }

    fn restore_admission(
        &self,
        retired: &mut RetiredAdmissions,
        address: &str,
    ) -> Arc<EndpointAdmission> {
        retired
            .remove(address)
            .and_then(|entry| entry.upgrade())
            .unwrap_or_else(|| {
                Arc::new(EndpointAdmission::new(
                    self.max_connections_per_endpoint,
                    self.max_pending_requests,
                ))
            })
    }

    fn sync_admissions(&self) {
        let mut retired = self
            .retired_admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.admissions.load();
        let eps = self.pool.endpoints();
        retired.retain(|_, entry| entry.strong_count() != 0);
        let mut next = HashMap::with_capacity(eps.len());
        for ep in eps.iter() {
            next.entry(ep.address.clone()).or_insert_with(|| {
                current
                    .get(&ep.address)
                    .cloned()
                    .unwrap_or_else(|| self.restore_admission(&mut retired, &ep.address))
            });
        }
        for (address, adm) in current.iter() {
            if !next.contains_key(address) {
                self.retire_admission(&mut retired, address, adm);
            }
        }
        self.admissions.store(Arc::new(next));
        drop(current);
        Self::prune_retired(&mut retired);
    }

    fn prune_retired(retired: &mut RetiredAdmissions) {
        retired.retain(|_, entry| entry.strong_count() != 0);
        if retired.is_empty() || retired.len() < retired.capacity() / 4 {
            retired.shrink_to_fit();
        }
    }

    /// Returns live endpoint statuses for this upstream cluster.
    pub fn list_endpoint_statuses(&self) -> Vec<UpstreamEndpointStatus> {
        self.pool.list_endpoint_statuses()
    }

    /// Returns the cluster circuit breaker state and cumulative trip count, if configured.
    pub fn circuit_breaker_status(&self) -> Option<(CircuitBreakerState, u64)> {
        self.circuit_breaker.as_ref().map(|cb| cb.status())
    }

    /// Returns the current adaptive controller status, when `[upstreams.adaptive]` is enabled.
    pub fn adaptive_status(&self) -> Option<AdaptiveStatus> {
        self.adaptive.as_ref().map(|controller| controller.status())
    }

    /// Applies an atomic live upstream mutation (`add`, `remove`, `update`) without reloading.
    pub fn mutate_endpoint(
        &self,
        op: UpstreamMutationOp,
    ) -> Result<Vec<UpstreamEndpointStatus>, Error> {
        match op {
            UpstreamMutationOp::Add {
                address,
                weight,
                backup,
                down,
                slow_start_ms,
            } => {
                self.pool.add_endpoint(EndpointSpec {
                    address,
                    weight,
                    backup,
                    down,
                    slow_start_ms,
                })?;
                self.sync_admissions();
            }
            UpstreamMutationOp::Remove { address } => {
                self.pool.remove_endpoint(&address)?;
                self.sync_admissions();
            }
            UpstreamMutationOp::Update {
                address,
                weight,
                backup,
                down,
            } => {
                self.pool.update_endpoint(&address, weight, backup, down)?;
            }
        }
        Ok(self.pool.list_endpoint_statuses())
    }

    /// Performs a single RFC 2782 DNS SRV lookup and atomically replaces pool endpoints.
    /// Lowest-priority SRV records become primary endpoints; higher priority tiers become `backup`.
    pub async fn refresh_srv_once(&self) -> Result<usize, Error> {
        let Some((service, dns_server, _)) = &self.srv_discovery else {
            return Ok(self.pool.endpoints().len());
        };
        let records = resolve_dns_srv(*dns_server, service, self.connect_timeout).await?;
        if records.is_empty() {
            return Ok(0);
        }
        let min_prio = records.iter().map(|r| r.priority).min().unwrap_or(0);
        let specs: Vec<EndpointSpec> = records
            .into_iter()
            .map(|r| {
                let host = if r.target.contains(':') && !r.target.starts_with('[') {
                    format!("[{}]", r.target)
                } else {
                    r.target
                };
                EndpointSpec {
                    address: format!("{host}:{}", r.port),
                    weight: u32::from(r.weight).max(1),
                    backup: r.priority > min_prio,
                    down: false,
                    slow_start_ms: 0,
                }
            })
            .collect();
        let count = specs.len();
        self.pool.replace_endpoints(specs);
        self.sync_admissions();
        Ok(count)
    }

    /// Runs periodic RFC 2782 DNS SRV discovery refresh until `shutdown` fires.
    pub async fn run_srv_discovery_loop(
        self: Arc<Self>,
        refresh_interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(refresh_interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Immediate startup refresh on first tick.
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    match self.refresh_srv_once().await {
                        Ok(n) if n > 0 => {
                            tracing::debug!(upstream = %self.id, endpoints = n, "DNS SRV upstream refreshed");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(upstream = %self.id, error = %err, "DNS SRV upstream refresh failed; retaining existing endpoints");
                        }
                    }
                }
            }
        }
    }

    fn make_pool_key(&self, addr: SocketAddr, proto: NegotiatedHttpProto) -> PoolKey {
        if let Some(tls) = &self.tls {
            PoolKey {
                origin: addr,
                scheme: self.scheme,
                sni: tls.authority_str.clone(),
                tls_profile_hash: tls.fingerprint.tls_profile_hash,
                client_cert_hash: tls.fingerprint.client_cert_hash,
                http_version: proto,
                config_generation: self.config_generation,
            }
        } else {
            PoolKey {
                origin: addr,
                scheme: self.scheme,
                sni: String::new(),
                tls_profile_hash: [0u8; 32],
                client_cert_hash: [0u8; 32],
                http_version: proto,
                config_generation: self.config_generation,
            }
        }
    }

    fn checkout_h1(&self, key: &PoolKey) -> Option<H1Sender> {
        let mut pool = self.h1_pool.lock().ok()?;
        let queue = pool.queues.get_mut(key)?;
        let before = queue.len();
        let sender = queue.checkout(Instant::now(), self.idle_pool_ttl, H1Sender::is_ready);
        let removed = before - queue.len();
        // Reuse the allocation on immediate check-in. The sweep removes
        // empty queues even if this address never appears in DNS again.
        pool.idle -= removed;
        sender
    }

    fn checkin_h1(&self, key: PoolKey, sender: H1Sender) {
        if !sender.is_ready() || self.idle_pool_ttl.is_zero() || self.max_idle_per_key == 0 {
            return;
        }
        if let Ok(mut pool) = self.h1_pool.lock() {
            if pool.idle >= MAX_IDLE_H1 {
                return;
            }
            if pool.queues.len() >= MAX_IDLE_H1 && !pool.queues.contains_key(&key) {
                pool.queues.retain(|_, queue| !queue.is_empty());
            }
            let queue = pool.queues.entry(key).or_default();
            if queue.len() < self.max_idle_per_key {
                queue.checkin(sender, Instant::now());
                pool.idle += 1;
            }
        }
    }

    fn checkout_h2(&self, key: &PoolKey) -> Option<(H2Sender, PoolLease)> {
        let mut map = self.h2_pool.lock().ok()?;
        let entry = map.get_mut(key)?;
        if entry.expired(Instant::now(), self.idle_pool_ttl) || !entry.sender.is_ready() {
            map.remove(key);
            return None;
        }
        entry.idle_since = None;
        Some((
            entry.sender.clone(),
            PoolLease::H2 {
                _active: Arc::clone(&entry.active),
            },
        ))
    }

    fn store_h2(&self, key: PoolKey, sender: H2Sender) -> Option<PoolLease> {
        let mut map = self.h2_pool.lock().ok()?;
        if map.len() >= MAX_POOLED_H2 || self.idle_pool_ttl.is_zero() {
            return None;
        }
        let active = Arc::new(());
        map.insert(
            key,
            H2PoolEntry {
                sender,
                active: Arc::clone(&active),
                idle_since: None,
            },
        );
        Some(PoolLease::H2 { _active: active })
    }

    fn h2_dial_lock(&self, key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
        if let Ok(mut map) = self.h2_dial_locks.lock() {
            if let Some(lock) = map.get(key) {
                return Arc::clone(lock);
            }
            if map.len() >= MAX_POOLED_H2 {
                map.retain(|_, lock| Arc::strong_count(lock) > 1);
            }
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            map.insert(key.clone(), Arc::clone(&lock));
            return lock;
        }
        Arc::new(tokio::sync::Mutex::new(()))
    }

    fn sweep_pools(&self, now: Instant) {
        // Never nest pool locks or await with a lock held.
        if let Ok(mut retired) = self.retired_admissions.lock() {
            Self::prune_retired(&mut retired);
        }
        let ttl = self.idle_pool_ttl;
        if let Ok(mut pool) = self.h1_pool.lock() {
            let mut live = 0;
            pool.queues.retain(|key, queue| {
                let grace = match key.scheme {
                    UpstreamScheme::Http => BURST_GRACE,
                    UpstreamScheme::Https => TLS_BURST_GRACE,
                };
                queue.sweep(now, ttl, grace, H1Sender::is_closed);
                live += queue.len();
                !queue.is_empty()
            });
            pool.idle = live;
            if live == 0 {
                pool.queues.shrink_to_fit();
            }
        }
        if let Some(pool) = &self.h3_pool {
            pool.sweep(now, ttl);
        }
        if let Ok(mut map) = self.h2_pool.lock() {
            map.retain(|_, entry| !entry.expired(now, ttl));
            if map.is_empty() {
                map.shrink_to_fit();
            }
        }
        if let Ok(mut map) = self.h2_dial_locks.lock() {
            // Every holder and waiter owns an Arc, and lookup clones under
            // this same lock. Removing a lone map reference cannot split a dial.
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
            if map.is_empty() {
                map.shrink_to_fit();
            }
        }
    }

    fn extract_consistent_hash_header<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        match self.pool.consistent_hash_key() {
            crate::lb::ConsistentHashKey::Header { name } => {
                headers.get(name.as_str()).and_then(|v| v.to_str().ok())
            }
            _ => None,
        }
    }

    /// Proxies an internal bodyless HTTP subrequest (`auth_request`, remote JWKS fetch) returning
    /// `Err(StatusCode)` on any upstream transport/timeout/availability failure instead of
    /// synthesizing a client-facing error response (blocks gRPC HTTP 200 status confusion; C1).
    pub async fn proxy_http_subrequest(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Response<GateBody>, StatusCode> {
        self.proxy_request_inner(conn_info, meta, req, metrics, shutdown, true)
            .await
    }

    /// Proxies an incoming HTTP/1.1, HTTP/2, SSE, gRPC, or WebSocket request, returning
    /// `Err((status, fallback_response))` when upstream dialing/availability fails so callers
    /// (such as [`crate::ProxyHandler::fail_to_proxy`]) can inspect or replace the error response.
    pub async fn proxy_request_or_fail(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        mut req: Request<RequestBody>,
        metrics: &ServerMetrics,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<Response<GateBody>, (StatusCode, Response<GateBody>)> {
        let is_grpc = is_grpc_request(req.headers());
        let policy = req
            .extensions_mut()
            .remove::<crate::config::ProxyBufferPolicy>();
        let policy = policy.filter(|_| {
            !is_grpc
                && req.method() != Method::CONNECT
                && !req.headers().contains_key(http::header::UPGRADE)
        });
        let error = |status, message| (status, proxy_error_response(status, message, is_grpc));
        if let Some(limit) = policy.as_ref().and_then(|policy| policy.request)
            && !req.body().is_known_empty()
        {
            let (parts, body) = req.into_parts();
            let max = limit.max_bytes.min(body.max_bytes());
            let result = tokio::select! {
                buffered = crate::body::buffer_http_body(body, max, Duration::from_millis(limit.timeout_ms)) =>
                    buffered.map_err(|err| request_buffer_status(&err)),
                () = wait_shutdown(&mut shutdown) => Err(StatusCode::SERVICE_UNAVAILABLE),
            };
            let body = result.map_err(|status| error(status, "request buffering failed"))?;
            req = Request::from_parts(parts, RequestBody::from_body(body, max));
        }
        let mut response = self
            .proxy_request_inner(conn_info, meta, req, metrics, shutdown.clone(), false)
            .await
            .map_err(|status| error(status, "upstream request failed"))?;
        if let Some(limit) = policy.and_then(|policy| policy.response)
            && !response.body().is_end_stream()
            && response.status() != StatusCode::SWITCHING_PROTOCOLS
            && !response
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| {
                    let media_type = value.split(';').next().unwrap_or_default().trim();
                    media_type.eq_ignore_ascii_case("text/event-stream")
                        || media_type
                            .to_ascii_lowercase()
                            .starts_with("application/grpc")
                })
        {
            let (parts, body) = response.into_parts();
            let result = tokio::select! {
                buffered = crate::body::buffer_http_body(body, limit.max_bytes, Duration::from_millis(limit.timeout_ms)) =>
                    buffered.map_err(|err| match err {
                        crate::body::BufferError::Busy => StatusCode::SERVICE_UNAVAILABLE,
                        crate::body::BufferError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                        _ => StatusCode::BAD_GATEWAY,
                    }),
                () = wait_shutdown(&mut shutdown) => Err(StatusCode::SERVICE_UNAVAILABLE),
            };
            let body = result.map_err(|status| error(status, "response buffering failed"))?;
            response = Response::from_parts(parts, body);
        }
        Ok(response)
    }

    /// Proxies an incoming HTTP/1.1, HTTP/2, SSE, gRPC, or WebSocket request to a healthy upstream
    /// endpoint with retries, SSRF defense, hop-by-hop sanitization, and PQC mTLS support.
    pub async fn proxy_request(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        match self
            .proxy_request_or_fail(conn_info, meta, req, metrics, shutdown)
            .await
        {
            Ok(resp) | Err((_, resp)) => resp,
        }
    }

    fn select_upstream_target(
        &self,
        preferred_addr: Option<&str>,
        key: &LbSelectionKey<'_>,
        excluded: &[usize],
    ) -> Option<SelectedTarget> {
        if let Some(pref) = preferred_addr
            && let Some(found) = self.pool.select_preferred_only(pref, excluded)
        {
            return Some(found);
        }
        if let Some(custom) = &self.custom_lb {
            return custom
                .select(key, excluded)
                .map(SelectedEndpoint::into_target);
        }
        self.pool.select_target(None, key, excluded)
    }

    #[allow(clippy::too_many_lines)]
    async fn proxy_request_inner(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        internal_http_subrequest: bool,
    ) -> Result<Response<GateBody>, StatusCode> {
        metrics.inc_upstream_request();
        let publication = req
            .extensions()
            .get::<PublicationDeadline>()
            .and_then(|deadline| {
                req.extensions()
                    .get::<SendProgress>()
                    .map(|progress| (*deadline, progress.clone()))
            });
        let expired_unsent = || {
            let (deadline, progress) = publication.as_ref()?;
            if progress.started() {
                return None;
            }
            deadline.expired_at(time::OffsetDateTime::now_utc())
        };
        let adaptive_started = Instant::now();
        let adaptive_deadline = self
            .adaptive
            .as_ref()
            .filter(|c| !c.config().is_observation_only())
            .map(|controller| {
                let config = controller.config();
                let base_timeout = if config.deadline_ms == 0 {
                    Duration::from_millis(self.retry.total_timeout_ms)
                } else {
                    Duration::from_millis(config.deadline_ms.min(self.retry.total_timeout_ms))
                };
                let grpc_timeout = if !internal_http_subrequest && is_grpc_request(req.headers()) {
                    parse_grpc_timeout(req.headers())
                } else {
                    None
                };
                adaptive_started
                    + grpc_timeout.map_or(base_timeout, |timeout| timeout.min(base_timeout))
            });
        let mut adaptive_permit = if let Some(controller) = &self.adaptive {
            let config = controller.config();
            let priority = adaptive_priority(&req, config);
            let deadline = adaptive_deadline.unwrap_or(adaptive_started);
            match controller.admit(priority, deadline).await {
                Ok(permit) => Some(permit),
                Err(AdaptiveRejectReason::QueueFull) => {
                    if let Some(why) = expired_unsent() {
                        return Ok(why.response());
                    }
                    metrics.inc_upstream_error();
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                Err(AdaptiveRejectReason::Deadline) => {
                    if let Some(why) = expired_unsent() {
                        return Ok(why.response());
                    }
                    metrics.inc_upstream_error();
                    return Err(StatusCode::GATEWAY_TIMEOUT);
                }
            }
        } else {
            None
        };
        let mut cb_permit = if let Some(cb) = &self.circuit_breaker {
            if let Ok(permit) = cb.try_acquire() {
                Some(permit)
            } else {
                if let Some(why) = expired_unsent() {
                    if let Some(permit) = adaptive_permit.as_mut() {
                        permit.cancel();
                    }
                    return Ok(why.response());
                }
                metrics.inc_upstream_circuit_breaker_rejected();
                metrics.inc_upstream_error();
                if let Some(permit) = adaptive_permit.as_mut() {
                    permit.record_outcome(adaptive_started.elapsed(), false);
                }
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        } else {
            None
        };
        // Keep the per-attempt state out of every HTTP dispatcher future.
        let admitted = Box::pin(self.proxy_request_admitted(
            conn_info,
            meta,
            req,
            metrics,
            shutdown.clone(),
            internal_http_subrequest,
            &mut cb_permit,
            adaptive_deadline,
        ));
        let res = if self.http_version.uses_quic() {
            let mut shutdown = shutdown;
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => Err(StatusCode::SERVICE_UNAVAILABLE),
                result = admitted => result,
            }
        } else {
            admitted.await
        };
        match res {
            Ok(mut resp) => {
                let adaptive_success = resp.status().as_u16() < 500;
                if let Some(permit) = adaptive_permit.take() {
                    if resp.body().is_end_stream() {
                        let mut permit = permit;
                        permit.record_outcome(adaptive_started.elapsed(), adaptive_success);
                    } else {
                        resp = resp.map(|inner| {
                            GateBody::from_body(AdaptiveGuardedBody {
                                inner,
                                permit,
                                started: adaptive_started,
                                succeeded: adaptive_success,
                            })
                        });
                    }
                }
                if let Some(mut permit) = cb_permit.take() {
                    permit.record_outcome(resp.status().as_u16() < 500);
                    // Hold `CircuitPermit` until the streaming response body finishes or drops so
                    // `max_concurrent_requests` accounts for active streaming transfers!
                    if !resp.body().is_end_stream() {
                        resp = resp.map(|inner| {
                            GateBody::from_body(CircuitGuardedBody {
                                inner,
                                _permit: permit,
                            })
                        });
                    }
                }
                Ok(resp)
            }
            Err(status) => {
                if let Some(why) = expired_unsent() {
                    if let Some(permit) = adaptive_permit.as_mut() {
                        permit.cancel();
                    }
                    return Ok(why.response());
                }
                if let Some(permit) = adaptive_permit.as_mut() {
                    permit.record_outcome(adaptive_started.elapsed(), false);
                }
                if let Some(permit) = cb_permit.as_mut() {
                    permit.record_outcome(false);
                }
                Err(status)
            }
        }
    }

    #[allow(
        clippy::if_not_else,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    async fn proxy_request_admitted(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        internal_http_subrequest: bool,
        cb_permit: &mut Option<CircuitPermit>,
        adaptive_deadline: Option<Instant>,
    ) -> Result<Response<GateBody>, StatusCode> {
        if self.retry.max_retries > 0 {
            self.retry_budget.record_request();
        }

        // Honor any path rewrite performed by `ProxyHandler::early_request_filter` (L-2).
        let effective_path: std::borrow::Cow<'_, str> = if req.uri().path() == meta.normalized_path
        {
            std::borrow::Cow::Borrowed(meta.forwarded_path.as_str())
        } else {
            std::borrow::Cow::Owned(req.uri().path().to_string())
        };

        if self.http_version.uses_quic() {
            if req.method() == Method::CONNECT
                || req.headers().contains_key(UPGRADE)
                || connection_requests_upgrade(req.headers())
            {
                metrics.inc_upstream_error();
                return Err(StatusCode::NOT_IMPLEMENTED);
            }
        } else if !internal_http_subrequest {
            // Detect WebSocket Upgrade (RFC 6455 HTTP/1.1 or RFC 8441 HTTP/2 Extended CONNECT).
            // Pass `&mut cb_permit` so any pre-upgrade failure leaves the permit intact for
            // `proxy_request_inner` to record circuit-breaker outcomes uniformly, while successful
            // tunnels claim ownership right before spawning the bridge task.
            if is_h1_websocket_upgrade(&req) {
                return Ok(self
                    .proxy_h1_websocket(
                        conn_info,
                        meta,
                        &effective_path,
                        req,
                        metrics,
                        shutdown,
                        cb_permit,
                    )
                    .await);
            }
            if is_h2_extended_connect_websocket(&req) {
                return Ok(self
                    .proxy_h2_websocket(
                        conn_info,
                        meta,
                        &effective_path,
                        req,
                        metrics,
                        shutdown,
                        cb_permit,
                    )
                    .await);
            }
        }

        let is_grpc = !internal_http_subrequest && is_grpc_request(req.headers());
        let grpc_deadline = if is_grpc {
            parse_grpc_timeout(req.headers())
        } else {
            None
        };
        let route_header_override = req.extensions().get::<ProxyTimeoutOverride>().map(|o| o.0);
        let configured_total = Duration::from_millis(self.retry.total_timeout_ms);
        // Only extend total deadline when a per-route `ProxyTimeoutOverride` (e.g. LL-HLS blocking
        // playlist reload) explicitly asks for a longer header timeout.
        let base_total_timeout = match route_header_override {
            Some(ov) => configured_total.max(ov),
            None => configured_total,
        };
        let effective_deadline = adaptive_deadline.unwrap_or_else(|| {
            let now = Instant::now();
            let deadline_dur = match grpc_deadline {
                Some(gd) => gd.min(base_total_timeout),
                None => base_total_timeout,
            };
            now.checked_add(deadline_dur)
                .unwrap_or_else(|| now + Duration::from_secs(600))
        });

        let client_ip_str = if self.custom_lb.is_some()
            || (self.pool.policy() == crate::lb::LbPolicyKind::ConsistentHash
                && matches!(
                    self.pool.consistent_hash_key(),
                    crate::lb::ConsistentHashKey::ClientIp
                )) {
            conn_info.peer_addr.ip().to_string()
        } else {
            String::new()
        };

        // Determine whether this request is safely retryable (idempotent method + empty body).
        let can_retry_method = is_idempotent_method(req.method())
            && req.extensions().get::<ContinuityAttempt>().is_none();
        let (parts, body) = req.into_parts();
        let routing = parts.extensions.get::<RoutingRequest>();
        let header_hash_val = self.extract_consistent_hash_header(&parts.headers);
        let pinned_addr = parts
            .extensions
            .get::<PreferredEndpointOverride>()
            .map(|p| p.0.clone())
            .or_else(|| {
                self.sticky_cookie.as_ref().and_then(|sc| {
                    let eps = self.pool.endpoints();
                    sc.match_verified_endpoint(
                        &parts.headers,
                        eps.iter().map(|e| e.address.as_str()),
                    )
                })
            });
        let effective_is_https = conn_info.tls.is_some()
            || (meta.from_trusted_proxy
                && parts
                    .headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("https")));
        let body_is_empty = body.is_known_empty();
        // A QUIC attempt and its optional unsent TLS fallback share one exchange.
        // Neither retries nor adaptive hedging may replay it.
        let retryable = routing.is_none()
            && can_retry_method
            && body_is_empty
            && self.retry.max_retries > 0
            && !self.http_version.uses_quic();
        let mut body_opt = Some(body);

        // The usual zero/one-retry path only needs a single excluded index.
        let mut first_index = 0;
        let mut further_exclusions = Vec::new();
        let max_attempts = if retryable {
            self.retry.max_retries.saturating_add(1)
        } else {
            1
        };
        let mut last_retryable_resp: Option<Response<GateBody>> = None;
        let mut last_attempt_failure = None;
        let has_publication_deadline = parts.extensions.get::<PublicationDeadline>().is_some();
        let sent = || {
            parts
                .extensions
                .get::<SendProgress>()
                .is_some_and(SendProgress::started)
        };
        let mut hedges_used = 0u8;

        for attempt in 0..max_attempts {
            let sel_key = LbSelectionKey {
                client_ip: &client_ip_str,
                path: &effective_path,
                header_value: header_hash_val,
            };

            if attempt > 0 && attempt.saturating_add(u32::from(hedges_used)) >= max_attempts {
                break;
            }
            if attempt > 0 {
                if let Some(why) = PublicationDeadline::expired(&parts.extensions) {
                    return last_retryable_resp.map_or_else(
                        || Err(last_attempt_failure.unwrap_or_else(|| why.status())),
                        Ok,
                    );
                }
                // Verify an alternative endpoint, remaining deadline, AND retry budget BEFORE
                // discarding any real upstream 5xx response (G10).
                let remaining = effective_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || !self.retry_budget.try_consume_retry() {
                    if let Some(resp) = last_retryable_resp.take() {
                        return Ok(resp);
                    }
                    break;
                }
                let excluded = if attempt == 1 {
                    std::slice::from_ref(&first_index)
                } else {
                    further_exclusions.as_slice()
                };
                let Some(selected_next) = self.select_upstream_target(None, &sel_key, excluded)
                else {
                    if let Some(resp) = last_retryable_resp.take() {
                        return Ok(resp);
                    }
                    metrics.inc_upstream_error();
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                };
                // A publication retry can still be stopped before any bytes reach the upstream.
                // Retain the previous response until the next attempt supplies an outcome.
                if !has_publication_deadline {
                    drop(last_retryable_resp.take());
                    metrics.inc_upstream_retry();
                }
                let backoff_ms = self
                    .retry
                    .backoff_base_ms
                    .saturating_mul(1u64 << (attempt - 1).min(4));
                let jitter_ms =
                    (meta.request_id.wrapping_mul(31) ^ u64::from(attempt)) % (backoff_ms.max(1));
                let sleep_dur = Duration::from_millis(backoff_ms.saturating_add(jitter_ms) / 2);
                let rem_sleep = effective_deadline.saturating_duration_since(Instant::now());
                if rem_sleep.is_zero() {
                    drop(selected_next);
                    return Err(StatusCode::GATEWAY_TIMEOUT);
                }
                tokio::time::sleep(sleep_dur.min(rem_sleep)).await;
                if let Some(why) = PublicationDeadline::expired(&parts.extensions) {
                    return last_retryable_resp.map_or_else(
                        || Err(last_attempt_failure.unwrap_or_else(|| why.status())),
                        Ok,
                    );
                }

                if attempt + 1 < max_attempts {
                    if attempt == 1 {
                        further_exclusions.push(first_index);
                    }
                    further_exclusions.push(selected_next.index);
                }
                let retry_selected_addr = self
                    .sticky_cookie
                    .is_some()
                    .then(|| selected_next.address().to_owned());
                let req_body = body_opt.take().unwrap_or_else(|| RequestBody::empty(0));
                let attempt_start = Instant::now();
                if effective_deadline
                    .saturating_duration_since(Instant::now())
                    .is_zero()
                {
                    let mut s = selected_next;
                    s.guard.record_outcome(Duration::ZERO, false);
                    metrics.inc_upstream_error();
                    return Err(StatusCode::GATEWAY_TIMEOUT);
                }
                let will_retry_on_5xx = retryable && attempt + 1 < max_attempts;
                if has_publication_deadline {
                    metrics.inc_upstream_retry();
                }
                match self
                    .send_single_attempt(
                        selected_next,
                        conn_info,
                        meta,
                        &effective_path,
                        &parts,
                        req_body,
                        effective_deadline,
                        attempt_start,
                        will_retry_on_5xx,
                        is_grpc,
                        metrics,
                        shutdown.clone(),
                    )
                    .await
                {
                    Ok(AttemptOutcome::Response(mut resp)) => {
                        if let (Some(sticky), Some(sel_addr)) =
                            (&self.sticky_cookie, retry_selected_addr.as_deref())
                        {
                            attach_sticky_cookie_if_needed(
                                sticky,
                                resp.headers_mut(),
                                sel_addr,
                                pinned_addr.as_deref(),
                                effective_is_https,
                            );
                        }
                        return Ok(resp);
                    }
                    Ok(AttemptOutcome::RetryableStatus(resp)) => {
                        last_retryable_resp = Some(resp);
                    }
                    Err(err) => {
                        if let Some(why) = err
                            .publication_rejection()
                            .or_else(|| PublicationDeadline::expired(&parts.extensions))
                        {
                            if sent() {
                                return last_retryable_resp.map_or_else(
                                    || Err(last_attempt_failure.unwrap_or(err.status)),
                                    Ok,
                                );
                            }
                            return Err(why.status());
                        }
                        metrics.inc_upstream_error();
                        if retryable && err.retryable_failure && attempt + 1 < max_attempts {
                            last_attempt_failure = Some(err.status);
                            continue;
                        }
                        return Err(err.status);
                    }
                }
                continue;
            }

            let selected = match routing {
                Some(routing) if self.custom_lb.is_none() => routing.select(&self.pool),
                Some(_) => None,
                None => self.select_upstream_target(pinned_addr.as_deref(), &sel_key, &[]),
            };
            let Some(mut selected) = selected else {
                metrics.inc_upstream_error();
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            };
            first_index = selected.index;
            let selected_addr = self
                .sticky_cookie
                .is_some()
                .then(|| selected.address().to_owned());

            let req_body = body_opt.take().unwrap_or_else(|| RequestBody::empty(0));

            let attempt_start = Instant::now();
            if effective_deadline
                .saturating_duration_since(Instant::now())
                .is_zero()
            {
                selected.guard.record_outcome(Duration::ZERO, false);
                metrics.inc_upstream_error();
                return Err(StatusCode::GATEWAY_TIMEOUT);
            }

            let will_retry_on_5xx = retryable && attempt + 1 < max_attempts;
            let can_hedge = self.adaptive.as_ref().is_some_and(|controller| {
                let cfg = controller.config();
                !cfg.is_observation_only()
                    && self.sticky_cookie.is_none()
                    && cfg.hedge_delay_ms > 0
                    && attempt + 1 < max_attempts
                    && hedges_used < cfg.max_hedges
                    && retryable
                    && body_is_empty
                    && !is_grpc
                    && can_retry_method
                    && !has_publication_deadline
            });
            let attempt_res = if !can_hedge {
                self.send_single_attempt(
                    selected,
                    conn_info,
                    meta,
                    &effective_path,
                    &parts,
                    req_body,
                    effective_deadline,
                    attempt_start,
                    will_retry_on_5xx,
                    is_grpc,
                    metrics,
                    shutdown.clone(),
                )
                .await
            } else {
                let Some(controller) = self.adaptive.as_ref() else {
                    unreachable!("hedging requires adaptive controller")
                };
                let delay = Duration::from_millis(controller.config().hedge_delay_ms);
                let priority = adaptive_priority_headers(&parts.headers, controller.config());
                let selected_index = selected.index;
                let mut primary = Box::pin(self.send_single_attempt(
                    selected,
                    conn_info,
                    meta,
                    &effective_path,
                    &parts,
                    req_body,
                    effective_deadline,
                    attempt_start,
                    will_retry_on_5xx,
                    is_grpc,
                    metrics,
                    shutdown.clone(),
                ));
                tokio::select! {
                    result = &mut primary => result,
                    () = tokio::time::sleep(delay) => {
                        let excluded = [selected_index];
                        if PublicationDeadline::expired(&parts.extensions).is_none()
                            && let Some(hedge_selected) = self.select_upstream_target(None, &sel_key, &excluded)
                        {
                            if let Ok(mut hedge_permit) = controller.try_admit(priority) {
                                if self.retry_budget.try_consume_retry() {
                                    hedges_used = hedges_used.saturating_add(1);
                                    metrics.inc_upstream_retry();
                                    let hedge_started = Instant::now();
                                    let mut hedge = Box::pin(self.send_single_attempt(
                                        hedge_selected,
                                        conn_info,
                                        meta,
                                        &effective_path,
                                        &parts,
                                        RequestBody::empty(0),
                                        effective_deadline,
                                        hedge_started,
                                        will_retry_on_5xx,
                                        is_grpc,
                                        metrics,
                                        shutdown.clone(),
                                    ));
                                    tokio::select! {
                                        result = &mut primary => {
                                            if attempt_succeeded(&result) {
                                                hedge_permit.cancel();
                                                result
                                            } else {
                                                let hedge_result = hedge.await;
                                                hedge_permit.record_outcome(
                                                    hedge_started.elapsed(),
                                                    attempt_succeeded(&hedge_result),
                                                );
                                                if attempt_succeeded(&hedge_result) {
                                                    hedge_result
                                                } else {
                                                    result
                                                }
                                            }
                                        },
                                        result = &mut hedge => {
                                            if attempt_succeeded(&result) {
                                                hedge_permit.record_outcome(hedge_started.elapsed(), true);
                                                result
                                            } else {
                                                let primary_result = primary.await;
                                                hedge_permit.record_outcome(
                                                    hedge_started.elapsed(),
                                                    attempt_succeeded(&result),
                                                );
                                                if attempt_succeeded(&primary_result) {
                                                    primary_result
                                                } else {
                                                    result
                                                }
                                            }
                                        },
                                    }
                                } else {
                                    hedge_permit.cancel();
                                    primary.await
                                }
                            } else {
                                primary.await
                            }
                        } else {
                            primary.await
                        }
                    },
                }
            };

            match attempt_res {
                Ok(AttemptOutcome::Response(mut resp)) => {
                    if let (Some(sticky), Some(sel_addr)) =
                        (&self.sticky_cookie, selected_addr.as_deref())
                    {
                        attach_sticky_cookie_if_needed(
                            sticky,
                            resp.headers_mut(),
                            sel_addr,
                            pinned_addr.as_deref(),
                            effective_is_https,
                        );
                    }
                    return Ok(resp);
                }
                Ok(AttemptOutcome::RetryableStatus(resp)) => {
                    last_retryable_resp = Some(resp);
                }
                Err(err) => {
                    if let Some(why) = err
                        .publication_rejection()
                        .or_else(|| PublicationDeadline::expired(&parts.extensions))
                    {
                        return Err(if sent() { err.status } else { why.status() });
                    }
                    metrics.inc_upstream_error();
                    if retryable && err.retryable_failure && attempt + 1 < max_attempts {
                        last_attempt_failure = Some(err.status);
                        continue;
                    }
                    return Err(err.status);
                }
            }
        }

        if let Some(resp) = last_retryable_resp {
            return Ok(resp);
        }
        metrics.inc_upstream_error();
        Err(StatusCode::BAD_GATEWAY)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn send_single_attempt(
        self: &Arc<Self>,
        mut selected: SelectedTarget,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        effective_path: &str,
        orig_parts: &http::request::Parts,
        body: RequestBody,
        deadline: Instant,
        attempt_start: Instant,
        will_retry_on_5xx: bool,
        is_grpc: bool,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> Result<AttemptOutcome, AttemptError> {
        if let Some(why) = PublicationDeadline::expired(&orig_parts.extensions) {
            return Err(why.into());
        }
        let publication_deadline = orig_parts.extensions.get::<PublicationDeadline>().copied();
        let h2_only = self.http_version == UpstreamHttpVersion::H2;
        let fallback = !h2_only
            && !matches!(
                self.http_version,
                UpstreamHttpVersion::H1 | UpstreamHttpVersion::Auto
            );
        let stream_deadline = (is_grpc || fallback).then_some(deadline);
        let publication_stream_deadline = stream_deadline;
        let checkout_shared_h2 = |key: &PoolKey| {
            if publication_deadline.is_none() {
                self.checkout_h2(key)
            } else {
                None
            }
        };
        let rem_or_timeout = || -> Result<Duration, AttemptError> {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                Err(AttemptError {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    reason: "upstream request deadline exceeded",
                    retryable_failure: false,
                })
            } else {
                Ok(rem)
            }
        };

        let dns_budget = self.connect_timeout.min(rem_or_timeout()?);
        let addrs = match tokio::time::timeout(
            dns_budget,
            self.dns_cache
                .resolve_candidates(selected.address(), &self.ssrf),
        )
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(err)) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                tracing::warn!(upstream = %self.id, endpoint = %selected.address(), error = %err, "upstream DNS/SSRF validation rejected");
                return Err(AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream address rejected by SSRF/DNS policy",
                    retryable_failure: false,
                });
            }
            Err(_) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return Err(AttemptError {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    reason: "upstream DNS resolution timed out",
                    retryable_failure: true,
                });
            }
        };

        let admission = self.admission_for(selected.address());
        let conn_permit = match admission
            .acquire(self.connect_timeout.min(rem_or_timeout()?))
            .await
        {
            Ok(p) => p,
            Err(msg) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return Err(AttemptError {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    reason: msg,
                    retryable_failure: true,
                });
            }
        };

        if let Some(pool) = &self.h3_pool {
            self.maintenance.start(self, Self::sweep_pools);
            let session = pool
                .prepare(self, &addrs, deadline, metrics)
                .await
                .inspect_err(|_| {
                    self.dns_cache.invalidate(selected.address());
                    selected
                        .guard
                        .record_outcome(attempt_start.elapsed(), false);
                })?;
            if let Some(session) = session {
                let header_deadline = Instant::now()
                    + orig_parts
                        .extensions
                        .get::<ProxyTimeoutOverride>()
                        .map_or(self.response_header_timeout, |o| o.0)
                        .min(rem_or_timeout()?);
                let reservation = session.reserve(header_deadline).await.inspect_err(|_| {
                    selected
                        .guard
                        .record_outcome(attempt_start.elapsed(), false);
                })?;
                let header_timeout = header_deadline.saturating_duration_since(Instant::now());
                if header_timeout.is_zero() {
                    selected
                        .guard
                        .record_outcome(attempt_start.elapsed(), false);
                    return Err(AttemptError {
                        status: StatusCode::GATEWAY_TIMEOUT,
                        reason: "upstream HTTP/3 response headers timed out",
                        retryable_failure: false,
                    });
                }
                let upstream_req = build_upstream_request(
                    orig_parts,
                    body,
                    conn_info,
                    meta,
                    effective_path,
                    self.scheme,
                    NegotiatedHttpProto::Http3,
                    self.tls.as_ref().map(|t| t.authority_str.as_str()),
                    selected.address(),
                    is_grpc.then_some(header_timeout),
                )?;
                let post_snap = capture_final_request_snapshot(
                    orig_parts,
                    &upstream_req,
                    NegotiatedHttpProto::Http3,
                );
                self.check_inference_target(orig_parts, &selected)?;
                let mut response = h3_client::exchange(
                    reservation,
                    upstream_req,
                    header_deadline,
                    self.stream_idle_timeout,
                    deadline,
                    selected.guard,
                    conn_permit,
                    attempt_start,
                    metrics,
                    shutdown,
                )
                .await?;
                if let Some(snap) = post_snap {
                    response.extensions_mut().insert(snap);
                }
                return Ok(AttemptOutcome::Response(response));
            }
        }

        // QUIC reaches this point only after an eligible prefer_h3 handshake timeout.
        let h2_only = matches!(
            self.http_version,
            UpstreamHttpVersion::H2 | UpstreamHttpVersion::PreferH3
        );
        let stream_deadline = (is_grpc || self.http_version.uses_quic()).then_some(deadline);
        // 1. Try pooled HTTP/2 connection across ALL validated resolved addresses (G12).
        //    Skip cross-client connection reuse when outbound PROXY protocol is enabled so every
        //    dialed upstream connection attributes the exact client IP.
        if self.proxy_protocol.is_none()
            && (h2_only || self.http_version == UpstreamHttpVersion::Auto)
        {
            for &cand_addr in addrs.iter() {
                let h2_key = self.make_pool_key(cand_addr, NegotiatedHttpProto::Http2);
                if let Some((mut h2_sender, lease)) = checkout_shared_h2(&h2_key) {
                    let header_timeout = orig_parts
                        .extensions
                        .get::<ProxyTimeoutOverride>()
                        .map_or(self.response_header_timeout, |o| o.0)
                        .min(rem_or_timeout()?);
                    let upstream_req = build_upstream_request(
                        orig_parts,
                        body,
                        conn_info,
                        meta,
                        effective_path,
                        self.scheme,
                        NegotiatedHttpProto::Http2,
                        self.tls.as_ref().map(|t| t.authority_str.as_str()),
                        selected.address(),
                        is_grpc.then_some(header_timeout),
                    )?;
                    let post_snap = capture_final_request_snapshot(
                        orig_parts,
                        &upstream_req,
                        NegotiatedHttpProto::Http2,
                    );
                    self.check_inference_target(orig_parts, &selected)?;
                    let raw_resp = match self
                        .execute_h2_request(&mut h2_sender, upstream_req, header_timeout, is_grpc)
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            selected
                                .guard
                                .record_outcome(attempt_start.elapsed(), false);
                            return Err(err);
                        }
                    };
                    return Ok(self.finalize_upstream_response(
                        raw_resp,
                        selected.guard,
                        conn_permit,
                        Some(lease),
                        attempt_start,
                        will_retry_on_5xx,
                        stream_deadline,
                        post_snap,
                        metrics,
                        shutdown,
                    ));
                }
            }
        }

        // 2. Try pooled HTTP/1.1 connection across ALL validated resolved addresses (G12).
        if self.proxy_protocol.is_none()
            && matches!(
                self.http_version,
                UpstreamHttpVersion::H1 | UpstreamHttpVersion::Auto
            )
        {
            for &cand_addr in addrs.iter() {
                let h1_key = self.make_pool_key(cand_addr, NegotiatedHttpProto::Http1);
                if let Some(mut h1_sender) = self.checkout_h1(&h1_key) {
                    let header_timeout = orig_parts
                        .extensions
                        .get::<ProxyTimeoutOverride>()
                        .map_or(self.response_header_timeout, |o| o.0)
                        .min(rem_or_timeout()?);
                    let upstream_req = build_upstream_request(
                        orig_parts,
                        body,
                        conn_info,
                        meta,
                        effective_path,
                        self.scheme,
                        NegotiatedHttpProto::Http1,
                        self.tls.as_ref().map(|t| t.authority_str.as_str()),
                        selected.address(),
                        is_grpc.then_some(header_timeout),
                    )?;
                    let post_snap = capture_final_request_snapshot(
                        orig_parts,
                        &upstream_req,
                        NegotiatedHttpProto::Http1,
                    );
                    self.check_inference_target(orig_parts, &selected)?;
                    let raw_resp = match self
                        .execute_h1_request(&mut h1_sender, upstream_req, header_timeout)
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            selected
                                .guard
                                .record_outcome(attempt_start.elapsed(), false);
                            return Err(err);
                        }
                    };
                    return Ok(self.finalize_upstream_response(
                        raw_resp,
                        selected.guard,
                        conn_permit,
                        Some(PoolLease::H1(Arc::clone(self), h1_key, h1_sender)),
                        attempt_start,
                        will_retry_on_5xx,
                        is_grpc.then_some(deadline),
                        post_snap,
                        metrics,
                        shutdown,
                    ));
                }
            }
        }

        let publication_attempt = || publication_h2::Attempt {
            upstream: self,
            orig_parts,
            conn_info,
            meta,
            effective_path,
            deadline,
            stream_deadline: publication_stream_deadline,
            started_at: attempt_start,
            will_retry_on_5xx,
            is_grpc,
            metrics,
            shutdown: shutdown.clone(),
        };
        // Dedicated publication connections neither need the shared dial lock nor reuse its sender.
        let h2_only = h2_only && publication_deadline.is_none();

        // 3. Single-flight guard for cold-start H2 handshakes bounded by remaining deadline (G8).
        if self.proxy_protocol.is_none() {
            self.maintenance.start(self, Self::sweep_pools);
        }
        let h2_dial_guard = if h2_only && self.proxy_protocol.is_none() {
            let h2_key_for_lock = self.make_pool_key(addrs[0], NegotiatedHttpProto::Http2);
            let lock = self.h2_dial_lock(&h2_key_for_lock);
            let lock_budget = self.connect_timeout.min(rem_or_timeout()?);
            let Ok(guard) = tokio::time::timeout(lock_budget, lock.lock_owned()).await else {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return Err(AttemptError {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    reason: "timed out waiting for upstream H2 dial lock",
                    retryable_failure: true,
                });
            };
            if let Some((mut h2_sender, lease)) = self.checkout_h2(&h2_key_for_lock) {
                drop(guard);
                let header_timeout = orig_parts
                    .extensions
                    .get::<ProxyTimeoutOverride>()
                    .map_or(self.response_header_timeout, |o| o.0)
                    .min(rem_or_timeout()?);
                let upstream_req = build_upstream_request(
                    orig_parts,
                    body,
                    conn_info,
                    meta,
                    effective_path,
                    self.scheme,
                    NegotiatedHttpProto::Http2,
                    self.tls.as_ref().map(|t| t.authority_str.as_str()),
                    selected.address(),
                    is_grpc.then_some(header_timeout),
                )?;
                let post_snap = capture_final_request_snapshot(
                    orig_parts,
                    &upstream_req,
                    NegotiatedHttpProto::Http2,
                );
                self.check_inference_target(orig_parts, &selected)?;
                let raw_resp = match self
                    .execute_h2_request(&mut h2_sender, upstream_req, header_timeout, is_grpc)
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        selected
                            .guard
                            .record_outcome(attempt_start.elapsed(), false);
                        return Err(err);
                    }
                };
                return Ok(self.finalize_upstream_response(
                    raw_resp,
                    selected.guard,
                    conn_permit,
                    Some(lease),
                    attempt_start,
                    will_retry_on_5xx,
                    stream_deadline,
                    post_snap,
                    metrics,
                    shutdown,
                ));
            }
            Some(guard)
        } else {
            None
        };

        // 4. Dial fresh connection across validated resolved addresses under remaining deadline.
        let dial_timeout = rem_or_timeout()?;
        let (dialed_addr, dialed) = match self
            .dial_any_validated(
                selected.address(),
                &addrs,
                dial_timeout,
                false,
                Some((conn_info.peer_addr, conn_info.local_addr)),
                metrics,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return Err(match err {
                    DialError::ConnectFailed(err) => {
                        if let Some(attempt) = orig_parts.extensions.get::<ContinuityAttempt>() {
                            attempt.connect_failed();
                        }
                        err
                    }
                    DialError::Other(err) => err,
                });
            }
        };

        let negotiated_proto = match (&dialed, self.http_version) {
            (_, UpstreamHttpVersion::H2) => NegotiatedHttpProto::Http2,
            (DialedTransport::Tls { alpn, .. }, UpstreamHttpVersion::PreferH3)
                if alpn.as_deref() == Some("h2") =>
            {
                NegotiatedHttpProto::Http2
            }
            (_, UpstreamHttpVersion::H3 | UpstreamHttpVersion::PreferH3) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return Err(AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "HTTP/3 fallback requires negotiated TLS h2",
                    retryable_failure: false,
                });
            }
            (_, UpstreamHttpVersion::H1)
            | (DialedTransport::Plain(_), UpstreamHttpVersion::Auto) => NegotiatedHttpProto::Http1,
            (DialedTransport::Tls { alpn, .. }, UpstreamHttpVersion::Auto) => {
                if alpn.as_deref() == Some("h2") {
                    NegotiatedHttpProto::Http2
                } else {
                    NegotiatedHttpProto::Http1
                }
            }
        };

        if negotiated_proto == NegotiatedHttpProto::Http2
            && let Some(publication_bound) = publication_deadline
        {
            return publication_attempt()
                .send(publication_bound, selected, body, conn_permit, dialed)
                .await;
        }
        let header_timeout = orig_parts
            .extensions
            .get::<ProxyTimeoutOverride>()
            .map_or(self.response_header_timeout, |o| o.0)
            .min(rem_or_timeout()?);
        let build_request = || {
            let req = build_upstream_request(
                orig_parts,
                body,
                conn_info,
                meta,
                effective_path,
                self.scheme,
                negotiated_proto,
                self.tls.as_ref().map(|t| t.authority_str.as_str()),
                selected.address(),
                is_grpc.then_some(header_timeout),
            )?;
            let snapshot = capture_final_request_snapshot(orig_parts, &req, negotiated_proto);
            Ok::<_, AttemptError>((req, snapshot))
        };

        let key = self.make_pool_key(dialed_addr, negotiated_proto);
        match negotiated_proto {
            NegotiatedHttpProto::Http2 => {
                let handshake = handshake_h2_client(dialed, &self.http2);
                let sender = if self.http_version == UpstreamHttpVersion::PreferH3 {
                    tokio::time::timeout_at(TokioInstant::from_std(deadline), handshake)
                        .await
                        .unwrap_or(Err(AttemptError {
                            status: StatusCode::GATEWAY_TIMEOUT,
                            reason: "upstream fallback HTTP/2 handshake timed out",
                            retryable_failure: false,
                        }))
                } else {
                    handshake.await
                };
                let mut sender = match sender {
                    Ok(s) => s,
                    Err(err) => {
                        selected
                            .guard
                            .record_outcome(attempt_start.elapsed(), false);
                        return Err(err);
                    }
                };
                let header_timeout = if self.http_version == UpstreamHttpVersion::PreferH3 {
                    header_timeout.min(rem_or_timeout()?)
                } else {
                    header_timeout
                };
                let lease = if self.proxy_protocol.is_none() {
                    self.store_h2(key, sender.clone())
                } else {
                    None
                };
                drop(h2_dial_guard);
                let (upstream_req, post_snap) = build_request()?;
                self.check_inference_target(orig_parts, &selected)?;
                let raw_resp = match self
                    .execute_h2_request(&mut sender, upstream_req, header_timeout, is_grpc)
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        selected
                            .guard
                            .record_outcome(attempt_start.elapsed(), false);
                        return Err(err);
                    }
                };
                Ok(self.finalize_upstream_response(
                    raw_resp,
                    selected.guard,
                    conn_permit,
                    lease,
                    attempt_start,
                    will_retry_on_5xx,
                    stream_deadline,
                    post_snap,
                    metrics,
                    shutdown,
                ))
            }
            NegotiatedHttpProto::Http1 => {
                let mut sender = match handshake_h1_client(dialed, H1Mode::Http).await {
                    Ok(s) => s,
                    Err(err) => {
                        selected
                            .guard
                            .record_outcome(attempt_start.elapsed(), false);
                        return Err(err);
                    }
                };
                let (upstream_req, post_snap) = build_request()?;
                self.check_inference_target(orig_parts, &selected)?;
                let raw_resp = match self
                    .execute_h1_request(&mut sender, upstream_req, header_timeout)
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        selected
                            .guard
                            .record_outcome(attempt_start.elapsed(), false);
                        return Err(err);
                    }
                };
                let checkin = self
                    .proxy_protocol
                    .is_none()
                    .then(|| PoolLease::H1(Arc::clone(self), key, sender));
                Ok(self.finalize_upstream_response(
                    raw_resp,
                    selected.guard,
                    conn_permit,
                    checkin,
                    attempt_start,
                    will_retry_on_5xx,
                    is_grpc.then_some(deadline),
                    post_snap,
                    metrics,
                    shutdown,
                ))
            }
            NegotiatedHttpProto::Http3 => unreachable!("HTTP/3 is sent over QUIC"),
        }
    }

    fn check_inference_target(
        &self,
        parts: &http::request::Parts,
        selected: &SelectedTarget,
    ) -> Result<(), AttemptError> {
        if let Some(routing) = parts.extensions.get::<RoutingRequest>()
            && !routing.dispatch(&self.pool, selected)
        {
            return Err(AttemptError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                reason: "inference worker became unavailable before dispatch",
                retryable_failure: false,
            });
        }
        Ok(())
    }

    /// Keep admission and health guards with the body, including retryable responses.
    #[allow(clippy::too_many_arguments)]
    fn finalize_upstream_response(
        &self,
        upstream_resp: Response<hyper::body::Incoming>,
        mut guard: InFlightGuard,
        conn_permit: EndpointPermit,
        lease: Option<PoolLease>,
        attempt_start: Instant,
        will_retry_on_5xx: bool,
        stream_deadline: Option<Instant>,
        post_snap: Option<PostFilterRequestSnapshot>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> AttemptOutcome {
        let status = upstream_resp.status();
        let is_retryable_status = matches!(
            status,
            StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
        );
        let elapsed = attempt_start.elapsed();
        metrics.observe_upstream_request_duration(elapsed);
        guard.record_outcome(elapsed, !status.is_server_error());
        let mut resp = translate_upstream_response(
            upstream_resp,
            self.stream_idle_timeout,
            stream_deadline,
            guard,
            conn_permit,
            lease,
            shutdown,
        );
        if let Some(snap) = post_snap {
            resp.extensions_mut().insert(snap);
        }
        if will_retry_on_5xx && is_retryable_status {
            // Preserve the actual upstream response until retry eligibility, endpoint selection,
            // deadline, and retry budget all succeed (G10).
            return AttemptOutcome::RetryableStatus(resp);
        }
        AttemptOutcome::Response(resp)
    }

    async fn execute_h1_request(
        &self,
        sender: &mut hyper::client::conn::http1::SendRequest<RequestBody>,
        mut req: Request<RequestBody>,
        header_timeout: Duration,
    ) -> Result<Response<hyper::body::Incoming>, AttemptError> {
        let captured_hints = if req.extensions().get::<CaptureEarlyHints>().is_some() {
            let captured = Arc::new(Mutex::new(Vec::<HeaderValue>::new()));
            let hints_cb = Arc::clone(&captured);
            hyper::ext::on_informational(&mut req, move |info| {
                if info.status() == StatusCode::EARLY_HINTS
                    && let Ok(mut guard) = hints_cb.lock()
                {
                    for val in info.headers().get_all(http::header::LINK) {
                        if guard.len() < 32 {
                            guard.push(val.clone());
                        }
                    }
                }
            });
            Some(captured)
        } else {
            None
        };
        SendProgress::mark_submission(req.extensions());
        let mut resp = tokio::time::timeout(header_timeout, sender.send_request(req))
            .await
            .map_err(|_| AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                reason: "upstream HTTP/1.1 response headers timed out",
                retryable_failure: true,
            })?
            .map_err(|err| {
                tracing::debug!(upstream = %self.id, error = %err, "upstream HTTP/1.1 request failed");
                upload_limit_failure(&err).unwrap_or(AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream HTTP/1.1 connection error",
                    retryable_failure: true,
                })
            })?;
        if let Some(hints) = &captured_hints {
            attach_captured_early_hints(&mut resp, hints);
        }
        Ok(resp)
    }

    async fn execute_h2_request(
        &self,
        sender: &mut hyper::client::conn::http2::SendRequest<RequestBody>,
        mut req: Request<RequestBody>,
        header_timeout: Duration,
        is_grpc: bool,
    ) -> Result<Response<hyper::body::Incoming>, AttemptError> {
        let captured_hints = if req.extensions().get::<CaptureEarlyHints>().is_some() {
            let captured = Arc::new(Mutex::new(Vec::<HeaderValue>::new()));
            let hints_cb = Arc::clone(&captured);
            hyper::ext::on_informational(&mut req, move |info| {
                if info.status() == StatusCode::EARLY_HINTS
                    && let Ok(mut guard) = hints_cb.lock()
                {
                    for val in info.headers().get_all(http::header::LINK) {
                        if guard.len() < 32 {
                            guard.push(val.clone());
                        }
                    }
                }
            });
            Some(captured)
        } else {
            None
        };
        SendProgress::mark_submission(req.extensions());
        let mut resp = tokio::time::timeout(header_timeout, sender.send_request(req))
            .await
            .map_err(|_| AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                reason: "upstream HTTP/2 response headers timed out",
                retryable_failure: true,
            })?
            .map_err(|err| {
                tracing::debug!(upstream = %self.id, error = %err, is_grpc, "upstream HTTP/2 stream failed");
                upload_limit_failure(&err).unwrap_or(AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream HTTP/2 stream error",
                    retryable_failure: true,
                })
            })?;
        if let Some(hints) = &captured_hints {
            attach_captured_early_hints(&mut resp, hints);
        }
        Ok(resp)
    }

    async fn dial_any_validated(
        &self,
        endpoint_str: &str,
        addrs: &[SocketAddr],
        timeout: Duration,
        force_h1_alpn: bool,
        proxy_client: Option<(SocketAddr, SocketAddr)>,
        metrics: &ServerMetrics,
    ) -> Result<(SocketAddr, DialedTransport), DialError> {
        // Each address can use its own connect timeout. The outer timer
        // bounds all candidates and phases by the remaining request budget.
        let dial = async {
            let mut last_err = AttemptError {
                status: StatusCode::BAD_GATEWAY,
                reason: "upstream TCP connect failed",
                retryable_failure: true,
            };
            let mut all_connect_failed = !addrs.is_empty();
            let start = Instant::now();
            for &addr in addrs {
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Err(DialError::Other(AttemptError {
                        status: StatusCode::GATEWAY_TIMEOUT,
                        reason: "upstream dial deadline exceeded",
                        retryable_failure: true,
                    }));
                }
                match self
                    .dial_transport(
                        addr,
                        remaining.min(self.connect_timeout),
                        force_h1_alpn,
                        proxy_client,
                        metrics,
                    )
                    .await
                {
                    Ok(t) => return Ok((addr, t)),
                    Err(DialError::ConnectFailed(err)) => last_err = err,
                    Err(DialError::Other(err)) => {
                        if !err.retryable_failure {
                            return Err(DialError::Other(err));
                        }
                        all_connect_failed = false;
                        last_err = err;
                    }
                }
            }
            if all_connect_failed {
                Err(DialError::ConnectFailed(last_err))
            } else {
                Err(DialError::Other(last_err))
            }
        };
        let result = tokio::time::timeout(timeout, dial)
            .await
            .unwrap_or(Err(DialError::Other(AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                reason: "upstream dial deadline exceeded",
                retryable_failure: true,
            })));
        if result.is_err() {
            self.dns_cache.invalidate(endpoint_str);
        }
        result
    }

    #[allow(clippy::too_many_lines)]
    async fn dial_transport(
        &self,
        addr: SocketAddr,
        timeout: Duration,
        force_h1_alpn: bool,
        proxy_client: Option<(SocketAddr, SocketAddr)>,
        metrics: &ServerMetrics,
    ) -> Result<DialedTransport, DialError> {
        // One address gets one deadline across TCP, optional PROXY and TLS.
        let deadline = TokioInstant::now()
            .checked_add(timeout)
            .ok_or(AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                reason: "upstream connect deadline out of range",
                retryable_failure: false,
            })?;
        let mut tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
            .await
            .map_err(|_| DialError::ConnectFailed(AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                reason: "upstream TCP connect timed out",
                retryable_failure: true,
            }))?
            .map_err(|err| {
                tracing::debug!(upstream = %self.id, addr = %addr, error = %err, "upstream TCP connect failed");
                let failure = AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream TCP connect failed",
                    retryable_failure: true,
                };
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::HostUnreachable
                        | std::io::ErrorKind::NetworkUnreachable
                ) {
                    DialError::ConnectFailed(failure)
                } else {
                    DialError::Other(failure)
                }
            })?;
        let _ = tcp.set_nodelay(true);

        if let Some(pp_ver) = self.proxy_protocol {
            let (src, dst) = proxy_client.unwrap_or_else(|| {
                let local = tcp.local_addr().unwrap_or(addr);
                (local, addr)
            });
            let hdr_bytes = encode_proxy_protocol_header(pp_ver, src, dst);
            tokio::time::timeout_at(deadline, tcp.write_all(&hdr_bytes))
                .await
                .map_err(|_| AttemptError {
                    status: StatusCode::GATEWAY_TIMEOUT,
                    reason: "upstream PROXY protocol header write timed out",
                    retryable_failure: true,
                })?
                .map_err(|_| AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream PROXY protocol header write failed",
                    retryable_failure: true,
                })?;
        }

        if let Some(tls) = &self.tls {
            let cfg = if force_h1_alpn {
                Arc::clone(&tls.h1_client_config)
            } else {
                Arc::clone(&tls.client_config)
            };
            let connector = TlsConnector::from(cfg);
            let tls_stream =
                tokio::time::timeout_at(deadline, connector.connect(tls.sni.clone(), tcp))
                    .await
                    .map_err(|_| AttemptError {
                        status: StatusCode::GATEWAY_TIMEOUT,
                        reason: "upstream TLS handshake timed out",
                        retryable_failure: true,
                    })?
                    .map_err(|err| {
                        tracing::warn!(upstream = %self.id, addr = %addr, error = %err, "upstream TLS handshake failed");
                        AttemptError {
                            status: StatusCode::BAD_GATEWAY,
                            reason: "upstream TLS/mTLS handshake failed",
                            retryable_failure: false,
                        }
                    })?;

            let info = NegotiatedClientTlsInfo::from_client_connection(tls_stream.get_ref().1);
            self.authorize_upstream_spiffe(info.peer_spiffe_id.as_deref(), addr, metrics)?;
            if tls.has_client_cert
                && info.is_post_quantum_kx
                && info.peer_chain_posture == PeerChainPosture::PurePostQuantum
            {
                metrics.inc_upstream_pqc_mtls_connection();
            }
            tracing::debug!(
                upstream = %self.id,
                addr = %addr,
                kx = ?info.key_exchange_group,
                pqc_kx = info.is_post_quantum_kx,
                peer_posture = ?info.peer_chain_posture,
                alpn = ?info.alpn,
                "established upstream TLS connection"
            );

            Ok(DialedTransport::Tls {
                stream: Box::new(tls_stream),
                alpn: info.alpn,
            })
        } else {
            Ok(DialedTransport::Plain(tcp))
        }
    }

    fn authorize_upstream_spiffe(
        &self,
        peer_spiffe_id: Option<&str>,
        addr: SocketAddr,
        metrics: &ServerMetrics,
    ) -> Result<(), AttemptError> {
        if !self.allowed_spiffe_trust_domains.is_empty() || !self.allowed_spiffe_ids.is_empty() {
            let spiffe_ok = peer_spiffe_id.is_some_and(|sid| {
                spiffe_id_matches_policy(
                    sid,
                    &self.allowed_spiffe_trust_domains,
                    &self.allowed_spiffe_ids,
                )
            });
            if spiffe_ok {
                metrics.inc_spiffe_verified();
            } else {
                metrics.inc_spiffe_denied();
                tracing::warn!(
                    upstream = %self.id,
                    addr = %addr,
                    peer_spiffe_id = ?peer_spiffe_id,
                    "upstream server X.509-SVID SPIFFE identity rejected by policy"
                );
                return Err(AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream server SPIFFE identity rejected by policy",
                    retryable_failure: false,
                });
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn proxy_h1_websocket(
        &self,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        effective_path: &str,
        mut client_req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        cb_permit: &mut Option<CircuitPermit>,
    ) -> Response<GateBody> {
        let attempt_start = Instant::now();
        let client_ip_str = conn_info.peer_addr.ip().to_string();
        let header_hash_val = self.extract_consistent_hash_header(client_req.headers());
        let pinned_addr = client_req
            .extensions()
            .get::<PreferredEndpointOverride>()
            .map(|p| p.0.clone());
        let sel_key = LbSelectionKey {
            client_ip: &client_ip_str,
            path: effective_path,
            header_value: header_hash_val,
        };
        let Some(mut selected) = self.select_upstream_target(pinned_addr.as_deref(), &sel_key, &[])
        else {
            return proxy_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "no healthy upstream endpoints for WebSocket",
                false,
            );
        };
        let Ok(conn_permit) = self
            .admission_for(selected.address())
            .acquire(self.connect_timeout)
            .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "WebSocket upstream admission limit reached",
                false,
            );
        };
        let resolved = tokio::time::timeout(
            self.connect_timeout.min(
                Duration::from_millis(self.retry.total_timeout_ms)
                    .saturating_sub(attempt_start.elapsed()),
            ),
            self.dns_cache
                .resolve_candidates(selected.address(), &self.ssrf),
        )
        .await;
        let addrs = match resolved {
            Ok(Ok(addrs)) => addrs,
            failed => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return if failed.is_err() {
                    proxy_error_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "WebSocket upstream DNS resolution timed out",
                        false,
                    )
                } else {
                    proxy_error_response(
                        StatusCode::BAD_GATEWAY,
                        "WebSocket upstream blocked by SSRF/DNS policy",
                        false,
                    )
                };
            }
        };
        // Force `alpn = ["http/1.1"]` on HTTPS upstreams so RFC 6455 never speaks H1 over ALPN `h2` (C-1).
        let Ok((_, dialed)) = self
            .dial_any_validated(
                selected.address(),
                &addrs,
                Duration::from_millis(self.retry.total_timeout_ms)
                    .saturating_sub(attempt_start.elapsed()),
                true,
                Some((conn_info.peer_addr, conn_info.local_addr)),
                metrics,
            )
            .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "WebSocket upstream dial failed",
                false,
            );
        };
        let Ok(mut sender) = handshake_h1_client(dialed, H1Mode::Upgrade).await else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "WebSocket upstream HTTP/1.1 handshake failed",
                false,
            );
        };

        let upstream_req = match build_websocket_h1_request(
            &client_req,
            conn_info,
            meta,
            effective_path,
            self.tls.as_ref().map(|t| t.authority_str.as_str()),
            selected.address(),
        ) {
            Ok(r) => r,
            Err(err) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return proxy_error_response(err.status, err.reason, false);
            }
        };

        let Ok(Ok(mut upstream_resp)) = tokio::time::timeout(
            self.response_header_timeout,
            sender.send_request(upstream_req),
        )
        .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "WebSocket upstream upgrade failed",
                false,
            );
        };

        if upstream_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let healthy = !upstream_resp.status().is_server_error();
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), healthy);
            let mut resp = translate_upstream_response(
                upstream_resp,
                self.stream_idle_timeout,
                None,
                selected.guard,
                conn_permit,
                None,
                shutdown,
            );
            resp.extensions_mut().insert(DoNotCacheResponse);
            return resp;
        }

        selected.guard.record_outcome(attempt_start.elapsed(), true);
        let tunnel_cb_permit = cb_permit.take().map(|mut p| {
            p.record_outcome(true);
            p
        });
        metrics.inc_websocket_upgrade();
        let client_upgrade = hyper::upgrade::on(&mut client_req);
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        let idle_timeout = self.stream_idle_timeout;

        let mut resp = Response::new(GateBody::empty());
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        for (name, val) in upstream_resp.headers() {
            // RFC 9110 §15.2.2: `101 Switching Protocols` MUST NOT carry Content-Length or Transfer-Encoding.
            if name == CONTENT_LENGTH || name == TRANSFER_ENCODING {
                continue;
            }
            resp.headers_mut().append(name, val.clone());
        }

        tokio::spawn(async move {
            let _in_flight_guard = selected.guard;
            let _conn_permit = conn_permit;
            let _cb_permit = tunnel_cb_permit;
            bridge_upgraded_streams(client_upgrade, upstream_upgrade, idle_timeout, shutdown).await;
        });

        resp
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn proxy_h2_websocket(
        &self,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        effective_path: &str,
        mut client_req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        cb_permit: &mut Option<CircuitPermit>,
    ) -> Response<GateBody> {
        let attempt_start = Instant::now();
        if self.http_version == UpstreamHttpVersion::H1 {
            // Capability mismatch on an H1-only upstream is not an upstream outcome; cancel
            // the permit without recording success or failure so HalfOpen probes aren't skewed.
            if let Some(p) = cb_permit.take() {
                p.cancel();
            }
            return proxy_error_response(
                StatusCode::NOT_IMPLEMENTED,
                "HTTP/2 Extended CONNECT requires an HTTP/2-capable upstream",
                false,
            );
        }
        let client_ip_str = conn_info.peer_addr.ip().to_string();
        let header_hash_val = self.extract_consistent_hash_header(client_req.headers());
        let pinned_addr = client_req
            .extensions()
            .get::<PreferredEndpointOverride>()
            .map(|p| p.0.clone());
        let sel_key = LbSelectionKey {
            client_ip: &client_ip_str,
            path: effective_path,
            header_value: header_hash_val,
        };
        let Some(mut selected) = self.select_upstream_target(pinned_addr.as_deref(), &sel_key, &[])
        else {
            return proxy_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "no healthy upstream endpoints for HTTP/2 WebSocket",
                false,
            );
        };
        let Ok(conn_permit) = self
            .admission_for(selected.address())
            .acquire(self.connect_timeout)
            .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "HTTP/2 WebSocket upstream admission limit reached",
                false,
            );
        };
        let resolved = tokio::time::timeout(
            self.connect_timeout.min(
                Duration::from_millis(self.retry.total_timeout_ms)
                    .saturating_sub(attempt_start.elapsed()),
            ),
            self.dns_cache
                .resolve_candidates(selected.address(), &self.ssrf),
        )
        .await;
        let addrs = match resolved {
            Ok(Ok(addrs)) => addrs,
            failed => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return if failed.is_err() {
                    proxy_error_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "HTTP/2 WebSocket upstream DNS resolution timed out",
                        false,
                    )
                } else {
                    proxy_error_response(
                        StatusCode::BAD_GATEWAY,
                        "HTTP/2 WebSocket upstream blocked by SSRF/DNS policy",
                        false,
                    )
                };
            }
        };
        let Ok((_, dialed)) = self
            .dial_any_validated(
                selected.address(),
                &addrs,
                Duration::from_millis(self.retry.total_timeout_ms)
                    .saturating_sub(attempt_start.elapsed()),
                false,
                Some((conn_info.peer_addr, conn_info.local_addr)),
                metrics,
            )
            .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "HTTP/2 WebSocket upstream dial failed",
                false,
            );
        };
        if let DialedTransport::Tls { alpn, .. } = &dialed
            && alpn.as_deref() != Some("h2")
        {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream TLS ALPN did not negotiate HTTP/2 for Extended CONNECT",
                false,
            );
        }
        let Ok(mut sender) = handshake_h2_client(dialed, &self.http2).await else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "HTTP/2 WebSocket upstream handshake failed",
                false,
            );
        };

        let upstream_req = match build_websocket_h2_request(
            &client_req,
            conn_info,
            meta,
            effective_path,
            self.scheme,
            self.tls.as_ref().map(|tls| tls.authority_str.as_str()),
            selected.address(),
        ) {
            Ok(request) => request,
            Err(err) => {
                selected
                    .guard
                    .record_outcome(attempt_start.elapsed(), false);
                return proxy_error_response(err.status, err.reason, false);
            }
        };

        let Ok(Ok(mut upstream_resp)) = tokio::time::timeout(
            self.response_header_timeout,
            sender.send_request(upstream_req),
        )
        .await
        else {
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), false);
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "HTTP/2 Extended CONNECT upstream failed",
                false,
            );
        };

        if upstream_resp.status() != StatusCode::OK {
            let healthy = !upstream_resp.status().is_server_error();
            selected
                .guard
                .record_outcome(attempt_start.elapsed(), healthy);
            let mut resp = translate_upstream_response(
                upstream_resp,
                self.stream_idle_timeout,
                None,
                selected.guard,
                conn_permit,
                None,
                shutdown,
            );
            resp.extensions_mut().insert(DoNotCacheResponse);
            return resp;
        }

        selected.guard.record_outcome(attempt_start.elapsed(), true);
        let tunnel_cb_permit = cb_permit.take().map(|mut p| {
            p.record_outcome(true);
            p
        });
        metrics.inc_websocket_upgrade();
        let client_upgrade = hyper::upgrade::on(&mut client_req);
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        let idle_timeout = self.stream_idle_timeout;

        let mut resp = Response::new(GateBody::empty());
        *resp.status_mut() = StatusCode::OK;
        copy_end_to_end_headers(upstream_resp.headers(), resp.headers_mut(), false);

        tokio::spawn(async move {
            let _in_flight_guard = selected.guard;
            let _conn_permit = conn_permit;
            let _cb_permit = tunnel_cb_permit;
            bridge_upgraded_streams(client_upgrade, upstream_upgrade, idle_timeout, shutdown).await;
        });

        resp
    }

    /// Runs periodic active HTTP/HTTPS health probes for every endpoint in this upstream until
    /// `shutdown` fires.
    pub async fn run_active_health_loop(
        self: Arc<Self>,
        hc: HealthCheckConfig,
        metrics: Arc<ServerMetrics>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if self.http_version.uses_quic() {
            return;
        }
        let interval = Duration::from_millis(hc.interval_ms.max(100));
        let probe_timeout = Duration::from_millis(hc.timeout_ms.max(50));
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => break,
                _ = ticker.tick() => {
                    // Run health probes concurrently with a hard per-probe total deadline so one
                    // unresponsive endpoint cannot starve probes for sibling endpoints (G11).
                    let mut probes = tokio::task::JoinSet::new();
                    for ep in self.pool.endpoints().iter() {
                        let ep = Arc::clone(ep);
                        let runtime = Arc::clone(&self);
                        let hc_path = hc.path.clone();
                        let metrics_c = Arc::clone(&metrics);
                        let healthy_th = hc.healthy_threshold;
                        let unhealthy_th = hc.unhealthy_threshold;
                        probes.spawn(async move {
                            let ok = tokio::time::timeout(
                                probe_timeout,
                                runtime.probe_single_endpoint(
                                    &ep.address,
                                    &hc_path,
                                    probe_timeout,
                                    &metrics_c,
                                ),
                            )
                            .await
                            .unwrap_or(false);
                            ep.record_active_probe_at(
                                ok,
                                healthy_th,
                                unhealthy_th,
                                runtime.pool.now_ms(),
                            );
                        });
                        if probes.len() >= 16 {
                            tokio::select! {
                                biased;
                                () = wait_shutdown(&mut shutdown) => {
                                    probes.abort_all();
                                    return;
                                }
                                _ = probes.join_next() => {}
                            }
                        }
                    }
                    while !probes.is_empty() {
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut shutdown) => {
                                probes.abort_all();
                                return;
                            }
                            _ = probes.join_next() => {}
                        }
                    }
                }
            }
        }
    }

    /// Probes a single endpoint over the negotiated protocol (`HTTP/2` when ALPN negotiated `h2`
    /// or `http_version == H2`, otherwise `HTTP/1.1`) so HTTPS `Auto`/`H2` clusters health-check
    /// cleanly (C-1).
    async fn probe_single_endpoint(
        &self,
        address: &str,
        path: &str,
        timeout: Duration,
        metrics: &ServerMetrics,
    ) -> bool {
        let Ok(addrs) = self.dns_cache.resolve_candidates(address, &self.ssrf).await else {
            return false;
        };
        let Ok((_, dialed)) = self
            .dial_any_validated(address, &addrs, timeout, false, None, metrics)
            .await
        else {
            return false;
        };
        self.send_probe(dialed, address, path)
            .await
            .is_some_and(|response| {
                response.status().is_success() || response.status().is_redirection()
            })
    }

    /// Scrapes a configured literal worker without ordinary request admission, endpoint
    /// selection, passive health outcomes, or pooled data-plane connections.
    pub(crate) async fn inference_metrics(
        &self,
        endpoint: &str,
        path: &str,
        timeout: Duration,
        metrics: &ServerMetrics,
    ) -> Option<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            let addr = endpoint.parse::<SocketAddr>().ok()?;
            self.ssrf.check_ip(addr.ip()).ok()?;
            if self.http_version.uses_quic() {
                match h3_client::inference_metrics(self, addr, path, timeout, metrics)
                    .await
                    .ok()?
                {
                    Some(bytes) => return Some(bytes),
                    None if self.http_version == UpstreamHttpVersion::PreferH3 => {}
                    None => return None,
                }
            }
            let dialed = self
                .dial_transport(
                    addr,
                    timeout.min(self.connect_timeout),
                    false,
                    None,
                    metrics,
                )
                .await
                .ok()?;
            let mut response = self.send_probe(dialed, endpoint, path).await?;
            if !valid_metrics_response(&response, response.body().size_hint().upper()) {
                return None;
            }
            let mut bytes = Vec::new();
            while let Some(frame) = http_body_util::BodyExt::frame(response.body_mut()).await {
                if let Ok(data) = frame.ok()?.into_data() {
                    if data.len() > MAX_METRICS_BYTES - bytes.len() {
                        return None;
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            Some(bytes)
        })
        .await
        .ok()
        .flatten()
    }

    async fn send_probe(
        &self,
        dialed: DialedTransport,
        address: &str,
        path: &str,
    ) -> Option<Response<hyper::body::Incoming>> {
        let use_h2 = match (&dialed, self.http_version) {
            (_, UpstreamHttpVersion::H2) => true,
            (DialedTransport::Tls { alpn, .. }, UpstreamHttpVersion::PreferH3)
                if alpn.as_deref() == Some("h2") =>
            {
                true
            }
            (_, UpstreamHttpVersion::H3 | UpstreamHttpVersion::PreferH3) => return None,
            (DialedTransport::Tls { alpn, .. }, UpstreamHttpVersion::Auto) => {
                alpn.as_deref() == Some("h2")
            }
            _ => false,
        };
        let host = self
            .tls
            .as_ref()
            .map_or(address, |t| t.authority_str.as_str());
        let mut req = Request::new(RequestBody::empty(0));
        *req.method_mut() = Method::GET;
        req.headers_mut().insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );

        if use_h2 {
            let mut sender = handshake_h2_client(dialed, &self.http2).await.ok()?;
            let scheme_str = match self.scheme {
                UpstreamScheme::Http => "http",
                UpstreamScheme::Https => "https",
            };
            *req.uri_mut() = Uri::builder()
                .scheme(scheme_str)
                .authority(host)
                .path_and_query(path)
                .build()
                .ok()?;
            *req.version_mut() = Version::HTTP_2;
            sender.send_request(req).await.ok()
        } else {
            let mut sender = handshake_h1_client(dialed, H1Mode::Http).await.ok()?;
            *req.uri_mut() = path.parse().ok()?;
            let host_hdr = HeaderValue::from_str(host).ok()?;
            req.headers_mut().insert(HOST, host_hdr);
            sender.send_request(req).await.ok()
        }
    }
}

const MAX_METRICS_BYTES: usize = 1024 * 1024;

fn valid_metrics_response<B>(response: &Response<B>, length: Option<u64>) -> bool {
    response.status().is_success()
        && response
            .headers()
            .get_all(http::header::CONTENT_ENCODING)
            .iter()
            .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
        && length.is_none_or(|len| len <= MAX_METRICS_BYTES as u64)
}

enum DialedTransport {
    Plain(TcpStream),
    Tls {
        stream: Box<tokio_rustls::client::TlsStream<TcpStream>>,
        alpn: Option<String>,
    },
}

// A dial qualifies for a public notice only when every validated address failed at TCP connect.
// PROXY framing, TLS rejection and an outer deadline leave reachability unconfirmed.
enum DialError {
    ConnectFailed(AttemptError),
    Other(AttemptError),
}

impl From<AttemptError> for DialError {
    fn from(error: AttemptError) -> Self {
        Self::Other(error)
    }
}

enum AttemptOutcome {
    Response(Response<GateBody>),
    RetryableStatus(Response<GateBody>),
}

#[derive(Clone, Copy, Debug)]
struct AttemptError {
    status: StatusCode,
    reason: &'static str,
    retryable_failure: bool,
}

impl From<PublicationRejection> for AttemptError {
    fn from(why: PublicationRejection) -> Self {
        Self {
            status: why.status(),
            reason: why.reason(),
            retryable_failure: false,
        }
    }
}

impl AttemptError {
    fn publication_rejection(&self) -> Option<PublicationRejection> {
        match (self.status, self.reason) {
            (StatusCode::NOT_FOUND, "not_started") => Some(PublicationRejection::NotStarted),
            (StatusCode::GONE, "closed") => Some(PublicationRejection::Closed),
            (StatusCode::NOT_FOUND, "retired") => Some(PublicationRejection::Retired),
            _ => None,
        }
    }
}

// Hyper 1.13 doubles the next reservation on a full read, even if the
// connection will then sit idle. Stay just below the growth threshold for
// short responses. Large streams benefit from the normal adaptive reads.
const H1_READ_QUANTUM: usize = 16 * 1024 - 1;
const H1_SMALL_RESPONSE_WINDOW: usize = 64 * 1024;

struct UpstreamH1Io<T> {
    inner: T,
    mode: H1Mode,
    read_since_write: usize,
    #[cfg(any(target_os = "linux", test))]
    ack: ResumeAck<T>,
}

// A long gap *without* a pending read indicates that the consumer paused.
// Only nudge TCP when the socket subsequently runs out of buffered input.
#[cfg(any(target_os = "linux", test))]
struct ResumeAck<T> {
    last_data: Option<Instant>,
    remaining: u8,
    request: fn(&T) -> std::io::Result<()>,
}

#[cfg(any(target_os = "linux", test))]
impl<T> ResumeAck<T> {
    fn received(&mut self, now: Instant) {
        if let Some(last) = self.last_data.replace(now)
            && now.duration_since(last) >= Duration::from_millis(20)
        {
            self.remaining = 128;
        }
    }

    fn pending(&mut self, io: &T) {
        if self.last_data.take().is_some() && self.remaining > 0 {
            self.remaining -= 1;
            if (self.request)(io).is_err() {
                self.remaining = 0;
            }
        }
    }
}

impl<T> UpstreamH1Io<T> {
    fn new(inner: T, mode: H1Mode) -> Self {
        Self {
            inner,
            mode,
            read_since_write: 0,
            #[cfg(any(target_os = "linux", test))]
            ack: ResumeAck {
                last_data: None,
                remaining: 0,
                request: |_| Ok(()),
            },
        }
    }

    // Writes are a demand hint, not HTTP framing. Interleaved uploads can
    // reset this early, which only changes the size of subsequent reads.
    fn wrote(&mut self, result: &Poll<std::io::Result<usize>>) {
        if matches!(result, Poll::Ready(Ok(n)) if *n != 0) {
            self.read_since_write = 0;
            #[cfg(any(target_os = "linux", test))]
            {
                self.ack.last_data = None;
                self.ack.remaining = 0;
            }
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for UpstreamH1Io<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.mode == H1Mode::Upgrade {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let small = self.read_since_write < H1_SMALL_RESPONSE_WINDOW;
        let result = if !small || buf.remaining() <= H1_READ_QUANTUM {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        } else {
            // A fresh Take per poll never signals EOF at the size boundary.
            let mut limited =
                tokio::io::AsyncReadExt::take(&mut self.inner, H1_READ_QUANTUM as u64);
            Pin::new(&mut limited).poll_read(cx, buf)
        };
        if let Poll::Ready(Ok(())) = result {
            if small {
                self.read_since_write += buf.filled().len() - before;
            }
            #[cfg(any(target_os = "linux", test))]
            if buf.filled().len() > before {
                self.ack.received(Instant::now());
            }
        }
        #[cfg(any(target_os = "linux", test))]
        if result.is_pending() {
            let this = self.get_mut();
            this.ack.pending(&this.inner);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for UpstreamH1Io<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(&result);
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// Keep a single Hyper H1 connection type across transports and upgrades.
// The TLS stream is already boxed by the dialer. Move the box, not its contents.
#[derive(Clone, Copy, PartialEq, Eq)]
enum H1Mode {
    Http,
    Upgrade,
}

async fn handshake_h1_client(
    dialed: DialedTransport,
    mode: H1Mode,
) -> Result<hyper::client::conn::http1::SendRequest<RequestBody>, AttemptError> {
    use tokio_util::either::Either;

    let (io, reason) = match dialed {
        DialedTransport::Plain(tcp) => (
            Either::Left(tcp),
            match mode {
                H1Mode::Http => "upstream HTTP/1.1 handshake failed",
                H1Mode::Upgrade => "upstream HTTP/1.1 upgrade handshake failed",
            },
        ),
        DialedTransport::Tls { stream, .. } => (
            Either::Right(stream),
            match mode {
                H1Mode::Http => "upstream HTTPS/1.1 handshake failed",
                H1Mode::Upgrade => "upstream HTTPS/1.1 upgrade handshake failed",
            },
        ),
    };
    // This bound also limits response head parsing, not just streaming reads.
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(65_536);
    let io = UpstreamH1Io::new(io, mode);
    #[cfg(target_os = "linux")]
    let io = {
        let mut io = io;
        io.ack.request = |stream| match stream {
            Either::Left(tcp) => tcp.set_quickack(true),
            Either::Right(tls) => tls.get_ref().0.set_quickack(true),
        };
        io
    };
    let (sender, conn) = builder
        .handshake(TokioIo::new(io))
        .await
        .map_err(|_| AttemptError {
            status: StatusCode::BAD_GATEWAY,
            reason,
            retryable_failure: true,
        })?;
    tokio::spawn(async move {
        match mode {
            H1Mode::Http => {
                let _ = conn.await;
            }
            H1Mode::Upgrade => {
                let _ = conn.with_upgrades().await;
            }
        }
    });
    Ok(sender)
}

async fn handshake_h2_client(
    dialed: DialedTransport,
    tuning: &Http2TuningConfig,
) -> Result<hyper::client::conn::http2::SendRequest<RequestBody>, AttemptError> {
    let builder = h2_client_builder(tuning);

    match dialed {
        DialedTransport::Plain(tcp) => {
            let (sender, conn) =
                builder
                    .handshake(TokioIo::new(tcp))
                    .await
                    .map_err(|_| AttemptError {
                        status: StatusCode::BAD_GATEWAY,
                        reason: "upstream HTTP/2 handshake failed",
                        retryable_failure: true,
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        }
        DialedTransport::Tls { stream, .. } => {
            let (sender, conn) = builder
                .handshake(TokioIo::new(*stream))
                .await
                .map_err(|_| AttemptError {
                    status: StatusCode::BAD_GATEWAY,
                    reason: "upstream HTTPS/2 handshake failed",
                    retryable_failure: true,
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(sender)
        }
    }
}

fn h2_client_builder(
    tuning: &Http2TuningConfig,
) -> hyper::client::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_frame_size(tuning.effective_max_frame_size())
        .max_send_buf_size(tuning.effective_max_send_buf_size())
        .keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(false);
    if tuning.adaptive_window {
        builder.adaptive_window(true);
    } else {
        builder
            .initial_stream_window_size(tuning.effective_initial_stream_window_size())
            .initial_connection_window_size(tuning.effective_initial_connection_window_size());
    }
    builder
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|&s| s).await;
}

async fn wait_for_upgrade<T>(
    upgrades: impl std::future::Future<Output = T>,
    idle_timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = wait_shutdown(shutdown) => None,
        result = tokio::time::timeout(idle_timeout, upgrades) => result.ok(),
    }
}

async fn bridge_upgraded_streams(
    client_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgrade: hyper::upgrade::OnUpgrade,
    idle_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let upgrades = async { tokio::try_join!(client_upgrade, upstream_upgrade) };
    let Some(Ok((client_io, upstream_io))) =
        wait_for_upgrade(upgrades, idle_timeout, &mut shutdown).await
    else {
        tracing::debug!("WebSocket upgrade handshake aborted before tunnel establishment");
        return;
    };
    let mut client = TunnelIdleIo::new(TokioIo::new(client_io), idle_timeout);
    let mut upstream = TunnelIdleIo::new(TokioIo::new(upstream_io), idle_timeout);

    tokio::select! {
        biased;
        () = wait_shutdown(&mut shutdown) => {
            tracing::debug!("closing WebSocket tunnel for graceful server shutdown");
        }
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            if let Err(err) = res {
                tracing::debug!(error = %err, "WebSocket tunnel closed");
            }
        }
    }
}

fn upstream_request_authority<'a>(
    extensions: Option<&'a http::Extensions>,
    meta: &'a RequestMeta,
    tls_authority: Option<&'a str>,
    endpoint_addr: &'a str,
) -> &'a str {
    let explicit_host_override = extensions
        .and_then(|ext| ext.get::<ProxyHeaderOverrides>())
        .and_then(|ov| {
            ov.0.iter()
                .rev()
                .find(|(k, _)| *k == HOST)
                .and_then(|(_, v)| v.as_ref().and_then(|hv| hv.to_str().ok()))
        });
    let nginx = extensions.and_then(|ext| ext.get::<NginxProxyHost>());
    if let Some(override_host) = explicit_host_override {
        override_host
    } else if let Some(nginx) = nginx {
        &nginx.0
    } else if let Some(sni) = tls_authority {
        sni
    } else if !meta.host.is_empty() {
        meta.host.as_str()
    } else {
        endpoint_addr
    }
}

fn apply_upstream_request_headers(
    headers: &mut HeaderMap,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    extensions: Option<&http::Extensions>,
    proto: NegotiatedHttpProto,
    websocket: bool,
) {
    if extensions
        .and_then(|ext| ext.get::<NginxProxyHost>())
        .is_none()
    {
        append_forwarding_headers(headers, conn_info, meta);
    }
    if let Some(overrides) = extensions.and_then(|ext| ext.get::<ProxyHeaderOverrides>()) {
        for (name, value) in &overrides.0 {
            if *name == HOST && proto != NegotiatedHttpProto::Http1 {
                // HTTP/2 and HTTP/3 carry the selected host in `:authority`.
                continue;
            }
            if websocket
                && (is_standard_hop_by_hop(name.as_str())
                    || *name == CONTENT_LENGTH
                    || *name == http::header::EXPECT
                    || name.as_str().starts_with("sec-websocket-"))
            {
                // The tunnel owns handshake and framing headers. Applying a
                // configured deletion or replacement could invalidate either end.
                continue;
            }
            match value {
                Some(value) => {
                    headers.insert(name.clone(), value.clone());
                }
                None => {
                    headers.remove(name);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn build_upstream_request(
    orig: &http::request::Parts,
    body: RequestBody,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    effective_path: &str,
    scheme: UpstreamScheme,
    proto: NegotiatedHttpProto,
    tls_authority: Option<&str>,
    endpoint_addr: &str,
    grpc_remaining: Option<Duration>,
) -> Result<Request<RequestBody>, AttemptError> {
    let authority =
        upstream_request_authority(Some(&orig.extensions), meta, tls_authority, endpoint_addr);

    let uri = match proto {
        NegotiatedHttpProto::Http1 => {
            if effective_path == orig.uri.path() && orig.uri.scheme().is_none() {
                orig.uri.clone()
            } else {
                let pq = match orig.uri.query() {
                    Some(q) => format!("{effective_path}?{q}"),
                    None => effective_path.to_string(),
                };
                Uri::from_maybe_shared(Bytes::from(pq)).map_err(|_| AttemptError {
                    status: StatusCode::BAD_REQUEST,
                    reason: "failed to construct upstream HTTP/1.1 URI",
                    retryable_failure: false,
                })?
            }
        }
        NegotiatedHttpProto::Http2 | NegotiatedHttpProto::Http3 => {
            let pq = match orig.uri.query() {
                Some(q) => format!("{effective_path}?{q}"),
                None => effective_path.to_string(),
            };
            let scheme_str = match scheme {
                UpstreamScheme::Http => "http",
                UpstreamScheme::Https => "https",
            };
            Uri::builder()
                .scheme(scheme_str)
                .authority(authority)
                .path_and_query(pq)
                .build()
                .map_err(|_| AttemptError {
                    status: StatusCode::BAD_REQUEST,
                    reason: "failed to construct upstream HTTP URI",
                    retryable_failure: false,
                })?
        }
    };

    let mut req = Request::new(body);
    *req.method_mut() = orig.method.clone();
    *req.uri_mut() = uri;
    *req.version_mut() = match proto {
        NegotiatedHttpProto::Http1 => Version::HTTP_11,
        NegotiatedHttpProto::Http2 => Version::HTTP_2,
        NegotiatedHttpProto::Http3 => Version::HTTP_3,
    };
    if orig.extensions.get::<CaptureEarlyHints>().is_some() {
        req.extensions_mut().insert(CaptureEarlyHints);
    }
    if let Some(progress) = orig.extensions.get::<SendProgress>() {
        req.extensions_mut().insert(progress.clone());
    }

    copy_end_to_end_headers(
        &orig.headers,
        req.headers_mut(),
        proto != NegotiatedHttpProto::Http1,
    );

    if proto == NegotiatedHttpProto::Http1 {
        if let Ok(val) = HeaderValue::from_str(authority) {
            req.headers_mut().insert(HOST, val);
        }
    } else {
        // HTTP/2 and HTTP/3 use `:authority`. Strip redundant Host to avoid conflicts.
        req.headers_mut().remove(HOST);
    }

    apply_upstream_request_headers(
        req.headers_mut(),
        conn_info,
        meta,
        Some(&orig.extensions),
        proto,
        false,
    );
    if proto == NegotiatedHttpProto::Http3 {
        let accepts_trailers = req
            .headers()
            .get(TE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"trailers"));
        strip_hop_by_hop_headers_in_place(req.headers_mut());
        if accepts_trailers {
            req.headers_mut()
                .insert(TE, HeaderValue::from_static("trailers"));
        }
    }
    // Also cover values supplied by upstream request filters and proxy_set_header.
    crate::http_sec::mark_sensitive_headers(req.headers_mut());
    if let Some(grpc_rem) = grpc_remaining {
        let ms = u64::try_from(grpc_rem.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        if let Ok(val) = HeaderValue::from_maybe_shared(Bytes::from(format!("{ms}m"))) {
            req.headers_mut()
                .insert(HeaderName::from_static("grpc-timeout"), val);
        }
    }
    if let Some(why) = PublicationDeadline::expired(&orig.extensions) {
        return Err(why.into());
    }
    Ok(req)
}

/// Shared by observers of a single proxy request, including its retry attempts.
#[derive(Clone, Default)]
pub(crate) struct SendProgress(Arc<core::sync::atomic::AtomicBool>);

impl SendProgress {
    // Receipts, publication deadlines and inference accounting share a send boundary.
    fn mark_submission(extensions: &http::Extensions) {
        if let Some(progress) = extensions.get::<Self>() {
            progress.0.store(true, Ordering::Release);
        }
    }

    pub(crate) fn track(extensions: &mut http::Extensions) -> Self {
        extensions.get_or_insert_default::<Self>().clone()
    }

    pub(crate) fn started(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

fn capture_final_request_snapshot(
    orig_parts: &http::request::Parts,
    upstream_req: &Request<RequestBody>,
    proto: NegotiatedHttpProto,
) -> Option<PostFilterRequestSnapshot> {
    orig_parts.extensions.get::<CaptureFinalRequestHeaders>()?;
    let mut headers = upstream_req.headers().clone();
    if proto != NegotiatedHttpProto::Http1
        && !headers.contains_key(HOST)
        && let Some(auth) = upstream_req.uri().authority()
        && let Ok(val) = HeaderValue::from_str(auth.as_str())
    {
        headers.insert(HOST, val);
    }
    let has_authorization = headers.contains_key(http::header::AUTHORIZATION)
        || orig_parts.extensions.get::<RouteAuthenticated>().is_some();
    Some(PostFilterRequestSnapshot {
        headers,
        has_authorization,
    })
}

fn build_websocket_h1_request(
    client_req: &Request<RequestBody>,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    effective_path: &str,
    tls_authority: Option<&str>,
    endpoint_addr: &str,
) -> Result<Request<RequestBody>, AttemptError> {
    let pq = match client_req.uri().query() {
        Some(q) => format!("{effective_path}?{q}"),
        None => effective_path.to_string(),
    };
    let uri = Uri::from_maybe_shared(Bytes::from(pq)).map_err(|_| AttemptError {
        status: StatusCode::BAD_REQUEST,
        reason: "invalid WebSocket request URI",
        retryable_failure: false,
    })?;

    let mut req = Request::new(RequestBody::empty(0));
    *req.method_mut() = Method::GET;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;

    let extensions = nginx_websocket_extensions(client_req);
    copy_end_to_end_headers(client_req.headers(), req.headers_mut(), false);
    req.headers_mut().insert(
        CONNECTION,
        HeaderValue::from_static(if extensions.is_some() {
            "upgrade"
        } else {
            "Upgrade"
        }),
    );
    req.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));

    let host = upstream_request_authority(extensions, meta, tls_authority, endpoint_addr);
    if let Ok(val) = HeaderValue::from_str(host) {
        req.headers_mut().insert(HOST, val);
    }
    apply_upstream_request_headers(
        req.headers_mut(),
        conn_info,
        meta,
        extensions,
        NegotiatedHttpProto::Http1,
        true,
    );
    crate::http_sec::mark_sensitive_headers(req.headers_mut());
    Ok(req)
}

fn nginx_websocket_extensions(client_req: &Request<RequestBody>) -> Option<&http::Extensions> {
    let extensions = client_req.extensions();
    extensions.get::<NginxProxyHost>().map(|_| extensions)
}

fn build_websocket_h2_request(
    client_req: &Request<RequestBody>,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    effective_path: &str,
    scheme: UpstreamScheme,
    tls_authority: Option<&str>,
    endpoint_addr: &str,
) -> Result<Request<RequestBody>, AttemptError> {
    let extensions = nginx_websocket_extensions(client_req);
    let authority = upstream_request_authority(extensions, meta, tls_authority, endpoint_addr);
    let scheme = match scheme {
        UpstreamScheme::Http => "http",
        UpstreamScheme::Https => "https",
    };
    let path_and_query = match client_req.uri().query() {
        Some(query) => format!("{effective_path}?{query}"),
        None => effective_path.to_string(),
    };
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| AttemptError {
            status: StatusCode::BAD_REQUEST,
            reason: "failed to build HTTP/2 Extended CONNECT URI",
            retryable_failure: false,
        })?;

    let mut req = Request::new(RequestBody::empty(0));
    *req.method_mut() = Method::CONNECT;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_2;
    req.extensions_mut()
        .insert(Protocol::from_static("websocket"));
    copy_end_to_end_headers(client_req.headers(), req.headers_mut(), true);
    req.headers_mut().remove(HOST);
    apply_upstream_request_headers(
        req.headers_mut(),
        conn_info,
        meta,
        extensions,
        NegotiatedHttpProto::Http2,
        true,
    );
    crate::http_sec::mark_sensitive_headers(req.headers_mut());
    Ok(req)
}

fn nominated_headers(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names = Vec::new();
    for val in headers.get_all(CONNECTION) {
        for raw_token in val.as_bytes().split(|&b| b == b',') {
            let token = trim_ascii_ows(raw_token);
            if !token.is_empty()
                && let Ok(name) = HeaderName::from_bytes(token)
                && !is_standard_hop_by_hop(name.as_str())
                && !is_protected_end_to_end_header(name.as_str())
                && headers.contains_key(&name)
            {
                names.push(name);
            }
        }
    }
    names
}

fn strip_hop_by_hop_headers_in_place(headers: &mut HeaderMap) {
    let dynamic_hop = nominated_headers(headers);
    for std_hop in [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        HeaderName::from_static("proxy-connection"),
        TE,
        HeaderName::from_static("trailer"),
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(&std_hop);
    }
    for dyn_name in dynamic_hop {
        headers.remove(&dyn_name);
    }
}

/// Request/response marker attached by [`UpstreamRuntime`] when the upstream HTTP response
/// declared a `Trailer` header before hop-by-hop header sanitization stripped it (M11).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DeclaredTrailers;

fn translate_upstream_response(
    upstream_resp: Response<hyper::body::Incoming>,
    stream_idle_timeout: Duration,
    stream_deadline: Option<Instant>,
    guard: InFlightGuard,
    conn_permit: EndpointPermit,
    lease: Option<PoolLease>,
    shutdown: watch::Receiver<bool>,
) -> Response<GateBody> {
    let (mut parts, incoming) = upstream_resp.into_parts();
    let captured_early_hints = parts.extensions.remove::<EarlyHintsLinks>();
    let declared_trailers = parts.headers.contains_key(http::header::TRAILER);
    strip_hop_by_hop_headers_in_place(&mut parts.headers);

    // Fast path for empty/already-finished responses (HEAD, 204, Content-Length: 0): drop
    // `incoming` immediately, return H1 connection to pool, and avoid boxing any body stream!
    if incoming.is_end_stream() {
        drop(incoming);
        if let Some(lease) = lease {
            lease.finish();
        }
        drop(conn_permit);
        drop(guard);
        let mut resp = Response::new(GateBody::empty());
        *resp.status_mut() = parts.status;
        *resp.headers_mut() = parts.headers;
        if let Some(hints) = captured_early_hints {
            resp.extensions_mut().insert(hints);
        }
        if declared_trailers {
            resp.extensions_mut().insert(DeclaredTrailers);
        }
        return resp;
    }

    // Inline poll-driven `UpstreamResponseBody`: eliminates 1 `tokio::spawn`, 1 `mpsc::channel(16)`,
    // 1 `HeaderMap` copy, and split header-only `writev` syscalls per response while preserving
    // H1/H2 permit lifetime, H1 EOF checkin, gRPC trailers, and idle/deadline caps.
    let stream = UpstreamResponseBody {
        body: Some(incoming),
        stream_idle_timeout,
        stream_deadline,
        idle_sleep: None,
        shutdown,
        _guard: guard,
        _conn_permit: conn_permit,
        lease,
    };
    let mut resp = Response::new(GateBody::from_body(stream));
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = parts.headers;
    if let Some(hints) = captured_early_hints {
        resp.extensions_mut().insert(hints);
    }
    if declared_trailers {
        resp.extensions_mut().insert(DeclaredTrailers);
    }
    resp
}

fn adaptive_priority(req: &Request<RequestBody>, config: &AdaptiveTrafficConfig) -> u8 {
    adaptive_priority_headers(req.headers(), config)
}

fn adaptive_priority_headers(headers: &HeaderMap, config: &AdaptiveTrafficConfig) -> u8 {
    if config.priority_header.is_empty() {
        return config.default_priority;
    }
    headers
        .get(&config.priority_header)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u8>().ok())
        .unwrap_or(config.default_priority)
}

fn attempt_succeeded(result: &Result<AttemptOutcome, AttemptError>) -> bool {
    matches!(
        result,
        Ok(AttemptOutcome::Response(response)) if !response.status().is_server_error()
    )
}

struct AdaptiveGuardedBody {
    inner: GateBody,
    permit: AdaptivePermit,
    started: Instant,
    succeeded: bool,
}

impl AdaptiveGuardedBody {
    fn finish(&mut self, succeeded: bool) {
        self.permit
            .record_outcome(self.started.elapsed(), succeeded);
    }
}

impl HttpBody for AdaptiveGuardedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if frame.is_trailers() || self.inner.is_end_stream() {
                    let succeeded = self.succeeded;
                    self.finish(succeeded);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finish(false);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                let succeeded = self.succeeded;
                self.finish(succeeded);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct CircuitGuardedBody {
    inner: GateBody,
    _permit: CircuitPermit,
}

impl HttpBody for CircuitGuardedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct UpstreamResponseBody {
    body: Option<hyper::body::Incoming>,
    stream_idle_timeout: Duration,
    stream_deadline: Option<Instant>,
    idle_sleep: Option<Pin<Box<Sleep>>>,
    shutdown: watch::Receiver<bool>,
    _guard: InFlightGuard,
    _conn_permit: EndpointPermit,
    lease: Option<PoolLease>,
}

impl UpstreamResponseBody {
    // Only a successful terminal frame or clean EOF may return an H1 sender.
    // Dropping a partial body, including cancellation, only drops its lease.
    fn finish(&mut self) {
        self.body = None;
        self.idle_sleep = None;
        if let Some(lease) = self.lease.take() {
            lease.finish();
        }
    }
}

impl HttpBody for UpstreamResponseBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if *self.shutdown.borrow() {
            self.body = None;
            self.lease = None;
            return Poll::Ready(Some(Err(BodyError::Transport("forced shutdown".into()))));
        }
        if let Some(dl) = self.stream_deadline
            && dl.saturating_duration_since(Instant::now()).is_zero()
        {
            self.body = None;
            self.lease = None;
            return Poll::Ready(Some(Err(BodyError::Transport(
                "gRPC request deadline exceeded".into(),
            ))));
        }

        let Some(body) = self.body.as_mut() else {
            return Poll::Ready(None);
        };

        match Pin::new(&mut *body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                // Hyper can stop polling immediately after the final fixed-length
                // DATA or trailers. A subsequent Ready(None) is not guaranteed.
                let terminal = body.is_end_stream() || frame.is_trailers();
                if terminal && matches!(self.lease, Some(PoolLease::H1(..))) {
                    self.finish();
                } else {
                    self.idle_sleep = None;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.body = None;
                self.lease = None;
                self.idle_sleep = None;
                Poll::Ready(Some(Err(BodyError::Transport(err.to_string()))))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Pending => {
                // Lazily arm the idle/deadline timer ONLY when `Incoming` actually yields Pending
                // (zero timer allocation or Tokio timer-wheel lock on buffered responses!).
                let wait = if let Some(dl) = self.stream_deadline {
                    self.stream_idle_timeout
                        .min(dl.saturating_duration_since(Instant::now()))
                } else {
                    self.stream_idle_timeout
                };
                let sleep = self
                    .idle_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(wait)));
                if sleep.as_mut().poll(cx).is_ready() {
                    self.body = None;
                    self.lease = None;
                    self.idle_sleep = None;
                    let msg = if self
                        .stream_deadline
                        .is_some_and(|dl| dl.saturating_duration_since(Instant::now()).is_zero())
                    {
                        "gRPC request deadline exceeded"
                    } else {
                        "upstream response stream idle timeout exceeded"
                    };
                    return Poll::Ready(Some(Err(BodyError::Transport(msg.into()))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(HttpBody::is_end_stream)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| http_body::SizeHint::with_exact(0), HttpBody::size_hint)
    }
}

fn attach_captured_early_hints<B>(resp: &mut Response<B>, captured: &Mutex<Vec<HeaderValue>>) {
    if !resp.status().is_success() {
        return;
    }
    let links: Vec<HeaderValue> = if let Ok(mut guard) = captured.lock() {
        std::mem::take(&mut *guard)
    } else {
        Vec::new()
    };
    apply_early_hints(resp, links);
}

fn apply_early_hints<B>(resp: &mut Response<B>, links: Vec<HeaderValue>) {
    if links.is_empty() || !resp.status().is_success() {
        return;
    }
    for link in &links {
        if !resp
            .headers()
            .get_all(http::header::LINK)
            .iter()
            .any(|existing| existing == link)
        {
            resp.headers_mut().append(http::header::LINK, link.clone());
        }
    }
    resp.extensions_mut().insert(EarlyHintsLinks(links));
}

/// Copies end-to-end headers per RFC 9110 §7.6.1, removing all standard hop-by-hop headers AND
/// every non-protected header nominated in `Connection` (parsed over raw bytes so obs-text never
/// fails open). Preserves `te: trailers` for HTTP/2 & gRPC, and protects framing & GateAegis
/// telemetry headers from client `Connection` deletion gadgets (C-3).
pub fn copy_end_to_end_headers(src: &HeaderMap, dst: &mut HeaderMap, target_is_h2: bool) {
    let mut dynamic_hop = nominated_headers(src);
    let binary = dynamic_hop.len() > 8;
    if binary {
        dynamic_hop.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        dynamic_hop.dedup();
    }
    for (name, value) in src {
        let lower = name.as_str();
        if is_standard_hop_by_hop(lower) {
            if target_is_h2
                && name == TE
                && value
                    .to_str()
                    .is_ok_and(|v| v.eq_ignore_ascii_case("trailers"))
            {
                dst.append(TE, HeaderValue::from_static("trailers"));
            }
            continue;
        }
        let nominated = if binary {
            dynamic_hop
                .binary_search_by(|h| h.as_str().cmp(lower))
                .is_ok()
        } else {
            dynamic_hop.contains(name)
        };
        if nominated {
            continue;
        }
        dst.append(name.clone(), value.clone());
    }
}

fn trim_ascii_ows(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first == b' ' || first == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last == b' ' || last == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn is_protected_end_to_end_header(lower: &str) -> bool {
    matches!(lower, "host" | "content-length" | "content-type")
        || crate::http_sec::is_forwarding_header_folded(lower)
        || crate::http_sec::is_sec_gateaegis_header(lower)
        || lower.starts_with("sec-websocket-")
}

fn is_standard_hop_by_hop(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn append_forwarding_headers(
    headers: &mut HeaderMap,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
) {
    let peer_ip = conn_info.peer_addr.ip().to_canonical();
    let proto = if conn_info.tls.is_some() {
        "https"
    } else {
        "http"
    };

    // X-Forwarded-For: join ALL existing header values in order before appending `peer_ip` (H-6).
    let fwd_for_hdr = HeaderName::from_static("x-forwarded-for");
    let mut next_xff = String::with_capacity(40);
    for val in headers.get_all(&fwd_for_hdr) {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                next_xff.push_str(trimmed);
                next_xff.push_str(", ");
            }
        }
    }
    let peer_start = next_xff.len();
    let _ = write!(next_xff, "{peer_ip}");
    let peer = &next_xff[peer_start..];
    let mut fwd_entry = String::with_capacity(peer.len() + meta.host.len() + 36);
    if peer_ip.is_ipv6() {
        let _ = write!(fwd_entry, "for=\"[{peer}]\";proto={proto}");
    } else {
        let _ = write!(fwd_entry, "for={peer};proto={proto}");
    }
    if !meta.host.is_empty() {
        let _ = write!(fwd_entry, ";host=\"{}\"", meta.host);
    }
    if let Ok(val) = HeaderValue::from_maybe_shared(Bytes::from(next_xff)) {
        headers.insert(fwd_for_hdr, val);
    }

    let fwd_proto_hdr = HeaderName::from_static("x-forwarded-proto");
    if !headers.contains_key(&fwd_proto_hdr) {
        headers.insert(fwd_proto_hdr, HeaderValue::from_static(proto));
    }

    if !meta.host.is_empty() {
        let fwd_host_hdr = HeaderName::from_static("x-forwarded-host");
        if !headers.contains_key(&fwd_host_hdr)
            && let Ok(val) = HeaderValue::from_str(&meta.host)
        {
            headers.insert(fwd_host_hdr, val);
        }
    }

    // RFC 7239 Forwarded header.
    if let Ok(val) = HeaderValue::from_maybe_shared(Bytes::from(fwd_entry)) {
        headers.append(HeaderName::from_static("forwarded"), val);
    }
}

fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::PUT | Method::DELETE
    )
}

fn is_h1_websocket_upgrade<B>(req: &Request<B>) -> bool {
    if req.version() == Version::HTTP_2 || req.method() != Method::GET {
        return false;
    }
    let has_upgrade_conn = connection_requests_upgrade(req.headers());
    let is_ws = req
        .headers()
        .get(UPGRADE)
        .is_some_and(|v| trim_ascii_ows(v.as_bytes()).eq_ignore_ascii_case(b"websocket"));
    has_upgrade_conn && is_ws
}

fn connection_requests_upgrade(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|t| trim_ascii_ows(t).eq_ignore_ascii_case(b"upgrade"))
    })
}

fn is_h2_extended_connect_websocket<B>(req: &Request<B>) -> bool {
    req.version() == Version::HTTP_2
        && req.method() == Method::CONNECT
        && req
            .extensions()
            .get::<Protocol>()
            .is_some_and(|p| p.as_str().eq_ignore_ascii_case("websocket"))
}

fn is_grpc_request(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.as_bytes()
                .get(..b"application/grpc".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"application/grpc"))
        })
}

/// Parses a gRPC `grpc-timeout` header value (`<digits><unit>` where unit is `H`/`M`/`S`/`m`/`u`/`n`).
pub fn parse_grpc_timeout(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get("grpc-timeout")?.to_str().ok()?.trim();
    if raw.len() < 2 {
        return None;
    }
    let (digits, unit) = raw.split_at(raw.len() - 1);
    let value: u64 = digits.parse().ok()?;
    match unit {
        "H" => Some(Duration::from_secs(value.saturating_mul(3600))),
        "M" => Some(Duration::from_secs(value.saturating_mul(60))),
        "S" => Some(Duration::from_secs(value)),
        "m" => Some(Duration::from_millis(value)),
        "u" => Some(Duration::from_micros(value)),
        "n" => Some(Duration::from_nanos(value)),
        _ => None,
    }
}

fn proxy_error_response(
    status: StatusCode,
    msg: &'static str,
    is_grpc: bool,
) -> Response<GateBody> {
    if is_grpc {
        let grpc_code = match status {
            StatusCode::GATEWAY_TIMEOUT => "4", // DEADLINE_EXCEEDED
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::BAD_GATEWAY => "14", // UNAVAILABLE
            _ => "13",                          // INTERNAL
        };
        let mut resp = Response::new(GateBody::empty());
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        resp.headers_mut().insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static(grpc_code),
        );
        resp.headers_mut().insert(
            HeaderName::from_static("grpc-message"),
            HeaderValue::from_static(msg),
        );
        resp.extensions_mut().insert(DoNotCacheResponse);
        return resp;
    }

    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.extensions_mut().insert(DoNotCacheResponse);
    resp
}

struct TunnelIdleIo<T> {
    inner: T,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<T> TunnelIdleIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    fn reset(&mut self) {
        self.sleep
            .as_mut()
            .reset(TokioInstant::now() + self.timeout);
    }

    fn poll_idle_expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.sleep.as_mut().poll(cx).is_ready()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TunnelIdleIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.reset();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "WebSocket tunnel idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TunnelIdleIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.reset();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "WebSocket tunnel write idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "WebSocket tunnel flush idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "WebSocket tunnel shutdown idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resume_ack_requires_a_consumer_pause_and_stops_at_the_budget() {
        let start = Instant::now();
        let calls = AtomicUsize::new(0);
        let mut ack = ResumeAck {
            last_data: None,
            remaining: 0,
            request: |n: &AtomicUsize| {
                n.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        };
        ack.received(start);
        ack.pending(&calls);
        let later = start + Duration::from_millis(100);
        ack.received(later);
        ack.received(later + Duration::from_millis(1));
        ack.pending(&calls);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        ack.received(later);
        let resumed = later + Duration::from_millis(20);
        ack.received(resumed);
        ack.pending(&calls);
        ack.pending(&calls);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        for _ in 0..160 {
            ack.received(resumed);
            ack.pending(&calls);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 128);
        ack.request = |_| Err(std::io::ErrorKind::Unsupported.into());
        ack.received(resumed);
        ack.received(resumed + Duration::from_millis(100));
        ack.pending(&calls);
        assert_eq!(ack.remaining, 0);
    }

    #[tokio::test]
    async fn h1_read_limit_is_per_poll_and_preserves_pending_and_vectored_writes() {
        use tokio::io::{AsyncReadExt, ReadBuf};
        let (stream, mut peer) = tokio::io::duplex(2 * H1_READ_QUANTUM);
        let vectored = stream.is_write_vectored();
        let mut io = UpstreamH1Io::new(stream, H1Mode::Http);
        let mut storage = vec![0u8; 2 * H1_READ_QUANTUM + 1];
        let mut read = ReadBuf::new(&mut storage);
        read.put_slice(b"!");
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut io).poll_read(&mut cx, &mut read).is_pending());
        assert_eq!(read.filled(), b"!");
        let payload = vec![b'z'; 2 * H1_READ_QUANTUM];
        peer.write_all(&payload).await.expect("send");
        for i in 1..=2 {
            std::future::poll_fn(|cx| Pin::new(&mut io).poll_read(cx, &mut read))
                .await
                .expect("read");
            assert_eq!(read.filled().len(), 1 + i * H1_READ_QUANTUM);
        }
        assert_eq!(&read.filled()[1..], payload);
        assert_eq!(io.read_since_write, payload.len());
        assert_eq!(io.is_write_vectored(), vectored);
        let slices = [std::io::IoSlice::new(b"ab"), std::io::IoSlice::new(b"cd")];
        io.ack.remaining = 5;
        assert_eq!(io.write_vectored(&slices).await.expect("write"), 4);
        assert_eq!(io.ack.remaining, 0);
        assert!(io.ack.last_data.is_none());
        assert_eq!(io.read_since_write, 0);
        io.flush().await.expect("flush");
        io.shutdown().await.expect("shutdown");
        let mut written = Vec::new();
        peer.read_to_end(&mut written).await.expect("received");
        assert_eq!(written, b"abcd");
    }

    #[tokio::test]
    async fn upgrade_io_never_applies_the_http_read_limit() {
        use tokio::io::AsyncReadExt;

        let size = H1_READ_QUANTUM * 2;
        let (stream, mut peer) = tokio::io::duplex(size);
        let mut io = UpstreamH1Io::new(stream, H1Mode::Upgrade);
        let mut dst = vec![0; size];
        for value in [1, 2] {
            io.write_all(&[value]).await.expect("write");
            let payload = vec![value; size];
            peer.write_all(&payload).await.expect("send");
            assert_eq!(io.read(&mut dst).await.expect("tunnel read"), size);
            assert_eq!(dst, payload);
        }
    }

    #[tokio::test]
    async fn large_h1_transfer_opens_the_window_until_a_request_write() {
        use tokio::io::AsyncReadExt;
        let mut bytes = vec![0; 3 * H1_SMALL_RESPONSE_WINDOW];
        let (stream, mut peer) = tokio::io::duplex(bytes.len());
        peer.write_all(&bytes).await.expect("seed");
        let mut io = UpstreamH1Io::new(stream, H1Mode::Http);
        while io.read_since_write < H1_SMALL_RESPONSE_WINDOW {
            assert_eq!(
                io.read(&mut bytes).await.expect("limited read"),
                H1_READ_QUANTUM
            );
        }
        let large = &mut bytes[..H1_SMALL_RESPONSE_WINDOW];
        assert_eq!(io.read(large).await.expect("streaming read"), large.len());
        io.write_all(b"GET").await.expect("next request");
        assert_eq!(io.read(large).await.expect("small again"), H1_READ_QUANTUM);
    }

    fn runtime() -> Arc<UpstreamRuntime> {
        use crate::lb::{ConsistentHashKey, LbPolicyKind, PassiveHealthPolicy};
        Arc::new(UpstreamRuntime::new(UpstreamRuntimeSpec {
            id: "pool".into(),
            scheme: UpstreamScheme::Http,
            http_version: UpstreamHttpVersion::Auto,
            http2: crate::config::Http2TuningConfig::default(),
            tls: None,
            ssrf: SsrfPolicy::default(),
            pool: Arc::new(UpstreamPool::new(
                LbPolicyKind::WeightedRr,
                ConsistentHashKey::Path,
                Vec::new(),
                PassiveHealthPolicy::default(),
            )),
            connect_timeout: Duration::from_secs(1),
            response_header_timeout: Duration::from_secs(1),
            stream_idle_timeout: Duration::from_secs(1),
            max_connections_per_endpoint: 1,
            max_pending_requests: 1,
            dns_ttl: Duration::from_secs(1),
            retry: RetryPolicyConfig::default(),
            adaptive: AdaptiveTrafficConfig::default(),
            health_check: None,
            sticky_cookie: None,
            srv_discovery: None,
            proxy_protocol: None,
            allowed_spiffe_trust_domains: Vec::new(),
            allowed_spiffe_ids: Vec::new(),
            circuit_breaker: None,
            custom_lb: None,
            config_generation: 1,
        }))
    }

    #[test]
    fn admission_miss_and_snapshot_publish_share_one_controller() {
        let rt = runtime();
        let addr = "127.0.0.1:8081";
        rt.pool
            .add_endpoint(EndpointSpec {
                address: addr.into(),
                ..Default::default()
            })
            .expect("add");
        let barrier = std::sync::Barrier::new(9);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        rt.admission_for(addr)
                    })
                })
                .collect();
            barrier.wait();
            rt.sync_admissions();
            let expected = rt.admission_for(addr);
            for worker in workers {
                assert!(Arc::ptr_eq(&expected, &worker.join().expect("thread")));
            }
        });
    }

    #[tokio::test]
    async fn admission_lives_through_removal_retry_timeout_and_stream_release() {
        use std::task::{Context, Waker};
        let rt = runtime();
        let addr = "127.0.0.1:8081";
        let base = EndpointSpec {
            address: "127.0.0.1:8080".into(),
            ..Default::default()
        };
        let other = EndpointSpec {
            address: addr.into(),
            ..Default::default()
        };
        rt.pool.replace_endpoints(vec![base.clone(), other.clone()]);
        rt.sync_admissions();
        let budget = Duration::from_secs(1);
        let active = rt
            .admission_for(addr)
            .acquire(budget)
            .await
            .expect("stream");
        let old = Arc::downgrade(&rt.admission_for(addr));
        rt.mutate_endpoint(UpstreamMutationOp::Remove {
            address: addr.into(),
        })
        .expect("remove");
        assert!(!rt.admissions.load().contains_key(addr));
        let stale = rt.admission_for(addr);
        assert!(Arc::ptr_eq(&stale, &old.upgrade().expect("retained")));
        assert!(!rt.admissions.load().contains_key(addr));
        drop(stale);
        rt.pool.replace_endpoints(vec![base, other]);
        rt.sync_admissions();
        let restored = rt.admission_for(addr);
        assert!(Arc::ptr_eq(&restored, &old.upgrade().expect("retained")));
        let mut waiting = Box::pin(restored.clone().acquire(budget));
        assert!(
            std::future::Future::poll(waiting.as_mut(), &mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(restored.pending.load(Ordering::Acquire), 1);
        assert!(matches!(
            restored.clone().acquire(budget).await,
            Err("upstream pending request queue is full")
        ));
        drop(waiting);
        assert_eq!(restored.pending.load(Ordering::Acquire), 0);
        assert!(matches!(
            restored.clone().acquire(Duration::from_millis(2)).await,
            Err("timed out waiting for upstream connection slot")
        ));
        assert_eq!(restored.pending.load(Ordering::Acquire), 0);
        drop(active);
        let last = restored.acquire(budget).await.expect("released");
        rt.mutate_endpoint(UpstreamMutationOp::Remove {
            address: addr.into(),
        })
        .expect("remove");
        assert!(old.upgrade().is_some());
        drop(last);
        assert!(old.upgrade().is_none());
        let retired = rt.retired_admissions.lock().expect("retired");
        assert!(retired.is_empty());
        assert_eq!(retired.capacity(), 0);
    }

    async fn ready_h1() -> (H1Sender, tokio::io::DuplexStream) {
        let (local, peer) = tokio::io::duplex(1024);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(local))
            .await
            .expect("HTTP/1.1 handshake");
        tokio::spawn(conn);
        sender.ready().await.expect("idle connection is ready");
        (sender, peer)
    }

    #[tokio::test]
    async fn h1_sweep_releases_idle_sockets_and_empty_keys_without_another_checkout() {
        use tokio::io::AsyncReadExt;
        let rt = runtime();
        let key = rt.make_pool_key(([127, 0, 0, 1], 80).into(), NegotiatedHttpProto::Http1);
        let (sender, mut peer) = ready_h1().await;
        rt.checkin_h1(key.clone(), sender);
        let (extra, _extra_peer) = ready_h1().await;
        rt.checkin_h1(key.clone(), extra);
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, 1);
        let mut different = key.clone();
        different.config_generation += 1;
        assert!(rt.checkout_h1(&different).is_none());
        let mut different = key.clone();
        different.client_cert_hash[0] = 1;
        assert!(rt.checkout_h1(&different).is_none());
        rt.sweep_pools(Instant::now() + rt.idle_pool_ttl);
        assert!(rt.h1_pool.lock().expect("pool").queues.is_empty());
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, 0);
        let mut buf = [0; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
            .await
            .expect("driver releases socket")
            .expect("read EOF");
        assert_eq!(n, 0);

        let (sender, _peer) = ready_h1().await;
        rt.checkin_h1(key.clone(), sender);
        let _in_use = rt.checkout_h1(&key).expect("reuse");
        rt.sweep_pools(Instant::now());
        assert!(rt.h1_pool.lock().expect("pool").queues.is_empty());
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, 0);
    }

    #[tokio::test]
    async fn burst_sweep_counts_idle_only_and_keeps_tls_and_checked_out_connections() {
        use tokio::io::AsyncReadExt;
        let mut rt = runtime();
        Arc::get_mut(&mut rt).expect("exclusive").max_idle_per_key = 32;
        let http = rt.make_pool_key(([127, 0, 0, 1], 80).into(), NegotiatedHttpProto::Http1);
        let mut https = http.clone();
        https.scheme = UpstreamScheme::Https;
        let mut peers = Vec::new();
        for key in [&http, &https] {
            for _ in 0..32 {
                let (sender, peer) = ready_h1().await;
                peers.push(peer);
                rt.checkin_h1(key.clone(), sender);
            }
        }
        let active = rt.checkout_h1(&http).expect("in use");
        let now = Instant::now();
        rt.sweep_pools(now + BURST_GRACE.initial);
        {
            let pool = rt.h1_pool.lock().expect("pool");
            assert_eq!(pool.queues[&http].len(), IDLE_RESERVE);
            assert_eq!(pool.queues[&https].len(), 32);
            assert_eq!(pool.idle, IDLE_RESERVE + 32);
        }
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peers[0].read(&mut byte))
                .await
                .expect("oldest closed")
                .expect("read"),
            0
        );
        rt.sweep_pools(now + TLS_BURST_GRACE.initial);
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, 2 * IDLE_RESERVE);
        rt.sweep_pools(now + rt.idle_pool_ttl);
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, 0);
        assert!(active.is_ready());
        rt.checkin_h1(http.clone(), active);
        assert!(rt.checkout_h1(&http).is_some());
    }

    #[test]
    fn idle_reserve_keeps_newest_valid_entries_and_all_recent_returns() {
        let mut queue = IdleQueue::default();
        let ttl = Duration::from_secs(60);
        let start = Instant::now();
        for id in 0..8 {
            queue.checkin(id, start);
        }
        let now = start + BURST_GRACE.initial;
        let before = now
            .checked_sub(Duration::from_nanos(1))
            .expect("before trim");
        queue.sweep(before, ttl, BURST_GRACE, |_| false);
        assert_eq!(queue.len(), 8);
        // One dead sender and one that becomes unavailable on checkout.
        queue.sweep(now, ttl, BURST_GRACE, |id| *id == 7);
        assert_eq!(queue.len(), IDLE_RESERVE);
        assert_eq!(queue.checkout(now, ttl, |id| *id != 6), Some(5));
        assert_eq!(queue.checkout(now, ttl, |_| true), Some(4));
        assert_eq!(queue.checkout(now, ttl, |_| true), Some(3));
        assert!(queue.is_empty());

        let mut busy = IdleQueue::default();
        for id in 0..16 {
            busy.checkin(id, if id < 5 { start } else { now });
        }
        busy.sweep(now, ttl, BURST_GRACE, |_| false);
        assert_eq!(busy.len(), 11);
    }

    #[test]
    fn recurring_bursts_protect_only_newer_returns_until_the_hard_ttl() {
        let mut queue = IdleQueue::default();
        let start = Instant::now();
        let first = start + POOL_SWEEP_INTERVAL;
        let next = first + Duration::from_secs(1);
        let ttl = Duration::from_secs(60);
        for id in 0..8 {
            queue.checkin(id, start);
        }
        queue.sweep(first, ttl, BURST_GRACE, |_| false);
        for id in 8..16 {
            queue.checkin(id, next);
        }
        queue.sweep(next + BURST_GRACE.initial, ttl, BURST_GRACE, |_| false);
        assert_eq!(queue.len(), 8);
        queue.sweep(next + BURST_GRACE.recurring, ttl, BURST_GRACE, |_| false);
        assert_eq!(queue.len(), IDLE_RESERVE);
        queue.sweep(next + ttl, ttl, BURST_GRACE, |_| false);
        assert!(queue.is_empty());
        assert!(queue.excess_since.is_none());
    }

    #[test]
    fn repeated_tls_burst_keeps_only_replenished_entries_and_resets_after_quiet() {
        let mut queue = IdleQueue::default();
        let start = Instant::now();
        let ttl = Duration::from_secs(60);
        for id in 0..32 {
            queue.checkin(id, start);
        }
        queue.sweep(start + POOL_SWEEP_INTERVAL, ttl, TLS_BURST_GRACE, |_| false);
        let second = start + Duration::from_secs(16);
        for _ in 0..8 {
            let id = queue.checkout(second, ttl, |_| true).expect("reused");
            // Hold all eight outside the queue until this burst finishes.
            assert!(id >= 24);
        }
        for id in 24..32 {
            queue.checkin(id, second);
        }
        queue.sweep(
            second + Duration::from_secs(36),
            ttl,
            TLS_BURST_GRACE,
            |_| false,
        );
        assert_eq!(queue.len(), 8);
        for _ in 0..4 {
            assert!(
                queue
                    .checkout(second + Duration::from_secs(36), ttl, |_| true)
                    .is_some()
            );
        }
        queue.sweep(
            second + Duration::from_secs(40),
            ttl,
            TLS_BURST_GRACE,
            |_| false,
        );
        assert!(queue.excess_since.is_none());
        let fresh = second + Duration::from_secs(41);
        for id in 32..48 {
            queue.checkin(id, fresh);
        }
        queue.sweep(
            fresh + TLS_BURST_GRACE.initial,
            ttl,
            TLS_BURST_GRACE,
            |_| false,
        );
        assert_eq!(queue.len(), IDLE_RESERVE);
        queue.sweep(fresh + ttl, ttl, TLS_BURST_GRACE, |_| false);
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn h1_limits_idle_count_across_rotating_origins() {
        let rt = runtime();
        let mut peers = Vec::new();
        for port in 1..=u16::try_from(MAX_IDLE_H1 + 1).expect("ports") {
            let (sender, peer) = ready_h1().await;
            peers.push(peer);
            rt.checkin_h1(
                rt.make_pool_key(([127, 0, 0, 1], port).into(), NegotiatedHttpProto::Http1),
                sender,
            );
        }
        assert_eq!(rt.h1_pool.lock().expect("pool").idle, MAX_IDLE_H1);
        rt.sweep_pools(Instant::now() + rt.idle_pool_ttl);
        assert_eq!(rt.h1_pool.lock().expect("pool").queues.capacity(), 0);
    }

    #[tokio::test]
    async fn h2_sweep_preserves_live_streams_and_dial_waiters() {
        let rt = runtime();
        let key = rt.make_pool_key(([127, 0, 0, 1], 80).into(), NegotiatedHttpProto::Http2);
        let lock = rt.h2_dial_lock(&key);
        let guard = lock.lock_owned().await;
        let waiter = rt.h2_dial_lock(&key);
        rt.sweep_pools(Instant::now());
        assert!(rt.h2_dial_lock(&key).try_lock().is_err());
        drop(guard);
        rt.sweep_pools(Instant::now());
        assert!(Arc::ptr_eq(&waiter, &rt.h2_dial_lock(&key)));
        drop(waiter);
        rt.sweep_pools(Instant::now());
        assert!(rt.h2_dial_locks.lock().expect("locks").is_empty());

        let (local, _peer) = tokio::io::duplex(4096);
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(local))
                .await
                .expect("h2 handshake");
        tokio::spawn(conn);
        let active = rt.store_h2(key.clone(), sender).expect("pooled");
        let (_, second) = rt.checkout_h2(&key).expect("reused");
        drop(active);
        let now = Instant::now() + rt.idle_pool_ttl;
        rt.sweep_pools(now);
        rt.sweep_pools(now + rt.idle_pool_ttl);
        assert_eq!(rt.h2_pool.lock().expect("h2").len(), 1);
        drop(second);
        let idle = now + rt.idle_pool_ttl;
        rt.sweep_pools(idle);
        assert_eq!(rt.h2_pool.lock().expect("h2").len(), 1);
        rt.sweep_pools(idle + rt.idle_pool_ttl);
        assert!(rt.h2_pool.lock().expect("h2").is_empty());
    }

    #[tokio::test]
    async fn h2_key_pressure_skips_caching_and_keeps_busy_dial_locks() {
        let rt = runtime();
        let key =
            |port| rt.make_pool_key(([127, 0, 0, 1], port).into(), NegotiatedHttpProto::Http2);
        let held = rt.h2_dial_lock(&key(1));
        let (local, _peer) = tokio::io::duplex(4096);
        let (sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(local))
                .await
                .expect("h2 handshake");
        tokio::spawn(conn);
        // The bound counts keys. One sender suffices to exercise table pressure.
        let cap = u16::try_from(MAX_POOLED_H2).expect("ports");
        for port in 1..=cap {
            drop(rt.h2_dial_lock(&key(port)));
            drop(rt.store_h2(key(port), sender.clone()).expect("stored"));
        }
        let overflow = key(cap + 1);
        let next = rt.h2_dial_lock(&overflow);
        assert_eq!(rt.h2_dial_locks.lock().expect("locks").len(), 2);
        assert!(Arc::ptr_eq(&held, &rt.h2_dial_lock(&key(1))));
        assert!(Arc::ptr_eq(&next, &rt.h2_dial_lock(&overflow)));
        assert!(rt.store_h2(overflow.clone(), sender).is_none());
        assert!(rt.checkout_h2(&overflow).is_none());
        assert!(rt.checkout_h2(&key(1)).is_some());
        assert_eq!(rt.h2_pool.lock().expect("h2").len(), MAX_POOLED_H2);
    }

    #[tokio::test]
    async fn maintenance_does_not_pin_retired_runtime() {
        let rt = runtime();
        rt.maintenance.start(&rt, UpstreamRuntime::sweep_pools);
        rt.maintenance.start(&rt, UpstreamRuntime::sweep_pools);
        let weak = Arc::downgrade(&rt);
        tokio::task::yield_now().await;
        drop(rt);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn hop_by_hop_sanitization_strips_dynamic_connection_headers_and_protects_pqc_headers() {
        let mut src = HeaderMap::new();
        src.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret-hop, sec-gateaegis-pqc-kx"),
        );
        src.insert("x-secret-hop", HeaderValue::from_static("drop-me"));
        src.insert("sec-gateaegis-pqc-kx", HeaderValue::from_static("false"));
        src.insert("x-end-to-end", HeaderValue::from_static("keep-me"));
        src.insert(TE, HeaderValue::from_static("trailers"));

        let mut dst_h2 = HeaderMap::new();
        copy_end_to_end_headers(&src, &mut dst_h2, true);
        assert!(!dst_h2.contains_key(CONNECTION));
        assert!(!dst_h2.contains_key("x-secret-hop"));
        // Protected GateAegis PQC header MUST survive client `Connection:` deletion attempt (C-3).
        assert_eq!(dst_h2.get("sec-gateaegis-pqc-kx").expect("pqc"), "false");
        assert_eq!(dst_h2.get("x-end-to-end").expect("keep"), "keep-me");
        assert_eq!(dst_h2.get(TE).expect("te"), "trailers");

        let mut dst_h1 = HeaderMap::new();
        copy_end_to_end_headers(&src, &mut dst_h1, false);
        assert!(!dst_h1.contains_key(TE));
        assert_eq!(dst_h1.get("x-end-to-end").expect("keep"), "keep-me");
    }

    #[tokio::test]
    async fn h1_checkout_uses_newest_ready_connection_and_retires_expired_entries() {
        let idle_ttl = Duration::from_secs(60);
        let expired = Instant::now();
        let older = expired + idle_ttl;
        let now = older + Duration::from_secs(1);
        let mut queue = IdleQueue::default();
        let mut peers = Vec::new();

        for inserted_at in [expired, older, now] {
            let (sender, peer) = ready_h1().await;
            peers.push(peer);
            queue.checkin(sender, inserted_at);
        }

        assert!(queue.checkout(now, idle_ttl, H1Sender::is_ready).is_some());
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.entries[0].inserted_at, older);
        assert!(queue.checkout(now, idle_ttl, H1Sender::is_ready).is_some());
        assert!(queue.checkout(now, idle_ttl, H1Sender::is_ready).is_none());
    }

    #[test]
    fn parses_grpc_timeout_units() {
        let mut h = HeaderMap::new();
        h.insert("grpc-timeout", HeaderValue::from_static("250m"));
        assert_eq!(parse_grpc_timeout(&h), Some(Duration::from_millis(250)));

        h.insert("grpc-timeout", HeaderValue::from_static("3S"));
        assert_eq!(parse_grpc_timeout(&h), Some(Duration::from_secs(3)));

        h.insert("grpc-timeout", HeaderValue::from_static("bad"));
        assert_eq!(parse_grpc_timeout(&h), None);
    }

    #[test]
    fn retry_budget_token_bucket_caps_banked_credits() {
        let budget = RetryBudget::new(20);
        // Simulate 10,000 healthy requests: token bucket MUST cap banked credits at 100 retries.
        for _ in 0..10_000 {
            budget.record_request();
        }
        let mut granted = 0;
        for _ in 0..200 {
            if budget.try_consume_retry() {
                granted += 1;
            }
        }
        assert_eq!(granted, 100);
    }

    fn forwarding_fixture() -> (ConnectionInfo, RequestMeta) {
        let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let conn = ConnectionInfo {
            listener_id: "app".into(),
            local_addr: addr,
            peer_addr: addr,
            tls: None,
        };
        let meta = RequestMeta {
            host: "app.test".into(),
            request_id: 1,
            normalized_path: "/".into(),
            forwarded_path: "/".into(),
            matched_route_id: None,
            from_trusted_proxy: false,
            started_at: Instant::now(),
        };
        (conn, meta)
    }

    fn migrated_websocket_client() -> Request<RequestBody> {
        let mut client = Request::builder()
            .uri("/ws/chat?topic=one")
            .header(HOST, "client.test")
            .header(CONNECTION, "upgrade, x-client-hop")
            .header(UPGRADE, "websocket")
            .header("x-client-hop", "local")
            .header("x-tier", "old")
            .header("x-drop", "remove me")
            .header("sec-websocket-key", "original")
            .body(RequestBody::empty(0))
            .expect("client request");
        client
            .extensions_mut()
            .insert(NginxProxyHost("nginx-upstream.test:8080".into()));
        client.extensions_mut().insert(ProxyHeaderOverrides(vec![
            (
                HeaderName::from_static("x-tier"),
                Some(HeaderValue::from_static("enterprise")),
            ),
            (HeaderName::from_static("x-drop"), None),
            (CONNECTION, Some(HeaderValue::from_static("close"))),
            (UPGRADE, None),
            (CONTENT_LENGTH, Some(HeaderValue::from_static("10"))),
            (
                HeaderName::from_static("sec-websocket-key"),
                Some(HeaderValue::from_static("replacement")),
            ),
        ]));
        client
    }

    fn build_migrated_websocket_requests(
        client: &Request<RequestBody>,
    ) -> (Request<RequestBody>, Request<RequestBody>) {
        let (conn, meta) = forwarding_fixture();
        let upgrade = build_websocket_h1_request(
            client,
            &conn,
            &meta,
            "/chat",
            Some("tls.test"),
            "127.0.0.1:8080",
        )
        .expect("H1 websocket");
        let connect = build_websocket_h2_request(
            client,
            &conn,
            &meta,
            "/chat",
            UpstreamScheme::Https,
            Some("tls.test"),
            "127.0.0.1:8080",
        )
        .expect("H2 websocket");
        (upgrade, connect)
    }

    #[test]
    fn migrated_websocket_requests_keep_protocol_handshakes() {
        let (upgrade, connect) = build_migrated_websocket_requests(&migrated_websocket_client());
        assert_eq!(upgrade.headers()[CONNECTION], "upgrade");
        assert_eq!(upgrade.headers()[UPGRADE], "websocket");
        assert_eq!(connect.uri().scheme_str(), Some("https"));
        assert_eq!(connect.method(), Method::CONNECT);
        assert_eq!(connect.version(), Version::HTTP_2);
        assert_eq!(
            connect
                .extensions()
                .get::<Protocol>()
                .expect("protocol")
                .as_str(),
            "websocket"
        );
        for hop in [HOST, CONNECTION, UPGRADE] {
            assert!(!connect.headers().contains_key(hop));
        }
        for upstream in [upgrade, connect] {
            assert_eq!(upstream.headers()["sec-websocket-key"], "original");
            assert!(!upstream.headers().contains_key(CONTENT_LENGTH));
        }
    }

    #[test]
    fn migrated_websocket_requests_apply_proxy_headers() {
        let (upgrade, connect) = build_migrated_websocket_requests(&migrated_websocket_client());
        for upstream in [upgrade, connect] {
            assert_eq!(
                upstream.uri().path_and_query().expect("path").as_str(),
                "/chat?topic=one"
            );
            assert_eq!(upstream.headers()["x-tier"], "enterprise");
            for name in [
                "x-drop",
                "x-client-hop",
                "x-forwarded-for",
                "x-forwarded-host",
                "forwarded",
            ] {
                assert!(!upstream.headers().contains_key(name), "{name}");
            }
        }
    }

    #[test]
    fn migrated_websocket_requests_apply_host_overrides() {
        let mut client = migrated_websocket_client();
        let (upgrade, connect) = build_migrated_websocket_requests(&client);
        assert_eq!(upgrade.headers()[HOST], "nginx-upstream.test:8080");
        assert_eq!(
            connect.uri().authority().expect("authority").as_str(),
            "nginx-upstream.test:8080"
        );
        client.extensions_mut().insert(ProxyHeaderOverrides(vec![(
            HOST,
            Some(HeaderValue::from_static("chosen.test:9090")),
        )]));
        let (upgrade, connect) = build_migrated_websocket_requests(&client);
        assert_eq!(upgrade.headers()[HOST], "chosen.test:9090");
        assert_eq!(
            connect.uri().authority().expect("authority").as_str(),
            "chosen.test:9090"
        );
        client
            .extensions_mut()
            .insert(ProxyHeaderOverrides(vec![(HOST, None)]));
        let (upgrade, connect) = build_migrated_websocket_requests(&client);
        assert!(!upgrade.headers().contains_key(HOST));
        // Extended CONNECT must still carry an authority.
        assert_eq!(
            connect.uri().authority().expect("authority").as_str(),
            "nginx-upstream.test:8080"
        );
    }

    #[test]
    fn native_websocket_requests_keep_host_and_forwarding_defaults() {
        let (conn, meta) = forwarding_fixture();
        let mut client = Request::new(RequestBody::empty(0));
        client
            .extensions_mut()
            .insert(ProxyHeaderOverrides(vec![(HOST, None)]));
        let upgrade =
            build_websocket_h1_request(&client, &conn, &meta, "/chat", None, "127.0.0.1:8080")
                .expect("H1 websocket");
        let connect = build_websocket_h2_request(
            &client,
            &conn,
            &meta,
            "/chat",
            UpstreamScheme::Http,
            None,
            "127.0.0.1:8080",
        )
        .expect("H2 websocket");
        assert_eq!(upgrade.headers()[HOST], "app.test");
        assert_eq!(upgrade.headers()[CONNECTION], "Upgrade");
        assert_eq!(
            connect.uri().authority().expect("authority").as_str(),
            "app.test"
        );
        assert!(!connect.headers().contains_key(HOST));
        for upstream in [upgrade, connect] {
            assert_eq!(upstream.headers()["x-forwarded-for"], "127.0.0.1");
            assert_eq!(upstream.headers()["x-forwarded-host"], "app.test");
        }
    }

    #[test]
    fn forwarding_values_and_dynamic_hop_names_preserve_wire_semantics() {
        let (mut conn, meta) = forwarding_fixture();
        conn.peer_addr = "[2001:db8::1]:8080".parse().expect("v6");
        let mut h = HeaderMap::new();
        for item in [" 1.1.1.1 ", "", "2.2.2.2"] {
            h.append("x-forwarded-for", HeaderValue::from_static(item));
        }
        append_forwarding_headers(&mut h, &conn, &meta);
        assert_eq!(h["x-forwarded-for"], "1.1.1.1, 2.2.2.2, 2001:db8::1");
        assert_eq!(
            h["forwarded"],
            r#"for="[2001:db8::1]";proto=http;host="app.test""#
        );
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("APPLICATION/GrPc+proto"),
        );
        assert!(is_grpc_request(&h));
        h.append(
            CONNECTION,
            HeaderValue::from_static("x-2, X-1,\tx-3, x-4,x-5,x-6,x-7, x-8, x-9, x-10"),
        );
        h.append(
            CONNECTION,
            HeaderValue::from_static("x-2, content-type, x-forwarded-for, keep-alive"),
        );
        for n in 1..=10 {
            let k = HeaderName::from_bytes(format!("x-{n}").as_bytes()).expect("name");
            h.insert(k, HeaderValue::from_static("test"));
        }
        let mut out = HeaderMap::new();
        copy_end_to_end_headers(&h, &mut out, false);
        strip_hop_by_hop_headers_in_place(&mut h);
        assert_eq!(h, out);
        assert!(is_grpc_request(&out));
        assert_eq!(out["x-forwarded-for"], "1.1.1.1, 2.2.2.2, 2001:db8::1");
        for n in 1..=10 {
            assert!(!out.contains_key(format!("x-{n}")));
        }
    }

    #[tokio::test]
    async fn retries_exclude_all_previous_endpoints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut rt = runtime();
        let cfg = Arc::get_mut(&mut rt).expect("unique");
        cfg.ssrf.allow_private_ips = true;
        cfg.retry.max_retries = 3;
        cfg.retry.backoff_base_ms = 0;
        let mut tasks = tokio::task::JoinSet::new();
        let count = Arc::new(AtomicUsize::new(0));
        for _ in 0..4 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            rt.pool
                .add_endpoint(EndpointSpec {
                    address: listener.local_addr().expect("address").to_string(),
                    ..Default::default()
                })
                .expect("add");
            let count = count.clone();
            tasks.spawn(async move {
                let (mut io, _) = listener.accept().await.expect("accept");
                let mut data = [0; 2048];
                assert!(io.read(&mut data).await.expect("request") > 0);
                let status = if count.fetch_add(1, Ordering::Relaxed) == 3 {
                    "200 OK"
                } else {
                    "503 Busy"
                };
                io.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("reply");
            });
        }
        rt.sync_admissions();
        let (conn, meta) = forwarding_fixture();
        let (_signal, shutdown) = watch::channel(false);
        let metrics = ServerMetrics::default();
        let response = tokio::time::timeout(
            Duration::from_secs(3),
            rt.proxy_request(
                &conn,
                &meta,
                Request::new(RequestBody::empty(0)),
                &metrics,
                shutdown,
            ),
        )
        .await
        .expect("deadline");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(count.load(Ordering::Relaxed), 4);
        assert_eq!(metrics.snapshot().upstream_retries, 3);
        while let Some(task) = tasks.join_next().await {
            task.expect("server");
        }
    }

    #[tokio::test]
    async fn expired_dial_budget_and_per_address_failover_are_distinct() {
        let mut rt = runtime();
        Arc::get_mut(&mut rt).expect("runtime").connect_timeout = Duration::from_millis(300);
        let metrics = ServerMetrics::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let ready = listener.local_addr().expect("ready");
        let held = tokio::net::TcpSocket::new_v4().expect("socket");
        held.bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("reserve port");
        let unavailable = held.local_addr().expect("reserved");
        let addrs = [unavailable, ready];
        let result = rt
            .dial_any_validated("test", &addrs, Duration::ZERO, false, None, &metrics)
            .await;
        assert!(matches!(
            result,
            Err(DialError::Other(AttemptError {
                status: StatusCode::GATEWAY_TIMEOUT,
                ..
            }))
        ));
        let result = rt
            .dial_any_validated(
                "test",
                &addrs,
                Duration::from_secs(3),
                false,
                None,
                &metrics,
            )
            .await;
        assert!(matches!(result,Ok((addr,_)) if addr==ready));
    }

    #[tokio::test]
    async fn a_tcp_connect_failure_after_a_tls_timeout_is_not_definite_unreachability() {
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("stalled endpoint");
        let stalled_addr = stalled.local_addr().expect("stalled");
        let refused = tokio::net::TcpSocket::new_v4().expect("socket");
        refused
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("reserve port");

        let challenge = crate::AcmeChallengeStore::new();
        challenge
            .install_tls_alpn01("origin.test", "local test key authorization")
            .expect("test root");
        let root = challenge
            .tls_alpn_registry()
            .lookup("origin.test")
            .expect("test certificate");
        let config = crate::Config::from_toml_str(&format!(
            r#"
[tls_profiles.origin]
[[listeners]]
id = "local"
bind = "127.0.0.1:0"
protocol = "http"
[[upstreams]]
id = "test"
scheme = "https"
tls_profile = "origin"
sni_server_name = "origin.test"
http_version = "h1"
connect_timeout_ms = 200
endpoints = [{{addr = "{stalled_addr}"}}]
"#,
        ))
        .expect("config");
        let server = crate::ServerBuilder::new(config)
            .with_in_memory_upstream_roots("test", root.cert.clone())
            .build()
            .expect("build server");
        let rt = server.upstream_for_test("test").expect("upstream");

        // The first listening socket completes TCP but never sends a TLS response.
        let result = rt
            .dial_any_validated(
                "test",
                &[stalled_addr, refused.local_addr().expect("refused")],
                Duration::from_secs(2),
                false,
                None,
                &ServerMetrics::default(),
            )
            .await;
        assert!(matches!(
            result,
            Err(DialError::Other(AttemptError {
                reason: "upstream TCP connect failed" | "upstream TCP connect timed out",
                ..
            }))
        ));
    }

    #[test]
    fn send_progress_is_shared_even_without_a_header_snapshot() {
        let mut req = Request::new(RequestBody::empty(0));
        let observer = SendProgress::track(req.extensions_mut());
        let (mut parts, _) = req.into_parts();
        assert!(!observer.started());

        let upstream = Request::new(RequestBody::empty(0));
        assert!(
            capture_final_request_snapshot(&parts, &upstream, NegotiatedHttpProto::Http1).is_none()
        );
        assert!(!observer.started());
        SendProgress::mark_submission(&parts.extensions);
        assert!(observer.started());
        assert!(SendProgress::track(&mut parts.extensions).started());
    }

    #[tokio::test]
    async fn pending_upgrade_releases_owners_on_shutdown_or_timeout() {
        let rt = runtime();
        let address = "127.0.0.1:8081";
        for stopping in [true, false] {
            let (signal, mut shutdown) = watch::channel(stopping);
            let controller = rt.admission_for(address);
            let permit = controller
                .clone()
                .acquire(Duration::from_secs(1))
                .await
                .expect("permit");
            let pending = async move {
                let _permit = permit;
                std::future::pending::<()>().await;
            };
            let budget = if stopping {
                Duration::from_secs(10)
            } else {
                Duration::from_millis(5)
            };
            let result = tokio::time::timeout(
                Duration::from_secs(1),
                wait_for_upgrade(pending, budget, &mut shutdown),
            )
            .await
            .expect("finished");
            assert!(result.is_none());
            assert_eq!(controller.conn_sem.available_permits(), 1);
            drop(signal);
        }
    }
}
