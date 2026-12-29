//! 100% Pure Safe Rust W3C `TraceContext` (`traceparent` / `tracestate`) distributed tracing and
//! asynchronous batched **OpenTelemetry OTLP/HTTP JSON** span exporter (`#![forbid(unsafe_code)]`,
//! Policy B — zero C dependencies or heavyweight gRPC stacks).
//!
//! # Guarantees
//! - Parses and validates W3C Trace Context Level 1 `traceparent` (`00-<32hex>-<16hex>-<2hex>`)
//!   strictly rejecting all-zero trace/parent IDs and malformed hex.
//! - Generates CSPRNG 128-bit `trace_id` and 64-bit `span_id` on entry when missing or invalid,
//!   propagates child `traceparent` + `tracestate` to outbound upstream/FastCGI requests.
//! - Non-blocking data plane: completed spans are pushed into a bounded `try_reserve` channel; if the
//!   OTLP collector is slow or unreachable, excess spans are dropped gracefully without ever
//!   stalling HTTP traffic.
//! - SSRF-guarded OTLP HTTP/HTTPS export with optional explicit `trust_bundle` (Policy B).

use core::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateaegis_tls::{
    TlsPolicySpec, build_tcp_client_config, fill_os_random, load_trust_roots_from_pem_file,
    parse_sni_server_name,
};
use http::header::{CONTENT_TYPE, HOST, HeaderName, HeaderValue, USER_AGENT};
use http::{HeaderMap, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;

use crate::Error;
use crate::ssrf::{SsrfPolicy, ValidatedDnsCache};

/// W3C Trace Context `traceparent` header name.
pub const HDR_TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");
/// W3C Trace Context `tracestate` header name.
pub const HDR_TRACESTATE: HeaderName = HeaderName::from_static("tracestate");

const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_MAX_REPLY_BYTES: usize = 1024 * 1024;
const OTLP_MAX_BATCH_SIZE: usize = 64;
const OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

/// Declarative OpenTelemetry / W3C `TraceContext` configuration (`[telemetry]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Enable W3C `TraceContext` propagation and span generation (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Logical OpenTelemetry `service.name` resource attribute (default `"gateaegis"`).
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Optional OTLP/HTTP JSON trace collector endpoint (e.g. `http://127.0.0.1:4318/v1/traces`).
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// PEM CA trust bundle verifying HTTPS `otlp_endpoint` (required for `https://` under Policy B).
    #[serde(default)]
    pub trust_bundle: Option<PathBuf>,
    /// Permit private/loopback IP addresses for `otlp_endpoint` (default `false` for SSRF defense).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Head-based sampling ratio in permille (`0..=1000`; default `1000` = 100%).
    #[serde(default = "default_sample_permille")]
    pub sample_permille: u16,
    /// Bounded in-memory span queue capacity (default `4096`).
    #[serde(default = "default_queue_capacity")]
    pub max_queue_size: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: default_service_name(),
            otlp_endpoint: None,
            trust_bundle: None,
            allow_private_ips: false,
            sample_permille: default_sample_permille(),
            max_queue_size: default_queue_capacity(),
        }
    }
}

fn default_service_name() -> String {
    "gateaegis".to_string()
}
const fn default_sample_permille() -> u16 {
    1000
}
const fn default_queue_capacity() -> usize {
    4096
}

/// Active W3C Trace Context carried on an incoming request and propagated downstream/upstream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceContext {
    /// 32-char lowercase hex 128-bit W3C `trace-id`.
    pub trace_id: String,
    /// 16-char lowercase hex 64-bit `span-id` created for this GateAegis server span.
    pub span_id: String,
    /// Optional 16-char lowercase hex incoming `parent-id`.
    pub parent_span_id: Option<String>,
    /// Whether the W3C sampled flag (`0x01`) is active.
    pub sampled: bool,
    /// Optional validated `tracestate` header value to propagate unchanged.
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// Parses an incoming W3C `traceparent` header or mints a fresh CSPRNG trace context.
    pub fn from_incoming_headers(headers: &HeaderMap, sample_permille: u16) -> Self {
        let tracestate = headers
            .get(&HDR_TRACESTATE)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .map(str::to_string);

        let span_id = random_hex_id::<8>();
        if let Some(tp) = headers
            .get(&HDR_TRACEPARENT)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_traceparent)
        {
            return Self {
                trace_id: tp.0,
                span_id,
                parent_span_id: Some(tp.1),
                sampled: (tp.2 & 0x01) != 0,
                tracestate,
            };
        }

        let trace_id = random_hex_id::<16>();
        let sampled = should_sample(&trace_id, sample_permille);
        Self {
            trace_id,
            span_id,
            parent_span_id: None,
            sampled,
            tracestate,
        }
    }

    /// Formats the canonical W3C `traceparent` header value (`00-<trace_id>-<span_id>-<flags>`).
    pub fn format_traceparent(&self) -> String {
        let flags = if self.sampled { "01" } else { "00" };
        format!("00-{}-{}-{flags}", self.trace_id, self.span_id)
    }

    /// Injects `traceparent` (and `tracestate` if present) into outbound upstream request headers.
    pub fn inject_into_headers(&self, headers: &mut HeaderMap) {
        if let Ok(hv) = HeaderValue::from_str(&self.format_traceparent()) {
            headers.insert(HDR_TRACEPARENT, hv);
        }
        if let Some(ts) = &self.tracestate
            && let Ok(hv) = HeaderValue::from_str(ts)
        {
            headers.insert(HDR_TRACESTATE, hv);
        }
    }
}

/// Completed HTTP server span queued for asynchronous OTLP/HTTP JSON export.
#[derive(Clone, Debug)]
pub struct CompletedSpan {
    /// W3C 32-hex trace ID.
    pub trace_id: String,
    /// W3C 16-hex span ID.
    pub span_id: String,
    /// Optional 16-hex parent span ID.
    pub parent_span_id: Option<String>,
    /// Span operation name (e.g. `"HTTP GET"`).
    pub name: String,
    /// Start timestamp in Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// End timestamp in Unix nanoseconds.
    pub end_time_unix_nano: u64,
    /// HTTP method (`GET`, `POST`, ...).
    pub http_method: String,
    /// HTTP status code.
    pub http_status_code: u16,
    /// Listener identifier.
    pub listener_id: String,
    /// Matched route identifier, if any.
    pub route_id: Option<String>,
    /// Negotiated TLS key exchange group (if TLS).
    pub tls_kx: String,
    /// Whether PQ/hybrid KX was negotiated.
    pub pqc_kx: bool,
}

/// Non-blocking telemetry runtime handling W3C `TraceContext` generation and async OTLP/HTTP export.
#[derive(Clone)]
pub struct TelemetryRuntime {
    config: Arc<TelemetryConfig>,
    tx: Option<mpsc::Sender<CompletedSpan>>,
    losses: Arc<ExportLosses>,
}

/// Counts lost spans for this exporter, shared by its runtime handles.
#[derive(Default)]
pub struct ExportLosses {
    /// Queue had no free slot.
    pub full: AtomicU64,
    /// Receiver was already closed.
    pub closed: AtomicU64,
    /// Export failed or exceeded the per-batch time limit.
    pub failed: AtomicU64,
    /// Occupied queue slots (including reservations) and pending batch at the shutdown deadline.
    pub shutdown: AtomicU64,
}

impl TelemetryRuntime {
    /// Initializes the telemetry runtime and spawns its background OTLP/HTTP JSON exporter task
    /// if `config.enabled && config.otlp_endpoint.is_some()`.
    pub fn new(config: TelemetryConfig, shutdown: watch::Receiver<bool>) -> Result<Self, Error> {
        let cfg = Arc::new(config);
        let losses = Arc::new(ExportLosses::default());
        let tx = if cfg.enabled
            && let Some(endpoint) = &cfg.otlp_endpoint
        {
            let exporter = OtlpHttpExporter::new(
                endpoint,
                &cfg.service_name,
                cfg.allow_private_ips,
                cfg.trust_bundle.as_deref(),
            )?;
            let (tx, rx) = mpsc::channel(cfg.max_queue_size.clamp(64, 65_536));
            tokio::spawn(exporter.run_loop(rx, shutdown, losses.clone()));
            Some(tx)
        } else {
            None
        };
        Ok(Self {
            config: cfg,
            tx,
            losses,
        })
    }

    /// Returns `true` when telemetry/tracing is enabled.
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Extracts or generates a [`TraceContext`] from incoming request headers.
    pub fn start_request_trace(&self, headers: &HeaderMap) -> TraceContext {
        TraceContext::from_incoming_headers(headers, self.config.sample_permille)
    }

    /// Enqueues a completed span without blocking (drops gracefully if queue is full).
    pub fn record_span(&self, span: CompletedSpan) {
        self.record_span_with(|| span);
    }

    /// Returns queue and delivery loss counters without blocking the request path.
    pub fn export_losses(&self) -> &ExportLosses {
        &self.losses
    }

    pub(crate) fn record_span_with(&self, make: impl FnOnce() -> CompletedSpan) {
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_reserve() {
            Ok(permit) => permit.send(make()),
            Err(mpsc::error::TrySendError::Full(())) => {
                self.losses.full.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.losses.closed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Validates and parses a W3C Trace Context Level 1 `traceparent` string.
pub fn parse_traceparent(raw: &str) -> Option<(String, String, u8)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2 || version == "ff" || !is_lower_hex(version) {
        return None;
    }
    if trace_id.len() != 32 || !is_lower_hex(trace_id) || trace_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if parent_id.len() != 16 || !is_lower_hex(parent_id) || parent_id.bytes().all(|b| b == b'0') {
        return None;
    }
    if flags_hex.len() != 2 || !is_lower_hex(flags_hex) {
        return None;
    }
    let flags = u8::from_str_radix(flags_hex, 16).ok()?;
    Some((trace_id.to_string(), parent_id.to_string(), flags))
}

/// Returns current wall-clock time in Unix nanoseconds.
pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_hex_id<const N: usize>() -> String {
    let mut bytes = [0u8; N];
    let _ = fill_os_random(&mut bytes);
    if bytes.iter().all(|&b| b == 0) {
        bytes[N - 1] = 1;
    }
    let mut out = String::with_capacity(N * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn should_sample(trace_id_hex: &str, sample_permille: u16) -> bool {
    if sample_permille >= 1000 {
        return true;
    }
    if sample_permille == 0 {
        return false;
    }
    let bucket = u16::from_str_radix(&trace_id_hex[..4], 16).unwrap_or(0) % 1000;
    bucket < sample_permille
}

struct OtlpHttpExporter {
    endpoint: Uri,
    service_name: String,
    ssrf: SsrfPolicy,
    dns_cache: ValidatedDnsCache,
    tls_client_config: Option<Arc<gateaegis_tls::ClientConfig>>,
}

impl OtlpHttpExporter {
    fn new(
        endpoint: &str,
        service_name: &str,
        allow_private_ips: bool,
        trust_bundle: Option<&std::path::Path>,
    ) -> Result<Self, Error> {
        let uri: Uri = endpoint.parse().map_err(|err| {
            Error::ConfigValidation(format!(
                "invalid telemetry.otlp_endpoint '{endpoint}': {err}"
            ))
        })?;
        let is_https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => {
                return Err(Error::ConfigValidation(format!(
                    "telemetry.otlp_endpoint '{endpoint}' must use http:// or https://"
                )));
            }
        };
        let tls_client_config = if is_https {
            let Some(bundle) = trust_bundle else {
                return Err(Error::ConfigValidation(
                    "HTTPS telemetry.otlp_endpoint requires explicit `trust_bundle` under Policy B"
                        .into(),
                ));
            };
            let roots = load_trust_roots_from_pem_file(bundle)?;
            let (cfg, _) = build_tcp_client_config(
                &TlsPolicySpec::default(),
                &roots,
                None,
                vec![b"http/1.1".to_vec()],
            )?;
            Some(Arc::new(cfg))
        } else {
            None
        };
        Ok(Self {
            endpoint: uri,
            service_name: service_name.to_string(),
            ssrf: SsrfPolicy {
                allow_private_ips,
                allowed_cidrs: Vec::new(),
            },
            dns_cache: ValidatedDnsCache::new(Duration::from_secs(10)),
            tls_client_config,
        })
    }

    async fn run_loop(
        self,
        mut rx: mpsc::Receiver<CompletedSpan>,
        mut shutdown: watch::Receiver<bool>,
        losses: Arc<ExportLosses>,
    ) {
        let mut batch = Vec::with_capacity(OTLP_MAX_BATCH_SIZE);
        let mut interval = tokio::time::interval(OTLP_FLUSH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (deadline, expired) = loop {
            let available = OTLP_MAX_BATCH_SIZE - batch.len();
            tokio::select! {
                biased;
                () = crate::server::wait_shutdown(&mut shutdown) => break (tokio::time::Instant::now() + OTLP_EXPORT_TIMEOUT,false),
                _ = interval.tick() => {},
                n = rx.recv_many(&mut batch, available) => {
                    if n == 0 {
                        self.flush_batch(&mut batch, &losses).await;
                        return;
                    }
                    if batch.len() < OTLP_MAX_BATCH_SIZE {continue;}
                }
            }
            let flush = self.flush_batch(&mut batch, &losses);
            tokio::pin!(flush);
            tokio::select! {
                biased;
                () = crate::server::wait_shutdown(&mut shutdown) => {
                    rx.close();
                    let deadline = tokio::time::Instant::now() + OTLP_EXPORT_TIMEOUT;
                    // The send might not have been polled yet. Bound even its first
                    // poll by the shared deadline and never resend a timed-out batch.
                    let expired = tokio::time::timeout_at(deadline, flush).await.is_err();
                    break (deadline,expired);
                },
                () = &mut flush => {}
            }
        };

        rx.close();
        let drain = async {
            loop {
                if expired || tokio::time::Instant::now() >= deadline {
                    return false;
                }
                if !batch.is_empty() {
                    self.flush_batch(&mut batch, &losses).await;
                    continue;
                }
                if rx.recv_many(&mut batch, OTLP_MAX_BATCH_SIZE).await == 0 {
                    return true;
                }
            }
        };
        if !matches!(tokio::time::timeout_at(deadline, drain).await, Ok(true)) {
            // Capacity includes reserved slots that have not yet called send().
            let occupied = rx.max_capacity() - rx.capacity();
            losses
                .shutdown
                .fetch_add((batch.len() + occupied) as u64, Ordering::Relaxed);
        }
    }

    async fn flush_batch(&self, batch: &mut Vec<CompletedSpan>, losses: &ExportLosses) {
        if batch.is_empty() {
            return;
        }
        let payload = build_otlp_json_payload(&self.service_name, batch);
        let result = tokio::time::timeout(OTLP_EXPORT_TIMEOUT, self.post_json(payload)).await;
        if !matches!(result, Ok(Ok(()))) {
            losses
                .failed
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            tracing::debug!(timeout = result.is_err(), "OTLP span export batch failed");
        }
        batch.clear();
    }

    async fn post_json(&self, body: Bytes) -> Result<(), Error> {
        let uri = &self.endpoint;
        let is_https = uri.scheme_str() == Some("https");
        let host = uri
            .host()
            .ok_or_else(|| Error::ConfigValidation("OTLP endpoint missing host".into()))?;
        let default_port = if is_https { 443 } else { 80 };
        let port = uri.port_u16().unwrap_or(default_port);
        let target_host_port = format!("{host}:{port}");
        let addrs = self
            .dns_cache
            .resolve_candidates(&target_host_port, &self.ssrf)
            .await
            .map_err(|err| Error::ConfigValidation(format!("OTLP SSRF/DNS check failed: {err}")))?;
        let target = *addrs
            .first()
            .ok_or_else(|| Error::ConfigValidation("OTLP host resolved to no addresses".into()))?;
        let tcp = tokio::time::timeout(OTLP_EXPORT_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| Error::ConfigValidation("OTLP connect timed out".into()))?
            .map_err(|source| Error::Io {
                context: "connecting to OTLP endpoint".into(),
                source,
            })?;
        let pq = uri
            .path_and_query()
            .map_or("/v1/traces", http::uri::PathAndQuery::as_str);
        let host_hdr = if port == default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let req = Request::builder()
            .method(Method::POST)
            .uri(pq)
            .header(HOST, host_hdr)
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, "GateAegis-OTLP/0.1")
            .body(Full::new(body))
            .map_err(|err| Error::ConfigValidation(format!("building OTLP request: {err}")))?;

        if is_https {
            let tls_cfg = self
                .tls_client_config
                .as_ref()
                .ok_or_else(|| Error::ConfigValidation("missing OTLP TLS client config".into()))?;
            let sni_host = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            let sni = parse_sni_server_name(sni_host)?;
            let tls_stream = tokio::time::timeout(
                OTLP_EXPORT_TIMEOUT,
                TlsConnector::from(Arc::clone(tls_cfg)).connect(sni, tcp),
            )
            .await
            .map_err(|_| Error::ConfigValidation("OTLP TLS handshake timed out".into()))?
            .map_err(|source| Error::Io {
                context: "OTLP TLS handshake".into(),
                source,
            })?;
            send_h1_otlp(tls_stream, req).await
        } else {
            send_h1_otlp(tcp, req).await
        }
    }
}

async fn send_h1_otlp<IO>(io: IO, req: Request<Full<Bytes>>) -> Result<(), Error>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = tokio::time::timeout(
        OTLP_EXPORT_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| Error::ConfigValidation("OTLP HTTP handshake timed out".into()))?
    .map_err(|err| Error::ConfigValidation(format!("OTLP HTTP handshake failed: {err}")))?;
    // Poll the connection and the one-shot exchange in the same task. Dropping
    // the export future must close the socket even if the collector never replies.
    let exchange = async move {
        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| Error::ConfigValidation(format!("OTLP send failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Error::ConfigValidation(format!(
                "OTLP rejected batch: {}",
                resp.status()
            )));
        }
        let mut body = resp.into_body();
        let mut remaining = OTLP_MAX_REPLY_BYTES;
        while let Some(frame) = body.frame().await {
            let frame = frame
                .map_err(|err| Error::ConfigValidation(format!("OTLP reply failed: {err}")))?;
            if let Some(bytes) = frame.data_ref() {
                remaining = remaining
                    .checked_sub(bytes.len())
                    .ok_or_else(|| Error::ConfigValidation("OTLP reply too large".into()))?;
            }
        }
        Ok(())
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        result = conn => {
            result.map_err(|err| Error::ConfigValidation(format!("OTLP connection failed: {err}")))?;
            exchange.await
        }
    }
}

// Borrow the span data for one serialization pass. Keep the OTLP wire
// representation separate from the public CompletedSpan representation.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportRequest<'a> {
    resource_spans: [ResourceSpans<'a>; 1],
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceSpans<'a> {
    resource: Resource<'a>,
    scope_spans: [ScopeSpans<'a>; 1],
}
#[derive(Serialize)]
struct Resource<'a> {
    attributes: [Attr<'a>; 1],
}
#[derive(Serialize)]
struct ScopeSpans<'a> {
    scope: Scope,
    spans: WireSpans<'a>,
}
#[derive(Serialize)]
struct Scope {
    name: &'static str,
    version: &'static str,
}
#[derive(Serialize)]
struct Attr<'a> {
    key: &'static str,
    value: AttrValue<'a>,
}
#[derive(Serialize)]
enum AttrValue<'a> {
    #[serde(rename = "stringValue")]
    Text(&'a str),
    #[serde(rename = "intValue")]
    Int(Decimal),
    #[serde(rename = "boolValue")]
    Flag(bool),
}

struct Decimal(u64);
impl Serialize for Decimal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireSpan<'a> {
    attributes: SpanAttributes<'a>,
    end_time_unix_nano: Decimal,
    kind: u8,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_span_id: Option<&'a str>,
    span_id: &'a str,
    start_time_unix_nano: Decimal,
    status: SpanStatus,
    trace_id: &'a str,
}

#[derive(Serialize)]
struct SpanStatus {
    code: u8,
}

struct SpanAttributes<'a>(&'a CompletedSpan);
impl Serialize for SpanAttributes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use AttrValue::{Flag, Int, Text};
        let s = self.0;
        let items = [
            Some(Attr {
                key: "http.request.method",
                value: Text(&s.http_method),
            }),
            Some(Attr {
                key: "http.response.status_code",
                value: Int(Decimal(s.http_status_code.into())),
            }),
            Some(Attr {
                key: "gateaegis.listener",
                value: Text(&s.listener_id),
            }),
            Some(Attr {
                key: "tls.pqc_kx",
                value: Flag(s.pqc_kx),
            }),
            s.route_id.as_deref().map(|rid| Attr {
                key: "gateaegis.route",
                value: Text(rid),
            }),
            (!s.tls_kx.is_empty()).then_some(Attr {
                key: "tls.kx_group",
                value: Text(&s.tls_kx),
            }),
        ];
        serializer.collect_seq(items.into_iter().flatten())
    }
}

struct WireSpans<'a>(&'a [CompletedSpan]);
impl Serialize for WireSpans<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|s| WireSpan {
            attributes: SpanAttributes(s),
            end_time_unix_nano: Decimal(s.end_time_unix_nano),
            kind: 2, // SPAN_KIND_SERVER
            name: &s.name,
            parent_span_id: s.parent_span_id.as_deref(),
            span_id: &s.span_id,
            start_time_unix_nano: Decimal(s.start_time_unix_nano),
            status: SpanStatus {
                code: if s.http_status_code >= 500 { 2 } else { 1 },
            },
            trace_id: &s.trace_id,
        }))
    }
}

/// Serializes completed spans into standard OpenTelemetry OTLP/HTTP JSON (`ExportTraceServiceRequest`).
pub fn build_otlp_json_payload(service_name: &str, spans: &[CompletedSpan]) -> Bytes {
    let doc = ExportRequest {
        resource_spans: [ResourceSpans {
            resource: Resource {
                attributes: [Attr {
                    key: "service.name",
                    value: AttrValue::Text(service_name),
                }],
            },
            scope_spans: [ScopeSpans {
                scope: Scope {
                    name: "gateaegis",
                    version: env!("CARGO_PKG_VERSION"),
                },
                spans: WireSpans(spans),
            }],
        }],
    };
    let mut bytes = Vec::with_capacity(256 + spans.len().min(OTLP_MAX_BATCH_SIZE) * 704);
    if serde_json::to_writer(&mut bytes, &doc).is_err() {
        return Bytes::new();
    }
    Bytes::from(bytes)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_generates_w3c_traceparent() {
        let ok = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        assert_eq!(
            ok,
            Some((
                "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
                "00f067aa0ba902b7".to_string(),
                1
            ))
        );
        // Reject all-zero trace_id / parent_id / version ff / uppercase hex
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
        );
        assert!(
            parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HDR_TRACEPARENT,
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let ctx = TraceContext::from_incoming_headers(&hdrs, 1000);
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_ne!(ctx.span_id, "00f067aa0ba902b7");
        assert!(ctx.sampled);
        assert!(
            ctx.format_traceparent()
                .starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-")
        );
    }

    fn sample() -> CompletedSpan {
        CompletedSpan {
            trace_id: "a".repeat(32),
            span_id: "b".repeat(16),
            parent_span_id: None,
            name: "HTTP POST".into(),
            start_time_unix_nano: 10,
            end_time_unix_nano: u64::MAX,
            http_method: "POST".into(),
            http_status_code: 503,
            listener_id: "x\n\"日".into(),
            route_id: None,
            tls_kx: String::new(),
            pqc_kx: false,
        }
    }

    #[test]
    fn payload_keeps_types_optional_attributes_and_escaping() {
        let mut second = sample();
        second.route_id = Some("api".into());
        second.parent_span_id = Some("c".repeat(16));
        second.tls_kx = "test".into();
        second.pqc_kx = true;
        second.http_status_code = 200;
        let json: serde_json::Value =
            serde_json::from_slice(&build_otlp_json_payload("svc", &[sample(), second]))
                .expect("JSON");
        let spans = &json["resourceSpans"][0]["scopeSpans"][0]["spans"];
        assert_eq!(spans[0]["endTimeUnixNano"], u64::MAX.to_string());
        assert_eq!(spans[0]["attributes"].as_array().expect("attrs").len(), 4);
        assert_eq!(spans[0]["attributes"][1]["value"]["intValue"], "503");
        assert_eq!(spans[0]["attributes"][2]["value"]["stringValue"], "x\n\"日");
        assert_eq!(spans[0]["status"]["code"], 2);
        assert!(spans[0].get("parentSpanId").is_none());
        assert_eq!(spans[1]["parentSpanId"], "c".repeat(16));
        assert_eq!(spans[1]["attributes"][3]["value"]["boolValue"], true);
        assert_eq!(spans[1]["attributes"][4]["value"]["stringValue"], "api");
        assert_eq!(spans[1]["attributes"][5]["value"]["stringValue"], "test");
        assert_eq!(spans[1]["status"]["code"], 1);
    }

    #[test]
    fn spans_are_built_only_after_reservation() {
        let (_, shutdown) = watch::channel(false);
        let mut rt = TelemetryRuntime::new(
            TelemetryConfig {
                enabled: true,
                ..Default::default()
            },
            shutdown,
        )
        .expect("runtime");
        rt.record_span_with(|| unreachable!("disabled export"));
        let (tx, mut rx) = mpsc::channel(1);
        rt.tx = Some(tx);
        rt.record_span_with(sample);
        rt.clone().record_span_with(|| unreachable!("full queue"));
        assert_eq!(rt.export_losses().full.load(Ordering::Relaxed), 1);
        assert_eq!(rx.try_recv().expect("sample").http_status_code, 503);
        rx.close();
        rt.record_span_with(|| unreachable!("closed queue"));
        assert_eq!(rt.export_losses().closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn shutdown_drains_multiple_batches_in_fifo_order() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let endpoint = format!("http://{}/v1/traces", listener.local_addr().expect("addr"));
        let exporter = OtlpHttpExporter::new(&endpoint, "svc", true, None).expect("exporter");
        let (tx, rx) = mpsc::channel(132);
        for i in 0..131 {
            let mut span = sample();
            span.name = i.to_string();
            tx.try_send(span).expect("queue");
        }
        let losses = Arc::new(ExportLosses::default());
        let (_signal, shutdown) = watch::channel(true);
        let collector = async {
            for (start, len) in [(0, 64), (64, 64), (128, 3)] {
                let (io, _) = listener.accept().await.expect("accept");
                let svc = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        let bytes = req.into_body().collect().await.expect("payload").to_bytes();
                        let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("parse");
                        let spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
                            .as_array()
                            .expect("spans");
                        assert_eq!(spans.len(), len);
                        for (offset, span) in spans.iter().enumerate() {
                            assert_eq!(span["name"], (start + offset).to_string());
                        }
                        Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                            Bytes::from_static(b"{}"),
                        )))
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(io), svc)
                    .await
                    .expect("collector");
            }
        };
        tokio::time::timeout(OTLP_EXPORT_TIMEOUT, async {
            tokio::join!(exporter.run_loop(rx, shutdown, losses.clone()), collector);
        })
        .await
        .expect("drain");
        assert!(tx.is_closed());
        assert_eq!(losses.failed.load(Ordering::Relaxed), 0);
        assert_eq!(losses.shutdown.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn collector_reply_is_bounded_and_cancellation_closes_transport() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, len, valid) in [
            (200, OTLP_MAX_REPLY_BYTES, true),
            (200, OTLP_MAX_REPLY_BYTES + 1, false),
            (503, 0, false),
        ] {
            let (client, mut server) = tokio::io::duplex(8192);
            let request = Request::new(Full::new(Bytes::new()));
            let reply = async {
                let mut request = [0; 1024];
                assert!(server.read(&mut request).await.expect("request") > 0);
                server
                    .write_all(
                        format!("HTTP/1.1 {status} Result\r\nContent-Length: {len}\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .expect("header");
                server.write_all(&vec![0u8; len]).await.expect("body");
            };
            let (result, ()) = tokio::join!(send_h1_otlp(client, request), reply);
            assert_eq!(result.is_ok(), valid);
        }
        let (client, mut server) = tokio::io::duplex(8192);
        let mut buf = [0; 1024];
        {
            let send = send_h1_otlp(client, Request::new(Full::new(Bytes::new())));
            tokio::pin!(send);
            tokio::select! {
                result=&mut send => unreachable!("no reply yet: {result:?}"),
                n=server.read(&mut buf)=>assert!(n.expect("request")>0)
            }
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na")
                .await
                .expect("partial");
            assert!(
                tokio::time::timeout(Duration::from_millis(10), send)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), server.read(&mut buf))
                .await
                .expect("no orphan")
                .expect("EOF"),
            0
        );
    }

    #[tokio::test]
    async fn shutdown_closes_input_during_stalled_export_and_counts_reservations() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let endpoint = format!(
            "http://{}/v1/traces",
            listener.local_addr().expect("address")
        );
        let exporter = OtlpHttpExporter::new(&endpoint, "svc", true, None).expect("export");
        let (tx, rx) = mpsc::channel(128);
        for _ in 0..OTLP_MAX_BATCH_SIZE {
            tx.try_send(sample()).expect("span");
        }
        let reserved = tx.try_reserve().expect("reservation");
        let (signal, shutdown) = watch::channel(false);
        let losses = Arc::new(ExportLosses::default());
        let sender = tokio::spawn(exporter.run_loop(rx, shutdown, losses.clone()));
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("connected")
            .expect("socket");
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.expect("first request") > 0);
        tx.try_send(sample()).expect("queued");
        signal.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(1), tx.closed())
            .await
            .expect("closed before first send expires");
        tokio::time::timeout(OTLP_EXPORT_TIMEOUT + Duration::from_secs(1), sender)
            .await
            .expect("one deadline")
            .expect("join");
        drop(reserved);
        assert_eq!(
            losses.failed.load(Ordering::Relaxed) + losses.shutdown.load(Ordering::Relaxed),
            66
        );
        assert!(losses.shutdown.load(Ordering::Relaxed) >= 1);
    }
}
