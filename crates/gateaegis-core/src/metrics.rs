//! Lock-free, low-cardinality observability metrics with Prometheus text exposition output,
//! fixed-bucket latency histograms, 3-way PQC key-exchange classification (`hybrid` / `pure_pq` /
//! `classical`), full HTTP status classes, cache/auth/JA4 counters, and live upstream gauges.
//!
//! Deliberately excludes unbounded user-controlled labels (client IPs, full URLs, query strings)
//! to prevent metric cardinality exhaustion attacks.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use gateaegis_tls::{KxClass, NegotiatedTlsInfo, ProtocolVersion};
use http::StatusCode;

use crate::inference::telemetry::{ScrapeMetrics, Telemetry as InferenceTelemetry};
use crate::lb::UpstreamSummary;

/// Upper-bound latency histogram buckets in microseconds (`0.1ms` through `10s`).
const HISTOGRAM_BOUNDS_US: [u64; 14] = [
    100,        // 0.0001s (100 us)
    250,        // 0.00025s
    500,        // 0.0005s
    1_000,      // 0.001s (1 ms)
    2_500,      // 0.0025s
    5_000,      // 0.005s
    10_000,     // 0.01s (10 ms)
    25_000,     // 0.025s
    50_000,     // 0.05s
    100_000,    // 0.1s (100 ms)
    250_000,    // 0.25s
    1_000_000,  // 1.0s
    5_000_000,  // 5.0s
    10_000_000, // 10.0s
];

const HISTOGRAM_LABELS: [&str; 14] = [
    "0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1",
    "0.25", "1", "5", "10",
];

// Shared by every metrics instance. Workers write to separate cache lines without
// registration, flushing on shutdown, or retaining state for departed threads.
const LANES: usize = 32;
std::thread_local! {
    static LANE: usize = {
        static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed) % LANES
    };
}

#[derive(Debug, Default)]
#[repr(align(64))]
struct RequestLane {
    total: AtomicU64,
    success: AtomicU64,
    upstream: AtomicU64,
    responses_3xx: AtomicU64,
    responses_4xx: AtomicU64,
    responses_5xx: AtomicU64,
    upstream_errors: AtomicU64,
    upstream_circuit_breaker_rejected: AtomicU64,
}

#[derive(Debug, Default)]
#[repr(align(128))]
struct HistogramLane {
    sum_us: AtomicU64,
    // One disjoint bin per observation, including a dedicated overflow bin.
    hits: [AtomicU64; HISTOGRAM_BOUNDS_US.len() + 1],
}

/// Lock-free fixed-bucket latency histogram. Writers do two atomic additions.
#[derive(Debug, Default)]
pub struct LatencyHistogram {
    lanes: [HistogramLane; LANES],
}

impl LatencyHistogram {
    /// Records one latency observation in microseconds.
    #[inline]
    pub fn observe(&self, dur: Duration) {
        let us = u64::try_from(dur.as_micros()).unwrap_or(u64::MAX);
        let lane = &self.lanes[LANE.with(|&id| id)];
        let bin = HISTOGRAM_BOUNDS_US.partition_point(|bound| *bound < us);
        lane.sum_us.fetch_add(us, Ordering::Relaxed);
        lane.hits[bin].fetch_add(1, Ordering::Relaxed);
    }

    /// Returns total recorded observations.
    pub fn count(&self) -> u64 {
        self.lanes
            .iter()
            .flat_map(|l| &l.hits)
            .fold(0_u64, |n, bin| {
                n.saturating_add(bin.load(Ordering::Relaxed))
            })
    }

    /// Renders this histogram in standard Prometheus exposition format (`_bucket`, `_sum`, `_count`).
    pub fn render(&self, out: &mut String, metric_name: &str) {
        let _ = writeln!(out, "# TYPE {metric_name} histogram");
        let mut bins = [0_u64; HISTOGRAM_BOUNDS_US.len() + 1];
        let mut sum_us = 0_u128;
        for lane in &self.lanes {
            for (n, bin) in bins.iter_mut().zip(&lane.hits) {
                *n = n.saturating_add(bin.load(Ordering::Relaxed));
            }
            sum_us += u128::from(lane.sum_us.load(Ordering::Relaxed));
        }
        let mut cumulative = 0u64;
        for (idx, label) in HISTOGRAM_LABELS.iter().enumerate() {
            cumulative = cumulative.saturating_add(bins[idx]);
            let _ = writeln!(out, "{metric_name}_bucket{{le=\"{label}\"}} {cumulative}");
        }
        let total = cumulative.saturating_add(bins[HISTOGRAM_BOUNDS_US.len()]);
        #[allow(clippy::cast_precision_loss)]
        let sum_secs = (sum_us as f64) / 1_000_000.0;
        let _ = writeln!(out, "{metric_name}_bucket{{le=\"+Inf\"}} {total}");
        let _ = writeln!(out, "{metric_name}_sum {sum_secs:.6}");
        let _ = writeln!(out, "{metric_name}_count {total}");
    }
}

/// Atomic runtime counters and latency histograms exposed by [`crate::ServerHandle::metrics`].
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub(crate) security_log: Option<crate::security_log::SecurityLog>,
    pub(crate) audit_log: Option<std::sync::Arc<crate::audit_log::AuditLog>>,
    connections_accepted: AtomicU64,
    connections_shed: AtomicU64,
    handshakes_succeeded: AtomicU64,
    handshakes_failed: AtomicU64,
    handshakes_timed_out: AtomicU64,
    handshakes_shed: AtomicU64,
    tls13_connections: AtomicU64,
    tls12_connections: AtomicU64,
    pqc_kx_connections: AtomicU64,
    hybrid_kx_connections: AtomicU64,
    pure_pq_kx_connections: AtomicU64,
    classical_kx_connections: AtomicU64,
    ja4_client_pqc_offered: AtomicU64,
    ja4_client_mldsa_offered: AtomicU64,
    requests: [RequestLane; LANES],
    responses_400: AtomicU64,
    responses_413: AtomicU64,
    responses_421: AtomicU64,
    upstream_retries: AtomicU64,
    upstream_pqc_mtls_connections: AtomicU64,
    fastcgi_requests: AtomicU64,
    websocket_upgrades: AtomicU64,
    rate_limit_rejected: AtomicU64,
    reloads_succeeded: AtomicU64,
    http3_requests: AtomicU64,
    quic_retries_sent: AtomicU64,
    acme_renewals_succeeded: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_revalidated: AtomicU64,
    cache_bypass: AtomicU64,
    cache_hit_bytes: AtomicU64,
    cache_miss_bytes: AtomicU64,
    auth_allowed: AtomicU64,
    auth_denied: AtomicU64,
    spiffe_verified: AtomicU64,
    spiffe_denied: AtomicU64,
    stream_tcp_connections: AtomicU64,
    stream_udp_sessions: AtomicU64,
    stream_bytes_in: AtomicU64,
    stream_bytes_out: AtomicU64,
    stream_acl_denied: AtomicU64,
    stream_preread_routed: AtomicU64,
    wasm_invocations: AtomicU64,
    wasm_traps: AtomicU64,
    wasm_short_circuits: AtomicU64,
    http_request_duration: LatencyHistogram,
    http_ttfb: LatencyHistogram,
    upstream_request_duration: LatencyHistogram,
    tls_handshake_duration: LatencyHistogram,
    pub(crate) inference: crate::inference::stream::InferenceMetrics,
    pub(crate) inference_gateway: Option<Arc<crate::inference::gateway::Gateway>>,
    inference_routing: ArcSwapOption<InferenceTelemetry>,
    pub(crate) inference_routing_scrapes: ScrapeMetrics,
}

/// Point-in-time snapshot of [`ServerMetrics`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetricsSnapshot {
    /// Total accepted TCP/QUIC/UDS connections.
    pub connections_accepted: u64,
    /// Connections rejected due to `limits.max_connections`.
    pub connections_shed: u64,
    /// Completed TLS handshakes.
    pub handshakes_succeeded: u64,
    /// Rejected or errored TLS handshakes.
    pub handshakes_failed: u64,
    /// TLS handshakes aborted by `limits.tls_handshake_timeout_ms`.
    pub handshakes_timed_out: u64,
    /// TLS handshakes shed due to `limits.max_handshakes`.
    pub handshakes_shed: u64,
    /// Connections negotiated with TLS 1.3.
    pub tls13_connections: u64,
    /// Connections negotiated with opt-in safe TLS 1.2.
    pub tls12_connections: u64,
    /// Connections negotiated with PQ or PQ/T hybrid key exchange (sum of hybrid + pure PQ).
    pub pqc_kx_connections: u64,
    /// Connections negotiated with RFC 10024 PQ/T hybrid key exchange.
    pub hybrid_kx_connections: u64,
    /// Connections negotiated with pure post-quantum ML-KEM key exchange.
    pub pure_pq_kx_connections: u64,
    /// Connections negotiated with classical-only key exchange.
    pub classical_kx_connections: u64,
    /// TLS `ClientHellos` observed advertising PQ/hybrid key exchange groups (via JA4 sniffer).
    pub ja4_client_pqc_offered: u64,
    /// TLS `ClientHellos` observed advertising FIPS 204 ML-DSA signature schemes (via JA4 sniffer).
    pub ja4_client_mldsa_offered: u64,
    /// Total HTTP requests processed.
    pub requests_total: u64,
    /// Responses returning `2xx` status codes.
    pub responses_2xx: u64,
    /// Responses returning `3xx` status codes.
    pub responses_3xx: u64,
    /// Responses returning `4xx` status codes.
    pub responses_4xx: u64,
    /// Responses returning `400 Bad Request`.
    pub responses_400: u64,
    /// Responses returning `413 Payload Too Large`.
    pub responses_413: u64,
    /// Responses returning `421 Misdirected Request`.
    pub responses_421: u64,
    /// Responses returning `5xx` server errors.
    pub responses_5xx: u64,
    /// Total proxied upstream requests initiated.
    pub upstream_requests: u64,
    /// Total upstream retry attempts executed within retry budget.
    pub upstream_retries: u64,
    /// Total upstream transport/timeout/pool errors.
    pub upstream_errors: u64,
    /// Total upstream requests fast-rejected by a cluster circuit breaker (`503`).
    pub upstream_circuit_breaker_rejected: u64,
    /// Established upstream connections with PQ/hybrid KX + pure ML-DSA peer cert + client mTLS.
    pub upstream_pqc_mtls_connections: u64,
    /// Total FastCGI (PHP-FPM) requests executed.
    pub fastcgi_requests: u64,
    /// Total WebSocket tunnels upgraded (HTTP/1.1 Upgrade & HTTP/2 Extended CONNECT).
    pub websocket_upgrades: u64,
    /// Total requests rejected with `429 Too Many Requests` by GCRA rate limiting.
    pub rate_limit_rejected: u64,
    /// Total atomic configuration reloads completed successfully.
    pub reloads_succeeded: u64,
    /// Total HTTP/3 (QUIC) requests processed.
    pub http3_requests: u64,
    /// Total RFC 9000 QUIC Retry packets issued for address validation.
    pub quic_retries_sent: u64,
    /// Total ACME certificate issuances or renewals completed successfully.
    pub acme_renewals_succeeded: u64,
    /// Total RFC 9111 HTTP cache hits (`X-Cache: HIT` / `STALE`).
    pub cache_hits: u64,
    /// Total RFC 9111 HTTP cache misses (`X-Cache: MISS`).
    pub cache_misses: u64,
    /// Total RFC 9111 HTTP cache revalidations (`X-Cache: REVALIDATED`).
    pub cache_revalidated: u64,
    /// Total RFC 9111 HTTP cache bypasses (`X-Cache: BYPASS`).
    pub cache_bypass: u64,
    /// Total response body bytes polled from GateAegis's response body stream for cached
    /// responses (`HIT`, `STALE`, or `REVALIDATED`).
    ///
    /// **Measurement boundary (M20)**: Measured at `GateBody::poll_frame` (downstream hand-off,
    /// before transport socket write / client ACK). For transformed slice responses (compression
    /// or `sub_filter`), total transformed wire bytes are conserved and attributed proportionally
    /// using the pre-transform HIT/MISS byte ratio.
    pub cache_hit_bytes: u64,
    /// Total response body bytes polled from GateAegis's response body stream after cache `MISS`
    /// or `BYPASS` (same downstream body-poll boundary and proportional attribution as
    /// `cache_hit_bytes`).
    pub cache_miss_bytes: u64,
    /// Total edge authentication checks passed.
    pub auth_allowed: u64,
    /// Total edge authentication checks denied.
    pub auth_denied: u64,
    /// Total SPIFFE X.509-SVID identities verified and authorized.
    pub spiffe_verified: u64,
    /// Total requests denied by SPIFFE trust-domain/ID policy.
    pub spiffe_denied: u64,
    /// Total accepted L4 TCP stream proxy connections.
    pub stream_tcp_connections: u64,
    /// Total created L4 UDP NAT stream proxy sessions.
    pub stream_udp_sessions: u64,
    /// Total L4 stream bytes forwarded from clients to upstreams.
    pub stream_bytes_in: u64,
    /// Total L4 stream bytes forwarded from upstreams to clients.
    pub stream_bytes_out: u64,
    /// Total L4 stream connections/datagrams denied by ACL or untrusted PROXY protocol.
    pub stream_acl_denied: u64,
    /// Total L4 TCP connections matched by `ssl_preread` SNI/ALPN passthrough rules.
    pub stream_preread_routed: u64,
    /// Total sandboxed WASM plugin hook invocations (`on_request` + `on_response`).
    pub wasm_invocations: u64,
    /// Total sandboxed WASM plugin traps (fuel exhaustion, OOM, unreachable, saturation).
    pub wasm_traps: u64,
    /// Total HTTP requests short-circuited by a sandboxed WASM plugin.
    pub wasm_short_circuits: u64,
    /// Total observations recorded in the HTTP request latency histogram.
    pub http_latency_count: u64,
    /// Total observations recorded in the HTTP Time-to-First-Byte (TTFB) histogram.
    ///
    /// **Measurement boundary (M20)**: Recorded when routed response headers are finalized for
    /// downstream transmission (excludes pre-route early protocol/header rejection responses).
    pub http_ttfb_count: u64,
}

impl ServerMetrics {
    pub(crate) fn security<'a>(
        &'a self,
        plane: &'static str,
        listener: &'a str,
        generation: u64,
        source_ip: Option<std::net::IpAddr>,
    ) -> crate::security_log::SecurityContext<'a> {
        crate::security_log::SecurityContext {
            logger: self.security_log.as_ref(),
            plane,
            listener,
            generation,
            source_ip,
        }
    }

    pub(crate) fn with_inference(config: Option<&crate::inference::InferenceConfig>) -> Self {
        let metrics = Self {
            inference_gateway: config
                .map(|config| Arc::new(crate::inference::gateway::Gateway::new(config))),
            ..Self::default()
        };
        if config.is_some() {
            metrics.inference.activate();
        }
        metrics
    }

    pub(crate) fn with_logs(
        mut self,
        audit_log: Option<Arc<crate::audit_log::AuditLog>>,
        security_log: Option<crate::security_log::SecurityLog>,
    ) -> Self {
        self.audit_log = audit_log;
        self.security_log = security_log;
        self
    }

    pub(crate) fn publish_inference_routing(&self, telemetry: Option<Arc<InferenceTelemetry>>) {
        self.inference_routing.store(telemetry);
    }

    /// Records an accepted TCP/QUIC/UDS connection.
    pub fn inc_connection_accepted(&self) {
        self.connections_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a connection shed due to admission control.
    pub fn inc_connection_shed(&self) {
        self.connections_shed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a completed TLS handshake and updates 3-way PQC KX / TLS-version / JA4 telemetry.
    pub fn record_handshake_success(&self, info: &NegotiatedTlsInfo) {
        self.handshakes_succeeded.fetch_add(1, Ordering::Relaxed);
        match info.protocol_version {
            Some(ProtocolVersion::TLSv1_3) => {
                self.tls13_connections.fetch_add(1, Ordering::Relaxed);
            }
            Some(ProtocolVersion::TLSv1_2) => {
                self.tls12_connections.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        match info.kx_class {
            KxClass::Hybrid => {
                self.pqc_kx_connections.fetch_add(1, Ordering::Relaxed);
                self.hybrid_kx_connections.fetch_add(1, Ordering::Relaxed);
            }
            KxClass::PurePostQuantum => {
                self.pqc_kx_connections.fetch_add(1, Ordering::Relaxed);
                self.pure_pq_kx_connections.fetch_add(1, Ordering::Relaxed);
            }
            KxClass::Classical => {
                self.classical_kx_connections
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if info.client_offered_pqc_kx {
            self.ja4_client_pqc_offered.fetch_add(1, Ordering::Relaxed);
        }
        if info.client_offered_mldsa {
            self.ja4_client_mldsa_offered
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a completed TLS handshake duration in the lock-free histogram.
    #[inline]
    pub fn observe_tls_handshake_duration(&self, dur: Duration) {
        self.tls_handshake_duration.observe(dur);
    }

    /// Records a completed HTTP request duration in the lock-free histogram.
    #[inline]
    pub fn observe_http_request_duration(&self, dur: Duration) {
        self.http_request_duration.observe(dur);
    }

    /// Records HTTP Time-to-First-Byte (TTFB — request receipt until response headers are ready).
    #[inline]
    pub fn observe_http_ttfb(&self, dur: Duration) {
        self.http_ttfb.observe(dur);
    }

    /// Records an upstream proxy round-trip duration in the lock-free histogram.
    #[inline]
    pub fn observe_upstream_request_duration(&self, dur: Duration) {
        self.upstream_request_duration.observe(dur);
    }

    /// Records a failed TLS handshake.
    pub fn inc_handshake_failed(&self) {
        self.handshakes_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a timed-out TLS handshake.
    pub fn inc_handshake_timed_out(&self) {
        self.handshakes_timed_out.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a TLS handshake shed by `limits.max_handshakes`.
    pub fn inc_handshake_shed(&self) {
        self.handshakes_shed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an HTTP request and its final response status code.
    pub fn record_response_status(&self, status: StatusCode) {
        let lane = &self.requests[LANE.with(|&id| id)];
        lane.total.fetch_add(1, Ordering::Relaxed);
        let code = status.as_u16();
        match code {
            200..=299 => {
                lane.success.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                lane.responses_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                lane.responses_4xx.fetch_add(1, Ordering::Relaxed);
                match status {
                    StatusCode::BAD_REQUEST => {
                        self.responses_400.fetch_add(1, Ordering::Relaxed);
                    }
                    StatusCode::PAYLOAD_TOO_LARGE => {
                        self.responses_413.fetch_add(1, Ordering::Relaxed);
                    }
                    StatusCode::MISDIRECTED_REQUEST => {
                        self.responses_421.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            500..=599 => {
                lane.responses_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Records an RFC 9111 cache outcome from the response's `X-Cache` header.
    pub fn record_cache_status(&self, x_cache: &str) {
        match x_cache {
            "HIT" | "STALE" => {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
            }
            "MISS" => {
                self.cache_misses.fetch_add(1, Ordering::Relaxed);
            }
            "REVALIDATED" => {
                self.cache_revalidated.fetch_add(1, Ordering::Relaxed);
            }
            "BYPASS" => {
                self.cache_bypass.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Records transmitted response body bytes classified by cache hit vs miss/bypass for
    /// video streaming Byte Hit Ratio telemetry.
    pub fn record_cache_bytes(&self, x_cache: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        match x_cache {
            "HIT" | "STALE" | "REVALIDATED" => {
                self.cache_hit_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            "MISS" | "BYPASS" => {
                self.cache_miss_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Directly adds delivered cache-hit and cache-miss byte counts (used by sliced responses
    /// that mix HIT and MISS slices within a single HTTP response, H15).
    pub fn record_cache_split_bytes(&self, hit_bytes: u64, miss_bytes: u64) {
        if hit_bytes > 0 {
            self.cache_hit_bytes.fetch_add(hit_bytes, Ordering::Relaxed);
        }
        if miss_bytes > 0 {
            self.cache_miss_bytes
                .fetch_add(miss_bytes, Ordering::Relaxed);
        }
    }

    /// Records a passed edge authentication check.
    pub fn inc_auth_allowed(&self) {
        self.auth_allowed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a denied edge authentication check.
    pub fn inc_auth_denied(&self) {
        self.auth_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a verified and authorized SPIFFE X.509-SVID identity.
    pub fn inc_spiffe_verified(&self) {
        self.spiffe_verified.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a SPIFFE policy rejection.
    pub fn inc_spiffe_denied(&self) {
        self.spiffe_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an upstream proxy request.
    pub fn inc_upstream_request(&self) {
        self.requests[LANE.with(|&id| id)]
            .upstream
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records an upstream retry attempt.
    pub fn inc_upstream_retry(&self) {
        self.upstream_retries.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an upstream error.
    pub fn inc_upstream_error(&self) {
        self.requests[LANE.with(|&id| id)]
            .upstream_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records an upstream request fast-rejected by a cluster circuit breaker.
    pub fn inc_upstream_circuit_breaker_rejected(&self) {
        self.requests[LANE.with(|&id| id)]
            .upstream_circuit_breaker_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records an established upstream Pure-PQC mutual TLS connection.
    pub fn inc_upstream_pqc_mtls_connection(&self) {
        self.upstream_pqc_mtls_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a FastCGI request.
    pub fn inc_fastcgi_request(&self) {
        self.fastcgi_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a completed WebSocket upgrade.
    pub fn inc_websocket_upgrade(&self) {
        self.websocket_upgrades.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a rate-limit rejection (`429 Too Many Requests`).
    pub fn inc_rate_limit_rejected(&self) {
        self.rate_limit_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a successful atomic configuration reload.
    pub fn inc_reload_succeeded(&self) {
        self.reloads_succeeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a processed HTTP/3 (QUIC) request.
    pub fn inc_http3_request(&self) {
        self.http3_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an RFC 9000 QUIC Retry packet sent for address validation.
    pub fn inc_quic_retry_sent(&self) {
        self.quic_retries_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a completed ACME certificate issuance or renewal.
    pub fn inc_acme_renewal_succeeded(&self) {
        self.acme_renewals_succeeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a completed L4 TLS handshake (without HTTP/JA4 detail).
    pub fn inc_handshake_succeeded(&self) {
        self.handshakes_succeeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an accepted L4 TCP stream proxy connection.
    pub fn inc_stream_tcp_connections(&self) {
        self.stream_tcp_connections.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a created L4 UDP stream NAT session.
    pub fn inc_stream_udp_sessions(&self) {
        self.stream_udp_sessions.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds L4 stream forwarded byte counts (client->upstream and upstream->client).
    pub fn add_stream_bytes(&self, bytes_in: u64, bytes_out: u64) {
        if bytes_in > 0 {
            self.stream_bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        }
        if bytes_out > 0 {
            self.stream_bytes_out
                .fetch_add(bytes_out, Ordering::Relaxed);
        }
    }

    /// Records an L4 stream ACL or untrusted PROXY protocol denial.
    pub fn inc_stream_acl_denied(&self) {
        self.stream_acl_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an L4 TCP stream routed via `ssl_preread` SNI/ALPN matching.
    pub fn inc_stream_preread_routed(&self) {
        self.stream_preread_routed.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a sandboxed WASM plugin hook invocation.
    pub fn inc_wasm_invocation(&self) {
        self.wasm_invocations.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a sandboxed WASM plugin trap or saturation event.
    pub fn inc_wasm_trap(&self) {
        self.wasm_traps.fetch_add(1, Ordering::Relaxed);
    }

    /// Records an HTTP request short-circuited by a sandboxed WASM plugin.
    pub fn inc_wasm_short_circuit(&self) {
        self.wasm_short_circuits.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a consistent-enough relaxed point-in-time [`MetricsSnapshot`].
    pub fn snapshot(&self) -> MetricsSnapshot {
        let total = |counter: fn(&RequestLane) -> &AtomicU64| {
            self.requests.iter().fold(0_u64, |n, lane| {
                n.saturating_add(counter(lane).load(Ordering::Relaxed))
            })
        };
        MetricsSnapshot {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            connections_shed: self.connections_shed.load(Ordering::Relaxed),
            handshakes_succeeded: self.handshakes_succeeded.load(Ordering::Relaxed),
            handshakes_failed: self.handshakes_failed.load(Ordering::Relaxed),
            handshakes_timed_out: self.handshakes_timed_out.load(Ordering::Relaxed),
            handshakes_shed: self.handshakes_shed.load(Ordering::Relaxed),
            tls13_connections: self.tls13_connections.load(Ordering::Relaxed),
            tls12_connections: self.tls12_connections.load(Ordering::Relaxed),
            pqc_kx_connections: self.pqc_kx_connections.load(Ordering::Relaxed),
            hybrid_kx_connections: self.hybrid_kx_connections.load(Ordering::Relaxed),
            pure_pq_kx_connections: self.pure_pq_kx_connections.load(Ordering::Relaxed),
            classical_kx_connections: self.classical_kx_connections.load(Ordering::Relaxed),
            ja4_client_pqc_offered: self.ja4_client_pqc_offered.load(Ordering::Relaxed),
            ja4_client_mldsa_offered: self.ja4_client_mldsa_offered.load(Ordering::Relaxed),
            requests_total: total(|lane| &lane.total),
            responses_2xx: total(|lane| &lane.success),
            responses_3xx: total(|lane| &lane.responses_3xx),
            responses_4xx: total(|lane| &lane.responses_4xx),
            responses_400: self.responses_400.load(Ordering::Relaxed),
            responses_413: self.responses_413.load(Ordering::Relaxed),
            responses_421: self.responses_421.load(Ordering::Relaxed),
            responses_5xx: total(|lane| &lane.responses_5xx),
            upstream_requests: total(|lane| &lane.upstream),
            upstream_retries: self.upstream_retries.load(Ordering::Relaxed),
            upstream_errors: total(|lane| &lane.upstream_errors),
            upstream_circuit_breaker_rejected: total(|lane| {
                &lane.upstream_circuit_breaker_rejected
            }),
            upstream_pqc_mtls_connections: self
                .upstream_pqc_mtls_connections
                .load(Ordering::Relaxed),
            fastcgi_requests: self.fastcgi_requests.load(Ordering::Relaxed),
            websocket_upgrades: self.websocket_upgrades.load(Ordering::Relaxed),
            rate_limit_rejected: self.rate_limit_rejected.load(Ordering::Relaxed),
            reloads_succeeded: self.reloads_succeeded.load(Ordering::Relaxed),
            http3_requests: self.http3_requests.load(Ordering::Relaxed),
            quic_retries_sent: self.quic_retries_sent.load(Ordering::Relaxed),
            acme_renewals_succeeded: self.acme_renewals_succeeded.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            cache_revalidated: self.cache_revalidated.load(Ordering::Relaxed),
            cache_bypass: self.cache_bypass.load(Ordering::Relaxed),
            cache_hit_bytes: self.cache_hit_bytes.load(Ordering::Relaxed),
            cache_miss_bytes: self.cache_miss_bytes.load(Ordering::Relaxed),
            auth_allowed: self.auth_allowed.load(Ordering::Relaxed),
            auth_denied: self.auth_denied.load(Ordering::Relaxed),
            spiffe_verified: self.spiffe_verified.load(Ordering::Relaxed),
            spiffe_denied: self.spiffe_denied.load(Ordering::Relaxed),
            stream_tcp_connections: self.stream_tcp_connections.load(Ordering::Relaxed),
            stream_udp_sessions: self.stream_udp_sessions.load(Ordering::Relaxed),
            stream_bytes_in: self.stream_bytes_in.load(Ordering::Relaxed),
            stream_bytes_out: self.stream_bytes_out.load(Ordering::Relaxed),
            stream_acl_denied: self.stream_acl_denied.load(Ordering::Relaxed),
            stream_preread_routed: self.stream_preread_routed.load(Ordering::Relaxed),
            wasm_invocations: self.wasm_invocations.load(Ordering::Relaxed),
            wasm_traps: self.wasm_traps.load(Ordering::Relaxed),
            wasm_short_circuits: self.wasm_short_circuits.load(Ordering::Relaxed),
            http_latency_count: self.http_request_duration.count(),
            http_ttfb_count: self.http_ttfb.count(),
        }
    }

    /// Renders all counters and latency histograms in Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self) -> String {
        self.render_prometheus_with_upstreams(&[])
    }

    /// Renders all counters, latency histograms, and live per-cluster upstream health gauges in
    /// Prometheus text exposition format (`0.0.4`).
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus_with_upstreams(&self, upstreams: &[UpstreamSummary]) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(12_288);
        if let Some(log) = &self.audit_log {
            let _ = writeln!(
                out,
                "# TYPE gateaegis_audit_log_failures_total counter\ngateaegis_audit_log_failures_total {}",
                log.failures()
            );
            log.render_lifecycle_metrics(&mut out);
        }
        if let Some(log) = &self.security_log {
            let (dropped, failures) = log.loss_counts();
            let _ = writeln!(
                out,
                "# TYPE gateaegis_security_log_dropped_total counter\ngateaegis_security_log_dropped_total {dropped}"
            );
            let _ = writeln!(
                out,
                "# TYPE gateaegis_security_log_write_failures_total counter\ngateaegis_security_log_write_failures_total {failures}"
            );
        }
        let _ = writeln!(out, "# TYPE gateaegis_connections_accepted_total counter");
        let _ = writeln!(
            out,
            "gateaegis_connections_accepted_total {}",
            s.connections_accepted
        );
        let _ = writeln!(out, "# TYPE gateaegis_connections_shed_total counter");
        let _ = writeln!(
            out,
            "gateaegis_connections_shed_total {}",
            s.connections_shed
        );
        let _ = writeln!(out, "# TYPE gateaegis_tls_handshakes_total counter");
        let _ = writeln!(
            out,
            "gateaegis_tls_handshakes_total{{result=\"ok\"}} {}",
            s.handshakes_succeeded
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_handshakes_total{{result=\"failed\"}} {}",
            s.handshakes_failed
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_handshakes_total{{result=\"timeout\"}} {}",
            s.handshakes_timed_out
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_handshakes_total{{result=\"shed\"}} {}",
            s.handshakes_shed
        );
        let _ = writeln!(out, "# TYPE gateaegis_tls_version_total counter");
        let _ = writeln!(
            out,
            "gateaegis_tls_version_total{{version=\"1.3\"}} {}",
            s.tls13_connections
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_version_total{{version=\"1.2\"}} {}",
            s.tls12_connections
        );
        let _ = writeln!(out, "# TYPE gateaegis_tls_kx_class_total counter");
        let _ = writeln!(
            out,
            "gateaegis_tls_kx_class_total{{class=\"pqc\"}} {}",
            s.pqc_kx_connections
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_kx_class_total{{class=\"hybrid\"}} {}",
            s.hybrid_kx_connections
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_kx_class_total{{class=\"pure_pq\"}} {}",
            s.pure_pq_kx_connections
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_kx_class_total{{class=\"classical\"}} {}",
            s.classical_kx_connections
        );
        let _ = writeln!(out, "# TYPE gateaegis_tls_ja4_client_offers_total counter");
        let _ = writeln!(
            out,
            "gateaegis_tls_ja4_client_offers_total{{capability=\"pqc_kx\"}} {}",
            s.ja4_client_pqc_offered
        );
        let _ = writeln!(
            out,
            "gateaegis_tls_ja4_client_offers_total{{capability=\"mldsa\"}} {}",
            s.ja4_client_mldsa_offered
        );
        let _ = writeln!(out, "# TYPE gateaegis_http_requests_total counter");
        let _ = writeln!(out, "gateaegis_http_requests_total {}", s.requests_total);
        let _ = writeln!(out, "# TYPE gateaegis_http_responses_total counter");
        let _ = writeln!(
            out,
            "gateaegis_http_responses_total{{class=\"2xx\"}} {}",
            s.responses_2xx
        );
        let _ = writeln!(
            out,
            "gateaegis_http_responses_total{{class=\"3xx\"}} {}",
            s.responses_3xx
        );
        let _ = writeln!(
            out,
            "gateaegis_http_responses_total{{class=\"4xx\"}} {}",
            s.responses_4xx
        );
        let _ = writeln!(
            out,
            "gateaegis_http_responses_total{{class=\"5xx\"}} {}",
            s.responses_5xx
        );
        let _ = writeln!(out, "# TYPE gateaegis_http_rejections_total counter");
        let _ = writeln!(
            out,
            "gateaegis_http_rejections_total{{status=\"400\"}} {}",
            s.responses_400
        );
        let _ = writeln!(
            out,
            "gateaegis_http_rejections_total{{status=\"413\"}} {}",
            s.responses_413
        );
        let _ = writeln!(
            out,
            "gateaegis_http_rejections_total{{status=\"421\"}} {}",
            s.responses_421
        );
        let _ = writeln!(
            out,
            "gateaegis_http_rejections_total{{status=\"5xx\"}} {}",
            s.responses_5xx
        );
        let _ = writeln!(out, "# TYPE gateaegis_cache_requests_total counter");
        let _ = writeln!(
            out,
            "gateaegis_cache_requests_total{{result=\"hit\"}} {}",
            s.cache_hits
        );
        let _ = writeln!(
            out,
            "gateaegis_cache_requests_total{{result=\"miss\"}} {}",
            s.cache_misses
        );
        let _ = writeln!(
            out,
            "gateaegis_cache_requests_total{{result=\"revalidated\"}} {}",
            s.cache_revalidated
        );
        let _ = writeln!(
            out,
            "gateaegis_cache_requests_total{{result=\"bypass\"}} {}",
            s.cache_bypass
        );
        let _ = writeln!(out, "# TYPE gateaegis_cache_hit_bytes_total counter");
        let _ = writeln!(out, "gateaegis_cache_hit_bytes_total {}", s.cache_hit_bytes);
        let _ = writeln!(out, "# TYPE gateaegis_cache_miss_bytes_total counter");
        let _ = writeln!(
            out,
            "gateaegis_cache_miss_bytes_total {}",
            s.cache_miss_bytes
        );
        let _ = writeln!(out, "# TYPE gateaegis_auth_checks_total counter");
        let _ = writeln!(
            out,
            "gateaegis_auth_checks_total{{result=\"allowed\"}} {}",
            s.auth_allowed
        );
        let _ = writeln!(
            out,
            "gateaegis_auth_checks_total{{result=\"denied\"}} {}",
            s.auth_denied
        );
        let _ = writeln!(out, "# TYPE gateaegis_spiffe_checks_total counter");
        let _ = writeln!(
            out,
            "gateaegis_spiffe_checks_total{{result=\"verified\"}} {}",
            s.spiffe_verified
        );
        let _ = writeln!(
            out,
            "gateaegis_spiffe_checks_total{{result=\"denied\"}} {}",
            s.spiffe_denied
        );
        let _ = writeln!(out, "# TYPE gateaegis_upstream_requests_total counter");
        let _ = writeln!(
            out,
            "gateaegis_upstream_requests_total {}",
            s.upstream_requests
        );
        let _ = writeln!(out, "# TYPE gateaegis_upstream_retries_total counter");
        let _ = writeln!(
            out,
            "gateaegis_upstream_retries_total {}",
            s.upstream_retries
        );
        let _ = writeln!(out, "# TYPE gateaegis_upstream_errors_total counter");
        let _ = writeln!(out, "gateaegis_upstream_errors_total {}", s.upstream_errors);
        let _ = writeln!(
            out,
            "# TYPE gateaegis_upstream_circuit_breaker_rejected_total counter"
        );
        let _ = writeln!(
            out,
            "gateaegis_upstream_circuit_breaker_rejected_total {}",
            s.upstream_circuit_breaker_rejected
        );
        let _ = writeln!(
            out,
            "# TYPE gateaegis_upstream_pqc_mtls_connections_total counter"
        );
        let _ = writeln!(
            out,
            "gateaegis_upstream_pqc_mtls_connections_total {}",
            s.upstream_pqc_mtls_connections
        );
        let _ = writeln!(out, "# TYPE gateaegis_fastcgi_requests_total counter");
        let _ = writeln!(
            out,
            "gateaegis_fastcgi_requests_total {}",
            s.fastcgi_requests
        );
        let _ = writeln!(out, "# TYPE gateaegis_websocket_upgrades_total counter");
        let _ = writeln!(
            out,
            "gateaegis_websocket_upgrades_total {}",
            s.websocket_upgrades
        );
        let _ = writeln!(out, "# TYPE gateaegis_rate_limit_rejected_total counter");
        let _ = writeln!(
            out,
            "gateaegis_rate_limit_rejected_total {}",
            s.rate_limit_rejected
        );
        let _ = writeln!(out, "# TYPE gateaegis_reloads_succeeded_total counter");
        let _ = writeln!(
            out,
            "gateaegis_reloads_succeeded_total {}",
            s.reloads_succeeded
        );
        let _ = writeln!(out, "# TYPE gateaegis_http3_requests_total counter");
        let _ = writeln!(out, "gateaegis_http3_requests_total {}", s.http3_requests);
        let _ = writeln!(out, "# TYPE gateaegis_quic_retries_sent_total counter");
        let _ = writeln!(
            out,
            "gateaegis_quic_retries_sent_total {}",
            s.quic_retries_sent
        );
        let _ = writeln!(
            out,
            "# TYPE gateaegis_acme_renewals_succeeded_total counter"
        );
        let _ = writeln!(
            out,
            "gateaegis_acme_renewals_succeeded_total {}",
            s.acme_renewals_succeeded
        );
        let _ = writeln!(out, "# TYPE gateaegis_stream_connections_total counter");
        let _ = writeln!(
            out,
            "gateaegis_stream_connections_total{{protocol=\"tcp\"}} {}",
            s.stream_tcp_connections
        );
        let _ = writeln!(
            out,
            "gateaegis_stream_connections_total{{protocol=\"udp\"}} {}",
            s.stream_udp_sessions
        );
        let _ = writeln!(out, "# TYPE gateaegis_stream_bytes_total counter");
        let _ = writeln!(
            out,
            "gateaegis_stream_bytes_total{{direction=\"in\"}} {}",
            s.stream_bytes_in
        );
        let _ = writeln!(
            out,
            "gateaegis_stream_bytes_total{{direction=\"out\"}} {}",
            s.stream_bytes_out
        );
        let _ = writeln!(out, "# TYPE gateaegis_stream_acl_denied_total counter");
        let _ = writeln!(
            out,
            "gateaegis_stream_acl_denied_total {}",
            s.stream_acl_denied
        );
        let _ = writeln!(out, "# TYPE gateaegis_stream_preread_routed_total counter");
        let _ = writeln!(
            out,
            "gateaegis_stream_preread_routed_total {}",
            s.stream_preread_routed
        );
        let _ = writeln!(out, "# TYPE gateaegis_wasm_invocations_total counter");
        let _ = writeln!(
            out,
            "gateaegis_wasm_invocations_total {}",
            s.wasm_invocations
        );
        let _ = writeln!(out, "# TYPE gateaegis_wasm_traps_total counter");
        let _ = writeln!(out, "gateaegis_wasm_traps_total {}", s.wasm_traps);
        let _ = writeln!(out, "# TYPE gateaegis_wasm_short_circuits_total counter");
        let _ = writeln!(
            out,
            "gateaegis_wasm_short_circuits_total {}",
            s.wasm_short_circuits
        );

        self.http_request_duration
            .render(&mut out, "gateaegis_http_request_duration_seconds");
        self.http_ttfb
            .render(&mut out, "gateaegis_http_ttfb_seconds");
        self.upstream_request_duration
            .render(&mut out, "gateaegis_upstream_request_duration_seconds");
        self.tls_handshake_duration
            .render(&mut out, "gateaegis_tls_handshake_duration_seconds");

        if upstreams.iter().any(|up| up.adaptive.is_some()) {
            let _ = writeln!(out, "# TYPE gateaegis_upstream_adaptive_limit gauge");
            let _ = writeln!(out, "# TYPE gateaegis_upstream_adaptive_in_flight gauge");
            let _ = writeln!(out, "# TYPE gateaegis_upstream_adaptive_queue_depth gauge");
            let _ = writeln!(out, "# TYPE gateaegis_upstream_adaptive_p99_ms gauge");
            let _ = writeln!(
                out,
                "# TYPE gateaegis_upstream_adaptive_success_rate_percent gauge"
            );
            let _ = writeln!(
                out,
                "# TYPE gateaegis_upstream_adaptive_rejected_total counter"
            );
            let _ = writeln!(
                out,
                "# TYPE gateaegis_upstream_adaptive_deadline_rejected_total counter"
            );
        }
        if !upstreams.is_empty() {
            let _ = writeln!(out, "# TYPE gateaegis_upstream_endpoints gauge");
            for up in upstreams {
                let total = up.endpoints.len();
                let (mut healthy, mut ejected) = (0usize, 0usize);
                for endpoint in &up.endpoints {
                    if endpoint.passively_ejected {
                        ejected += 1;
                    } else if !endpoint.down && endpoint.active_healthy {
                        healthy += 1;
                    }
                }
                let cluster = sanitize_prom_label(&up.id);
                let _ = writeln!(
                    out,
                    "gateaegis_upstream_endpoints{{upstream=\"{cluster}\",state=\"total\"}} {total}"
                );
                let _ = writeln!(
                    out,
                    "gateaegis_upstream_endpoints{{upstream=\"{cluster}\",state=\"healthy\"}} {healthy}"
                );
                let _ = writeln!(
                    out,
                    "gateaegis_upstream_endpoints{{upstream=\"{cluster}\",state=\"ejected\"}} {ejected}"
                );
                if let Some(cb_state) = up.circuit_breaker_state {
                    let state_val = match cb_state {
                        crate::lb::CircuitBreakerState::Closed => 0,
                        crate::lb::CircuitBreakerState::HalfOpen => 1,
                        crate::lb::CircuitBreakerState::Open => 2,
                    };
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_circuit_breaker_state{{upstream=\"{cluster}\"}} {state_val}"
                    );
                }
                if let Some(adaptive) = up.adaptive {
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_adaptive_limit{{upstream=\"{cluster}\"}} {}",
                        adaptive.current_limit
                    );
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_adaptive_in_flight{{upstream=\"{cluster}\"}} {}",
                        adaptive.in_flight
                    );
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_adaptive_queue_depth{{upstream=\"{cluster}\"}} {}",
                        adaptive.queue_depth
                    );
                    if let Some(p99_ms) = adaptive.p99_ms {
                        let _ = writeln!(
                            out,
                            "gateaegis_upstream_adaptive_p99_ms{{upstream=\"{cluster}\"}} {p99_ms}"
                        );
                    }
                    if let Some(success_rate) = adaptive.success_rate_percent {
                        let _ = writeln!(
                            out,
                            "gateaegis_upstream_adaptive_success_rate_percent{{upstream=\"{cluster}\"}} {success_rate}"
                        );
                    }
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_adaptive_rejected_total{{upstream=\"{cluster}\"}} {}",
                        adaptive.rejected
                    );
                    let _ = writeln!(
                        out,
                        "gateaegis_upstream_adaptive_deadline_rejected_total{{upstream=\"{cluster}\"}} {}",
                        adaptive.deadline_rejected
                    );
                }
            }
        }
        self.inference.render(&mut out);
        if let Some(gateway) = &self.inference_gateway {
            gateway.render_metrics(&mut out);
        }
        if let Some(telemetry) = self.inference_routing.load().as_ref() {
            telemetry.render(&mut out, &self.inference_routing_scrapes);
        }
        out
    }
}

fn sanitize_prom_label(raw: &str) -> std::borrow::Cow<'_, str> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    if raw.chars().all(safe) {
        return std::borrow::Cow::Borrowed(raw);
    }
    std::borrow::Cow::Owned(raw.chars().map(|c| if safe(c) { c } else { '_' }).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_exit_and_lane_reuse_preserve_counts_and_overflow() {
        let metrics = ServerMetrics::default();
        std::thread::scope(|s| {
            for _ in 0..64 {
                s.spawn(|| {
                    for i in 0..500 {
                        metrics.inc_upstream_request();
                        metrics.record_response_status(if i % 2 == 0 {
                            StatusCode::OK
                        } else {
                            StatusCode::NOT_FOUND
                        });
                        metrics.observe_http_request_duration(Duration::from_micros(
                            [100, 101, 10_000_000, 10_000_001][i % 4],
                        ));
                    }
                });
            }
            let mut previous = 0;
            for _ in 0..64 {
                let count = metrics.http_request_duration.count();
                assert!(count >= previous);
                previous = count;
                std::thread::yield_now();
            }
        });
        let s = metrics.snapshot();
        assert_eq!(s.requests_total, 32_000);
        assert_eq!(s.upstream_requests, 32_000);
        assert_eq!(s.responses_2xx, 16_000);
        assert_eq!(s.responses_4xx, 16_000);
        assert_eq!(s.http_latency_count, 32_000);
        let mut result = String::new();
        metrics.http_request_duration.render(&mut result, "test");
        for (label, count) in [
            ("0.0001", 8000),
            ("0.00025", 16000),
            ("10", 24000),
            ("+Inf", 32000),
        ] {
            assert!(result.contains(&format!("test_bucket{{le=\"{label}\"}} {count}\n")));
        }
        assert!(result.contains("test_count 32000\n"));
        assert!(result.contains("test_sum 160001.616000\n"));
    }
    #[test]
    fn prometheus_labels_borrow_clean_names_and_keep_mapping() {
        assert!(matches!(
            sanitize_prom_label("a-1.b_C"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(sanitize_prom_label("a日/\n\"\\b"), "a_____b");
        let text = ServerMetrics::default().render_prometheus();
        assert!(text.len() > 4096);
        assert!(text.len() <= 12_288);
    }
}
