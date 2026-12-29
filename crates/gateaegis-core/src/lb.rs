//! Pluggable load balancing algorithms and active/passive health tracking for GateAegis upstreams.
//!
//! Implements four core load-balancing algorithms plus `backup` failover, `down` draining,
//! linear `slow_start_ms` weight ramping, sticky-cookie preferred endpoint pinning, and lock-free
//! atomic runtime pool mutation (Dynamic Upstream Admin API + DNS SRV service discovery):
//! - [`LbPolicyKind::WeightedRr`] — Smooth Weighted Round-Robin
//! - [`LbPolicyKind::P2cLeastRequests`] — Power of Two Choices + Least In-Flight Requests
//! - [`LbPolicyKind::PeakEwma`] — Latency-adaptive Peak EWMA (decayed RTT × `(in_flight + 1) / weight`)
//! - [`LbPolicyKind::ConsistentHash`] — Deterministic virtual-node consistent hash ring

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::inference::MAX_WORKERS_PER_POOL;

/// Supported load balancing policy kinds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LbPolicyKind {
    /// Smooth Weighted Round-Robin.
    WeightedRr,
    /// Power of Two Choices picking the lower in-flight request count (default).
    #[default]
    P2cLeastRequests,
    /// Latency-adaptive Peak EWMA with P2C sampling.
    PeakEwma,
    /// Deterministic consistent hashing (minimal remapping on endpoint changes).
    ConsistentHash,
}

/// Input key used by [`LbPolicyKind::ConsistentHash`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConsistentHashKey {
    /// Hash by normalized client IP address.
    ClientIp,
    /// Hash by normalized URL path (default).
    #[default]
    Path,
    /// Hash by a specific HTTP request header value (falls back to path when absent).
    Header {
        /// Lowercase HTTP header name.
        name: String,
    },
}

/// Static or dynamic endpoint specification inside an upstream cluster.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointSpec {
    /// Target `ip:port` or `hostname:port` string.
    pub address: String,
    /// Relative scheduling weight (`>= 1`).
    pub weight: u32,
    /// Only receive traffic when all primary (non-backup) endpoints are unavailable (Nginx `backup`).
    pub backup: bool,
    /// Administratively mark endpoint unavailable for new requests (Nginx `down`).
    pub down: bool,
    /// Linearly ramp effective weight from `1` up to `weight` over this duration in milliseconds
    /// after startup or recovery from unhealthy/`down` state (`0` disables slow start).
    pub slow_start_ms: u64,
}

impl Default for EndpointSpec {
    fn default() -> Self {
        Self {
            address: String::new(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        }
    }
}

/// Live status snapshot of a single upstream endpoint returned by the Admin API (`GET /upstreams`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct UpstreamEndpointStatus {
    /// Endpoint `ip:port` or `hostname:port` address.
    pub address: String,
    /// Configured base scheduling weight.
    pub weight: u32,
    /// Current effective weight after `slow_start_ms` ramp.
    pub effective_weight: u32,
    /// Whether this endpoint is marked `backup`.
    pub backup: bool,
    /// Whether this endpoint is administratively marked `down`.
    pub down: bool,
    /// Configured slow-start ramp duration in milliseconds.
    pub slow_start_ms: u64,
    /// Current active health probe state.
    pub active_healthy: bool,
    /// Whether this endpoint is currently inside passive ejection cooldown.
    pub passively_ejected: bool,
    /// Current in-flight request count.
    pub in_flight: usize,
    /// Cumulative number of statistical outlier ejections on this endpoint.
    #[serde(default)]
    pub outlier_ejections: u64,
}

/// Circuit breaker operational state for an upstream cluster.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerState {
    /// Normal operation; requests are admitted and error rates are monitored.
    #[default]
    Closed,
    /// Tripped; requests are rejected fast with `503 Service Unavailable`.
    Open,
    /// Cooldown elapsed; a bounded number of probe requests are admitted to test recovery.
    HalfOpen,
}

/// Reason a request was fast-rejected by a cluster [`CircuitBreaker`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CircuitBreakerRejectReason {
    /// Cluster circuit breaker is currently `Open` (or `HalfOpen` probe slots are full).
    Open,
    /// Cluster-wide `max_concurrent_requests` cap was reached.
    ConcurrencyCap,
}

/// Cluster-wide circuit breaker configuration (`[upstreams.circuit_breaker]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    /// Optional cluster-wide concurrent in-flight request cap (rejects fast with `503`).
    #[serde(default)]
    pub max_concurrent_requests: Option<usize>,
    /// Failure rate percentage (`1..=100`, default `50`) within `window_ms` that trips the
    /// circuit breaker to `Open`.
    #[serde(default = "default_cb_error_rate_percent")]
    pub error_rate_threshold_percent: u8,
    /// Minimum completed requests in `window_ms` before error-rate tripping can occur (default `20`).
    #[serde(default = "default_cb_min_requests")]
    pub min_requests: u32,
    /// Sliding observation window duration in milliseconds (default `10000`).
    #[serde(default = "default_cb_window_ms")]
    pub window_ms: u64,
    /// Duration in milliseconds the circuit remains `Open` before entering `HalfOpen` (default `15000`).
    #[serde(default = "default_cb_open_duration_ms")]
    pub open_duration_ms: u64,
    /// Number of successful probes in `HalfOpen` required to close the circuit (and max concurrent
    /// probes in `HalfOpen`; default `3`).
    #[serde(default = "default_cb_half_open_probes")]
    pub half_open_max_probes: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_requests: None,
            error_rate_threshold_percent: default_cb_error_rate_percent(),
            min_requests: default_cb_min_requests(),
            window_ms: default_cb_window_ms(),
            open_duration_ms: default_cb_open_duration_ms(),
            half_open_max_probes: default_cb_half_open_probes(),
        }
    }
}

const fn default_cb_error_rate_percent() -> u8 {
    50
}
const fn default_cb_min_requests() -> u32 {
    20
}
const fn default_cb_window_ms() -> u64 {
    10_000
}
const fn default_cb_open_duration_ms() -> u64 {
    15_000
}
const fn default_cb_half_open_probes() -> u32 {
    3
}

/// Statistical outlier detection configuration (`[upstreams.outlier_detection]`).
///
/// Ejects individual degraded endpoints based on rolling error rate and/or elevated mean latency
/// relative to healthy peers, strictly bounded by `max_ejection_percent`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutlierDetectionConfig {
    /// Per-endpoint sliding observation window in milliseconds (default `10000`).
    #[serde(default = "default_outlier_window_ms")]
    pub window_ms: u64,
    /// Minimum completed requests on an endpoint in the current window before evaluating
    /// statistical ejection (default `10`).
    #[serde(default = "default_outlier_min_requests")]
    pub min_requests: u32,
    /// Rolling error rate percentage (`0..=100`, default `50`; `0` disables error-rate ejection).
    #[serde(default = "default_outlier_error_rate_percent")]
    pub error_rate_threshold_percent: u8,
    /// Latency outlier multiplier in tenths of the cluster median mean latency (e.g. `25` = `2.5x`,
    /// `30` = `3.0x`; `0` disables latency-outlier ejection, default `0`). Requires at least 2
    /// endpoints with `min_requests` samples in the current window.
    #[serde(default)]
    pub latency_multiplier_tenths: u32,
    /// Minimum absolute endpoint mean latency in milliseconds before latency-outlier ejection can
    /// fire (default `50`).
    #[serde(default = "default_outlier_min_latency_ms")]
    pub min_latency_ms: u64,
    /// Cooldown duration in milliseconds for statistically ejected endpoints (default `15000`).
    #[serde(default = "default_outlier_eject_ms")]
    pub eject_duration_ms: u64,
}

impl Default for OutlierDetectionConfig {
    fn default() -> Self {
        Self {
            window_ms: default_outlier_window_ms(),
            min_requests: default_outlier_min_requests(),
            error_rate_threshold_percent: default_outlier_error_rate_percent(),
            latency_multiplier_tenths: 0,
            min_latency_ms: default_outlier_min_latency_ms(),
            eject_duration_ms: default_outlier_eject_ms(),
        }
    }
}

const fn default_outlier_window_ms() -> u64 {
    10_000
}
const fn default_outlier_min_requests() -> u32 {
    10
}
const fn default_outlier_error_rate_percent() -> u8 {
    50
}
const fn default_outlier_min_latency_ms() -> u64 {
    50
}
const fn default_outlier_eject_ms() -> u64 {
    15_000
}

const SLIDING_WINDOW_BUCKETS: usize = 10;

#[derive(Clone, Copy, Debug, Default)]
struct TimeBucket {
    id: u64,
    requests: u32,
    errors: u32,
    latency_us_sum: u64,
}

/// Synchronized fixed-memory sliding time-bucket aggregator (10 sub-buckets) eliminating
/// fixed-interval boundary cliff resets and cross-field atomic tearing.
#[derive(Clone, Debug)]
struct SlidingWindowBuckets {
    buckets: [TimeBucket; SLIDING_WINDOW_BUCKETS],
    initialized: bool,
}

impl Default for SlidingWindowBuckets {
    fn default() -> Self {
        Self {
            buckets: [TimeBucket::default(); SLIDING_WINDOW_BUCKETS],
            initialized: false,
        }
    }
}

impl SlidingWindowBuckets {
    fn bucket_width_ms(window_ms: u64) -> u64 {
        (window_ms.max(SLIDING_WINDOW_BUCKETS as u64) / (SLIDING_WINDOW_BUCKETS as u64)).max(1)
    }

    fn reset(&mut self) {
        self.buckets = [TimeBucket::default(); SLIDING_WINDOW_BUCKETS];
        self.initialized = false;
    }

    fn record(&mut self, now_ms: u64, window_ms: u64, ok: bool, latency_us: u64) {
        let width = Self::bucket_width_ms(window_ms);
        let cur_id = now_ms / width;
        #[allow(clippy::cast_possible_truncation)]
        let idx = (cur_id as usize) % SLIDING_WINDOW_BUCKETS;
        let slot = &mut self.buckets[idx];
        if !self.initialized || slot.id != cur_id {
            *slot = TimeBucket {
                id: cur_id,
                requests: 0,
                errors: 0,
                latency_us_sum: 0,
            };
            self.initialized = true;
        }
        slot.requests = slot.requests.saturating_add(1);
        if !ok {
            slot.errors = slot.errors.saturating_add(1);
        }
        slot.latency_us_sum = slot.latency_us_sum.saturating_add(latency_us);
    }

    fn totals(&self, now_ms: u64, window_ms: u64) -> (u32, u32, u64) {
        if !self.initialized {
            return (0, 0, 0);
        }
        let width = Self::bucket_width_ms(window_ms);
        let cur_id = now_ms / width;
        let mut reqs = 0u32;
        let mut errs = 0u32;
        let mut lat_sum = 0u64;
        for b in &self.buckets {
            if b.requests > 0 && cur_id >= b.id && cur_id - b.id < (SLIDING_WINDOW_BUCKETS as u64) {
                reqs = reqs.saturating_add(b.requests);
                errs = errs.saturating_add(b.errors);
                lat_sum = lat_sum.saturating_add(b.latency_us_sum);
            }
        }
        (reqs, errs, lat_sum)
    }
}

struct CircuitBreakerInner {
    state: CircuitBreakerState,
    window: SlidingWindowBuckets,
    opened_until_ms: u64,
    half_open_generation: u64,
    half_open_in_flight: u32,
    half_open_successes: u32,
    trips: u64,
}

/// Cluster-wide lock-light circuit breaker protecting upstream clusters from cascading failures.
pub struct CircuitBreaker {
    cfg: CircuitBreakerConfig,
    epoch: Instant,
    in_flight: AtomicUsize,
    inner: Mutex<CircuitBreakerInner>,
}

/// RAII permit acquired from [`CircuitBreaker::try_acquire`].
pub struct CircuitPermit {
    breaker: Arc<CircuitBreaker>,
    half_open_generation: Option<u64>,
    recorded: bool,
}

impl CircuitBreaker {
    /// Creates a new [`CircuitBreaker`] in the `Closed` state.
    pub fn new(cfg: CircuitBreakerConfig) -> Self {
        Self {
            cfg,
            epoch: Instant::now(),
            in_flight: AtomicUsize::new(0),
            inner: Mutex::new(CircuitBreakerInner {
                state: CircuitBreakerState::Closed,
                window: SlidingWindowBuckets::default(),
                opened_until_ms: 0,
                half_open_generation: 0,
                half_open_in_flight: 0,
                half_open_successes: 0,
                trips: 0,
            }),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns the current circuit breaker state (`Closed`, `Open`, or `HalfOpen`) and cumulative
    /// trip count.
    pub fn status(&self) -> (CircuitBreakerState, u64) {
        let now_ms = self.now_ms();
        let Ok(mut inner) = self.inner.lock() else {
            return (CircuitBreakerState::Closed, 0);
        };
        if inner.state == CircuitBreakerState::Open && now_ms >= inner.opened_until_ms {
            inner.state = CircuitBreakerState::HalfOpen;
            inner.half_open_generation = inner.half_open_generation.saturating_add(1);
            inner.half_open_in_flight = 0;
            inner.half_open_successes = 0;
        }
        (inner.state, inner.trips)
    }

    /// Returns current active in-flight request count tracked by this circuit breaker.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Attempts to admit one request through the cluster circuit breaker.
    pub fn try_acquire(self: &Arc<Self>) -> Result<CircuitPermit, CircuitBreakerRejectReason> {
        // 1. Check cluster-wide concurrency cap atomically.
        if let Some(max_conc) = self.cfg.max_concurrent_requests {
            let prev = self.in_flight.fetch_add(1, Ordering::AcqRel);
            if prev >= max_conc {
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                return Err(CircuitBreakerRejectReason::ConcurrencyCap);
            }
        } else {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
        }

        // 2. Check Closed / Open / HalfOpen state machine.
        let now_ms = self.now_ms();
        let Ok(mut inner) = self.inner.lock() else {
            return Ok(CircuitPermit {
                breaker: Arc::clone(self),
                half_open_generation: None,
                recorded: false,
            });
        };

        if inner.state == CircuitBreakerState::Open {
            if now_ms < inner.opened_until_ms {
                drop(inner);
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                return Err(CircuitBreakerRejectReason::Open);
            }
            inner.state = CircuitBreakerState::HalfOpen;
            inner.half_open_generation = inner.half_open_generation.saturating_add(1);
            inner.half_open_in_flight = 0;
            inner.half_open_successes = 0;
        }

        if inner.state == CircuitBreakerState::HalfOpen {
            let max_probes = self.cfg.half_open_max_probes.max(1);
            if inner.half_open_in_flight >= max_probes {
                drop(inner);
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                return Err(CircuitBreakerRejectReason::Open);
            }
            inner.half_open_in_flight = inner.half_open_in_flight.saturating_add(1);
            let probe_gen = inner.half_open_generation;
            return Ok(CircuitPermit {
                breaker: Arc::clone(self),
                half_open_generation: Some(probe_gen),
                recorded: false,
            });
        }

        Ok(CircuitPermit {
            breaker: Arc::clone(self),
            half_open_generation: None,
            recorded: false,
        })
    }

    fn record_outcome(&self, succeeded: bool, probe_generation: Option<u64>) {
        let now_ms = self.now_ms();
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };

        if let Some(probe_gen) = probe_generation {
            // Ignore probes belonging to an earlier HalfOpen cycle so stale completions never
            // corrupt the current HalfOpen counter or trip state.
            if inner.state != CircuitBreakerState::HalfOpen
                || inner.half_open_generation != probe_gen
            {
                return;
            }
            inner.half_open_in_flight = inner.half_open_in_flight.saturating_sub(1);
            if succeeded {
                inner.half_open_successes = inner.half_open_successes.saturating_add(1);
                if inner.half_open_successes >= self.cfg.half_open_max_probes.max(1) {
                    inner.state = CircuitBreakerState::Closed;
                    inner.window.reset();
                    inner.half_open_successes = 0;
                    inner.half_open_in_flight = 0;
                }
            } else {
                inner.state = CircuitBreakerState::Open;
                inner.opened_until_ms = now_ms.saturating_add(self.cfg.open_duration_ms.max(1));
                inner.half_open_successes = 0;
                inner.half_open_in_flight = 0;
                inner.trips = inner.trips.saturating_add(1);
            }
            return;
        }

        if inner.state != CircuitBreakerState::Closed {
            return;
        }

        inner
            .window
            .record(now_ms, self.cfg.window_ms, succeeded, 0);
        let (window_total, window_errors, _) = inner.window.totals(now_ms, self.cfg.window_ms);

        if window_total >= self.cfg.min_requests.max(1) {
            let errs_scaled = u64::from(window_errors).saturating_mul(100);
            let thresh_scaled = u64::from(window_total).saturating_mul(u64::from(
                self.cfg.error_rate_threshold_percent.clamp(1, 100),
            ));
            if errs_scaled >= thresh_scaled {
                inner.state = CircuitBreakerState::Open;
                inner.opened_until_ms = now_ms.saturating_add(self.cfg.open_duration_ms.max(1));
                inner.trips = inner.trips.saturating_add(1);
            }
        }
    }
}

impl CircuitPermit {
    /// Records whether the upstream request succeeded (`!5xx` & no transport error).
    pub fn record_outcome(&mut self, succeeded: bool) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        self.breaker
            .record_outcome(succeeded, self.half_open_generation);
    }

    /// Releases the permit without recording a success or failure outcome (for local pre-dial
    /// capability rejections such as HTTP/2 Extended CONNECT on an H1-only upstream).
    pub fn cancel(self) {}
}

impl Drop for CircuitPermit {
    fn drop(&mut self) {
        if let Some(probe_gen) = self.half_open_generation
            && !self.recorded
            && let Ok(mut inner) = self.breaker.inner.lock()
            && inner.state == CircuitBreakerState::HalfOpen
            && inner.half_open_generation == probe_gen
        {
            inner.half_open_in_flight = inner.half_open_in_flight.saturating_sub(1);
        }
        self.breaker.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Live status snapshot of an upstream cluster returned by `GET /upstreams`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct UpstreamSummary {
    /// Upstream cluster identifier.
    pub id: String,
    /// Current endpoints and live health/weight states.
    pub endpoints: Vec<UpstreamEndpointStatus>,
    /// Current cluster circuit breaker state, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker_state: Option<CircuitBreakerState>,
    /// Cumulative number of times the cluster circuit breaker has tripped to `Open`.
    #[serde(default)]
    pub circuit_breaker_trips: u64,
    /// Current adaptive admission and SLO status, when adaptive traffic control is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<crate::adaptive::AdaptiveStatus>,
}

/// Live upstream pool mutation accepted by the Admin API (`POST /upstreams/mutate`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpstreamMutationOp {
    /// Add a new backend endpoint to the upstream cluster without reloading.
    Add {
        /// Target `ip:port` or `hostname:port` address.
        address: String,
        /// Scheduling weight (`>= 1`, default `1`).
        #[serde(default = "default_mut_weight")]
        weight: u32,
        /// Mark as backup endpoint (default `false`).
        #[serde(default)]
        backup: bool,
        /// Mark as administratively down (default `false`).
        #[serde(default)]
        down: bool,
        /// Slow-start weight ramp duration in milliseconds (default `0`).
        #[serde(default)]
        slow_start_ms: u64,
    },
    /// Remove an existing backend endpoint from the upstream cluster (cannot remove the last one).
    Remove {
        /// Address of the endpoint to remove.
        address: String,
    },
    /// Update `weight`, `backup`, and/or `down` flags on an existing endpoint in place.
    Update {
        /// Address of the endpoint to update.
        address: String,
        /// Optional new scheduling weight (`>= 1`).
        #[serde(default)]
        weight: Option<u32>,
        /// Optional new `backup` flag.
        #[serde(default)]
        backup: Option<bool>,
        /// Optional new `down` flag.
        #[serde(default)]
        down: Option<bool>,
    },
}

const fn default_mut_weight() -> u32 {
    1
}

/// Passive health-checking / outlier ejection parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PassiveHealthPolicy {
    /// Consecutive transport / 5xx failures before ejecting an endpoint (`0` disables passive ejection).
    pub unhealthy_threshold: u32,
    /// Cooldown duration before allowing a half-open recovery request.
    pub eject_duration: Duration,
    /// Maximum percentage (`0..=100`, default `100`) of endpoints in the pool that may be
    /// passively ejected simultaneously (cluster panic protection).
    pub max_ejection_percent: u8,
    /// When `true`, return `None` (`503 Service Unavailable`) instead of failing open if every
    /// active-healthy endpoint is currently passively ejected.
    pub fail_closed: bool,
    /// Optional statistical outlier detection (sliding-window error-rate & latency-outlier
    /// ejection, bounded by `max_ejection_percent`).
    pub outlier_detection: Option<OutlierDetectionConfig>,
}

impl Default for PassiveHealthPolicy {
    fn default() -> Self {
        Self {
            unhealthy_threshold: 3,
            eject_duration: Duration::from_secs(10),
            max_ejection_percent: 100,
            fail_closed: false,
            outlier_detection: None,
        }
    }
}

/// Per-request context supplied to [`LoadBalancer::select`].
#[derive(Clone, Copy, Debug)]
pub struct LbSelectionKey<'a> {
    /// Client peer IP address string (for `ConsistentHashKey::ClientIp`).
    pub client_ip: &'a str,
    /// Canonical request path (for `ConsistentHashKey::Path` and fallback).
    pub path: &'a str,
    /// Optional extracted header value (for `ConsistentHashKey::Header`).
    pub header_value: Option<&'a str>,
}

/// Pluggable load balancer trait (extensible by library consumers).
pub trait LoadBalancer: Send + Sync + 'static {
    /// Selects a healthy endpoint index (excluding any indices listed in `excluded`), returning
    /// an RAII [`InFlightGuard`] that automatically tracks concurrency and updates EWMA / health.
    fn select(&self, key: &LbSelectionKey<'_>, excluded: &[usize]) -> Option<SelectedEndpoint>;
}

/// Selected upstream endpoint paired with its RAII in-flight guard.
pub struct SelectedEndpoint {
    /// Index of the selected endpoint within the current pool snapshot.
    pub index: usize,
    /// Configured `ip:port` or `hostname:port` address.
    pub address: String,
    /// RAII concurrency & telemetry guard.
    pub guard: InFlightGuard,
}

impl SelectedEndpoint {
    /// Constructs a [`SelectedEndpoint`] for custom [`LoadBalancer`] implementations registered
    /// via [`crate::ServerBuilder::with_load_balancer`].
    pub fn new_external(index: usize, address: impl Into<String>) -> Self {
        let addr = address.into();
        let ejection_lock = Arc::new(Mutex::new(()));
        let state = Arc::new(EndpointState::new(
            EndpointSpec {
                address: addr.clone(),
                weight: 1,
                ..EndpointSpec::default()
            },
            0,
            Arc::clone(&ejection_lock),
        ));
        state.in_flight.fetch_add(1, Ordering::AcqRel);
        Self {
            index,
            address: addr,
            guard: InFlightGuard {
                state,
                pool_endpoints: Arc::new(Vec::new()),
                ejection_lock,
                track_ewma: false,
                epoch: Instant::now(),
                passive: PassiveHealthPolicy {
                    unhealthy_threshold: 0,
                    ..PassiveHealthPolicy::default()
                },
                recorded: false,
                half_open_probe: false,
            },
        }
    }

    pub(crate) fn into_target(self) -> SelectedTarget {
        SelectedTarget {
            index: self.index,
            fail_open: false,
            guard: self.guard,
        }
    }
}

/// Internal selection borrows its address from the state already held by the guard.
pub(crate) struct SelectedTarget {
    fail_open: bool,
    pub index: usize,
    pub guard: InFlightGuard,
}

impl SelectedTarget {
    pub(crate) fn address(&self) -> &str {
        &self.guard.state.address
    }

    pub(crate) fn state(&self) -> &Arc<EndpointState> {
        &self.guard.state
    }

    fn into_owned(self) -> SelectedEndpoint {
        SelectedEndpoint {
            address: self.address().to_owned(),
            index: self.index,
            guard: self.guard,
        }
    }
}

/// Runtime atomic health, concurrency, slow-start, and Peak EWMA state for a single endpoint.
pub struct EndpointState {
    /// Configured endpoint address.
    pub address: String,
    /// Positive scheduling weight (`>= 1`).
    weight: AtomicU32,
    backup: AtomicBool,
    down: AtomicBool,
    slow_start_ms: u64,
    recovered_at_ms: AtomicU64,
    active_healthy: AtomicBool,
    active_failures: AtomicU32,
    active_successes: AtomicU32,
    passive_failures: AtomicU32,
    ejected_until_ms: AtomicU64,
    half_open_probing: AtomicBool,
    in_flight: AtomicUsize,
    /// Exponentially weighted RTT estimate in nanoseconds (initial optimistic baseline 1ms).
    ewma_nanos: AtomicU64,
    /// Timestamp (nanos since pool epoch) of the most recent EWMA update.
    ewma_stamp_nanos: AtomicU64,
    /// Synchronized sliding-bucket statistical outlier window (locked only when outlier detection
    /// is enabled).
    outlier_window: Mutex<SlidingWindowBuckets>,
    /// Shared cluster ejection lock synchronizing active probes, passive outcomes, and statistical
    /// outlier ejections.
    ejection_lock: Arc<Mutex<()>>,
    /// True while an active ejection was triggered by statistical outlier detection (prevents
    /// already-in-flight successes from prematurely clearing the outlier cooldown).
    ejected_by_outlier: AtomicBool,
    /// Cumulative statistical outlier ejections on this endpoint.
    outlier_ejections: AtomicU64,
}

impl EndpointState {
    fn new(spec: EndpointSpec, now_ms: u64, ejection_lock: Arc<Mutex<()>>) -> Self {
        Self {
            address: spec.address,
            weight: AtomicU32::new(spec.weight.max(1)),
            backup: AtomicBool::new(spec.backup),
            down: AtomicBool::new(spec.down),
            slow_start_ms: spec.slow_start_ms,
            recovered_at_ms: AtomicU64::new(now_ms),
            active_healthy: AtomicBool::new(true),
            active_failures: AtomicU32::new(0),
            active_successes: AtomicU32::new(0),
            passive_failures: AtomicU32::new(0),
            ejected_until_ms: AtomicU64::new(0),
            half_open_probing: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            ewma_nanos: AtomicU64::new(1_000_000), // 1ms initial baseline
            ewma_stamp_nanos: AtomicU64::new(0),
            outlier_window: Mutex::new(SlidingWindowBuckets::default()),
            ejection_lock,
            ejected_by_outlier: AtomicBool::new(false),
            outlier_ejections: AtomicU64::new(0),
        }
    }

    /// Returns the configured base scheduling weight (`>= 1`).
    pub fn configured_weight(&self) -> u32 {
        self.weight.load(Ordering::Acquire).max(1)
    }

    /// Returns the effective scheduling weight at `now_ms`, applying linear `slow_start_ms`
    /// ramping from `1..=weight`.
    pub fn effective_weight(&self, now_ms: u64) -> u32 {
        let base = self.configured_weight();
        if self.slow_start_ms == 0 || base <= 1 {
            return base;
        }
        let started = self.recovered_at_ms.load(Ordering::Acquire);
        let elapsed = now_ms.saturating_sub(started);
        if elapsed >= self.slow_start_ms {
            return base;
        }
        let span = u64::from(base - 1);
        let ramped = 1u64.saturating_add((span.saturating_mul(elapsed)) / self.slow_start_ms);
        u32::try_from(ramped).unwrap_or(base).clamp(1, base)
    }

    /// Returns `true` if this endpoint is marked `backup`.
    pub fn is_backup(&self) -> bool {
        self.backup.load(Ordering::Acquire)
    }

    /// Returns `true` if this endpoint is administratively marked `down`.
    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::Acquire)
    }

    /// Returns `true` if the endpoint passes `down`, active health, and passive outlier cooldown
    /// (excluding endpoints already undergoing a single half-open recovery probe).
    pub fn is_available(&self, now_ms: u64) -> bool {
        if self.is_down() || !self.active_healthy.load(Ordering::Acquire) {
            return false;
        }
        let ejected_until = self.ejected_until_ms.load(Ordering::Acquire);
        if ejected_until == 0 {
            return true;
        }
        now_ms >= ejected_until && !self.half_open_probing.load(Ordering::Acquire)
    }

    /// Attempts to claim the single half-open recovery probe slot if this endpoint is exiting
    /// passive ejection cooldown. Returns `Some(true)` if this caller owns the half-open probe
    /// flag, `Some(false)` if not ejected, or `None` if still ejected/probing.
    fn try_claim_half_open_probe(&self, now_ms: u64) -> Option<bool> {
        let ejected_until = self.ejected_until_ms.load(Ordering::Acquire);
        if ejected_until == 0 {
            return Some(false);
        }
        if now_ms < ejected_until {
            return None;
        }
        if self
            .half_open_probing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(true)
        } else {
            None
        }
    }

    /// Current active in-flight request count.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Current active health flag.
    pub fn is_active_healthy(&self) -> bool {
        self.active_healthy.load(Ordering::Acquire)
    }

    /// Records the outcome of an active health probe, restarting `slow_start_ms` when recovering
    /// from an unhealthy state.
    pub fn record_active_probe_at(
        &self,
        ok: bool,
        healthy_threshold: u32,
        unhealthy_threshold: u32,
        now_ms: u64,
    ) {
        if ok {
            self.active_failures.store(0, Ordering::Release);
            let succ = self.active_successes.fetch_add(1, Ordering::AcqRel) + 1;
            if succ >= healthy_threshold.max(1) {
                let was_healthy = self.active_healthy.swap(true, Ordering::AcqRel);
                if !was_healthy && self.slow_start_ms > 0 {
                    self.recovered_at_ms.store(now_ms, Ordering::Release);
                }
                // Serialize with statistical outlier ejection updates via the shared cluster lock
                // so a passing active health check can never race and wipe a brand-new outlier
                // ejection before its cooldown elapses.
                let _eject_guard = self.ejection_lock.lock().ok();
                let active_outlier_ejection = self.ejected_by_outlier.load(Ordering::Acquire)
                    && if now_ms == 0 {
                        self.ejected_until_ms.load(Ordering::Acquire) > 0
                    } else {
                        self.is_passively_ejected(now_ms)
                    };
                if !active_outlier_ejection {
                    self.ejected_until_ms.store(0, Ordering::Release);
                    self.ejected_by_outlier.store(false, Ordering::Release);
                    self.half_open_probing.store(false, Ordering::Release);
                }
                self.passive_failures.store(0, Ordering::Release);
            }
        } else {
            self.active_successes.store(0, Ordering::Release);
            let fail = self.active_failures.fetch_add(1, Ordering::AcqRel) + 1;
            if fail >= unhealthy_threshold.max(1) {
                self.active_healthy.store(false, Ordering::Release);
            }
        }
    }

    /// Records the outcome of an active health probe.
    pub fn record_active_probe(&self, ok: bool, healthy_threshold: u32, unhealthy_threshold: u32) {
        self.record_active_probe_at(ok, healthy_threshold, unhealthy_threshold, 0);
    }

    /// Computes Peak EWMA load score (lower is better).
    #[allow(clippy::cast_precision_loss)]
    fn peak_ewma_score(&self, now_nanos: u64, now_ms: u64) -> f64 {
        // Decay constant tau = 10 seconds (standard Linkerd/Finagle Peak EWMA).
        const TAU_NS: f64 = 10_000_000_000.0;
        let raw_ewma = self.ewma_nanos.load(Ordering::Acquire);
        let stamp = self.ewma_stamp_nanos.load(Ordering::Acquire);
        let dt_ns = now_nanos.saturating_sub(stamp);
        let decay = (-((dt_ns as f64) / TAU_NS)).exp();
        let decayed = ((raw_ewma as f64) * decay).max(100_000.0); // floor 0.1ms
        let inflight = (self.in_flight.load(Ordering::Acquire) + 1) as f64;
        let weight = f64::from(self.effective_weight(now_ms));
        (decayed * inflight) / weight
    }

    #[allow(clippy::cast_precision_loss)]
    fn update_ewma(&self, rtt_nanos: u64, now_nanos: u64) {
        const TAU_NS: f64 = 10_000_000_000.0;
        let clamped_rtt = rtt_nanos.clamp(100_000, 60_000_000_000);
        let prev_stamp = self.ewma_stamp_nanos.swap(now_nanos, Ordering::AcqRel);
        let prev_ewma = self.ewma_nanos.load(Ordering::Acquire);
        let dt = now_nanos.saturating_sub(prev_stamp) as f64;
        let weight = (-dt / TAU_NS).exp();
        let next = (prev_ewma as f64) * weight + (clamped_rtt as f64) * (1.0 - weight);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let next_u64 = (next.max(100_000.0) as u64).min(60_000_000_000);
        self.ewma_nanos.store(next_u64, Ordering::Release);
    }

    /// Returns `true` if this endpoint is currently inside a passive ejection cooldown window.
    pub fn is_passively_ejected(&self, now_ms: u64) -> bool {
        let until = self.ejected_until_ms.load(Ordering::Acquire);
        until > 0 && now_ms < until
    }

    /// Returns cumulative statistical outlier ejections on this endpoint.
    pub fn outlier_ejections(&self) -> u64 {
        self.outlier_ejections.load(Ordering::Relaxed)
    }

    fn can_eject_more(
        &self,
        now_ms: u64,
        max_ejection_percent: u8,
        pool_endpoints: &[Arc<Self>],
    ) -> bool {
        let total = pool_endpoints.len();
        if total == 0 || max_ejection_percent == 0 {
            return false;
        }
        let max_allowed = (total * usize::from(max_ejection_percent.min(100))) / 100;
        if max_allowed == 0 {
            return false;
        }
        let currently_ejected = pool_endpoints
            .iter()
            .filter(|ep| !std::ptr::eq(ep.as_ref(), self) && ep.is_passively_ejected(now_ms))
            .count();
        currently_ejected < max_allowed
    }

    #[allow(clippy::too_many_arguments)]
    fn record_statistical_outlier(
        &self,
        elapsed: Duration,
        ok: bool,
        now_ms: u64,
        cfg: OutlierDetectionConfig,
        max_ejection_percent: u8,
        pool_endpoints: &[Arc<Self>],
        ejection_lock: &Mutex<()>,
    ) {
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let (reqs, errs, lat_sum) = {
            let Ok(mut win) = self.outlier_window.lock() else {
                return;
            };
            win.record(now_ms, cfg.window_ms, ok, elapsed_us);
            win.totals(now_ms, cfg.window_ms)
        };

        let min_reqs = cfg.min_requests.max(1);
        if reqs < min_reqs {
            return;
        }

        let mut should_eject = false;

        // 1. Sliding-window error-rate outlier check.
        if cfg.error_rate_threshold_percent > 0 {
            let err_scaled = u64::from(errs).saturating_mul(100);
            let thresh_scaled = u64::from(reqs)
                .saturating_mul(u64::from(cfg.error_rate_threshold_percent.min(100)));
            if err_scaled >= thresh_scaled {
                should_eject = true;
            }
        }

        // 2. Relative latency outlier check against peer median mean latency (excluding self so
        //    even a 2-endpoint cluster detects a degraded slow peer cleanly).
        if !should_eject && cfg.latency_multiplier_tenths >= 10 {
            let my_mean_us = lat_sum / u64::from(reqs);
            let min_lat_us = cfg.min_latency_ms.saturating_mul(1_000);
            if my_mean_us >= min_lat_us {
                let mut peer_means: Vec<u64> = Vec::with_capacity(pool_endpoints.len());
                for ep in pool_endpoints {
                    if std::ptr::eq(ep.as_ref(), self) {
                        continue;
                    }
                    let Ok(win) = ep.outlier_window.lock() else {
                        continue;
                    };
                    let (ep_reqs, _, ep_lat) = win.totals(now_ms, cfg.window_ms);
                    if ep_reqs >= min_reqs {
                        peer_means.push(ep_lat / u64::from(ep_reqs));
                    }
                }
                if !peer_means.is_empty() {
                    peer_means.sort_unstable();
                    let mid = peer_means.len() / 2;
                    let median_us = if peer_means.len() % 2 == 1 {
                        peer_means[mid]
                    } else {
                        peer_means[mid - 1].saturating_add(peer_means[mid]) / 2
                    }
                    .max(1);
                    let lhs = u128::from(my_mean_us).saturating_mul(10);
                    let rhs = u128::from(median_us)
                        .saturating_mul(u128::from(cfg.latency_multiplier_tenths));
                    if lhs >= rhs {
                        should_eject = true;
                    }
                }
            }
        }

        if should_eject {
            let _guard = ejection_lock.lock().ok();
            if self.can_eject_more(now_ms, max_ejection_percent, pool_endpoints) {
                let until = now_ms.saturating_add(cfg.eject_duration_ms.max(100));
                let prev = self.ejected_until_ms.load(Ordering::Acquire);
                if until > prev {
                    self.ejected_by_outlier.store(true, Ordering::Release);
                    self.ejected_until_ms.store(until, Ordering::Release);
                    self.outlier_ejections.fetch_add(1, Ordering::Relaxed);
                }
                // Reset window so recovery probes start with a clean statistical slate.
                if let Ok(mut win) = self.outlier_window.lock() {
                    win.reset();
                }
            }
        }
    }

    fn record_passive_outcome(
        &self,
        ok: bool,
        now_ms: u64,
        policy: PassiveHealthPolicy,
        was_half_open_probe: bool,
        pool_endpoints: &[Arc<Self>],
    ) {
        if ok {
            self.passive_failures.store(0, Ordering::Release);
            // Do not allow an already-in-flight success to clear an active statistical outlier
            // ejection before its cooldown elapses; only a post-cooldown half-open probe clears it.
            if !was_half_open_probe
                && self.ejected_by_outlier.load(Ordering::Acquire)
                && self.is_passively_ejected(now_ms)
            {
                return;
            }
            let was_ejected = self.ejected_until_ms.swap(0, Ordering::AcqRel) > 0;
            self.ejected_by_outlier.store(false, Ordering::Release);
            if (was_ejected || was_half_open_probe) && self.slow_start_ms > 0 {
                self.recovered_at_ms.store(now_ms, Ordering::Release);
            }
            if was_half_open_probe {
                self.half_open_probing.store(false, Ordering::Release);
            }
            return;
        }
        let outlier_active = self.ejected_by_outlier.load(Ordering::Acquire);
        let passive_enabled = policy.unhealthy_threshold > 0 && policy.max_ejection_percent > 0;
        if !(passive_enabled || was_half_open_probe && outlier_active) {
            if was_half_open_probe {
                self.half_open_probing.store(false, Ordering::Release);
            }
            return;
        }
        let eject_ms = u64::try_from(policy.eject_duration.as_millis()).unwrap_or(10_000);
        let outlier_eject_ms = policy
            .outlier_detection
            .map_or(eject_ms, |c| c.eject_duration_ms.max(100));
        let max_pct = policy.max_ejection_percent;
        let can_eject_more = || -> bool {
            let total = pool_endpoints.len();
            if total == 0 || max_pct == 0 {
                return false;
            }
            let max_allowed = (total * usize::from(max_pct.min(100))) / 100;
            if max_allowed == 0 {
                return false;
            }
            let currently_ejected = pool_endpoints
                .iter()
                .filter(|ep| !std::ptr::eq(ep.as_ref(), self) && ep.is_passively_ejected(now_ms))
                .count();
            currently_ejected < max_allowed
        };

        if was_half_open_probe {
            // Single half-open probe failed: extend ejection cooldown if cluster ejection cap permits.
            // Preserve the outlier ejection duration when re-ejecting an outlier-ejected endpoint.
            let probe_eject_ms = if outlier_active {
                if passive_enabled {
                    outlier_eject_ms.max(eject_ms)
                } else {
                    outlier_eject_ms
                }
            } else {
                eject_ms
            };
            if can_eject_more() {
                self.ejected_until_ms
                    .fetch_max(now_ms.saturating_add(probe_eject_ms), Ordering::AcqRel);
            } else {
                self.ejected_until_ms.store(0, Ordering::Release);
                self.ejected_by_outlier.store(false, Ordering::Release);
            }
            self.half_open_probing.store(false, Ordering::Release);
            self.passive_failures.store(0, Ordering::Release);
            return;
        }
        if !passive_enabled {
            return;
        }
        let fails = self.passive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if fails >= policy.unhealthy_threshold {
            if can_eject_more() {
                // Never shorten an active longer statistical outlier ejection cooldown.
                self.ejected_until_ms
                    .fetch_max(now_ms.saturating_add(eject_ms), Ordering::AcqRel);
            }
            self.passive_failures.store(0, Ordering::Release);
        }
    }
}

/// Cancel-safe RAII guard decrementing an endpoint's `in_flight` counter on drop.
pub struct InFlightGuard {
    state: Arc<EndpointState>,
    pool_endpoints: Arc<Vec<Arc<EndpointState>>>,
    ejection_lock: Arc<Mutex<()>>,
    track_ewma: bool,
    epoch: Instant,
    passive: PassiveHealthPolicy,
    recorded: bool,
    half_open_probe: bool,
}

impl InFlightGuard {
    /// Records the request's RTT and success/failure outcome into Peak EWMA and passive health.
    pub fn record_outcome(&mut self, elapsed: Duration, succeeded: bool) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        if self.track_ewma {
            let now = self.epoch.elapsed();
            let now_nanos = u64::try_from(now.as_nanos()).unwrap_or(u64::MAX);
            // Penalize failures with a high synthetic latency sample so Peak EWMA steers away quickly.
            let rtt_ns = if succeeded {
                u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
            } else {
                u64::try_from(elapsed.as_nanos())
                    .unwrap_or(1_000_000_000)
                    .max(2_000_000_000)
            };
            self.state.update_ewma(rtt_ns, now_nanos);
        }
        // Fast path: healthy success on a non-ejected endpoint skips `Instant::elapsed()` & mutexes
        // when statistical outlier detection is not configured!
        if succeeded
            && self.passive.outlier_detection.is_none()
            && !self.half_open_probe
            && self.state.passive_failures.load(Ordering::Relaxed) == 0
            && self.state.ejected_until_ms.load(Ordering::Relaxed) == 0
        {
            return;
        }
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Serialize passive ejection cap checks AND outlier-ejection flag checks so concurrent
        // failures cannot exceed `max_ejection_percent` and concurrent successes cannot race with
        // `record_statistical_outlier` setting `ejected_by_outlier` + `ejected_until_ms`.
        {
            let needs_lock = !succeeded
                || self.half_open_probe
                || self.passive.outlier_detection.is_some()
                || self.state.ejected_until_ms.load(Ordering::Acquire) > 0;
            let _eject_guard = if needs_lock {
                self.ejection_lock.lock().ok()
            } else {
                None
            };
            self.state.record_passive_outcome(
                succeeded,
                now_ms,
                self.passive,
                self.half_open_probe,
                &self.pool_endpoints,
            );
        }
        if let Some(outlier_cfg) = self.passive.outlier_detection {
            self.state.record_statistical_outlier(
                elapsed,
                succeeded,
                now_ms,
                outlier_cfg,
                self.passive.max_ejection_percent,
                &self.pool_endpoints,
                &self.ejection_lock,
            );
        }
        self.half_open_probe = false;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.half_open_probe {
            self.state.half_open_probing.store(false, Ordering::Release);
        }
        self.state.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PoolSnapshot {
    endpoints: Arc<Vec<Arc<EndpointState>>>,
    /// Smooth Weighted Round-Robin current weights (lock held only for O(N) integer ops, never across `.await`).
    wrr_currents: Mutex<Vec<i64>>,
    /// Sorted virtual-node ring `(hash, endpoint_index)` for `ConsistentHash`.
    ring: Vec<(u64, usize)>,
}

impl PoolSnapshot {
    fn build(policy: LbPolicyKind, states: Vec<Arc<EndpointState>>) -> Self {
        let wrr_currents = Mutex::new(if policy == LbPolicyKind::WeightedRr && states.len() > 1 {
            vec![0i64; states.len()]
        } else {
            Vec::new()
        });
        let ring = if policy == LbPolicyKind::ConsistentHash {
            build_consistent_ring(&states)
        } else {
            Vec::new()
        };
        Self {
            endpoints: Arc::new(states),
            wrr_currents,
            ring,
        }
    }
}

/// Standard multi-algorithm load balancer pool for an upstream cluster with lock-free hot-path
/// selection and atomic live mutation (`add`/`remove`/`update`/`replace`).
pub struct UpstreamPool {
    policy: LbPolicyKind,
    hash_key: ConsistentHashKey,
    inner: ArcSwap<PoolSnapshot>,
    mutate_lock: Mutex<()>,
    ejection_lock: Arc<Mutex<()>>,
    passive: PassiveHealthPolicy,
    epoch: Instant,
    /// Lock-free splitmix64 PRNG state for P2C sampling.
    rng_state: AtomicU64,
}

impl UpstreamPool {
    /// Constructs a new [`UpstreamPool`] for `endpoints`.
    pub fn new(
        policy: LbPolicyKind,
        hash_key: ConsistentHashKey,
        endpoints: Vec<EndpointSpec>,
        passive: PassiveHealthPolicy,
    ) -> Self {
        let epoch = Instant::now();
        let ejection_lock = Arc::new(Mutex::new(()));
        let states: Vec<Arc<EndpointState>> = endpoints
            .into_iter()
            .map(|spec| Arc::new(EndpointState::new(spec, 0, Arc::clone(&ejection_lock))))
            .collect();
        let snap = PoolSnapshot::build(policy, states);
        Self {
            policy,
            hash_key,
            inner: ArcSwap::from_pointee(snap),
            mutate_lock: Mutex::new(()),
            ejection_lock,
            passive,
            epoch,
            rng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }

    /// Returns the configured load balancing algorithm.
    pub const fn policy(&self) -> LbPolicyKind {
        self.policy
    }

    /// Returns milliseconds elapsed since pool construction (used for active health recovery
    /// `slow_start_ms` timestamps).
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns a snapshot of all current endpoint states (for active health-checking and observability).
    pub fn endpoints(&self) -> Arc<Vec<Arc<EndpointState>>> {
        Arc::clone(&self.inner.load().endpoints)
    }

    /// Returns live status summaries for all endpoints in this pool.
    pub fn list_endpoint_statuses(&self) -> Vec<UpstreamEndpointStatus> {
        let now_ms = self.now_ms();
        let snap = self.inner.load();
        snap.endpoints
            .iter()
            .map(|ep| UpstreamEndpointStatus {
                address: ep.address.clone(),
                weight: ep.configured_weight(),
                effective_weight: ep.effective_weight(now_ms),
                backup: ep.is_backup(),
                down: ep.is_down(),
                slow_start_ms: ep.slow_start_ms,
                active_healthy: ep.is_active_healthy(),
                passively_ejected: ep.is_passively_ejected(now_ms),
                in_flight: ep.in_flight(),
                outlier_ejections: ep.outlier_ejections(),
            })
            .collect()
    }

    /// Atomically adds a new endpoint to the live pool without reloading configuration.
    pub fn add_endpoint(&self, spec: EndpointSpec) -> Result<(), Error> {
        let trimmed = spec.address.trim();
        if trimmed.is_empty()
            || trimmed.len() > 260
            || trimmed.contains(char::is_whitespace)
            || !trimmed.contains(':')
        {
            return Err(Error::ConfigValidation(format!(
                "endpoint address '{}' must be a valid host:port or ip:port",
                spec.address
            )));
        }
        if spec.weight == 0 {
            return Err(Error::ConfigValidation(
                "endpoint weight must be >= 1".into(),
            ));
        }
        let _guard = self
            .mutate_lock
            .lock()
            .map_err(|_| Error::Admin("upstream pool mutation lock poisoned".into()))?;
        let current = self.inner.load();
        if current.endpoints.len() >= 1024 {
            return Err(Error::ConfigValidation(
                "upstream pool endpoint capacity limit (1024) reached".into(),
            ));
        }
        if current.endpoints.iter().any(|e| e.address == spec.address) {
            return Err(Error::ConfigValidation(format!(
                "endpoint '{}' already exists in upstream pool",
                spec.address
            )));
        }
        let mut next = Vec::with_capacity(current.endpoints.len() + 1);
        next.extend(current.endpoints.iter().cloned());
        next.push(Arc::new(EndpointState::new(
            spec,
            self.now_ms(),
            Arc::clone(&self.ejection_lock),
        )));
        self.inner
            .store(Arc::new(PoolSnapshot::build(self.policy, next)));
        Ok(())
    }

    /// Atomically removes an endpoint from the live pool (refuses to empty the pool).
    pub fn remove_endpoint(&self, address: &str) -> Result<(), Error> {
        let _guard = self
            .mutate_lock
            .lock()
            .map_err(|_| Error::Admin("upstream pool mutation lock poisoned".into()))?;
        let current = self.inner.load();
        let next: Vec<Arc<EndpointState>> = current
            .endpoints
            .iter()
            .filter(|e| e.address != address)
            .cloned()
            .collect();
        if next.len() == current.endpoints.len() {
            return Err(Error::ConfigValidation(format!(
                "endpoint '{address}' not found in upstream pool"
            )));
        }
        if next.is_empty() {
            return Err(Error::ConfigValidation(
                "cannot remove the last remaining endpoint from an upstream pool".into(),
            ));
        }
        self.inner
            .store(Arc::new(PoolSnapshot::build(self.policy, next)));
        Ok(())
    }

    /// Updates `weight`, `backup`, and/or `down` flags on an existing endpoint in place.
    pub fn update_endpoint(
        &self,
        address: &str,
        weight: Option<u32>,
        backup: Option<bool>,
        down: Option<bool>,
    ) -> Result<(), Error> {
        if weight == Some(0) {
            return Err(Error::ConfigValidation(
                "endpoint weight must be >= 1".into(),
            ));
        }
        let _guard = self
            .mutate_lock
            .lock()
            .map_err(|_| Error::Admin("upstream pool mutation lock poisoned".into()))?;
        let current = self.inner.load();
        let Some(ep) = current.endpoints.iter().find(|e| e.address == address) else {
            return Err(Error::ConfigValidation(format!(
                "endpoint '{address}' not found in upstream pool"
            )));
        };
        let mut weight_changed = false;
        if let Some(w) = weight {
            let prev = ep.weight.swap(w.max(1), Ordering::AcqRel);
            weight_changed = prev != w.max(1);
        }
        if let Some(b) = backup {
            ep.backup.store(b, Ordering::Release);
        }
        if let Some(d) = down {
            let was_down = ep.down.swap(d, Ordering::AcqRel);
            if was_down && !d && ep.slow_start_ms > 0 {
                ep.recovered_at_ms.store(self.now_ms(), Ordering::Release);
            }
        }
        if weight_changed && self.policy == LbPolicyKind::ConsistentHash {
            let next: Vec<Arc<EndpointState>> = current.endpoints.iter().cloned().collect();
            self.inner
                .store(Arc::new(PoolSnapshot::build(self.policy, next)));
        }
        Ok(())
    }

    /// Replaces the pool's endpoint set atomically (used by DNS SRV discovery refresh),
    /// preserving live health/EWMA state for endpoints whose address remains unchanged.
    /// Does nothing if `specs` is empty (fail-safe against transient empty DNS responses).
    pub fn replace_endpoints(&self, specs: Vec<EndpointSpec>) {
        if specs.is_empty() {
            return;
        }
        let Ok(_guard) = self.mutate_lock.lock() else {
            return;
        };
        let current = self.inner.load();
        let existing: HashMap<&str, &Arc<EndpointState>> = current
            .endpoints
            .iter()
            .map(|e| (e.address.as_str(), e))
            .collect();
        let now_ms = self.now_ms();
        let mut next = Vec::with_capacity(specs.len());
        for spec in specs {
            if let Some(old) = existing.get(spec.address.as_str()) {
                old.weight.store(spec.weight.max(1), Ordering::Release);
                old.backup.store(spec.backup, Ordering::Release);
                old.down.store(spec.down, Ordering::Release);
                next.push(Arc::clone(old));
            } else {
                next.push(Arc::new(EndpointState::new(
                    spec,
                    now_ms,
                    Arc::clone(&self.ejection_lock),
                )));
            }
        }
        self.inner
            .store(Arc::new(PoolSnapshot::build(self.policy, next)));
    }

    /// Returns the configured consistent-hash key extractor.
    pub fn consistent_hash_key(&self) -> &ConsistentHashKey {
        &self.hash_key
    }

    /// Selects a healthy endpoint, honoring an optional HMAC-verified sticky cookie address
    /// (`preferred_addr`) if that endpoint is currently healthy and not excluded.
    pub fn select_preferred(
        &self,
        preferred_addr: Option<&str>,
        key: &LbSelectionKey<'_>,
        excluded: &[usize],
    ) -> Option<SelectedEndpoint> {
        self.select_target(preferred_addr, key, excluded)
            .map(SelectedTarget::into_owned)
    }

    /// Claims ONLY the explicitly preferred endpoint if present, available, and not excluded.
    /// Does NOT fall back to the built-in load balancer so callers with a custom `LoadBalancer`
    /// can delegate fallback selection to the custom policy.
    pub(crate) fn select_preferred_only(
        &self,
        preferred_addr: &str,
        excluded: &[usize],
    ) -> Option<SelectedTarget> {
        let snap = self.inner.load();
        let now_ms = self.now_ms();
        if let Some((idx, ep)) = snap
            .endpoints
            .iter()
            .enumerate()
            .find(|(idx, e)| !excluded.contains(idx) && e.address == preferred_addr)
            && ep.is_available(now_ms)
            && let Some(half_open_probe) = ep.try_claim_half_open_probe(now_ms)
        {
            return Some(self.claim(&snap, idx, half_open_probe));
        }
        None
    }

    pub(crate) fn select_target(
        &self,
        preferred_addr: Option<&str>,
        key: &LbSelectionKey<'_>,
        excluded: &[usize],
    ) -> Option<SelectedTarget> {
        let snap = self.inner.load();
        let now_ms = self.now_ms();

        if let Some(pref) = preferred_addr
            && let Some((idx, ep)) = snap
                .endpoints
                .iter()
                .enumerate()
                .find(|(idx, e)| !excluded.contains(idx) && e.address == pref)
            && ep.is_available(now_ms)
            && let Some(half_open_probe) = ep.try_claim_half_open_probe(now_ms)
        {
            return Some(self.claim(&snap, idx, half_open_probe));
        }
        self.select_from_snapshot(&snap, key, excluded, now_ms)
    }

    /// Selects from the same primary/backup tier and with the same weighted P2C baseline.
    /// The ranking callback sees only the caller's authorized, currently available workers.
    pub(crate) fn select_ranked_p2c(
        &self,
        authorized: impl Fn(&Arc<EndpointState>) -> bool,
        mut rank: impl FnMut(&[Arc<EndpointState>], &[usize], usize, u64) -> usize,
    ) -> Option<SelectedTarget> {
        if self.policy != LbPolicyKind::P2cLeastRequests {
            return None;
        }
        let snap = self.inner.load();
        let now_ms = self.now_ms();
        let mut scratch = [0; MAX_WORKERS_PER_POOL];
        let mut len = 0;
        for backup in [false, true] {
            for index in Self::available_in_tier(&snap, &[], now_ms, backup, &authorized) {
                // Exceeding the configured worker limit is a caller error. Never rank a subset.
                *scratch.get_mut(len)? = index;
                len += 1;
            }
            if len != 0 {
                break;
            }
        }
        if len == 0 && !self.passive.fail_closed {
            // Keep passive fail-open on the baseline, never ranking ejected workers.
            let candidates =
                Self::fail_open_candidates(&snap, &[], authorized, MAX_WORKERS_PER_POOL + 1);
            if candidates.len() > MAX_WORKERS_PER_POOL {
                return None;
            }
            let index = self.select_p2c_least_requests(&snap, &candidates, now_ms)?;
            let mut target = self.claim(&snap, index, false);
            target.fail_open = true;
            return Some(target);
        }
        let candidates = &scratch[..len];
        let baseline = self.select_p2c_least_requests(&snap, candidates, now_ms)?;
        let ranked = rank(&snap.endpoints, candidates, baseline, now_ms);
        for index in [ranked, baseline] {
            if candidates.contains(&index)
                && let Some(state) = snap.endpoints.get(index)
                && state.is_available(now_ms)
                && let Some(half_open_probe) = state.try_claim_half_open_probe(now_ms)
            {
                return Some(self.claim(&snap, index, half_open_probe));
            }
        }
        None
    }

    /// Revalidates a ranked choice against the live endpoint set immediately before dispatch.
    pub(crate) fn ranked_target_available(
        &self,
        target: &SelectedTarget,
        authorized: impl Fn(&Arc<EndpointState>) -> bool,
    ) -> bool {
        let state = target.state();
        let now_ms = self.now_ms();
        if state.is_down() || !state.is_active_healthy() || !authorized(state) {
            return false;
        }
        // A peer's recovery affects the next selection, not an already claimed
        // backup or fail-open target. Only the selected worker is revalidated.
        let snap = self.inner.load();
        if !snap.endpoints.iter().any(|ep| Arc::ptr_eq(ep, state)) {
            return false;
        }
        if target.guard.half_open_probe {
            return now_ms >= state.ejected_until_ms.load(Ordering::Acquire);
        }
        state.is_available(now_ms) || (target.fail_open && !self.passive.fail_closed)
    }

    fn claim(&self, snap: &PoolSnapshot, index: usize, half_open_probe: bool) -> SelectedTarget {
        let state = Arc::clone(&snap.endpoints[index]);
        state.in_flight.fetch_add(1, Ordering::AcqRel);
        SelectedTarget {
            index,
            fail_open: false,
            guard: InFlightGuard {
                state,
                pool_endpoints: Arc::clone(&snap.endpoints),
                ejection_lock: Arc::clone(&self.ejection_lock),
                track_ewma: self.policy == LbPolicyKind::PeakEwma,
                epoch: self.epoch,
                passive: self.passive,
                recorded: false,
                half_open_probe,
            },
        }
    }

    fn next_random(&self) -> u64 {
        let prev = self
            .rng_state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        let mut z = prev.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn candidate_indices(
        &self,
        snap: &PoolSnapshot,
        excluded: &[usize],
        now_ms: u64,
    ) -> Vec<usize> {
        let candidates = Self::available_candidate_indices(snap, excluded, now_ms, |_| true);
        if candidates.is_empty() && !self.passive.fail_closed {
            return Self::fail_open_candidates(snap, excluded, |_| true, usize::MAX);
        }
        candidates
    }

    // Relax only passive ejection. Prefer non-probing endpoints, then primary over backup.
    fn fail_open_candidates(
        snap: &PoolSnapshot,
        excluded: &[usize],
        authorized: impl Fn(&Arc<EndpointState>) -> bool,
        limit: usize,
    ) -> Vec<usize> {
        for include_probing in [false, true] {
            for backup in [false, true] {
                let candidates: Vec<_> = snap
                    .endpoints
                    .iter()
                    .enumerate()
                    .filter(|(idx, ep)| {
                        !excluded.contains(idx)
                            && ep.is_backup() == backup
                            && !ep.is_down()
                            && ep.is_active_healthy()
                            && (include_probing || !ep.half_open_probing.load(Ordering::Acquire))
                            && authorized(ep)
                    })
                    .map(|(idx, _)| idx)
                    .take(limit)
                    .collect();
                if !candidates.is_empty() {
                    return candidates;
                }
            }
        }
        Vec::new()
    }

    fn available_candidate_indices(
        snap: &PoolSnapshot,
        excluded: &[usize],
        now_ms: u64,
        authorized: impl Fn(&Arc<EndpointState>) -> bool,
    ) -> Vec<usize> {
        for backup in [false, true] {
            let candidates: Vec<_> =
                Self::available_in_tier(snap, excluded, now_ms, backup, &authorized).collect();
            if !candidates.is_empty() {
                return candidates;
            }
        }
        Vec::new()
    }

    fn available_in_tier<'a>(
        snap: &'a PoolSnapshot,
        excluded: &'a [usize],
        now_ms: u64,
        backup: bool,
        authorized: &'a impl Fn(&Arc<EndpointState>) -> bool,
    ) -> impl Iterator<Item = usize> + 'a {
        snap.endpoints
            .iter()
            .enumerate()
            .filter(move |(index, endpoint)| {
                !excluded.contains(index)
                    && endpoint.is_backup() == backup
                    && endpoint.is_available(now_ms)
                    && authorized(endpoint)
            })
            .map(|(index, _)| index)
    }

    fn select_smooth_wrr(snap: &PoolSnapshot, candidates: &[usize], now_ms: u64) -> Option<usize> {
        let Ok(mut currents) = snap.wrr_currents.lock() else {
            return candidates.first().copied();
        };
        let mut total_weight: i64 = 0;
        let mut best_idx = None;
        let mut best_val = i64::MIN;

        for &idx in candidates {
            let w = i64::from(snap.endpoints[idx].effective_weight(now_ms));
            total_weight = total_weight.saturating_add(w);
            currents[idx] = currents[idx].saturating_add(w);
            if currents[idx] > best_val {
                best_val = currents[idx];
                best_idx = Some(idx);
            }
        }
        if let Some(chosen) = best_idx {
            currents[chosen] = currents[chosen].saturating_sub(total_weight);
        }
        best_idx
    }

    fn pick_two_distinct(&self, candidates: &[usize]) -> (usize, usize) {
        let len = candidates.len();
        let a_pos = usize::try_from(self.next_random() % (len as u64)).unwrap_or(0);
        let mut b_pos = usize::try_from(self.next_random() % ((len - 1) as u64)).unwrap_or(0);
        if b_pos >= a_pos {
            b_pos += 1;
        }
        (candidates[a_pos], candidates[b_pos])
    }

    fn select_p2c_least_requests(
        &self,
        snap: &PoolSnapshot,
        candidates: &[usize],
        now_ms: u64,
    ) -> Option<usize> {
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }
        let (a, b) = self.pick_two_distinct(candidates);
        let ep_a = &snap.endpoints[a];
        let ep_b = &snap.endpoints[b];
        // Weighted in-flight comparison: `(in_flight_a + 1) * weight_b` vs `(in_flight_b + 1) * weight_a`.
        let load_a = (ep_a.in_flight() as u128 + 1) * u128::from(ep_b.effective_weight(now_ms));
        let load_b = (ep_b.in_flight() as u128 + 1) * u128::from(ep_a.effective_weight(now_ms));
        if load_a <= load_b { Some(a) } else { Some(b) }
    }

    fn select_peak_ewma(
        &self,
        snap: &PoolSnapshot,
        candidates: &[usize],
        now_ms: u64,
    ) -> Option<usize> {
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }
        let now_nanos = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let (a, b) = self.pick_two_distinct(candidates);
        let score_a = snap.endpoints[a].peak_ewma_score(now_nanos, now_ms);
        let score_b = snap.endpoints[b].peak_ewma_score(now_nanos, now_ms);
        if score_a <= score_b { Some(a) } else { Some(b) }
    }

    fn select_consistent_hash(
        &self,
        snap: &PoolSnapshot,
        key: &LbSelectionKey<'_>,
        candidates: &[usize],
    ) -> Option<usize> {
        if candidates.is_empty() {
            return None;
        }
        if snap.ring.is_empty() {
            return Some(candidates[0]);
        }
        let hash_input = match &self.hash_key {
            ConsistentHashKey::ClientIp => key.client_ip,
            ConsistentHashKey::Path => key.path,
            ConsistentHashKey::Header { .. } => key.header_value.unwrap_or(key.path),
        };
        let target_hash = fnv1a_64_mix(hash_input.as_bytes());
        let start = snap.ring.partition_point(|&(h, _)| h < target_hash);
        let ring_len = snap.ring.len();
        for offset in 0..ring_len {
            let (_, ep_idx) = snap.ring[(start + offset) % ring_len];
            if candidates.contains(&ep_idx) {
                return Some(ep_idx);
            }
        }
        Some(candidates[0])
    }

    fn select_from_snapshot(
        &self,
        snap: &PoolSnapshot,
        key: &LbSelectionKey<'_>,
        excluded: &[usize],
        now_ms: u64,
    ) -> Option<SelectedTarget> {
        // Zero-allocation single-endpoint fast path (skips `candidates: Vec<usize>` AND
        // `wrr_currents.lock()` mutex when the pool has 1 healthy non-excluded endpoint; P1-2).
        if snap.endpoints.len() == 1 && excluded.is_empty() {
            let ep = &snap.endpoints[0];
            if ep.is_available(now_ms)
                && let Some(half_open_probe) = ep.try_claim_half_open_probe(now_ms)
            {
                return Some(self.claim(snap, 0, half_open_probe));
            }
        }

        let mut local_excluded = std::borrow::Cow::Borrowed(excluded);
        let mut fallback_idx: Option<usize> = None;

        for _ in 0..snap.endpoints.len().max(1) {
            let candidates = self.candidate_indices(snap, &local_excluded, now_ms);
            if candidates.is_empty() {
                break;
            }

            let chosen_idx = if candidates.len() == 1 {
                Some(candidates[0])
            } else {
                match self.policy {
                    LbPolicyKind::WeightedRr => Self::select_smooth_wrr(snap, &candidates, now_ms),
                    LbPolicyKind::P2cLeastRequests => {
                        self.select_p2c_least_requests(snap, &candidates, now_ms)
                    }
                    LbPolicyKind::PeakEwma => self.select_peak_ewma(snap, &candidates, now_ms),
                    LbPolicyKind::ConsistentHash => {
                        self.select_consistent_hash(snap, key, &candidates)
                    }
                }
            }?;

            let state = &snap.endpoints[chosen_idx];
            if let Some(half_open_probe) = state.try_claim_half_open_probe(now_ms) {
                return Some(self.claim(snap, chosen_idx, half_open_probe));
            }
            if fallback_idx.is_none() {
                fallback_idx = Some(chosen_idx);
            }
            local_excluded.to_mut().push(chosen_idx);
        }

        if self.passive.fail_closed {
            return None;
        }
        Some(self.claim(snap, fallback_idx?, false))
    }
}

impl LoadBalancer for UpstreamPool {
    fn select(&self, key: &LbSelectionKey<'_>, excluded: &[usize]) -> Option<SelectedEndpoint> {
        self.select_preferred(None, key, excluded)
    }
}

fn build_consistent_ring(endpoints: &[Arc<EndpointState>]) -> Vec<(u64, usize)> {
    const VNODE_BASE: usize = 64;
    const MAX_VNODES_PER_EP: usize = 512;
    use std::fmt::Write as _;
    let replicas = |ep: &Arc<EndpointState>| {
        usize::try_from(ep.configured_weight())
            .unwrap_or(1)
            .saturating_mul(VNODE_BASE)
            .min(MAX_VNODES_PER_EP)
    };
    let mut ring = Vec::with_capacity(endpoints.iter().map(replicas).sum());
    let mut label = String::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        label.clear();
        let _ = write!(label, "{}#{idx}#", ep.address);
        let prefix_len = label.len();
        for replica in 0..replicas(ep) {
            label.truncate(prefix_len);
            let _ = write!(label, "{replica}");
            let h = fnv1a_64_mix(label.as_bytes());
            ring.push((h, idx));
        }
    }
    ring.sort_unstable_by_key(|&(h, _)| h);
    ring
}

fn fnv1a_64_mix(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Murmur3-style final avalanche mix for uniform ring distribution.
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn ep(address: &str, weight: u32) -> EndpointSpec {
        EndpointSpec {
            address: address.into(),
            weight,
            ..EndpointSpec::default()
        }
    }

    fn sample_specs() -> Vec<EndpointSpec> {
        vec![ep("10.0.0.1:8080", 3), ep("10.0.0.2:8080", 1)]
    }

    #[test]
    fn ranked_p2c_preserves_passive_fail_open_without_relaxing_hard_limits() {
        for fail_closed in [false, true] {
            let pool = UpstreamPool::new(
                LbPolicyKind::P2cLeastRequests,
                ConsistentHashKey::Path,
                vec![ep("192.0.2.1:8000", 1), ep("192.0.2.2:8000", 1)],
                PassiveHealthPolicy {
                    fail_closed,
                    ..Default::default()
                },
            );
            let first = &pool.inner.load().endpoints[0];
            first.ejected_until_ms.store(u64::MAX, Ordering::Release);
            let authorized = |ep: &Arc<EndpointState>| Arc::ptr_eq(ep, first);
            let mut ranked = false;
            let mut select = || {
                pool.select_ranked_p2c(authorized, |_, _, baseline, _| {
                    ranked = true;
                    baseline
                })
            };
            if fail_closed {
                assert!(select().is_none());
                continue;
            }
            let target = select().expect("only eligible endpoint");
            assert_eq!(target.index, 0);
            assert!(pool.ranked_target_available(&target, authorized));
            assert!(!pool.ranked_target_available(&target, |_| false));
            assert!(pool.ranked_target_available(&target, |_| true));
            first.down.store(true, Ordering::Release);
            assert!(!pool.ranked_target_available(&target, authorized));
            assert!(select().is_none());
            first.down.store(false, Ordering::Release);
            first.record_active_probe(false, 1, 1);
            assert!(select().is_none());
            assert!(!ranked);
        }
    }

    #[test]
    fn ranked_fail_open_survives_peer_recovery_until_next_selection() {
        let pool = UpstreamPool::new(
            LbPolicyKind::P2cLeastRequests,
            ConsistentHashKey::Path,
            sample_specs(),
            PassiveHealthPolicy::default(),
        );
        let snap = pool.inner.load();
        for ep in snap.endpoints.iter() {
            ep.ejected_until_ms.store(u64::MAX, Ordering::Release);
        }
        let select = || {
            pool.select_ranked_p2c(|_| true, |_, _, baseline, _| baseline)
                .expect("selection")
        };
        let target = select();
        assert!(target.fail_open);
        let peer = 1 - target.index;
        snap.endpoints[peer]
            .ejected_until_ms
            .store(0, Ordering::Release);
        assert!(pool.ranked_target_available(&target, |_| true));
        let next = select();
        assert_eq!(next.index, peer);
        assert!(!next.fail_open);
        target.state().record_active_probe(false, 1, 1);
        assert!(!pool.ranked_target_available(&target, |_| true));
    }

    #[test]
    fn ranked_backup_remains_valid_when_primary_recovers_before_dispatch() {
        let pool = UpstreamPool::new(
            LbPolicyKind::P2cLeastRequests,
            ConsistentHashKey::Path,
            vec![
                ep("192.0.2.1:8000", 1),
                EndpointSpec {
                    backup: true,
                    ..ep("192.0.2.2:8000", 1)
                },
            ],
            PassiveHealthPolicy::default(),
        );
        let primary = &pool.inner.load().endpoints[0];
        primary.record_active_probe(false, 1, 1);
        let select = || {
            pool.select_ranked_p2c(|_| true, |_, _, baseline, _| baseline)
                .expect("selection")
        };
        let target = select();
        assert_eq!(target.index, 1);
        primary.record_active_probe(true, 1, 1);
        assert!(pool.ranked_target_available(&target, |_| true));
        assert_eq!(select().index, 0);
        target
            .state()
            .ejected_until_ms
            .store(u64::MAX, Ordering::Release);
        assert!(!pool.ranked_target_available(&target, |_| true));
    }

    #[test]
    fn ranked_p2c_bounds_the_authorized_tier_without_truncating() {
        let mut specs = vec![ep("192.0.2.1:8000", 1)];
        specs.extend((0..=MAX_WORKERS_PER_POOL).map(|i| EndpointSpec {
            backup: true,
            ..ep(&format!("192.0.2.2:{}", 8000 + i), 1)
        }));
        let pool = UpstreamPool::new(
            LbPolicyKind::P2cLeastRequests,
            ConsistentHashKey::Path,
            specs,
            PassiveHealthPolicy::default(),
        );

        let primary = pool
            .select_ranked_p2c(
                |_| true,
                |_, candidates, _, _| {
                    assert_eq!(candidates, [0]);
                    1 // Returning a backup outside the selected tier must preserve the baseline.
                },
            )
            .expect("primary baseline");
        assert_eq!(primary.index, 0);

        let mut ranked = false;
        let overflow = pool.select_ranked_p2c(
            |endpoint| endpoint.is_backup(),
            |_, _, baseline, _| {
                ranked = true;
                baseline
            },
        );
        assert!(overflow.is_none());
        assert!(!ranked);

        let at_capacity = pool
            .select_ranked_p2c(
                |endpoint| endpoint.is_backup() && endpoint.address != "192.0.2.2:8000",
                |_, candidates, _, _| {
                    assert_eq!(candidates.len(), MAX_WORKERS_PER_POOL);
                    assert!(candidates.iter().copied().eq(2..=MAX_WORKERS_PER_POOL + 1));
                    MAX_WORKERS_PER_POOL + 1
                },
            )
            .expect("authorized backup at capacity");
        assert_eq!(at_capacity.index, MAX_WORKERS_PER_POOL + 1);
    }

    #[test]
    fn snapshot_storage_matches_policy_and_preserves_ring_labels() {
        for policy in [
            LbPolicyKind::P2cLeastRequests,
            LbPolicyKind::PeakEwma,
            LbPolicyKind::WeightedRr,
            LbPolicyKind::ConsistentHash,
        ] {
            let eject_lock = Arc::new(Mutex::new(()));
            let states = vec![
                Arc::new(EndpointState::new(
                    ep("a:80", 1),
                    0,
                    Arc::clone(&eject_lock),
                )),
                Arc::new(EndpointState::new(
                    ep("b:80", u32::MAX),
                    0,
                    Arc::clone(&eject_lock),
                )),
            ];
            let snap = PoolSnapshot::build(policy, states);
            assert_eq!(
                snap.wrr_currents.lock().expect("currents").len(),
                if policy == LbPolicyKind::WeightedRr {
                    2
                } else {
                    0
                }
            );
            if policy == LbPolicyKind::ConsistentHash {
                let mut ring = Vec::new();
                for (idx, count) in [(0, 64), (1, 512)] {
                    for replica in 0..count {
                        let label = format!("{}#{idx}#{replica}", snap.endpoints[idx].address);
                        ring.push((fnv1a_64_mix(label.as_bytes()), idx));
                    }
                }
                ring.sort_unstable_by_key(|(hash, _)| *hash);
                assert_eq!(snap.ring, ring);
            } else {
                assert_eq!(snap.ring.capacity(), 0);
            }
        }
    }

    #[test]
    fn internal_target_keeps_the_original_address_through_pool_replacement() {
        let addr = "127.0.0.1:8081";
        let pool = UpstreamPool::new(
            LbPolicyKind::WeightedRr,
            ConsistentHashKey::Path,
            vec![EndpointSpec {
                address: addr.into(),
                ..Default::default()
            }],
            PassiveHealthPolicy::default(),
        );
        let key = LbSelectionKey {
            client_ip: "127.0.0.1",
            path: "/",
            header_value: None,
        };
        let old = pool.endpoints();
        let selected = pool
            .select_target(Some(addr), &key, &[])
            .expect("preferred");
        assert_eq!(selected.address().as_ptr(), old[0].address.as_ptr());
        assert_eq!(old[0].in_flight(), 1);
        pool.replace_endpoints(vec![EndpointSpec {
            address: "127.0.0.1:8082".into(),
            ..Default::default()
        }]);
        assert_eq!(selected.address(), addr);
        drop(selected);
        assert_eq!(old[0].in_flight(), 0);
        let next = pool.select(&key, &[]).expect("next");
        assert_eq!(next.address, "127.0.0.1:8082");
    }

    #[test]
    fn smooth_weighted_rr_respects_weights() {
        let pool = UpstreamPool::new(
            LbPolicyKind::WeightedRr,
            ConsistentHashKey::Path,
            sample_specs(),
            PassiveHealthPolicy::default(),
        );
        let key = LbSelectionKey {
            client_ip: "127.0.0.1",
            path: "/",
            header_value: None,
        };
        let mut counts = [0usize; 2];
        for _ in 0..8 {
            let sel = pool.select(&key, &[]).expect("selected");
            counts[sel.index] += 1;
        }
        assert_eq!(counts, [6, 2]);
    }

    #[test]
    fn p2c_least_requests_steers_away_from_busy_endpoint() {
        let pool = UpstreamPool::new(
            LbPolicyKind::P2cLeastRequests,
            ConsistentHashKey::Path,
            vec![ep("10.0.0.1:8080", 1), ep("10.0.0.2:8080", 1)],
            PassiveHealthPolicy::default(),
        );
        let key = LbSelectionKey {
            client_ip: "127.0.0.1",
            path: "/work",
            header_value: None,
        };
        let mut held = Vec::new();
        for _ in 0..3 {
            let sel = pool.select(&key, &[1]).expect("ep0");
            held.push(sel.guard);
        }
        assert_eq!(pool.endpoints()[0].in_flight(), 3);

        let sel = pool.select(&key, &[]).expect("ep1");
        assert_eq!(sel.index, 1);
        drop(sel);
        drop(held);
        assert_eq!(pool.endpoints()[0].in_flight(), 0);
        assert_eq!(pool.endpoints()[1].in_flight(), 0);
    }

    #[test]
    fn peak_ewma_prefers_faster_endpoint() {
        let pool = UpstreamPool::new(
            LbPolicyKind::PeakEwma,
            ConsistentHashKey::Path,
            vec![ep("10.0.0.1:8080", 1), ep("10.0.0.2:8080", 1)],
            PassiveHealthPolicy::default(),
        );
        let key = LbSelectionKey {
            client_ip: "127.0.0.1",
            path: "/api",
            header_value: None,
        };
        for _ in 0..5 {
            let mut s0 = pool.select(&key, &[1]).expect("ep0");
            s0.guard.record_outcome(Duration::from_millis(400), true);
            let mut s1 = pool.select(&key, &[0]).expect("ep1");
            s1.guard.record_outcome(Duration::from_millis(2), true);
        }
        let chosen = pool.select(&key, &[]).expect("fast ep");
        assert_eq!(chosen.index, 1);
    }

    #[test]
    fn consistent_hash_is_deterministic_and_handles_active_unhealthy() {
        let pool = UpstreamPool::new(
            LbPolicyKind::ConsistentHash,
            ConsistentHashKey::Header {
                name: "x-tenant".into(),
            },
            vec![
                ep("10.0.0.1:8080", 1),
                ep("10.0.0.2:8080", 1),
                ep("10.0.0.3:8080", 1),
            ],
            PassiveHealthPolicy::default(),
        );
        let key = LbSelectionKey {
            client_ip: "198.51.100.1",
            path: "/items",
            header_value: Some("tenant-42"),
        };
        let first = pool.select(&key, &[]).expect("sel").index;
        for _ in 0..10 {
            assert_eq!(pool.select(&key, &[]).expect("sel").index, first);
        }
        pool.endpoints()[first].record_active_probe(false, 1, 1);
        let failover = pool.select(&key, &[]).expect("failover").index;
        assert_ne!(failover, first);
    }

    #[test]
    fn backup_down_slow_start_and_live_mutation_work() {
        let pool = UpstreamPool::new(
            LbPolicyKind::WeightedRr,
            ConsistentHashKey::Path,
            vec![
                EndpointSpec {
                    address: "10.0.0.1:8080".into(),
                    weight: 10,
                    backup: false,
                    down: false,
                    slow_start_ms: 1000,
                },
                EndpointSpec {
                    address: "10.0.0.2:8080".into(),
                    weight: 1,
                    backup: true,
                    down: false,
                    slow_start_ms: 0,
                },
            ],
            PassiveHealthPolicy::default(),
        );
        // Slow-start effective weight ramps linearly from 1 -> 10.
        assert_eq!(pool.endpoints()[0].effective_weight(0), 1);
        assert_eq!(pool.endpoints()[0].effective_weight(500), 5);
        assert_eq!(pool.endpoints()[0].effective_weight(1000), 10);

        let key = LbSelectionKey {
            client_ip: "127.0.0.1",
            path: "/",
            header_value: None,
        };
        // Primary is healthy -> backup must NOT be selected.
        for _ in 0..5 {
            assert_eq!(
                pool.select(&key, &[]).expect("primary").address,
                "10.0.0.1:8080"
            );
        }
        // Mark primary down -> traffic fails over to backup immediately!
        pool.update_endpoint("10.0.0.1:8080", None, None, Some(true))
            .expect("mark down");
        assert_eq!(
            pool.select(&key, &[]).expect("backup").address,
            "10.0.0.2:8080"
        );

        // Live add + remove works atomically.
        pool.add_endpoint(ep("10.0.0.3:8080", 2)).expect("add");
        assert_eq!(
            pool.select(&key, &[]).expect("new primary").address,
            "10.0.0.3:8080"
        );
        pool.remove_endpoint("10.0.0.1:8080").expect("remove");
        assert_eq!(pool.endpoints().len(), 2);
    }
}
