//! Per-upstream adaptive traffic control.
//!
//! The controller is deliberately conservative. It starts disabled, uses a bounded priority
//! queue when enabled, and adjusts a concurrency limit from a fixed-memory latency/error window.
//! The observation mode records the same signal without rejecting or queueing requests. This
//! keeps the existing proxy path unchanged for configurations that do not opt in.

use core::sync::atomic::{AtomicU64, Ordering};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

/// Upper bound on an adaptive concurrency limit, independent of user configuration.
pub const MAX_ADAPTIVE_CONCURRENCY: usize = 1_048_576;
/// Upper bound on queued adaptive requests.
pub const MAX_ADAPTIVE_QUEUE: usize = 65_536;
/// Upper bound on a latency target and total adaptive deadline/window in milliseconds.
pub const MAX_ADAPTIVE_DURATION_MS: u64 = 86_400_000;

/// Whether adaptive traffic control rejects/queues requests or only observes them.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptiveMode {
    /// Enforce the dynamically adjusted concurrency and queue limits.
    #[default]
    Enforce,
    /// Keep collecting SLO samples and suggested limits without changing admission behaviour.
    Observe,
}

const fn default_min_concurrency() -> usize {
    1
}
const fn default_max_concurrency() -> usize {
    1024
}
const fn default_initial_concurrency() -> usize {
    16
}
const fn default_target_p99_ms() -> u64 {
    250
}
const fn default_target_success_rate_percent() -> u8 {
    99
}
const fn default_window_ms() -> u64 {
    10_000
}
const fn default_queue_capacity() -> usize {
    1024
}
const fn default_queue_timeout_ms() -> u64 {
    100
}
const fn default_priority_header() -> String {
    String::new()
}
const fn default_priority() -> u8 {
    128
}
const fn default_adjust_interval_ms() -> u64 {
    100
}
const fn default_min_samples() -> u32 {
    20
}
const fn default_hedge_only_idempotent() -> bool {
    true
}

/// Per-upstream adaptive admission and SLO control (`[upstreams.adaptive]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveTrafficConfig {
    /// Opt into adaptive control. The default keeps the historical proxy behaviour unchanged.
    #[serde(default)]
    pub enabled: bool,
    /// Select enforcement or observation-only operation.
    #[serde(default)]
    pub mode: AdaptiveMode,
    /// Compatibility switch equivalent to `mode = "observe"`.
    #[serde(default, alias = "observe_only")]
    pub observation_only: bool,
    /// Lowest dynamically selected concurrency limit.
    #[serde(default = "default_min_concurrency")]
    pub min_concurrency: usize,
    /// Highest dynamically selected concurrency limit.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Starting concurrency limit before enough samples are collected.
    #[serde(default = "default_initial_concurrency")]
    pub initial_concurrency: usize,
    /// Target rolling p99 upstream latency in milliseconds.
    #[serde(default = "default_target_p99_ms", alias = "p99_target_ms")]
    pub target_p99_ms: u64,
    /// Minimum rolling success rate in percent.
    #[serde(
        default = "default_target_success_rate_percent",
        alias = "target_success_percent"
    )]
    pub target_success_rate_percent: u8,
    /// Sliding SLO observation window in milliseconds.
    #[serde(default = "default_window_ms")]
    pub window_ms: u64,
    /// Maximum number of requests waiting for an adaptive slot.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: usize,
    /// Maximum queue wait in milliseconds. `0` means use the request deadline only.
    #[serde(default = "default_queue_timeout_ms", alias = "max_queue_delay_ms")]
    pub queue_timeout_ms: u64,
    /// Header carrying an unsigned priority from `0..=255`. Higher values run first.
    #[serde(default = "default_priority_header")]
    pub priority_header: String,
    /// Priority used when the header is absent or malformed.
    #[serde(default = "default_priority")]
    pub default_priority: u8,
    /// Optional tighter total request deadline in milliseconds. `0` inherits retry policy.
    #[serde(default)]
    pub deadline_ms: u64,
    /// Optional retry budget override. The effective budget is the lower of this and
    /// `upstreams.retry.retry_budget_percent`.
    #[serde(default)]
    pub retry_budget_percent: Option<u32>,
    /// Delay before starting a second attempt for an eligible idempotent request. `0` disables
    /// hedging. Hedging always consumes the retry budget and an adaptive slot.
    #[serde(default, alias = "hedge_after_ms")]
    pub hedge_delay_ms: u64,
    /// Maximum number of hedges per request. The implementation currently supports `0` or `1`.
    #[serde(default)]
    pub max_hedges: u8,
    /// Keep hedging restricted to methods with HTTP idempotent semantics (default `true`).
    #[serde(default = "default_hedge_only_idempotent")]
    pub hedge_only_idempotent: bool,
    /// Minimum time between controller limit adjustments.
    #[serde(default = "default_adjust_interval_ms")]
    pub adjust_interval_ms: u64,
    /// Minimum completed samples before SLO feedback changes the limit.
    #[serde(default = "default_min_samples")]
    pub min_samples: u32,
}

impl Default for AdaptiveTrafficConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: AdaptiveMode::Enforce,
            observation_only: false,
            min_concurrency: default_min_concurrency(),
            max_concurrency: default_max_concurrency(),
            initial_concurrency: default_initial_concurrency(),
            target_p99_ms: default_target_p99_ms(),
            target_success_rate_percent: default_target_success_rate_percent(),
            window_ms: default_window_ms(),
            queue_capacity: default_queue_capacity(),
            queue_timeout_ms: default_queue_timeout_ms(),
            priority_header: default_priority_header(),
            default_priority: default_priority(),
            deadline_ms: 0,
            retry_budget_percent: None,
            hedge_delay_ms: 0,
            max_hedges: 0,
            hedge_only_idempotent: default_hedge_only_idempotent(),
            adjust_interval_ms: default_adjust_interval_ms(),
            min_samples: default_min_samples(),
        }
    }
}

impl AdaptiveTrafficConfig {
    /// Returns whether the controller only observes and never changes admission behaviour.
    pub const fn is_observation_only(&self) -> bool {
        self.observation_only || matches!(self.mode, AdaptiveMode::Observe)
    }

    /// Validates bounds that protect memory, queueing, and retry amplification.
    pub fn validate(&self, context: &str) -> Result<(), String> {
        if self.min_concurrency == 0
            || self.max_concurrency == 0
            || self.min_concurrency > self.max_concurrency
        {
            return Err(format!(
                "{context}.adaptive requires 1 <= min_concurrency <= max_concurrency"
            ));
        }
        if self.max_concurrency > MAX_ADAPTIVE_CONCURRENCY {
            return Err(format!(
                "{context}.adaptive.max_concurrency must be <= {MAX_ADAPTIVE_CONCURRENCY}"
            ));
        }
        if self.initial_concurrency == 0
            || self.initial_concurrency < self.min_concurrency
            || self.initial_concurrency > self.max_concurrency
        {
            return Err(format!(
                "{context}.adaptive.initial_concurrency must be between min_concurrency and max_concurrency"
            ));
        }
        if self.target_p99_ms == 0
            || self.target_p99_ms > MAX_ADAPTIVE_DURATION_MS
            || self.target_success_rate_percent > 100
            || self.window_ms < 100
            || self.window_ms > MAX_ADAPTIVE_DURATION_MS
            || self.deadline_ms > MAX_ADAPTIVE_DURATION_MS
            || self.adjust_interval_ms == 0
            || self.min_samples == 0
        {
            return Err(format!(
                "{context}.adaptive requires target_p99_ms in 1..={MAX_ADAPTIVE_DURATION_MS}, success rate <= 100, window_ms in 100..={MAX_ADAPTIVE_DURATION_MS}, deadline_ms <= {MAX_ADAPTIVE_DURATION_MS}, adjust_interval_ms >= 1, and min_samples >= 1"
            ));
        }
        if self.queue_capacity > MAX_ADAPTIVE_QUEUE {
            return Err(format!(
                "{context}.adaptive.queue_capacity must be <= {MAX_ADAPTIVE_QUEUE}"
            ));
        }
        if self.retry_budget_percent.is_some_and(|v| v > 100) {
            return Err(format!(
                "{context}.adaptive.retry_budget_percent must be <= 100"
            ));
        }
        if self.queue_timeout_ms > MAX_ADAPTIVE_DURATION_MS
            || self.hedge_delay_ms > MAX_ADAPTIVE_DURATION_MS
            || self.adjust_interval_ms > MAX_ADAPTIVE_DURATION_MS
        {
            return Err(format!(
                "{context}.adaptive time intervals cannot exceed one day"
            ));
        }
        if !self.hedge_only_idempotent {
            return Err(format!(
                "{context}.adaptive does not allow non-idempotent hedges"
            ));
        }
        if self.max_hedges > 1 {
            return Err(format!("{context}.adaptive.max_hedges must be 0 or 1"));
        }
        if !self.priority_header.is_empty()
            && http::HeaderName::from_bytes(self.priority_header.as_bytes()).is_err()
        {
            return Err(format!(
                "{context}.adaptive.priority_header must be a valid HTTP header name"
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct WindowBucket {
    id: u64,
    requests: u32,
    successes: u32,
    latency_sum_ms: u64,
    latency_buckets: [u32; BUCKET_COUNT],
}

// The final bucket is an explicit overflow bucket so a target above one second cannot
// accidentally classify arbitrarily slow requests as healthy.
const LATENCY_BOUNDS_MS: [u64; 11] = [1, 5, 10, 25, 50, 100, 250, 1_000, 5_000, 30_000, u64::MAX];
const BUCKET_COUNT: usize = LATENCY_BOUNDS_MS.len() + 2;
const WINDOW_BUCKETS: usize = 10;

#[derive(Clone, Debug)]
struct SloWindow {
    bounds: [u64; BUCKET_COUNT],
    buckets: [WindowBucket; WINDOW_BUCKETS],
    initialized: bool,
}

impl SloWindow {
    fn new(target: u64) -> Self {
        // Include both control thresholds exactly, even between display buckets.
        let mut bounds = [target; BUCKET_COUNT];
        bounds[..LATENCY_BOUNDS_MS.len()].copy_from_slice(&LATENCY_BOUNDS_MS);
        bounds[BUCKET_COUNT - 1] = target.saturating_mul(8) / 10;
        bounds.sort_unstable();
        Self {
            bounds,
            buckets: [WindowBucket::default(); WINDOW_BUCKETS],
            initialized: false,
        }
    }
}

impl SloWindow {
    fn width_ms(window_ms: u64) -> u64 {
        (window_ms.max(WINDOW_BUCKETS as u64) / WINDOW_BUCKETS as u64).max(1)
    }

    fn record(&mut self, now_ms: u64, window_ms: u64, elapsed: Duration, succeeded: bool) {
        let width = Self::width_ms(window_ms);
        let id = now_ms / width;
        let idx = usize::try_from(id % WINDOW_BUCKETS as u64).unwrap_or(0);
        let slot = &mut self.buckets[idx];
        if !self.initialized || slot.id != id {
            *slot = WindowBucket {
                id,
                ..WindowBucket::default()
            };
            self.initialized = true;
        }
        slot.requests = slot.requests.saturating_add(1);
        if succeeded {
            slot.successes = slot.successes.saturating_add(1);
        }
        let elapsed_ms = u64::try_from(elapsed.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
        slot.latency_sum_ms = slot.latency_sum_ms.saturating_add(elapsed_ms);
        let bucket = self
            .bounds
            .iter()
            .position(|bound| elapsed_ms <= *bound)
            .unwrap_or(BUCKET_COUNT - 1);
        slot.latency_buckets[bucket] = slot.latency_buckets[bucket].saturating_add(1);
    }

    fn totals(&self, now_ms: u64, window_ms: u64) -> (u32, u32, u64, [u32; BUCKET_COUNT]) {
        if !self.initialized {
            return (0, 0, 0, [0; BUCKET_COUNT]);
        }
        let width = Self::width_ms(window_ms);
        let now_id = now_ms / width;
        let mut requests: u32 = 0;
        let mut successes: u32 = 0;
        let mut latency_sum_ms: u64 = 0;
        let mut histogram = [0u32; BUCKET_COUNT];
        for bucket in &self.buckets {
            if bucket.requests > 0
                && now_id >= bucket.id
                && now_id.saturating_sub(bucket.id) < WINDOW_BUCKETS as u64
            {
                requests = requests.saturating_add(bucket.requests);
                successes = successes.saturating_add(bucket.successes);
                latency_sum_ms = latency_sum_ms.saturating_add(bucket.latency_sum_ms);
                for (dst, src) in histogram.iter_mut().zip(bucket.latency_buckets) {
                    *dst = dst.saturating_add(src);
                }
            }
        }
        (requests, successes, latency_sum_ms, histogram)
    }
}

/// Bounded runtime status for one adaptive upstream controller.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdaptiveStatus {
    /// Current concurrency admission limit.
    pub current_limit: usize,
    /// Number of requests currently holding an adaptive slot.
    pub in_flight: usize,
    /// Number of requests waiting in the bounded priority queue.
    pub queue_depth: usize,
    /// Number of completed observations in the rolling window.
    pub observed_requests: u32,
    /// Estimated rolling p99 latency in milliseconds.
    pub p99_ms: Option<u64>,
    /// Estimated rolling success rate as a percentage.
    pub success_rate_percent: Option<u8>,
    /// Requests rejected because the queue was full.
    pub rejected: u64,
    /// Requests rejected because their deadline or queue timeout elapsed.
    pub deadline_rejected: u64,
}

/// Reason an adaptive request could not acquire a bounded slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdaptiveRejectReason {
    /// The configured queue capacity was reached.
    QueueFull,
    /// The request deadline elapsed while waiting.
    Deadline,
}

// Highest priority first, then oldest waiter. Cancellation removes one entry in O(log n).
type Ticket = (Reverse<u8>, u64);

struct AdaptiveState {
    in_flight: usize,
    limit: usize,
    next_ticket: u64,
    queue: BTreeMap<Ticket, Arc<Notify>>,
    window: SloWindow,
    last_adjust: Instant,
    last_status: AdaptiveStatus,
}

struct QueueTicketGuard {
    controller: Arc<AdaptiveController>,
    id: Option<Ticket>,
}

impl Drop for QueueTicketGuard {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.controller.remove_ticket(id);
        }
    }
}

/// Bounded adaptive controller shared by all requests of one upstream cluster.
pub struct AdaptiveController {
    config: AdaptiveTrafficConfig,
    epoch: Instant,
    state: Mutex<AdaptiveState>,
    rejected: AtomicU64,
    deadline_rejected: AtomicU64,
}

impl AdaptiveController {
    /// Creates a controller. The config is expected to have passed [`AdaptiveTrafficConfig::validate`].
    #[allow(clippy::needless_pass_by_value)]
    pub fn new(config: AdaptiveTrafficConfig) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            config: config.clone(),
            epoch: now,
            state: Mutex::new(AdaptiveState {
                in_flight: 0,
                limit: config
                    .initial_concurrency
                    .clamp(config.min_concurrency, config.max_concurrency),
                next_ticket: 1,
                queue: BTreeMap::new(),
                window: SloWindow::new(config.target_p99_ms),
                last_adjust: now,
                last_status: AdaptiveStatus {
                    current_limit: config
                        .initial_concurrency
                        .clamp(config.min_concurrency, config.max_concurrency),
                    ..AdaptiveStatus::default()
                },
            }),
            rejected: AtomicU64::new(0),
            deadline_rejected: AtomicU64::new(0),
        })
    }

    /// Returns the immutable policy used by this controller.
    pub fn config(&self) -> &AdaptiveTrafficConfig {
        &self.config
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn is_observe(&self) -> bool {
        self.config.is_observation_only()
    }

    /// Acquires an adaptive slot, honoring bounded queue capacity, priority, and deadline.
    #[allow(clippy::too_many_lines)]
    pub async fn admit(
        self: &Arc<Self>,
        priority: u8,
        deadline: Instant,
    ) -> Result<AdaptivePermit, AdaptiveRejectReason> {
        if self.is_observe() {
            return self.try_admit(priority);
        }
        if !self.config.enabled {
            return Ok(AdaptivePermit::disabled());
        }

        let mut ticket_id = None;
        let mut ticket_notify: Option<Arc<Notify>> = None;
        let mut queued_at = None;
        let mut queued_ticket = QueueTicketGuard {
            controller: Arc::clone(self),
            id: None,
        };
        loop {
            if Instant::now() >= deadline {
                if let Some(id) = ticket_id.take() {
                    queued_ticket.id = None;
                    self.remove_ticket(id);
                }
                self.deadline_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(AdaptiveRejectReason::Deadline);
            }
            let mut admitted = false;
            let mut notify_after_admit = false;
            {
                let Ok(mut state) = self.state.lock() else {
                    self.rejected.fetch_add(1, Ordering::Relaxed);
                    return Err(AdaptiveRejectReason::QueueFull);
                };
                let next_ticket = state.queue.first_key_value().map(|(&key, _)| key);
                let next_priority = next_ticket.map(|(Reverse(p), _)| p);
                let can_admit_fresh = next_priority.is_none_or(|queued| priority > queued);
                if state.in_flight < state.limit
                    && if ticket_id.is_none() {
                        can_admit_fresh
                    } else {
                        next_ticket == ticket_id
                    }
                {
                    if let Some(id) = ticket_id.take() {
                        state.queue.remove(&id);
                        queued_ticket.id = None;
                    }
                    state.in_flight = state.in_flight.saturating_add(1);
                    notify_after_admit = !state.queue.is_empty() && state.in_flight < state.limit;
                    admitted = true;
                } else if ticket_id.is_none() {
                    if state.queue.len() >= self.config.queue_capacity.min(MAX_ADAPTIVE_QUEUE) {
                        self.rejected.fetch_add(1, Ordering::Relaxed);
                        return Err(AdaptiveRejectReason::QueueFull);
                    }
                    let id = (Reverse(priority), state.next_ticket);
                    state.next_ticket = state.next_ticket.wrapping_add(1).max(1);
                    let notify = Arc::new(Notify::new());
                    state.queue.insert(id, Arc::clone(&notify));
                    ticket_id = Some(id);
                    queued_ticket.id = Some(id);
                    ticket_notify = Some(notify);
                    queued_at = Some(Instant::now());
                }
            }
            if admitted {
                if notify_after_admit {
                    self.notify_next();
                }
                return Ok(AdaptivePermit {
                    controller: Some(Arc::clone(self)),
                    recorded: false,
                });
            }
            let Some(ticket_notify) = ticket_notify.as_ref() else {
                continue;
            };
            let notified = ticket_notify.notified();
            let queue_deadline = if self.config.queue_timeout_ms == 0 {
                deadline
            } else {
                let timeout = queued_at.unwrap_or_else(Instant::now)
                    + Duration::from_millis(self.config.queue_timeout_ms);
                timeout.min(deadline)
            };
            if tokio::time::timeout_at(tokio::time::Instant::from_std(queue_deadline), notified)
                .await
                .is_err()
            {
                if let Some(id) = ticket_id.take() {
                    queued_ticket.id = None;
                    self.remove_ticket(id);
                }
                self.deadline_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(AdaptiveRejectReason::Deadline);
            }
        }
    }

    /// Attempts to acquire a slot without waiting. This is used by hedged requests so
    /// a hedge never displaces an already-running request or creates a second queue wait.
    pub fn try_admit(
        self: &Arc<Self>,
        priority: u8,
    ) -> Result<AdaptivePermit, AdaptiveRejectReason> {
        if !self.config.enabled {
            return Ok(AdaptivePermit::disabled());
        }
        if self.is_observe() {
            if let Ok(mut state) = self.state.lock() {
                state.in_flight = state.in_flight.saturating_add(1);
            }
            return Ok(AdaptivePermit {
                controller: Some(Arc::clone(self)),
                recorded: false,
            });
        }
        let Ok(mut state) = self.state.lock() else {
            return Err(AdaptiveRejectReason::QueueFull);
        };
        if state.in_flight >= state.limit || !state.queue.is_empty() {
            return Err(AdaptiveRejectReason::QueueFull);
        }
        let _ = priority;
        state.in_flight = state.in_flight.saturating_add(1);
        Ok(AdaptivePermit {
            controller: Some(Arc::clone(self)),
            recorded: false,
        })
    }

    fn remove_ticket(&self, id: Ticket) {
        if let Ok(mut state) = self.state.lock() {
            state.queue.remove(&id);
        }
        self.notify_next();
    }

    fn notify_next(&self) {
        let notify = self.state.lock().ok().and_then(|state| {
            if state.in_flight >= state.limit {
                return None;
            }
            state
                .queue
                .first_key_value()
                .map(|(_, notify)| Arc::clone(notify))
        });
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    fn release(&self, elapsed: Duration, succeeded: bool, recorded: bool) {
        let now_ms = self.now_ms();
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = state.in_flight.saturating_sub(1);
            if !recorded {
                state
                    .window
                    .record(now_ms, self.config.window_ms, elapsed, succeeded);
                self.adjust_locked(&mut state, now_ms);
            }
        }
        self.notify_next();
    }

    fn adjust_locked(&self, state: &mut AdaptiveState, now_ms: u64) {
        if Instant::now().duration_since(state.last_adjust)
            < Duration::from_millis(self.config.adjust_interval_ms)
        {
            return;
        }
        let (requests, successes, _, histogram) =
            state.window.totals(now_ms, self.config.window_ms);
        if requests < self.config.min_samples {
            return;
        }
        let p99 = quantile_99_ms(&state.window.bounds, requests, &histogram);
        let success_rate = u64::from(successes) * 100 / u64::from(requests.max(1));
        let bad = p99 > self.config.target_p99_ms
            || success_rate < u64::from(self.config.target_success_rate_percent);
        let good = p99 <= self.config.target_p99_ms.saturating_mul(8) / 10
            && success_rate >= u64::from(self.config.target_success_rate_percent);
        if bad {
            let step = (state.limit / 5).max(1);
            state.limit = state
                .limit
                .saturating_sub(step)
                .max(self.config.min_concurrency);
            state.last_adjust = Instant::now();
        } else if good {
            let step = (state.limit / 10).max(1);
            state.limit = state
                .limit
                .saturating_add(step)
                .min(self.config.max_concurrency);
            state.last_adjust = Instant::now();
        }
    }

    fn update_status_locked(&self, state: &mut AdaptiveState, now_ms: u64) {
        let (requests, successes, _, histogram) =
            state.window.totals(now_ms, self.config.window_ms);
        state.last_status = AdaptiveStatus {
            current_limit: state.limit,
            in_flight: state.in_flight,
            queue_depth: state.queue.len(),
            observed_requests: requests,
            p99_ms: (requests > 0)
                .then(|| quantile_99_ms(&state.window.bounds, requests, &histogram)),
            success_rate_percent: (requests > 0).then(|| {
                u8::try_from(u64::from(successes) * 100 / u64::from(requests.max(1))).unwrap_or(100)
            }),
            rejected: self.rejected.load(Ordering::Relaxed),
            deadline_rejected: self.deadline_rejected.load(Ordering::Relaxed),
        };
    }

    /// Returns a bounded status snapshot for admin and metrics surfaces.
    pub fn status(&self) -> AdaptiveStatus {
        let now_ms = self.now_ms();
        let Ok(mut state) = self.state.lock() else {
            return AdaptiveStatus::default();
        };
        self.update_status_locked(&mut state, now_ms);
        state.last_status
    }

    /// Test and telemetry hook for recording a completed request without an admission permit.
    pub fn record_observation(&self, elapsed: Duration, succeeded: bool) {
        if !self.config.enabled {
            return;
        }
        let now_ms = self.now_ms();
        if let Ok(mut state) = self.state.lock() {
            state
                .window
                .record(now_ms, self.config.window_ms, elapsed, succeeded);
            self.adjust_locked(&mut state, now_ms);
        }
    }
}

fn quantile_99_ms(
    bounds: &[u64; BUCKET_COUNT],
    requests: u32,
    histogram: &[u32; BUCKET_COUNT],
) -> u64 {
    let target = u64::from(requests)
        .saturating_mul(99)
        .saturating_add(99)
        .div_euclid(100)
        .max(1);
    let mut cumulative = 0u64;
    for (idx, count) in histogram.iter().copied().enumerate() {
        cumulative = cumulative.saturating_add(u64::from(count));
        if cumulative >= target {
            return bounds[idx];
        }
    }
    *LATENCY_BOUNDS_MS.last().unwrap_or(&1_000)
}

/// RAII adaptive slot. Dropping an unfinished permit records a failed/cancelled sample.
pub struct AdaptivePermit {
    controller: Option<Arc<AdaptiveController>>,
    recorded: bool,
}

impl AdaptivePermit {
    fn disabled() -> Self {
        Self {
            controller: None,
            recorded: true,
        }
    }

    /// Records the final upstream outcome and releases the adaptive slot.
    pub fn record_outcome(&mut self, elapsed: Duration, succeeded: bool) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        if let Some(controller) = self.controller.take() {
            controller.release(elapsed, succeeded, false);
        }
    }

    pub(crate) fn cancel(&mut self) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        if let Some(controller) = self.controller.take() {
            controller.release(Duration::ZERO, false, true);
        }
    }
}

impl Drop for AdaptivePermit {
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        if let Some(controller) = self.controller.take() {
            controller.release(Duration::ZERO, false, false);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn config() -> AdaptiveTrafficConfig {
        AdaptiveTrafficConfig {
            enabled: true,
            min_concurrency: 1,
            max_concurrency: 4,
            initial_concurrency: 1,
            queue_capacity: 1,
            queue_timeout_ms: 30,
            min_samples: 2,
            adjust_interval_ms: 1,
            ..AdaptiveTrafficConfig::default()
        }
    }

    #[test]
    fn config_rejects_unsafe_bounds() {
        let mut cfg = config();
        cfg.initial_concurrency = 5;
        assert!(cfg.validate("upstreams[0]").is_err());
        cfg.initial_concurrency = 1;
        cfg.max_hedges = 2;
        assert!(cfg.validate("upstreams[0]").is_err());
    }

    #[tokio::test]
    async fn bounded_priority_queue_and_deadline() {
        let controller = AdaptiveController::new(config());
        let first = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first slot");
        let waiting = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(200, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..20 {
            if controller.status().queue_depth == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(controller.status().queue_depth, 1);
        let full = controller
            .admit(2, Instant::now() + Duration::from_millis(10))
            .await;
        assert!(matches!(full, Err(AdaptiveRejectReason::QueueFull)));
        drop(first);
        assert!(waiting.await.expect("join").is_ok());
    }

    #[tokio::test]
    async fn priority_queue_runs_highest_priority_first() {
        let mut cfg = config();
        cfg.queue_capacity = 2;
        cfg.queue_timeout_ms = 500;
        let controller = AdaptiveController::new(cfg);
        let first = controller
            .admit(0, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first slot");
        let low = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(10, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        let high = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(200, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..20 {
            if controller.status().queue_depth == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(controller.status().queue_depth, 2);

        drop(first);
        let mut high_permit = high.await.expect("high join").expect("high priority slot");
        assert!(!low.is_finished(), "low priority must remain queued");
        high_permit.record_outcome(Duration::from_millis(1), true);
        assert!(low.await.expect("low join").is_ok());
    }

    #[tokio::test]
    async fn fresh_equal_priority_request_does_not_bypass_queue() {
        let mut cfg = config();
        cfg.initial_concurrency = 2;
        cfg.max_concurrency = 2;
        cfg.queue_capacity = 2;
        cfg.queue_timeout_ms = 500;
        let controller = AdaptiveController::new(cfg);
        let first = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first slot");
        let second = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("second slot");
        let queued = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(100, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..20 {
            if controller.status().queue_depth == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(controller.status().queue_depth, 1);
        let fresh = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(100, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..20 {
            if controller.status().queue_depth == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(controller.status().queue_depth, 2);

        drop(first);
        let mut queued_permit = queued.await.expect("queued join").expect("queued slot");
        assert!(
            !fresh.is_finished(),
            "fresh equal-priority request bypassed queue"
        );
        queued_permit.record_outcome(Duration::from_millis(1), true);
        drop(second);
        assert!(fresh.await.expect("fresh join").is_ok());
    }

    #[tokio::test]
    async fn queued_request_expires_at_queue_deadline() {
        let mut cfg = config();
        cfg.queue_timeout_ms = 10;
        let controller = AdaptiveController::new(cfg);
        let first = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first slot");
        let result = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await;
        drop(first);
        assert!(matches!(result, Err(AdaptiveRejectReason::Deadline)));
        assert_eq!(controller.status().deadline_rejected, 1);
    }

    #[tokio::test]
    async fn canceled_queued_request_releases_its_ticket() {
        let controller = AdaptiveController::new(config());
        let first = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first slot");
        let waiting = {
            let controller = Arc::clone(&controller);
            tokio::spawn(async move {
                controller
                    .admit(1, Instant::now() + Duration::from_secs(1))
                    .await
            })
        };
        for _ in 0..20 {
            if controller.status().queue_depth == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(controller.status().queue_depth, 1);
        waiting.abort();
        assert!(waiting.await.is_err());
        assert_eq!(controller.status().queue_depth, 0);
        drop(first);
        assert!(
            controller
                .admit(1, Instant::now() + Duration::from_secs(1))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn observation_mode_never_queues_or_rejects() {
        let mut cfg = config();
        cfg.mode = AdaptiveMode::Observe;
        cfg.queue_capacity = 0;
        cfg.initial_concurrency = 1;
        let controller = AdaptiveController::new(cfg);

        let mut first = controller
            .admit(1, Instant::now() + Duration::from_secs(1))
            .await
            .expect("first observation slot");
        let mut second = controller
            .admit(2, Instant::now() + Duration::from_secs(1))
            .await
            .expect("second observation slot");
        let status = controller.status();
        assert_eq!(status.in_flight, 2);
        assert_eq!(status.queue_depth, 0);

        first.record_outcome(Duration::from_millis(5), true);
        second.record_outcome(Duration::from_millis(500), false);
        let status = controller.status();
        assert_eq!(status.observed_requests, 2);
        assert_eq!(status.success_rate_percent, Some(50));
    }

    #[test]
    fn slo_feedback_changes_limit_within_bounds() {
        let mut cfg = config();
        cfg.initial_concurrency = 2;
        cfg.max_concurrency = 4;
        cfg.adjust_interval_ms = 0;
        cfg.min_samples = 1;
        let controller = AdaptiveController::new(cfg);

        controller.record_observation(Duration::from_millis(5), true);
        assert_eq!(controller.status().current_limit, 3);

        controller.record_observation(Duration::from_secs(2), false);
        assert_eq!(controller.status().current_limit, 2);
        assert_eq!(controller.status().p99_ms, Some(5_000));
        assert_eq!(controller.status().success_rate_percent, Some(50));
    }

    #[test]
    fn p99_window_is_bounded() {
        let mut window = SloWindow::new(150);
        for _ in 0..100 {
            window.record(1, 10_000, Duration::from_millis(50), true);
        }
        let (requests, successes, _, hist) = window.totals(1, 10_000);
        assert_eq!(requests, 100);
        assert_eq!(successes, 100);
        assert_eq!(quantile_99_ms(&window.bounds, requests, &hist), 50);
        for _ in 0..100 {
            window.record(11_000, 10_000, Duration::from_millis(119), true);
        }
        let (requests, _, _, hist) = window.totals(11_000, 10_000);
        assert_eq!(quantile_99_ms(&window.bounds, requests, &hist), 120);
    }
}
