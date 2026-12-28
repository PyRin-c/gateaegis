//! Weighted vLLM worker selection and gateway-local workload accounting.

mod service;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::UpstreamRuntime;
use crate::config::UpstreamEndpointConfig;
use crate::lb::{EndpointState, SelectedTarget, UpstreamPool};

use super::kv::KvHints;
use super::telemetry::Observation;
use super::{EstimatedTime, Routing, RoutingMode};
use service::{Rates, ServiceQueue, estimate_us};

const RESULTS: [&str; 4] = ["agreement", "different", "p2c_fallback", "unavailable"];

type DecisionCounts = [[u64; RESULTS.len()]; 2];
pub(crate) type EstimateCounts = [[[u64; 2]; 2]; 2];

#[derive(Clone, Copy)]
enum Decision {
    Agreement,
    Different,
    Fallback,
    Unavailable,
}

struct Slot {
    endpoint: Arc<EndpointState>,
    index: usize,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ScrapeWindow {
    worker: usize,
    started_at: Instant,
    dispatched_before: u32,
}

impl ScrapeWindow {
    pub(crate) fn started_at(self) -> Instant {
        self.started_at
    }
}

struct PendingScrape {
    window: ScrapeWindow,
    still_active: u32,
}

struct ObservedPressure {
    observation: Observation,
    external: f64,
    still_active: u32,
}

#[derive(Default)]
struct Worker {
    pressure: Option<ObservedPressure>,
    pending_scrape: Option<PendingScrape>,
    mismatched: bool,
    outstanding_tokens: u64,
    outstanding_requests: u32,
    dispatched_requests: u32,
    // Clock timestamps need not be unique. Only the newest instant can coincide with a
    // scrape cutoff because the clock is read under the worker lock.
    latest_dispatch: Option<(Instant, u32)>,
    service: Option<Box<ServiceQueue>>,
    rates: Rates,
}

impl Worker {
    fn begin_scrape(&mut self, worker: usize, started_at: Instant) -> ScrapeWindow {
        let same_instant = self
            .latest_dispatch
            .filter(|(time, _)| *time == started_at)
            .map_or(0, |(_, count)| count);
        let dispatched_before = self.dispatched_requests - same_instant;
        let window = ScrapeWindow {
            worker,
            started_at,
            dispatched_before,
        };
        self.pending_scrape = Some(PendingScrape {
            window,
            still_active: dispatched_before,
        });
        window
    }

    fn finish_scrape(
        &mut self,
        window: ScrapeWindow,
        observation: Option<Observation>,
        stale_after: Duration,
    ) -> bool {
        if self.pending_scrape.as_ref().map(|pending| pending.window) != Some(window) {
            return false;
        }
        let Some(pending) = self.pending_scrape.take() else {
            return false;
        };
        self.pressure = observation
            .filter(|sample| {
                sample.scraped_at == window.started_at && sample.usable(Instant::now(), stale_after)
            })
            .map(|observation| {
                self.mismatched = false;
                let observed = observation.load.running + observation.load.waiting;
                ObservedPressure {
                    observation,
                    external: (observed - f64::from(window.dispatched_before)).max(0.0),
                    still_active: pending.still_active,
                }
            });
        true
    }

    fn clear_observation(&mut self) {
        self.pressure = None;
        self.pending_scrape = None;
        self.rates = Rates::default();
    }

    fn fresh_pressure(&self, now: Instant, stale_after: Duration) -> Option<&ObservedPressure> {
        self.pressure
            .as_ref()
            .filter(|pressure| pressure.observation.usable(now, stale_after))
    }

    fn advance_service(&mut self, cfg: &Routing, now: Instant) {
        let Some(time) = &cfg.estimated_time else {
            return;
        };
        let stale_after = Duration::from_millis(cfg.stale_after_ms);
        let external_running = self.fresh_pressure(now, stale_after).map_or(0.0, |sample| {
            sample.external.min(sample.observation.load.running)
        });
        // External activity reduces projected local progress. A saturated sample still
        // allows one local slot so stale aggregate counts cannot stall the service clock.
        let available = (f64::from(time.parallelism) - external_running)
            .floor()
            .max(1.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let available = available as u32;
        if let Some(service) = self.service.as_mut() {
            service.advance(now, available);
        }
    }

    fn start(&mut self, tokens: u64) {
        self.outstanding_tokens += tokens;
        self.outstanding_requests += 1;
    }

    fn dispatch(&mut self, now: Instant) {
        self.dispatched_requests += 1;
        if let Some((at, count)) = &mut self.latest_dispatch
            && *at == now
        {
            *count += 1;
        } else {
            self.latest_dispatch = Some((now, 1));
        }
    }

    fn finish(&mut self, tokens: u64, dispatched_at: Option<Instant>) {
        self.outstanding_tokens -= tokens;
        self.outstanding_requests -= 1;
        if let Some(started) = dispatched_at {
            self.dispatched_requests -= 1;
            if let Some((time, count)) = &mut self.latest_dispatch
                && started == *time
            {
                *count -= 1;
            }
            if let Some(pending) = &mut self.pending_scrape
                && started < pending.window.started_at
            {
                pending.still_active -= 1;
            }
            if let Some(pressure) = &mut self.pressure
                && started < pressure.observation.scraped_at
            {
                pressure.still_active -= 1;
            }
        }
    }
}

impl Observation {
    fn usable(&self, now: Instant, stale_after: Duration) -> bool {
        now.checked_duration_since(self.scraped_at)
            .is_some_and(|age| age < stale_after)
            && self.load.running.is_finite()
            && self.load.running >= 0.0
            && self.load.waiting.is_finite()
            && self.load.waiting >= 0.0
            && (0.0..=1.0).contains(&self.load.kv_usage)
    }
}

pub(crate) struct RoutingPool {
    config: Routing,
    slots: BTreeMap<String, Slot>,
    workers: Mutex<Vec<Worker>>,
    decisions: [[AtomicU64; RESULTS.len()]; 2],
    estimates: [[[AtomicU64; 2]; 2]; 2],
}

impl RoutingPool {
    pub(crate) fn new(
        config: Routing,
        upstream: &UpstreamRuntime,
        declared: &[UpstreamEndpointConfig],
    ) -> Self {
        let endpoints = upstream.pool.endpoints();
        let configured = endpoints
            .iter()
            .filter(|endpoint| declared.iter().any(|entry| entry.addr == endpoint.address));
        Self::with_endpoints(config, configured)
    }

    fn with_endpoints<'a>(
        config: Routing,
        configured: impl Iterator<Item = &'a Arc<EndpointState>>,
    ) -> Self {
        let slots = configured
            .enumerate()
            .map(|(index, endpoint)| {
                (
                    endpoint.address.clone(),
                    Slot {
                        endpoint: Arc::clone(endpoint),
                        index,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let workers = (0..slots.len())
            .map(|_| Worker {
                service: config.estimated_time.as_ref().map(|_| Box::default()),
                ..Worker::default()
            })
            .collect();
        Self {
            config,
            slots,
            workers: Mutex::new(workers),
            decisions: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            estimates: std::array::from_fn(|_| {
                std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))
            }),
        }
    }

    pub(crate) fn config(&self) -> &Routing {
        &self.config
    }

    pub(crate) fn endpoints(&self) -> impl Iterator<Item = &str> {
        self.slots.keys().map(String::as_str)
    }

    pub(crate) fn is_live_worker(&self, endpoint: &str, upstream: &UpstreamRuntime) -> bool {
        self.slots
            .get(endpoint)
            .is_some_and(|slot| !slot.endpoint.is_down())
            && self.contains_worker_identity(endpoint, upstream)
    }

    pub(crate) fn contains_worker_identity(
        &self,
        endpoint: &str,
        upstream: &UpstreamRuntime,
    ) -> bool {
        self.slots.get(endpoint).is_some_and(|slot| {
            upstream
                .pool
                .endpoints()
                .iter()
                .any(|ep| Arc::ptr_eq(ep, &slot.endpoint))
        })
    }

    pub(crate) fn begin_scrape(&self, endpoint: &str) -> Option<ScrapeWindow> {
        let index = self.slots.get(endpoint)?.index;
        let mut workers = self.workers();
        Some(workers[index].begin_scrape(index, Instant::now()))
    }

    pub(crate) fn finish_scrape(&self, window: ScrapeWindow, observation: Option<Observation>) {
        let mut workers = self.workers();
        let worker = &mut workers[window.worker];
        let now = Instant::now();
        let previous = worker
            .fresh_pressure(now, self.stale_after())
            .map(|pressure| pressure.observation);
        worker.advance_service(&self.config, now);
        if !worker.finish_scrape(window, observation, self.stale_after()) {
            return;
        }
        if let Some(time) = &self.config.estimated_time {
            worker.rates = worker
                .pressure
                .as_ref()
                .map_or_else(Rates::default, |pressure| {
                    let same_process = previous.is_some_and(|obs| {
                        obs.process_start_seconds.map(f64::to_bits)
                            == pressure.observation.process_start_seconds.map(f64::to_bits)
                    });
                    let prior = if same_process {
                        worker.rates
                    } else {
                        Rates::default()
                    };
                    prior.observe(time, pressure.observation, self.stale_after())
                });
        }
    }

    pub(crate) fn clear_observation(&self, endpoint: &str) {
        if let Some(slot) = self.slots.get(endpoint) {
            let mut workers = self.workers();
            let worker = &mut workers[slot.index];
            worker.advance_service(&self.config, Instant::now());
            worker.clear_observation();
        }
    }

    pub(crate) fn invalidate_model(&self, endpoint: &str) {
        if let Some(slot) = self.slots.get(endpoint) {
            let mut workers = self.workers();
            let worker = &mut workers[slot.index];
            worker.advance_service(&self.config, Instant::now());
            worker.mismatched = true;
            worker.clear_observation();
        }
    }

    pub(crate) fn is_mismatched(&self, endpoint: &str) -> bool {
        self.slots
            .get(endpoint)
            .is_some_and(|slot| self.workers()[slot.index].mismatched)
    }

    pub(crate) fn observation(&self, endpoint: &str) -> Option<Observation> {
        self.slots.get(endpoint).and_then(|slot| {
            self.workers()[slot.index]
                .pressure
                .as_ref()
                .map(|pressure| pressure.observation)
        })
    }

    pub(crate) fn outstanding_tokens(&self) -> u64 {
        self.workers()
            .iter()
            .map(|worker| worker.outstanding_tokens)
            .sum()
    }

    pub(crate) fn decisions(&self) -> DecisionCounts {
        self.decisions
            .each_ref()
            .map(|row| row.each_ref().map(|value| value.load(Ordering::Relaxed)))
    }

    pub(crate) fn estimate_counts(&self) -> EstimateCounts {
        self.estimates.each_ref().map(|mode| {
            mode.each_ref()
                .map(|row| row.each_ref().map(|value| value.load(Ordering::Relaxed)))
        })
    }

    fn record_estimate(&self, dispatch: bool, reused: bool) {
        let mode = usize::from(self.config.mode == RoutingMode::Enforce);
        let counts = &self.estimates[mode][usize::from(dispatch)];
        counts[0].fetch_add(1, Ordering::Relaxed);
        if reused {
            counts[1].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record(&self, decision: Decision) {
        let mode = usize::from(self.config.mode == RoutingMode::Enforce);
        self.decisions[mode][decision as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn stale_after(&self) -> Duration {
        Duration::from_millis(self.config.stale_after_ms)
    }

    fn index_of(&self, endpoint: &Arc<EndpointState>) -> Option<usize> {
        self.slots
            .get(endpoint.address.as_str())
            .filter(|slot| Arc::ptr_eq(&slot.endpoint, endpoint))
            .map(|slot| slot.index)
    }

    fn authorized(&self, workers: &[Worker], endpoint: &Arc<EndpointState>) -> bool {
        self.index_of(endpoint)
            .is_some_and(|index| !workers[index].mismatched)
    }

    fn workers(&self) -> MutexGuard<'_, Vec<Worker>> {
        self.workers.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) fn render_decisions(out: &mut String, counts: DecisionCounts) {
    let _ = writeln!(
        out,
        "# TYPE gateaegis_inference_routing_decisions_total counter"
    );
    for (mode, results) in ["observe", "enforce"].into_iter().zip(counts) {
        for (result, count) in RESULTS.into_iter().zip(results) {
            let _ = writeln!(
                out,
                "gateaegis_inference_routing_decisions_total{{mode=\"{mode}\",result=\"{result}\"}} {count}"
            );
        }
    }
}

pub(crate) fn render_estimate_counts(out: &mut String, counts: EstimateCounts) {
    let _ = writeln!(
        out,
        "# TYPE gateaegis_inference_routing_estimates_total counter"
    );
    for (mode, stages) in ["observe", "enforce"].into_iter().zip(counts) {
        for (stage, kinds) in ["recommendation", "dispatch"].into_iter().zip(stages) {
            for (kind, count) in ["estimated_time", "kv_reuse"].into_iter().zip(kinds) {
                let _ = writeln!(
                    out,
                    "gateaegis_inference_routing_estimates_total{{mode=\"{mode}\",stage=\"{stage}\",kind=\"{kind}\"}} {count}"
                );
            }
        }
    }
}

struct Claim {
    worker: usize,
    dispatched_at: OnceLock<Instant>,
    service: Option<ServiceClaim>,
}

struct ServiceClaim {
    estimate_us: u64,
    dispatched: OnceLock<(u64, u64)>,
    ranked_reuse: Option<bool>,
}

/// The gateway completion owns the work through response completion and cancellation.
#[derive(Clone)]
pub(crate) struct RoutingRequest(Arc<Work>);

struct Work {
    pool: Arc<RoutingPool>,
    tokens: u64,
    arrival: Option<Arrival>,
    claim: OnceLock<Claim>,
}

struct Arrival {
    input: u64,
    output: u64,
    hints: KvHints,
}

#[derive(Clone, Copy)]
struct Estimate {
    index: usize,
    service_us: u64,
    reused: bool,
}

impl RoutingRequest {
    #[cfg(test)]
    pub(crate) fn new(pool: &Arc<RoutingPool>, tokens: u64) -> Self {
        Self(Arc::new(Work {
            pool: Arc::clone(pool),
            tokens,
            arrival: None,
            claim: OnceLock::new(),
        }))
    }

    pub(crate) fn for_inference(
        pool: &Arc<RoutingPool>,
        input_tokens: u64,
        output_tokens: u64,
        hints: KvHints,
    ) -> Self {
        Self(Arc::new(Work {
            pool: Arc::clone(pool),
            tokens: input_tokens.saturating_add(output_tokens),
            arrival: pool.config.estimated_time.as_ref().map(|_| Arrival {
                input: input_tokens,
                output: output_tokens,
                hints,
            }),
            claim: OnceLock::new(),
        }))
    }

    pub(crate) fn select(&self, live: &UpstreamPool) -> Option<SelectedTarget> {
        let pool = &self.0.pool;
        let mut workers = pool.workers();
        if self.0.claim.get().is_some() {
            return None;
        }
        let now = Instant::now();
        if self.0.arrival.is_some() {
            for worker in workers.iter_mut() {
                worker.advance_service(&pool.config, now);
            }
        }
        let mut decision = Decision::Fallback;
        let mut preferred = None;
        let mut estimate = None;
        let chosen = live.select_ranked_p2c(
            |ep| pool.authorized(&workers, ep),
            |endpoints, candidates, baseline, now_ms| {
                let candidate = if let Some((time, arrival)) = pool
                    .config
                    .estimated_time
                    .as_ref()
                    .zip(self.0.arrival.as_ref())
                {
                    estimate = rank_estimated(
                        pool,
                        &workers,
                        arrival,
                        time,
                        EstimateCandidates {
                            endpoints,
                            candidates,
                            baseline,
                            now,
                            now_ms,
                        },
                    );
                    estimate.map(|choice| choice.index)
                } else {
                    best_worker(
                        pool,
                        &workers,
                        endpoints,
                        candidates,
                        baseline,
                        now_ms,
                        self.0.tokens,
                    )
                };
                if let Some(candidate) = candidate {
                    decision = if candidate == baseline {
                        Decision::Agreement
                    } else {
                        Decision::Different
                    };
                    if pool.config.mode == RoutingMode::Enforce {
                        preferred = Some(candidate);
                        return candidate;
                    }
                }
                baseline
            },
        );
        let Some((target, index)) =
            chosen.and_then(|target| pool.index_of(target.state()).map(|index| (target, index)))
        else {
            pool.record(Decision::Unavailable);
            return None;
        };
        if let Some(estimate) = estimate {
            pool.record_estimate(false, estimate.reused);
        }
        let worker = &mut workers[index];
        let plan = self
            .0
            .service_claim(worker, &target, estimate, preferred, now);
        self.0
            .claim
            .set(Claim {
                worker: index,
                dispatched_at: OnceLock::new(),
                service: plan,
            })
            .ok()?;
        worker.start(self.0.tokens);
        if let Some(service) = &mut worker.service
            && let Some(claim) = self.0.claim.get().and_then(|claim| claim.service.as_ref())
        {
            service.reserve(claim.estimate_us);
        }
        if preferred.is_some_and(|candidate| candidate != target.index) {
            decision = Decision::Fallback;
        }
        pool.record(decision);
        Some(target)
    }

    pub(crate) fn dispatch(&self, live: &UpstreamPool, target: &SelectedTarget) -> bool {
        let pool = &self.0.pool;
        let Some(claim) = self.0.claim.get() else {
            return false;
        };
        let mut workers = pool.workers();
        let now = Instant::now();
        if pool.index_of(target.state()) != Some(claim.worker)
            || !live.ranked_target_available(target, |ep| pool.authorized(&workers, ep))
            || claim.dispatched_at.set(now).is_err()
        {
            return false;
        }
        let worker = &mut workers[claim.worker];
        if let Some(((plan, arrival), time)) = claim
            .service
            .as_ref()
            .zip(self.0.arrival.as_ref())
            .zip(pool.config.estimated_time.as_ref())
        {
            worker.advance_service(&pool.config, now);
            let (service_us, reused) =
                arrival.service(&pool.config, time, worker, target.address(), now);
            if let Some(service) = &mut worker.service {
                service.release(plan.estimate_us, None);
                service.reserve(service_us);
                let deadline = service.dispatch(service_us);
                let _ = plan.dispatched.set((service_us, deadline));
            }
            if let Some(ranked_reuse) = plan.ranked_reuse {
                pool.record_estimate(true, ranked_reuse && reused);
            }
        }
        worker.dispatch(now);
        true
    }
}

impl Work {
    fn service_claim(
        &self,
        worker: &Worker,
        target: &SelectedTarget,
        estimate: Option<Estimate>,
        preferred: Option<usize>,
        now: Instant,
    ) -> Option<ServiceClaim> {
        let cfg = &self.pool.config;
        let (arrival, time) = self.arrival.as_ref().zip(cfg.estimated_time.as_ref())?;
        let chosen = estimate.filter(|choice| choice.index == target.index);
        let estimate_us = chosen.map_or_else(
            || arrival.service(cfg, time, worker, target.address(), now).0,
            |choice| choice.service_us,
        );
        Some(ServiceClaim {
            estimate_us,
            dispatched: OnceLock::new(),
            ranked_reuse: chosen
                .filter(|_| preferred == Some(target.index))
                .map(|choice| choice.reused),
        })
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        if let Some(claim) = self.claim.get() {
            let mut workers = self.pool.workers();
            let worker = &mut workers[claim.worker];
            if let Some(plan) = &claim.service {
                worker.advance_service(&self.pool.config, Instant::now());
                if let Some(service) = &mut worker.service {
                    let (estimate, deadline) = plan
                        .dispatched
                        .get()
                        .map_or((plan.estimate_us, None), |&(estimate, deadline)| {
                            (estimate, Some(deadline))
                        });
                    service.release(estimate, deadline);
                }
            }
            worker.finish(self.tokens, claim.dispatched_at.get().copied());
        }
    }
}

impl Arrival {
    fn reuse(
        &self,
        time: &EstimatedTime,
        endpoint: &str,
        observation: Observation,
        now: Instant,
    ) -> u64 {
        if time.kv_revision.is_none() {
            return 0;
        }
        let Some(process) = observation
            .process_start_seconds
            .filter(|started| started.is_finite() && *started > 0.0)
        else {
            return 0;
        };
        self.hints
            .reusable_tokens(endpoint, Some(process), now)
            .min(self.input)
    }

    fn service(
        &self,
        cfg: &Routing,
        time: &EstimatedTime,
        worker: &Worker,
        endpoint: &str,
        now: Instant,
    ) -> (u64, bool) {
        let stale_after = Duration::from_millis(cfg.stale_after_ms);
        let pressure = worker.fresh_pressure(now, stale_after);
        let rates = pressure.map_or_else(Rates::default, |_| worker.rates);
        let reused = pressure.map_or(0, |pressure| {
            self.reuse(time, endpoint, pressure.observation, now)
        });
        let (prefill, decode) =
            rates.duration(time, self.input - reused, self.output, now, stale_after);
        (estimate_us(prefill + decode), reused > 0)
    }
}

#[derive(Clone, Copy)]
struct EstimateCandidates<'a> {
    endpoints: &'a [Arc<EndpointState>],
    candidates: &'a [usize],
    baseline: usize,
    now: Instant,
    now_ms: u64,
}

fn rank_estimated(
    pool: &RoutingPool,
    workers: &[Worker],
    arrival: &Arrival,
    time: &EstimatedTime,
    ranking: EstimateCandidates<'_>,
) -> Option<Estimate> {
    let stale_after = pool.stale_after();
    let load = |index: usize| {
        let ep = &ranking.endpoints[index];
        let worker = &workers[pool.index_of(ep)?];
        Some((ep, worker, worker.fresh_pressure(ranking.now, stale_after)?))
    };
    let mut queue_observed = true;
    for &index in ranking.candidates {
        let (_, _, pressure) = load(index)?;
        queue_observed &= usable_duration(pressure.observation.queue_seconds);
    }

    ranking
        .candidates
        .iter()
        .filter_map(|&index| {
            let (endpoint, worker, pressure) = load(index)?;
            let reused = arrival.reuse(time, &endpoint.address, pressure.observation, ranking.now);
            let (prefill, decode) = worker.rates.duration(
                time,
                arrival.input,
                arrival.output,
                ranking.now,
                stale_after,
            );
            let (remaining_prefill, _) =
                worker
                    .rates
                    .duration(time, arrival.input - reused, 0, ranking.now, stale_after);
            let service_us = estimate_us(remaining_prefill + decode);
            let score = completion_score(
                worker,
                pressure,
                time.parallelism,
                service_us,
                prefill,
                decode,
                queue_observed,
            ) / f64::from(endpoint.effective_weight(ranking.now_ms));
            Some((
                Estimate {
                    index,
                    service_us,
                    reused: reused > 0,
                },
                score,
            ))
        })
        .min_by(|a, b| {
            a.1.total_cmp(&b.1)
                .then_with(|| (b.0.index == ranking.baseline).cmp(&(a.0.index == ranking.baseline)))
        })
        .map(|(best, _)| best)
}

// Estimates and summed local reservations use bounded integer microseconds well below 2^53.
#[allow(clippy::cast_precision_loss)]
fn completion_score(
    worker: &Worker,
    pressure: &ObservedPressure,
    parallelism: u32,
    service_us: u64,
    full_prefill: f64,
    decode: f64,
    queue_observed: bool,
) -> f64 {
    let obs = pressure.observation;
    let full_service = estimate_us(full_prefill + decode) as f64;
    let slots = f64::from(parallelism);
    let occupied = pressure.external + f64::from(worker.outstanding_requests);
    let capacity_wait = if occupied >= slots {
        let local = worker
            .service
            .as_ref()
            .map_or(0, |service| service.remaining_us());
        (local as f64 + pressure.external * full_service) / slots
    } else {
        0.0
    };
    let queued_wait = pressure.external.min(obs.load.waiting) * full_service / slots;
    let wait = capacity_wait.max(queued_wait);
    let observed = obs.load.running + obs.load.waiting;
    let continuity = if observed > 0.0 {
        ((pressure.external + f64::from(pressure.still_active)) / observed).min(1.0)
    } else {
        0.0
    };
    let measured_queue = if queue_observed {
        (obs.queue_seconds.unwrap_or_default() * 1_000_000.0).min(full_service) * continuity
    } else {
        0.0
    };
    let kv = obs.load.kv_usage.powi(4) * full_prefill.min(full_service) / 4.0;
    service_us as f64 + wait + measured_queue + kv
}

fn best_worker(
    pool: &RoutingPool,
    workers: &[Worker],
    endpoints: &[Arc<EndpointState>],
    candidates: &[usize],
    baseline: usize,
    now_ms: u64,
    incoming_tokens: u64,
) -> Option<usize> {
    let now = Instant::now();
    let stale_after = pool.stale_after();
    let workload = |index: usize| {
        let endpoint = &endpoints[index];
        let worker = &workers[pool.index_of(endpoint)?];
        let pressure = worker
            .pressure
            .as_ref()
            .filter(|pressure| pressure.observation.usable(now, stale_after))?;
        Some((worker, pressure))
    };
    let mut queue = true;
    let mut ttft = true;
    for &index in candidates {
        let (_, pressure) = workload(index)?;
        let observation = pressure.observation;
        queue &= usable_duration(observation.queue_seconds);
        ttft &= usable_duration(observation.ttft_seconds);
    }
    candidates
        .iter()
        .copied()
        .filter_map(|index| {
            let (worker, pressure) = workload(index)?;
            let load = worker_score(worker, pressure, incoming_tokens, queue, ttft)
                / f64::from(endpoints[index].effective_weight(now_ms));
            Some((index, load))
        })
        .min_by(|a, b| {
            a.1.total_cmp(&b.1)
                .then_with(|| (b.0 == baseline).cmp(&(a.0 == baseline)))
        })
        .map(|(index, _)| index)
}

fn usable_duration(duration: Option<f64>) -> bool {
    duration.is_some_and(|value| value.is_finite() && value >= 0.0)
}

// Each active request contributes one slot. The combined modifiers contribute less than
// one slot, so a frozen sample cannot overwhelm newer local assignments and releases.
fn worker_score(
    worker: &Worker,
    pressure: &ObservedPressure,
    incoming_tokens: u64,
    queue: bool,
    ttft: bool,
) -> f64 {
    const TOKEN_SCALE: u32 = 32_768;
    let obs = &pressure.observation;
    let load = obs.load;
    let observed = load.running + load.waiting;
    let external = pressure.external;
    let occupancy = 1.0 + f64::from(worker.outstanding_requests) + external;
    let continuity = if observed > 0.0 {
        ((external + f64::from(pressure.still_active)) / observed).min(1.0)
    } else {
        0.0
    };
    let duration = |enabled, seconds: Option<f64>| {
        if enabled {
            seconds.unwrap_or_default().min(1.0) * continuity
        } else {
            0.0
        }
    };
    let tokens = u32::try_from(worker.outstanding_tokens.saturating_add(incoming_tokens))
        .unwrap_or(TOKEN_SCALE)
        .min(TOKEN_SCALE);
    let external_bias = external.min(1.0) / 8.0;
    let waiting_bias = load.waiting.min(external).min(2.0) / 16.0;
    let kv_bias = load.kv_usage.powi(2) * (0.25 + 0.75 * continuity) / 4.0;
    let latency_bias =
        (duration(queue, obs.queue_seconds) + duration(ttft, obs.ttft_seconds)) / 8.0;
    let token_bias = f64::from(tokens) / (8.0 * f64::from(TOKEN_SCALE));
    occupancy + external_bias + waiting_bias + kv_bias + latency_bias + token_bias
}

#[cfg(test)]
mod tests {
    use crate::lb::{ConsistentHashKey, EndpointSpec, LbPolicyKind, PassiveHealthPolicy};

    use super::super::kv::KvQuery;
    use super::super::telemetry::EngineLoad;
    use super::*;

    const FIRST: &str = "127.0.0.1:8001";
    const SECOND: &str = "127.0.0.1:8002";

    fn config(mode: RoutingMode) -> Routing {
        Routing {
            model: "test-model".to_owned(),
            mode,
            poll_interval_ms: 100,
            stale_after_ms: 500,
            scrape_timeout_ms: 50,
            metrics_path: "/metrics".to_owned(),
            estimated_time: None,
        }
    }

    fn endpoint(address: &str) -> EndpointSpec {
        EndpointSpec {
            address: address.to_owned(),
            ..EndpointSpec::default()
        }
    }

    fn pools(mode: RoutingMode) -> (UpstreamPool, Arc<RoutingPool>) {
        pools_with(config(mode))
    }

    fn pools_with(config: Routing) -> (UpstreamPool, Arc<RoutingPool>) {
        let live = UpstreamPool::new(
            LbPolicyKind::P2cLeastRequests,
            ConsistentHashKey::default(),
            vec![endpoint(FIRST), endpoint(SECOND)],
            PassiveHealthPolicy::default(),
        );
        let pool = Arc::new(RoutingPool::with_endpoints(config, live.endpoints().iter()));
        (live, pool)
    }

    fn estimated() -> Routing {
        let mut route = config(RoutingMode::Enforce);
        route.estimated_time = Some(EstimatedTime {
            prefill_us_per_token: 100,
            decode_us_per_token: 100,
            parallelism: 1,
            kv_revision: Some("revision-1".to_owned()),
            kv_block_tokens: 16,
            kv_max_age_ms: 1_000,
        });
        route
    }

    fn observation(scraped_at: Instant, waiting: f64) -> Observation {
        Observation {
            load: EngineLoad {
                running: 0.0,
                waiting,
                kv_usage: 0.0,
            },
            scraped_at,
            prefix_hit_ratio: None,
            ttft_seconds: None,
            queue_seconds: None,
            process_start_seconds: None,
            prefill_seconds_per_token: None,
            decode_seconds_per_token: None,
            prefill_rate_idle: false,
            decode_rate_idle: false,
        }
    }

    fn publish(
        pool: &RoutingPool,
        endpoint: &str,
        sample: impl FnOnce(Instant) -> Observation,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let window = pool.begin_scrape(endpoint).ok_or("unknown worker")?;
        pool.finish_scrape(window, Some(sample(window.started_at())));
        Ok(())
    }

    fn hint(start: Instant, process_start: u64) -> Result<KvHints, Box<dyn std::error::Error>> {
        let body = format!(
            r#"{{"input_tokens":512,"kv":{{"request_id":"req","tenant":"team","revision":"revision-1","workers":[{{"endpoint":"{FIRST}","process_start_time_seconds":{process_start},"cached_tokens":512,"age_ms":0}}]}}}}"#,
        );
        let query = KvQuery {
            tenant: "team",
            revision: "revision-1",
            block_tokens: 16,
            max_age: Duration::from_secs(1),
        };
        let (_, hints) = query.parse_reply(body.as_bytes(), "req", start, |ep| ep == FIRST)?;
        Ok(hints)
    }

    #[test]
    fn dynamic_rates_distinguish_prefill_heavy_and_decode_heavy_requests()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools_with(estimated());
        for (endpoint, prefill, decode) in [
            (FIRST, 0.000_020, 0.000_400),
            (SECOND, 0.000_400, 0.000_020),
        ] {
            publish(&pool, endpoint, |at| {
                let mut sample = observation(at, 0.0);
                sample.prefill_seconds_per_token = Some(prefill);
                sample.decode_seconds_per_token = Some(decode);
                sample
            })?;
        }
        for (input, output, expected) in [(512, 1, FIRST), (1, 512, SECOND)] {
            let work = RoutingRequest::for_inference(&pool, input, output, KvHints::default());
            let target = work.select(&live).ok_or("no timed worker")?;
            assert_eq!(target.address(), expected);
            assert!(work.dispatch(&live, &target));
        }
        assert_eq!(pool.estimate_counts()[1], [[2, 0], [2, 0]]);
        Ok(())
    }

    #[test]
    fn sustained_rate_changes_move_the_same_request_after_single_sample_jitter()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools_with(estimated());
        let report_prefill = |endpoint, micros: u32| {
            publish(&pool, endpoint, |at| {
                let mut sample = observation(at, 0.0);
                sample.process_start_seconds = Some(10.0);
                sample.prefill_seconds_per_token = Some(f64::from(micros) / 1_000_000.0);
                sample
            })
        };
        let select = || {
            let work = RoutingRequest::for_inference(&pool, 512, 16, KvHints::default());
            work.select(&live).map(|target| target.address().to_owned())
        };

        report_prefill(FIRST, 100)?;
        report_prefill(SECOND, 110)?;
        assert_eq!(select().as_deref(), Some(FIRST));

        // The first outlier is slower than the other peer, but its smoothed rate is still lower.
        report_prefill(FIRST, 130)?;
        assert_eq!(select().as_deref(), Some(FIRST));

        // Both revised rates are stable now; the same prompt should go to the newly faster peer.
        for _ in 0..4 {
            report_prefill(FIRST, 220)?;
            report_prefill(SECOND, 80)?;
        }
        assert_eq!(select().as_deref(), Some(SECOND));
        Ok(())
    }

    #[test]
    fn observe_records_time_recommendations_and_dispatches_the_weighted_baseline()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut route = estimated();
        route.mode = RoutingMode::Observe;
        let (live, pool) = pools_with(route);
        live.update_endpoint(FIRST, Some(2), None, None)?;
        publish(&pool, FIRST, |at| observation(at, 5.0))?;
        publish(&pool, SECOND, |at| observation(at, 0.0))?;
        let work = RoutingRequest::for_inference(&pool, 512, 16, KvHints::default());
        let selected = work.select(&live).ok_or("no baseline worker")?;
        assert_eq!(selected.address(), FIRST);
        assert!(work.dispatch(&live, &selected));
        assert_eq!(pool.estimate_counts()[0], [[1, 0], [0, 0]]);
        assert_eq!(pool.decisions()[0][1], 1);
        Ok(())
    }

    #[test]
    fn a_congested_kv_hit_loses_until_the_worker_releases_its_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools_with(estimated());
        publish(&pool, FIRST, |at| {
            let mut sample = observation(at, 0.0);
            sample.process_start_seconds = Some(10.0);
            sample
        })?;
        publish(&pool, SECOND, |at| observation(at, 0.0))?;
        live.update_endpoint(SECOND, None, None, Some(true))?;
        let busy = RoutingRequest::for_inference(&pool, 4096, 2048, KvHints::default());
        let selected = busy.select(&live).ok_or("no first worker")?;
        assert_eq!(selected.address(), FIRST);
        assert!(busy.dispatch(&live, &selected));
        live.update_endpoint(SECOND, None, None, Some(false))?;

        let cache_candidate =
            RoutingRequest::for_inference(&pool, 512, 1, hint(Instant::now(), 10)?);
        let chosen = cache_candidate.select(&live).ok_or("no estimated worker")?;
        assert_eq!(chosen.address(), SECOND);
        drop(cache_candidate);
        drop(busy);
        let cache_candidate =
            RoutingRequest::for_inference(&pool, 512, 1, hint(Instant::now(), 10)?);
        let chosen = cache_candidate.select(&live).ok_or("no cached worker")?;
        assert_eq!(chosen.address(), FIRST);
        assert!(cache_candidate.dispatch(&live, &chosen));
        assert_eq!(pool.estimate_counts()[1], [[3, 1], [2, 1]]);
        Ok(())
    }

    #[test]
    fn a_stale_hint_or_different_process_receives_no_reuse_credit()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools_with(estimated());
        live.update_endpoint(SECOND, Some(2), None, None)?;
        publish(&pool, FIRST, |at| {
            let mut sample = observation(at, 0.0);
            sample.process_start_seconds = Some(10.0);
            sample
        })?;
        publish(&pool, SECOND, |at| observation(at, 0.0))?;
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(2))
            .ok_or("expired timestamp")?;
        let now = Instant::now();
        for (at, epoch) in [(expired, 10), (now, 11)] {
            let work = RoutingRequest::for_inference(&pool, 512, 1, hint(at, epoch)?);
            assert_eq!(
                work.select(&live).ok_or("no timed worker")?.address(),
                SECOND
            );
        }
        assert_eq!(pool.estimate_counts()[1], [[2, 0], [0, 0]]);
        Ok(())
    }

    #[test]
    fn missing_fresh_load_preserves_weighted_baseline_even_with_a_match()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools_with(estimated());
        live.update_endpoint(SECOND, Some(2), None, None)?;
        publish(&pool, FIRST, |at| {
            let mut sample = observation(at, 0.0);
            sample.process_start_seconds = Some(10.0);
            sample
        })?;
        let work = RoutingRequest::for_inference(&pool, 512, 1, hint(Instant::now(), 10)?);
        let selected = work.select(&live).ok_or("no baseline worker")?;
        assert_eq!(selected.address(), SECOND);
        assert!(work.dispatch(&live, &selected));
        assert_eq!(pool.estimate_counts()[1], [[0, 0], [0, 0]]);
        assert_eq!(pool.decisions()[1][2], 1);
        Ok(())
    }

    #[test]
    fn external_waiting_increases_eta_even_below_configured_capacity() {
        let worker = Worker::default();
        let pressure = |waiting| ObservedPressure {
            observation: observation(Instant::now(), waiting),
            external: waiting,
            still_active: 0,
        };
        let idle = completion_score(&worker, &pressure(0.0), 4, 1000, 1000.0, 0.0, false);
        let queued = completion_score(&worker, &pressure(1.0), 4, 1000, 1000.0, 0.0, false);
        assert!((queued - idle - 250.0).abs() < f64::EPSILON);
    }

    #[test]
    fn time_estimate_preserves_p2c_for_exact_normalized_ties()
    -> Result<(), Box<dyn std::error::Error>> {
        let route = estimated();
        let time = route.estimated_time.clone().ok_or("no route estimate")?;
        let (live, pool) = pools_with(route);
        for endpoint in [FIRST, SECOND] {
            publish(&pool, endpoint, |at| observation(at, 0.0))?;
        }
        let endpoints = live.endpoints();
        let arrival = Arrival {
            input: 16,
            output: 4,
            hints: KvHints::default(),
        };
        let rank = |baseline, now| {
            rank_estimated(
                &pool,
                &pool.workers(),
                &arrival,
                &time,
                EstimateCandidates {
                    endpoints: &endpoints,
                    candidates: &[0, 1],
                    baseline,
                    now,
                    now_ms: live.now_ms(),
                },
            )
            .map(|choice| choice.index)
        };
        let now = Instant::now();
        assert_eq!(rank(0, now), Some(0));
        assert_eq!(rank(1, now), Some(1));
        live.update_endpoint(SECOND, Some(3), None, None)?;
        assert_eq!(rank(0, now), Some(1));
        assert_eq!(rank(0, now + Duration::from_secs(1)), None);
        Ok(())
    }

    #[test]
    fn observe_and_enforce_compare_the_same_p2c_baseline() -> Result<(), Box<dyn std::error::Error>>
    {
        for (mode, selected) in [
            (RoutingMode::Observe, FIRST),
            (RoutingMode::Enforce, SECOND),
        ] {
            let (live, pool) = pools(mode);
            let _baseline_load = live
                .select_preferred_only(SECOND, &[])
                .ok_or("missing peer")?;
            publish(&pool, FIRST, |at| observation(at, 10.0))?;
            publish(&pool, SECOND, |at| observation(at, 0.0))?;
            let work = RoutingRequest::new(&pool, 1000);
            let target = work.select(&live).ok_or("missing choice")?;
            assert_eq!(target.address(), selected);
            assert_eq!(
                pool.decisions()[usize::from(mode == RoutingMode::Enforce)][1],
                1
            );
            assert!(work.dispatch(&live, &target));
            assert_eq!(pool.outstanding_tokens(), 1000);
            drop(work);
            assert_eq!(pool.outstanding_tokens(), 0);
        }
        Ok(())
    }

    #[test]
    fn fallback_respects_live_backup_tier_and_drains() -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools(RoutingMode::Enforce);
        live.update_endpoint(SECOND, Some(10), Some(true), None)?;
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .ok_or("unexpected monotonic clock range")?;
        {
            let mut workers = pool.workers();
            let index = pool.slots.get(FIRST).ok_or("missing worker")?.index;
            let worker = &mut workers[index];
            let window = worker.begin_scrape(index, expired);
            worker.finish_scrape(window, Some(observation(expired, 50.0)), pool.stale_after());
        }
        publish(&pool, SECOND, |at| observation(at, 0.0))?;
        let work = RoutingRequest::new(&pool, 1000);
        let target = work.select(&live).ok_or("missing primary")?;
        assert_eq!(target.address(), FIRST);
        assert_eq!(pool.decisions()[1][2], 1);
        live.update_endpoint(FIRST, None, None, Some(true))?;
        assert!(!work.dispatch(&live, &target));
        drop(work);
        assert_eq!(pool.outstanding_tokens(), 0);
        let backup = RoutingRequest::new(&pool, 1000);
        let target = backup.select(&live).ok_or("missing backup")?;
        assert_eq!(target.address(), SECOND);
        assert!(backup.dispatch(&live, &target));
        Ok(())
    }

    #[test]
    fn mismatched_and_replaced_peers_cannot_receive_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools(RoutingMode::Enforce);
        pool.invalidate_model(FIRST);
        pool.clear_observation(FIRST);
        live.remove_endpoint(SECOND)?;
        live.add_endpoint(endpoint(SECOND))?;
        let blocked = RoutingRequest::new(&pool, 1000);
        assert!(blocked.select(&live).is_none());
        assert_eq!(pool.decisions()[1][3], 1);

        publish(&pool, FIRST, |at| observation(at, 0.0))?;
        let resumed = RoutingRequest::new(&pool, 1000);
        assert_eq!(
            resumed
                .select(&live)
                .ok_or("missing recovered worker")?
                .address(),
            FIRST
        );
        Ok(())
    }

    #[test]
    fn frozen_samples_spread_the_burst_as_live_work_accumulates()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools(RoutingMode::Enforce);
        publish(&pool, FIRST, |at| {
            let mut sample = observation(at, 0.0);
            sample.load.running = 1.0;
            sample.load.kv_usage = 0.5;
            sample
        })?;
        publish(&pool, SECOND, |at| {
            let mut sample = observation(at, 0.0);
            sample.load.kv_usage = 0.1;
            sample
        })?;
        let mut held = Vec::new();
        let mut assignments = [0; 2];
        for _ in 0..8 {
            let work = RoutingRequest::new(&pool, 256);
            let target = work.select(&live).ok_or("no eligible worker")?;
            if held.is_empty() {
                assert_eq!(target.address(), SECOND);
            }
            assignments[target.index] += 1;
            held.push((work, target));
        }
        assert_eq!(assignments, [3, 5]);
        drop(held);
        assert_eq!(pool.outstanding_tokens(), 0);
        let new = RoutingRequest::new(&pool, 256);
        assert_eq!(
            new.select(&live).ok_or("no eligible worker")?.address(),
            SECOND
        );
        Ok(())
    }

    #[test]
    fn scrape_reconciles_only_dispatches_before_cutoff_and_keeps_late_work_live()
    -> Result<(), Box<dyn std::error::Error>> {
        let late = Instant::now();
        let earlier = late
            .checked_sub(Duration::from_millis(20))
            .ok_or("early timestamp")?;
        let cutoff = late
            .checked_sub(Duration::from_millis(10))
            .ok_or("cutoff timestamp")?;
        let mut worker = Worker::default();
        for time in [earlier, earlier, cutoff] {
            worker.start(1000);
            worker.dispatch(time);
        }
        worker.start(1000);
        let window = worker.begin_scrape(0, cutoff);
        assert_eq!(window.dispatched_before, 2);
        worker.dispatch(cutoff);
        worker.start(1000);
        worker.dispatch(late);
        worker.finish(1000, Some(earlier));

        let mut sample = observation(cutoff, 1.0);
        sample.load.running = 2.0;
        worker.finish_scrape(window, Some(sample), Duration::from_secs(1));
        let pressure = worker.pressure.as_ref().ok_or("missing sample")?;
        assert!((pressure.external - 1.0).abs() < f64::EPSILON);
        assert_eq!(pressure.still_active, 1);
        assert_eq!(worker.outstanding_requests, 4);
        assert!(
            (worker_score(&worker, pressure, 0, false, false)
                - (6.0 + 0.1875 + 4000.0 / 262_144.0))
                .abs()
                < f64::EPSILON
        );

        for time in [cutoff, late, cutoff] {
            worker.finish(1000, Some(time));
        }
        assert_eq!(
            worker
                .pressure
                .as_ref()
                .ok_or("missing sample")?
                .still_active,
            1
        );
        worker.finish(1000, Some(earlier));
        assert_eq!(
            worker
                .pressure
                .as_ref()
                .ok_or("missing sample")?
                .still_active,
            0
        );
        assert_eq!(worker.outstanding_requests, 0);
        assert_eq!(worker.outstanding_tokens, 0);
        assert_eq!(worker.dispatched_requests, 0);
        Ok(())
    }

    #[test]
    fn sampled_local_work_is_counted_once_and_drops_its_old_pressure()
    -> Result<(), Box<dyn std::error::Error>> {
        let cutoff = Instant::now();
        let dispatched = cutoff
            .checked_sub(Duration::from_millis(10))
            .ok_or("dispatch timestamp")?;
        let mut worker = Worker::default();
        worker.start(0);
        worker.dispatch(dispatched);
        let window = worker.begin_scrape(0, cutoff);
        let mut sample = observation(cutoff, 0.0);
        sample.load.running = 1.0;
        sample.load.kv_usage = 1.0;
        sample.queue_seconds = Some(f64::MAX);
        sample.ttft_seconds = Some(f64::MAX);
        worker.finish_scrape(window, Some(sample), Duration::from_secs(1));

        let scored = |worker: &Worker| {
            worker
                .pressure
                .as_ref()
                .map(|pressure| worker_score(worker, pressure, 0, true, true))
        };
        assert!((scored(&worker).ok_or("missing sample")? - 2.5).abs() < f64::EPSILON);
        worker.finish(0, Some(dispatched));
        assert!((scored(&worker).ok_or("missing sample")? - 1.0625).abs() < f64::EPSILON);
        Ok(())
    }

    #[test]
    fn scrape_that_underreports_local_work_keeps_live_occupancy()
    -> Result<(), Box<dyn std::error::Error>> {
        let cutoff = Instant::now();
        let dispatched = cutoff
            .checked_sub(Duration::from_millis(10))
            .ok_or("dispatch timestamp")?;
        let mut worker = Worker::default();
        worker.start(0);
        worker.dispatch(dispatched);
        worker.start(0);
        let window = worker.begin_scrape(0, cutoff);
        assert_eq!(window.dispatched_before, 1);
        worker.finish_scrape(
            window,
            Some(observation(cutoff, 0.0)),
            Duration::from_secs(1),
        );
        let pressure = worker.pressure.as_ref().ok_or("missing sample")?;
        assert!(pressure.external.abs() < f64::EPSILON);
        assert!((worker_score(&worker, pressure, 0, false, false) - 3.0).abs() < f64::EPSILON);
        worker.finish(0, None);
        let pressure = worker.pressure.as_ref().ok_or("missing sample")?;
        assert!((worker_score(&worker, pressure, 0, false, false) - 2.0).abs() < f64::EPSILON);
        Ok(())
    }

    #[test]
    fn projected_occupancy_respects_weights_and_uses_p2c_on_equal_scores()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools(RoutingMode::Enforce);
        live.update_endpoint(SECOND, Some(2), None, None)?;
        for endpoint in [FIRST, SECOND] {
            publish(&pool, endpoint, |at| observation(at, 0.0))?;
        }
        let endpoints = live.endpoints();
        let mut workers = pool.workers();
        let rank = |workers: &[Worker], baseline| {
            best_worker(
                &pool,
                workers,
                &endpoints,
                &[0, 1],
                baseline,
                live.now_ms(),
                0,
            )
        };
        assert_eq!(rank(&workers, 0), Some(1));
        workers[1].start(0);
        assert_eq!(rank(&workers, 0), Some(0));
        assert_eq!(rank(&workers, 1), Some(1));
        workers[1].start(0);
        assert_eq!(rank(&workers, 1), Some(0));
        Ok(())
    }

    #[test]
    fn kv_prefers_the_less_saturated_peer_and_optional_stats_require_all_peers()
    -> Result<(), Box<dyn std::error::Error>> {
        let (live, pool) = pools(RoutingMode::Enforce);
        let sample = |at, kv, queue| {
            let mut sample = observation(at, 0.0);
            sample.load.running = 1.0;
            sample.load.kv_usage = kv;
            sample.queue_seconds = queue;
            sample
        };
        let endpoints = live.endpoints();
        let rank = |baseline| {
            best_worker(
                &pool,
                &pool.workers(),
                &endpoints,
                &[0, 1],
                baseline,
                live.now_ms(),
                0,
            )
        };
        publish(&pool, FIRST, |at| sample(at, 1.0, Some(f64::MAX)))?;
        publish(&pool, SECOND, |at| sample(at, 0.1, None))?;
        assert_eq!(rank(0), Some(1));
        publish(&pool, FIRST, |at| sample(at, 0.1, Some(f64::MAX)))?;
        assert_eq!(rank(0), Some(0));
        publish(&pool, SECOND, |at| sample(at, 0.1, Some(f64::INFINITY)))?;
        assert_eq!(rank(0), Some(0));
        publish(&pool, SECOND, |at| sample(at, 0.1, Some(0.0)))?;
        assert_eq!(rank(0), Some(1));
        Ok(())
    }

    #[test]
    fn large_token_reservations_do_not_outweigh_a_whole_live_slot() {
        let pressure = ObservedPressure {
            observation: observation(Instant::now(), 0.0),
            external: 0.0,
            still_active: 0,
        };
        let mut large = Worker::default();
        large.start(8_000_000);
        let mut small = Worker::default();
        small.start(128);
        small.start(128);
        assert!(
            worker_score(&large, &pressure, 128, false, false)
                < worker_score(&small, &pressure, 128, false, false)
        );
        assert!(
            (worker_score(&large, &pressure, u64::MAX, false, false) - 2.125).abs() < f64::EPSILON
        );
    }
}
