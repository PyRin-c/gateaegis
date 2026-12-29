//! Background vLLM V1 telemetry for each configured inference worker.

mod prometheus;

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, watch};
use tokio::time::MissedTickBehavior;

use crate::config::{Config, RouteAction};
use crate::metrics::ServerMetrics;
use crate::proxy::UpstreamRuntime;
use crate::server::wait_shutdown;

use super::Routing;
use super::routing::{self, RoutingPool};
use prometheus::Sample;

const MAX_CONCURRENT_SCRAPES: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct EngineLoad {
    pub(crate) running: f64,
    pub(crate) waiting: f64,
    pub(crate) kv_usage: f64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Observation {
    pub(crate) load: EngineLoad,
    pub(crate) scraped_at: Instant,
    pub(crate) prefix_hit_ratio: Option<f64>,
    pub(crate) ttft_seconds: Option<f64>,
    pub(crate) queue_seconds: Option<f64>,
    pub(crate) process_start_seconds: Option<f64>,
    pub(crate) prefill_seconds_per_token: Option<f64>,
    pub(crate) decode_seconds_per_token: Option<f64>,
    pub(crate) prefill_rate_idle: bool,
    pub(crate) decode_rate_idle: bool,
}

struct Engine {
    upstream: Arc<UpstreamRuntime>,
    routing: Arc<RoutingPool>,
}

pub(crate) struct Telemetry {
    engines: HashMap<String, Engine>,
    retired: Arc<Mutex<bool>>,
}

impl fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InferenceTelemetry")
            .field("pools", &self.engines.len())
            .finish_non_exhaustive()
    }
}

impl Telemetry {
    pub(crate) fn new(
        config: &Config,
        upstreams: &HashMap<String, Arc<UpstreamRuntime>>,
    ) -> Option<Arc<Self>> {
        let mut engines = HashMap::new();
        for (upstream, routing) in Self::profiles(config) {
            if let Some(runtime) = upstreams.get(upstream)
                && let Some(declared) = config.upstreams.iter().find(|u| u.id == upstream)
            {
                engines
                    .entry(upstream.to_owned())
                    .or_insert_with(|| Engine {
                        upstream: Arc::clone(runtime),
                        routing: Arc::new(RoutingPool::new(
                            routing.clone(),
                            runtime,
                            &declared.endpoints,
                        )),
                    });
            }
        }
        (!engines.is_empty()).then(|| {
            Arc::new(Self {
                engines,
                retired: Arc::new(Mutex::new(false)),
            })
        })
    }

    pub(crate) fn profiles(config: &Config) -> impl Iterator<Item = (&str, &Routing)> {
        config.routes.iter().filter_map(|route| {
            let RouteAction::Proxy { upstream, .. } = &route.action else {
                return None;
            };
            let id = route.id.as_ref()?;
            let routing = config
                .server
                .inference
                .as_ref()?
                .routes
                .get(id)?
                .routing
                .as_ref()?;
            Some((upstream.as_str(), routing))
        })
    }

    pub(crate) fn pool(&self, upstream: &str) -> Option<&Arc<RoutingPool>> {
        self.engines.get(upstream).map(|engine| &engine.routing)
    }

    /// Prevents the previous generation from publishing newer observations after its quarantine
    /// status has been carried forward. Queue/load measurements start fresh for each generation.
    pub(crate) fn retire(&self, successor: Option<&Self>) {
        *self.retired.lock().unwrap_or_else(PoisonError::into_inner) = true;
        let Some(successor) = successor else {
            return;
        };
        for (upstream, next) in &successor.engines {
            if let Some(prior) = self.pool(upstream)
                && prior.config().model == next.routing.config().model
            {
                for endpoint in next.routing.endpoints() {
                    if prior.is_mismatched(endpoint) {
                        next.routing.invalidate_model(endpoint);
                    }
                }
            }
        }
    }

    pub(crate) fn start(&self, metrics: &Arc<ServerMetrics>, shutdown: &watch::Receiver<bool>) {
        for engine in self.engines.values() {
            for endpoint in engine.routing.endpoints() {
                let upstream = Arc::clone(&engine.upstream);
                let routing = Arc::clone(&engine.routing);
                let endpoint = endpoint.to_owned();
                let metrics = Arc::clone(metrics);
                let retired = Arc::clone(&self.retired);
                let mut shutdown = shutdown.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown) => {}
                        () = poll_worker(&upstream, &routing, &endpoint, &metrics, &retired) => {}
                    }
                });
            }
        }
    }

    pub(crate) fn render(&self, out: &mut String, scrapes: &ScrapeMetrics) {
        let now = Instant::now();
        let mut workers = [0u64; 4];
        let mut decisions = [[0u64; 4]; 2];
        let mut estimates = routing::EstimateCounts::default();
        let mut estimated_time = false;
        let mut stats = LoadStats::default();
        let mut outstanding_tokens = 0u64;
        for engine in self.engines.values() {
            let routing = &engine.routing;
            for (total, by_mode) in decisions.iter_mut().zip(routing.decisions()) {
                sum_counts(total, by_mode);
            }
            if routing.config().estimated_time.is_some() {
                estimated_time = true;
                for (total, by_mode) in estimates.iter_mut().zip(routing.estimate_counts()) {
                    for (stage, by_kind) in total.iter_mut().zip(by_mode) {
                        sum_counts(stage, by_kind);
                    }
                }
            }
            outstanding_tokens = outstanding_tokens.saturating_add(routing.outstanding_tokens());
            let stale_after = Duration::from_millis(routing.config().stale_after_ms);
            for endpoint in routing.endpoints() {
                match routing.observation(endpoint) {
                    Some(obs) if now.saturating_duration_since(obs.scraped_at) < stale_after => {
                        workers[0] += 1;
                        stats.add(obs);
                    }
                    Some(_) => workers[1] += 1,
                    None if routing.is_mismatched(endpoint) => workers[3] += 1,
                    None => workers[2] += 1,
                }
            }
        }
        routing::render_decisions(out, decisions);
        if estimated_time {
            routing::render_estimate_counts(out, estimates);
        }
        scrapes.render(out);
        let _ = writeln!(out, "# TYPE gateaegis_inference_routing_workers gauge");
        for (state, count) in ["fresh", "stale", "missing", "model_mismatch"]
            .into_iter()
            .zip(workers)
        {
            let _ = writeln!(
                out,
                "gateaegis_inference_routing_workers{{state=\"{state}\"}} {count}"
            );
        }
        render_gauge(out, "outstanding_tokens", outstanding_tokens);
        stats.render(out);
    }
}

fn sum_counts<const N: usize>(totals: &mut [u64; N], values: [u64; N]) {
    for (total, value) in totals.iter_mut().zip(values) {
        *total = total.saturating_add(value);
    }
}

async fn poll_worker(
    upstream: &UpstreamRuntime,
    routing: &RoutingPool,
    endpoint: &str,
    metrics: &ServerMetrics,
    retired: &Mutex<bool>,
) {
    let config = routing.config();
    let mut interval = tokio::time::interval(Duration::from_millis(config.poll_interval_ms));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let timeout = Duration::from_millis(config.scrape_timeout_ms);
    let stale_after = Duration::from_millis(config.stale_after_ms);
    let estimated_time = config.estimated_time.is_some();
    let scrapes = &metrics.inference_routing_scrapes;
    let mut previous = None::<(Instant, Sample)>;
    loop {
        interval.tick().await;
        if !routing.is_live_worker(endpoint, upstream) {
            routing.clear_observation(endpoint);
            previous = None;
            continue;
        }
        let Ok(_slot) = scrapes.slots.acquire().await else {
            return;
        };
        let Some(window) = routing.begin_scrape(endpoint) else {
            return;
        };
        let scraped_at = window.started_at();
        let body = upstream
            .inference_metrics(endpoint, &config.metrics_path, timeout, metrics)
            .await;
        if !routing.is_live_worker(endpoint, upstream) {
            routing.clear_observation(endpoint);
            previous = None;
            continue;
        }
        let sample = body
            .as_deref()
            .map(|body| Sample::parse(body, &config.model, estimated_time));
        let generation = retired.lock().unwrap_or_else(PoisonError::into_inner);
        if *generation {
            return;
        }
        let result = match sample {
            Some(Ok(sample)) => {
                let prior = previous.as_ref().map(|(_, sample)| sample);
                let reset = prior.is_some_and(|prior| sample.reset_since(prior));
                let observation = (!reset).then(|| {
                    let recent = previous.as_ref().and_then(|(at, sample)| {
                        (scraped_at.duration_since(*at) < stale_after).then_some(sample)
                    });
                    sample.observation(scraped_at, recent)
                });
                routing.finish_scrape(window, observation);
                previous = Some((scraped_at, sample));
                if reset {
                    ScrapeResult::Reset
                } else {
                    ScrapeResult::Success
                }
            }
            Some(Err(prometheus::Invalid::ModelMismatch)) => {
                routing.invalidate_model(endpoint);
                previous = None;
                ScrapeResult::ModelMismatch
            }
            Some(Err(prometheus::Invalid::Malformed)) => {
                routing.finish_scrape(window, None);
                previous = None;
                ScrapeResult::Invalid
            }
            None => {
                routing.finish_scrape(window, None);
                previous = None;
                ScrapeResult::Unavailable
            }
        };
        scrapes.record(result);
        drop(generation);
    }
}

enum ScrapeResult {
    Success,
    Unavailable,
    Invalid,
    Reset,
    ModelMismatch,
}

#[derive(Debug)]
pub(crate) struct ScrapeMetrics {
    totals: [AtomicU64; 5],
    slots: Semaphore,
}

impl Default for ScrapeMetrics {
    fn default() -> Self {
        Self {
            totals: Default::default(),
            slots: Semaphore::new(MAX_CONCURRENT_SCRAPES),
        }
    }
}

impl ScrapeMetrics {
    fn record(&self, result: ScrapeResult) {
        self.totals[result as usize].fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_routing_scrapes_total counter"
        );
        for (result, total) in [
            "success",
            "unavailable",
            "invalid",
            "reset",
            "model_mismatch",
        ]
        .into_iter()
        .zip(&self.totals)
        {
            let _ = writeln!(
                out,
                "gateaegis_inference_routing_scrapes_total{{result=\"{result}\"}} {}",
                total.load(Ordering::Relaxed)
            );
        }
    }
}

#[derive(Default)]
struct LoadStats {
    running: f64,
    waiting: f64,
    kv_usage: f64,
    prefix: Mean,
    ttft: Mean,
    queue: Mean,
    prefill: Mean,
    decode: Mean,
}

impl LoadStats {
    fn add(&mut self, obs: Observation) {
        self.running += obs.load.running;
        self.waiting += obs.load.waiting;
        self.kv_usage = self.kv_usage.max(obs.load.kv_usage);
        self.prefix.add(obs.prefix_hit_ratio);
        self.ttft.add(obs.ttft_seconds);
        self.queue.add(obs.queue_seconds);
        self.prefill.add(obs.prefill_seconds_per_token);
        self.decode.add(obs.decode_seconds_per_token);
    }

    fn render(&self, out: &mut String) {
        render_gauge(out, "running_requests", self.running);
        render_gauge(out, "waiting_requests", self.waiting);
        render_gauge(out, "maximum_kv_usage_ratio", self.kv_usage);
        for (name, average) in [
            ("mean_worker_prefix_hit_ratio", &self.prefix),
            ("mean_worker_ttft_seconds", &self.ttft),
            ("mean_worker_queue_seconds", &self.queue),
            ("mean_worker_prefill_seconds_per_token", &self.prefill),
            ("mean_worker_decode_seconds_per_token", &self.decode),
        ] {
            if average.count > 0 {
                render_gauge(out, name, average.sum / f64::from(average.count));
            }
        }
    }
}

#[derive(Default)]
struct Mean {
    sum: f64,
    count: u32,
}

impl Mean {
    fn add(&mut self, value: Option<f64>) {
        if let Some(value) = value {
            self.sum += value;
            self.count += 1;
        }
    }
}

fn render_gauge(out: &mut String, name: &str, value: impl fmt::Display) {
    let _ = writeln!(out, "# TYPE gateaegis_inference_routing_{name} gauge");
    let _ = writeln!(out, "gateaegis_inference_routing_{name} {value}");
}
