use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::LatencyHistogram;

use super::{Outcome, Usage};

#[derive(Debug, Default)]
pub(crate) struct InferenceMetrics {
    active: AtomicBool,
    outcomes: [AtomicU64; 6],
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    observed_usage: AtomicU64,
    pub(super) observation_limited: AtomicU64,
    request_duration: LongHistogram,
    pub(super) first_body: LongHistogram,
    pub(super) ttft: LongHistogram,
    pub(super) first_visible: LongHistogram,
    pub(super) first_tool: LongHistogram,
    pub(super) event_interval: LatencyHistogram,
    pub(super) content_interval: LatencyHistogram,
    pub(super) generation_duration: LongHistogram,
    pub(super) estimated_tpot: LatencyHistogram,
    pub(super) estimated_itl: LatencyHistogram,
}

impl InferenceMetrics {
    const OUTCOMES: [&str; 6] = [
        "completed",
        "incomplete",
        "upstream_error",
        "cancelled",
        "timeout",
        "rejected",
    ];

    pub(crate) fn activate(&self) {
        self.active.store(true, Ordering::Relaxed);
    }

    pub(crate) fn record_outcome(
        &self,
        outcome: Outcome,
        elapsed: Duration,
        usage: Option<&Usage>,
    ) {
        self.activate();
        let index = match outcome {
            Outcome::Completed => 0,
            Outcome::Incomplete => 1,
            Outcome::UpstreamError => 2,
            Outcome::Cancelled => 3,
            Outcome::Timeout => 4,
            Outcome::Rejected => 5,
        };
        self.outcomes[index].fetch_add(1, Ordering::Relaxed);
        self.request_duration.observe(elapsed);
        if let Some(usage) = usage {
            self.observed_usage.fetch_add(1, Ordering::Relaxed);
            self.input_tokens
                .fetch_add(usage.input_tokens, Ordering::Relaxed);
            self.output_tokens
                .fetch_add(usage.output_tokens, Ordering::Relaxed);
        }
    }

    pub(crate) fn render(&self, out: &mut String) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        self.render_counters(out);
        self.render_histograms(out);
    }

    fn render_counters(&self, out: &mut String) {
        let _ = writeln!(out, "# TYPE gateaegis_inference_requests_total counter");
        for (outcome, count) in Self::OUTCOMES.into_iter().zip(&self.outcomes) {
            let _ = writeln!(
                out,
                "gateaegis_inference_requests_total{{outcome=\"{outcome}\"}} {}",
                count.load(Ordering::Relaxed)
            );
        }
        for (name, help, counter) in [
            (
                "input_tokens_total",
                "Input tokens reported by upstream usage.",
                &self.input_tokens,
            ),
            (
                "output_tokens_total",
                "Output tokens reported by upstream usage.",
                &self.output_tokens,
            ),
            (
                "usage_observed_total",
                "Inference requests with upstream usage counts.",
                &self.observed_usage,
            ),
            (
                "observation_limited_total",
                "Inference responses that exceeded an observation buffer limit.",
                &self.observation_limited,
            ),
        ] {
            let _ = writeln!(out, "# HELP gateaegis_inference_{name} {help}");
            let _ = writeln!(out, "# TYPE gateaegis_inference_{name} counter");
            let _ = writeln!(
                out,
                "gateaegis_inference_{name} {}",
                counter.load(Ordering::Relaxed)
            );
        }
    }

    fn render_histograms(&self, out: &mut String) {
        for (name, help, histogram) in [
            (
                "request_duration_seconds",
                "Gateway inference request duration through its final outcome.",
                &self.request_duration,
            ),
            (
                "first_body_seconds",
                "Time from gateway request start until the first nonempty body frame.",
                &self.first_body,
            ),
            (
                "ttft_seconds",
                "Time to the first visible text or tool output event observed by the gateway.",
                &self.ttft,
            ),
            (
                "first_visible_output_seconds",
                "Time to the first nonempty visible text event observed by the gateway.",
                &self.first_visible,
            ),
            (
                "first_tool_output_seconds",
                "Time to the first tool output event observed by the gateway.",
                &self.first_tool,
            ),
            (
                "generation_duration_seconds",
                "Time from first visible text or tool output through the protocol terminal event.",
                &self.generation_duration,
            ),
        ] {
            let name = format!("gateaegis_inference_{name}");
            let _ = writeln!(out, "# HELP {name} {help}");
            histogram.render(out, &name);
        }
        for (name, help, histogram) in [
            (
                "event_interval_seconds",
                "Interval between SSE events with visible text or tool output.",
                &self.event_interval,
            ),
            (
                "content_interval_seconds",
                "Interval between SSE events with visible text.",
                &self.content_interval,
            ),
            (
                "estimated_tpot_seconds",
                "First-to-last useful event span divided by reported output tokens minus one. Hidden tokens and event batching can affect the estimate.",
                &self.estimated_tpot,
            ),
            (
                "estimated_itl_seconds",
                "Useful event intervals divided by the positive change in cumulative upstream output tokens reported with those events.",
                &self.estimated_itl,
            ),
        ] {
            let name = format!("gateaegis_inference_{name}");
            let _ = writeln!(out, "# HELP {name} {help}");
            histogram.render(out, &name);
        }
    }
}

const LONG_BOUNDS_US: [u64; 19] = [
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    1_000_000,
    5_000_000,
    10_000_000,
    30_000_000,
    60_000_000,
    120_000_000,
    300_000_000,
    600_000_000,
];

#[derive(Debug, Default)]
pub(super) struct LongHistogram {
    sum_us: AtomicU64,
    buckets: [AtomicU64; LONG_BOUNDS_US.len() + 1],
}

impl LongHistogram {
    pub(super) fn observe(&self, duration: Duration) {
        let microseconds = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        let index = LONG_BOUNDS_US.partition_point(|bound| *bound < microseconds);
        self.sum_us.fetch_add(microseconds, Ordering::Relaxed);
        self.buckets[index].fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String, name: &str) {
        let _ = writeln!(out, "# TYPE {name} histogram");
        let mut count = 0_u64;
        for (bound, hits) in LONG_BOUNDS_US.into_iter().zip(&self.buckets) {
            count = count.saturating_add(hits.load(Ordering::Relaxed));
            #[allow(clippy::cast_precision_loss)]
            let seconds = bound as f64 / 1_000_000.0;
            let _ = writeln!(out, "{name}_bucket{{le=\"{seconds}\"}} {count}");
        }
        count = count.saturating_add(self.buckets[LONG_BOUNDS_US.len()].load(Ordering::Relaxed));
        let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {count}");
        let _ = writeln!(out, "{name}_count {count}");
        #[allow(clippy::cast_precision_loss)]
        let sum = self.sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let _ = writeln!(out, "{name}_sum {sum:.6}");
    }
}
