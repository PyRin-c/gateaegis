use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use super::{EngineLoad, Observation};

const MAX_ENGINES_PER_WORKER: usize = 64;
const MAX_LABELS: usize = 32;
const MAX_LABEL_BYTES: usize = 1024;
// Prometheus encodes counters as doubles. Above this limit their integer increments lose precision.
const MAX_SAMPLE_VALUE: f64 = 9_007_199_254_740_992.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Invalid {
    Malformed,
    ModelMismatch,
}

#[derive(Clone, Copy)]
enum Metric {
    Running,
    Waiting,
    Kv,
    PrefixHits,
    PrefixQueries,
    TtftSum,
    TtftCount,
    QueueSum,
    QueueCount,
    PrefillTime,
    PrefillComputedTokens,
    DecodeTime,
    DecodeCount,
    ProcessStart,
}

const CORE: [Metric; 3] = [Metric::Running, Metric::Waiting, Metric::Kv];
const BASE_COUNTERS_END: usize = Metric::PrefillTime as usize;
const ENGINE_METRICS: usize = Metric::ProcessStart as usize;
type Values = [Option<f64>; ENGINE_METRICS];

#[derive(Clone, Copy)]
enum ServicePhase {
    Prefill,
    Decode,
}

impl Metric {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "vllm:num_requests_running" => Self::Running,
            "vllm:num_requests_waiting" => Self::Waiting,
            "vllm:kv_cache_usage_perc" => Self::Kv,
            "vllm:prefix_cache_hits_total" => Self::PrefixHits,
            "vllm:prefix_cache_queries_total" => Self::PrefixQueries,
            "vllm:time_to_first_token_seconds_sum" => Self::TtftSum,
            "vllm:time_to_first_token_seconds_count" => Self::TtftCount,
            "vllm:request_queue_time_seconds_sum" => Self::QueueSum,
            "vllm:request_queue_time_seconds_count" => Self::QueueCount,
            "vllm:request_prefill_time_seconds_sum" => Self::PrefillTime,
            "vllm:request_prefill_kv_computed_tokens_sum" => Self::PrefillComputedTokens,
            "vllm:inter_token_latency_seconds_sum" => Self::DecodeTime,
            "vllm:inter_token_latency_seconds_count" => Self::DecodeCount,
            "process_start_time_seconds" => Self::ProcessStart,
            _ => return None,
        })
    }

    fn service_phase(self) -> Option<ServicePhase> {
        match self {
            Self::PrefillTime | Self::PrefillComputedTokens => Some(ServicePhase::Prefill),
            Self::DecodeTime | Self::DecodeCount => Some(ServicePhase::Decode),
            _ => None,
        }
    }

    fn value(self, raw: &str) -> Option<f64> {
        // A vLLM scrape contains instantaneous samples without explicit timestamps or exemplars.
        let value: f64 = raw.trim().parse().ok()?;
        if !(0.0..=MAX_SAMPLE_VALUE).contains(&value) {
            return None;
        }
        let valid = match self {
            Self::Kv => value <= 1.0,
            Self::ProcessStart => value > 0.0,
            Self::TtftSum | Self::QueueSum | Self::PrefillTime | Self::DecodeTime => true,
            _ => value.fract() == 0.0,
        };
        valid.then_some(value)
    }
}

#[derive(Debug, Default)]
pub(super) struct Sample {
    // None is the sole engine for an exporter without engine labels.
    engines: BTreeMap<Option<String>, Values>,
    process_start: Option<f64>,
    invalid_service: [bool; 2],
}

impl Sample {
    pub(super) fn parse(
        bytes: &[u8],
        expected_model: &str,
        estimated_time: bool,
    ) -> Result<Self, Invalid> {
        let text = std::str::from_utf8(bytes).map_err(|_| Invalid::Malformed)?;
        let mut sample = Self::default();
        let mut other_models = BTreeMap::<(String, Option<String>), Values>::new();
        for (metric, raw) in metric_lines(text) {
            if metric.service_phase().is_some() {
                continue;
            }
            let (labels, value) = Labels::parse(raw).ok_or(Invalid::Malformed)?;
            let value = metric.value(value).ok_or(Invalid::Malformed)?;
            if matches!(metric, Metric::ProcessStart) {
                if !labels.names.is_empty() || sample.process_start.replace(value).is_some() {
                    return Err(Invalid::Malformed);
                }
                continue;
            }
            let model = labels.model.ok_or(Invalid::Malformed)?;
            let values = if model == expected_model {
                sample.engines.entry(labels.engine).or_default()
            } else {
                other_models.entry((model, labels.engine)).or_default()
            };
            if values[metric as usize].replace(value).is_some()
                || sample.engines.len() + other_models.len() > MAX_ENGINES_PER_WORKER
            {
                return Err(Invalid::Malformed);
            }
        }
        if sample.engines.is_empty() && other_models.values().any(has_core) {
            return Err(Invalid::ModelMismatch);
        }
        if sample.engines.is_empty()
            || (sample.engines.len() > 1 && sample.engines.contains_key(&None))
            || !sample.engines.values().all(has_core)
        {
            return Err(Invalid::Malformed);
        }
        if estimated_time {
            sample.parse_service_counters(text, expected_model);
        }
        Ok(sample)
    }

    // Optional service counters must not create model/engine identities or invalidate the
    // baseline gauges. Read them only after the primary model and its complete engine set are known.
    fn parse_service_counters(&mut self, text: &str, expected_model: &str) {
        for (metric, raw) in metric_lines(text) {
            if let Some(phase) = metric.service_phase()
                && self
                    .record_service_counter(expected_model, metric, raw)
                    .is_none()
            {
                self.invalid_service[phase as usize] = true;
            }
        }
    }

    fn record_service_counter(&mut self, model: &str, metric: Metric, raw: &str) -> Option<()> {
        let (labels, value) = Labels::parse(raw)?;
        if labels.model.as_deref()? != model {
            return Some(());
        }
        let values = self.engines.get_mut(&labels.engine)?;
        values[metric as usize]
            .replace(metric.value(value)?)
            .is_none()
            .then_some(())
    }

    pub(super) fn reset_since(&self, previous: &Self) -> bool {
        self.process_start != previous.process_start
            || !self.engines.keys().eq(previous.engines.keys())
            || self
                .engines
                .values()
                .zip(previous.engines.values())
                .any(|(current, previous)| {
                    current[CORE.len()..BASE_COUNTERS_END]
                        .iter()
                        .zip(&previous[CORE.len()..BASE_COUNTERS_END])
                        .any(|(new, old)| matches!((new, old), (Some(n), Some(o)) if n < o))
                })
    }

    pub(super) fn observation(&self, scraped_at: Instant, previous: Option<&Self>) -> Observation {
        let mut load = EngineLoad {
            running: 0.0,
            waiting: 0.0,
            kv_usage: 0.0,
        };
        for values in self.engines.values() {
            load.running += values[Metric::Running as usize].unwrap_or_default();
            load.waiting += values[Metric::Waiting as usize].unwrap_or_default();
            load.kv_usage = load
                .kv_usage
                .max(values[Metric::Kv as usize].unwrap_or_default());
        }
        let ratio = |numerator, denominator| self.mean_delta(previous?, numerator, denominator);
        let service = |phase| previous.and_then(|prior| self.service_delta(prior, phase));
        let prefill = service(ServicePhase::Prefill);
        let decode = service(ServicePhase::Decode);
        Observation {
            load,
            scraped_at,
            prefix_hit_ratio: ratio(Metric::PrefixHits, Metric::PrefixQueries)
                .filter(|ratio| *ratio <= 1.0),
            ttft_seconds: ratio(Metric::TtftSum, Metric::TtftCount),
            queue_seconds: ratio(Metric::QueueSum, Metric::QueueCount),
            process_start_seconds: self.process_start,
            prefill_seconds_per_token: prefill.and_then(IntervalDelta::positive_ratio),
            decode_seconds_per_token: decode.and_then(IntervalDelta::positive_ratio),
            prefill_rate_idle: prefill.is_some_and(IntervalDelta::idle),
            decode_rate_idle: decode.is_some_and(IntervalDelta::idle),
        }
    }

    fn service_delta(&self, prior: &Self, phase: ServicePhase) -> Option<IntervalDelta> {
        if self.invalid_service[phase as usize]
            || prior.invalid_service[phase as usize]
            || self.process_start != prior.process_start
            || !self.engines.keys().eq(prior.engines.keys())
        {
            return None;
        }
        let (numerator, denominator) = match phase {
            ServicePhase::Prefill => (Metric::PrefillTime, Metric::PrefillComputedTokens),
            ServicePhase::Decode => (Metric::DecodeTime, Metric::DecodeCount),
        };
        self.interval_delta(prior, numerator, denominator)
    }

    fn mean_delta(&self, prior: &Self, numerator: Metric, denominator: Metric) -> Option<f64> {
        self.interval_delta(prior, numerator, denominator)?.ratio()
    }

    fn interval_delta(
        &self,
        prior: &Self,
        numerator: Metric,
        denominator: Metric,
    ) -> Option<IntervalDelta> {
        self.engines
            .iter()
            .try_fold(IntervalDelta::default(), |total, (engine, values)| {
                let old = prior.engines.get(engine)?;
                let delta = |metric: Metric| {
                    let index = metric as usize;
                    let difference = values[index]? - old[index]?;
                    (difference >= 0.0).then_some(difference)
                };
                Some(IntervalDelta {
                    sum: total.sum + delta(numerator)?,
                    count: total.count + delta(denominator)?,
                })
            })
    }
}

#[derive(Clone, Copy, Default)]
struct IntervalDelta {
    sum: f64,
    count: f64,
}

impl IntervalDelta {
    fn ratio(self) -> Option<f64> {
        if self.count > 0.0 {
            Some(self.sum / self.count)
        } else {
            None
        }
    }

    fn positive_ratio(self) -> Option<f64> {
        self.ratio().filter(|rate| rate.is_finite() && *rate > 0.0)
    }

    fn idle(self) -> bool {
        self.sum == 0.0 && self.count == 0.0
    }
}

fn metric_lines(text: &str) -> impl Iterator<Item = (Metric, &str)> {
    text.lines().map(str::trim).filter_map(|line| {
        let end = line
            .find(|c: char| c == '{' || c.is_ascii_whitespace())
            .unwrap_or(line.len());
        Some((Metric::parse(&line[..end])?, &line[end..]))
    })
}

fn has_core(values: &Values) -> bool {
    CORE.iter().all(|metric| values[*metric as usize].is_some())
}

#[derive(Default)]
struct Labels<'a> {
    names: HashSet<&'a str>,
    model: Option<String>,
    engine: Option<String>,
}

impl<'a> Labels<'a> {
    fn parse(input: &'a str) -> Option<(Self, &'a str)> {
        let mut labels = Self::default();
        let Some(mut rest) = input.strip_prefix('{') else {
            return Some((labels, input));
        };
        loop {
            rest = rest.trim_start();
            if let Some(value) = rest.strip_prefix('}') {
                return start_value(value).map(|value| (labels, value));
            }
            let (name, raw) = rest.split_once('=')?;
            let name = name.trim_end();
            if !valid_label_name(name)
                || !labels.names.insert(name)
                || labels.names.len() > MAX_LABELS
            {
                return None;
            }
            let (value, next) = label_value(raw.trim_start())?;
            match name {
                "model_name" if !value.is_empty() => labels.model = Some(value),
                "engine" if !value.is_empty() => labels.engine = Some(value),
                "model_name" | "engine" => return None,
                _ => {}
            }
            rest = next.trim_start();
            if let Some(value) = rest.strip_prefix('}') {
                return start_value(value).map(|value| (labels, value));
            }
            rest = rest.strip_prefix(',')?;
        }
    }
}

fn start_value(rest: &str) -> Option<&str> {
    rest.starts_with([' ', '\t']).then_some(rest)
}

fn valid_label_name(name: &str) -> bool {
    name.len() <= MAX_LABEL_BYTES
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn label_value(raw: &str) -> Option<(String, &str)> {
    let raw = raw.strip_prefix('"')?;
    let mut value = String::new();
    let mut escape = false;
    for (index, ch) in raw.char_indices() {
        if index > MAX_LABEL_BYTES {
            return None;
        }
        if escape {
            value.push(match ch {
                'n' => '\n',
                '"' | '\\' => ch,
                _ => return None,
            });
            escape = false;
        } else {
            match ch {
                '"' => return Some((value, &raw[index + 1..])),
                '\\' => escape = true,
                _ => value.push(ch),
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gauges(model: &str, engine: &str, running: u32, waiting: u32, kv: f64) -> String {
        let labels = format!(r#"{{engine="{engine}",model_name="{model}",unused="\"}},\n"}}"#);
        format!(
            "vllm:num_requests_running{labels} {running}\n\
             vllm:num_requests_waiting{labels} {waiting}\n\
             vllm:kv_cache_usage_perc{labels} {kv}\n"
        )
    }

    fn counters(engine: u32, count: u32, sum: f64) -> String {
        let labels = format!(r#"{{model_name="chat-test",engine="{engine}"}}"#);
        let queries = count * 2;
        let queue_sum = sum / 2.0;
        format!(
            "vllm:prefix_cache_queries_total{labels} {queries}\n\
             vllm:prefix_cache_hits_total{labels} {count}\n\
             vllm:time_to_first_token_seconds_count{labels} {count}\n\
             vllm:time_to_first_token_seconds_sum{labels} {sum}\n\
             vllm:request_queue_time_seconds_count{labels} {count}\n\
             vllm:request_queue_time_seconds_sum{labels} {queue_sum}\n"
        )
    }

    fn parse(text: &str) -> Result<Sample, Invalid> {
        Sample::parse(text.as_bytes(), "chat-test", false)
    }

    fn parse_with_estimates(text: &str) -> Result<Sample, Invalid> {
        Sample::parse(text.as_bytes(), "chat-test", true)
    }

    fn service_counters(engine: u32, prefill: (f64, u32), decode: (f64, u32)) -> String {
        let labels = format!(r#"{{model_name="chat-test",engine="{engine}"}}"#);
        let (prefill_seconds, computed_tokens) = prefill;
        let (decode_seconds, decode_intervals) = decode;
        format!(
            "vllm:request_prefill_time_seconds_sum{labels} {prefill_seconds}\n\
             vllm:request_prefill_kv_computed_tokens_sum{labels} {computed_tokens}\n\
             vllm:inter_token_latency_seconds_sum{labels} {decode_seconds}\n\
             vllm:inter_token_latency_seconds_count{labels} {decode_intervals}\n"
        )
    }

    fn near(value: f64, expected: f64) {
        assert!(
            (value - expected).abs() < 1e-9,
            "{value} differs from {expected}"
        );
    }

    #[test]
    fn aggregates_matching_engines_and_uses_interval_deltas() -> Result<(), Invalid> {
        let base = format!(
            "# HELP vllm:num_requests_running Running requests\n\
             # TYPE vllm:num_requests_running gauge\n\
             process_start_time_seconds 1.767072e+09\n\
             vllm:time_to_first_token_seconds_bucket{{le=\"+Inf\"}} 17\n{}{}",
            gauges("chat-test", "0", 2, 1, 0.72),
            gauges("chat-test", "1", 7, 0, 0.2),
        );
        let before = parse(&format!(
            "{base}{}{}",
            counters(0, 10, 1.0),
            counters(1, 10, 2.0)
        ))?;
        let now = parse(&format!(
            "{base}{}{}",
            counters(0, 13, 4.0),
            counters(1, 11, 3.0)
        ))?;
        assert!(!now.reset_since(&before));
        let obs = now.observation(Instant::now(), Some(&before));
        near(obs.load.running, 9.0);
        near(obs.load.waiting, 1.0);
        near(obs.load.kv_usage, 0.72);
        near(obs.prefix_hit_ratio.ok_or(Invalid::Malformed)?, 0.5);
        near(obs.ttft_seconds.ok_or(Invalid::Malformed)?, 1.0);
        near(obs.queue_seconds.ok_or(Invalid::Malformed)?, 0.5);
        assert!(now.observation(Instant::now(), None).ttft_seconds.is_none());
        assert!(
            now.observation(Instant::now(), Some(&now))
                .ttft_seconds
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn invalidates_missing_malformed_or_ambiguous_series() {
        let core = gauges("chat-test", "0", 1, 2, 0.3);
        let other = gauges("wrong", "0", 1, 2, 0.3);
        assert_eq!(parse(&other).err(), Some(Invalid::ModelMismatch));
        for text in [
            String::new(),
            core.replace("chat-test", ""),
            core.replace("model_name=", "unverified="),
            core.replace(" 0.3", " NaN"),
            core.replace(" 0.3", " +Inf"),
            core.replace(" 0.3", " -1"),
            core.replace(" 0.3", " 1.1"),
            core.replace(" 0.3", " 0.3 1000"),
            core.replace(" 2\n", " 2.5\n"),
            core.replace("} 0.3", "}0.3"),
            format!("{core}{core}"),
            format!("{core}vllm:num_requests_waiting{{model_name=\"chat-test\",engine=\"1\"}} 1\n"),
            format!("{core}{}", core.replace("engine=\"0\",", "")),
            format!("{core}process_start_time_seconds 1\nprocess_start_time_seconds 2\n"),
        ] {
            assert_eq!(parse(&text).err(), Some(Invalid::Malformed), "{text}");
        }
        assert_eq!(
            Sample::parse(b"\xff", "chat-test", false).err(),
            Some(Invalid::Malformed)
        );
        assert!(parse(&core.replace("engine=\"0\",", "")).is_ok());
    }

    #[test]
    fn estimates_use_weighted_interval_cost_per_computed_token_and_decode_interval()
    -> Result<(), Invalid> {
        let gauges = format!(
            "{}{}process_start_time_seconds 1767072000.125\n",
            gauges("chat-test", "0", 1, 2, 0.3),
            gauges("chat-test", "1", 2, 3, 0.6),
        );
        let before = format!(
            "{}{}{gauges}",
            service_counters(0, (0.010, 10), (0.04, 10)),
            service_counters(1, (0.015, 15), (0.01, 1)),
        );
        let after = format!(
            "{}{gauges}{}{}{}",
            service_counters(0, (0.020, 30), (0.09, 20)),
            service_counters(1, (0.035, 25), (0.17, 21)),
            // The separate processed-token denominators determine service costs.
            counters(0, 800, 3.0),
            counters(1, 400, 2.0),
        );
        let prior = parse_with_estimates(&before)?;
        let current = parse_with_estimates(&after)?;
        let now = Instant::now();
        let obs = current.observation(now, Some(&prior));
        assert_eq!(
            obs.process_start_seconds.map(f64::to_bits),
            Some(1_767_072_000.125_f64.to_bits())
        );
        near(
            obs.prefill_seconds_per_token.ok_or(Invalid::Malformed)?,
            0.001,
        );
        near(
            obs.decode_seconds_per_token.ok_or(Invalid::Malformed)?,
            0.007,
        );
        near(obs.load.running, 3.0);
        let cold = current.observation(now, None);
        assert!(cold.prefill_seconds_per_token.is_none());
        assert!(!cold.prefill_rate_idle);
        let idle = current.observation(now, Some(&current));
        assert!(idle.decode_seconds_per_token.is_none());
        assert!(idle.prefill_rate_idle && idle.decode_rate_idle);

        let old = parse(&before)?;
        let legacy = parse(&after)?.observation(now, Some(&old));
        assert!(legacy.prefill_seconds_per_token.is_none());
        assert!(legacy.decode_seconds_per_token.is_none());
        assert!(!legacy.prefill_rate_idle && !legacy.decode_rate_idle);
        near(legacy.load.running, 3.0);
        Ok(())
    }

    #[test]
    fn optional_cost_errors_are_isolated_from_load_and_the_other_phase() -> Result<(), Invalid> {
        let core = gauges("chat-test", "0", 2, 3, 0.1);
        let original = service_counters(0, (0.1, 10), (0.1, 10));
        let prior = parse_with_estimates(&format!("{core}{original}"))?;
        let next = service_counters(0, (0.2, 20), (0.3, 20));
        for broken in [
            next.replace("} 0.2\n", "} NaN\n"),
            next.replace("} 0.2\n", "} +Inf\n"),
            next.replace("} 0.2\n", "} 0.05\n"),
            next.replace("} 0.2\n", "} 0.1\n"),
            next.replace("request_prefill_kv_computed_tokens_sum", "unavailable"),
            format!("{next}{}\n", next.lines().next().ok_or(Invalid::Malformed)?),
        ] {
            let current = parse_with_estimates(&format!("{core}{broken}"))?;
            assert!(!current.reset_since(&prior));
            let observation = current.observation(Instant::now(), Some(&prior));
            assert!(observation.prefill_seconds_per_token.is_none(), "{broken}");
            assert!(!observation.prefill_rate_idle, "{broken}");
            near(
                observation
                    .decode_seconds_per_token
                    .ok_or(Invalid::Malformed)?,
                0.02,
            );
            near(observation.load.waiting, 3.0);
        }
        assert!(
            parse(&format!(
                "{core}vllm:request_prefill_time_seconds_sum{{bad NaN\n"
            ))
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn service_rates_restart_with_worker_and_engine_identity_and_counter_epochs()
    -> Result<(), Invalid> {
        let first = gauges("chat-test", "0", 1, 0, 0.6);
        let second = gauges("chat-test", "1", 0, 0, 0.1);
        let before = format!(
            "{first}{second}process_start_time_seconds 10\n{}{}",
            service_counters(0, (0.5, 20), (0.5, 10)),
            service_counters(1, (0.4, 10), (0.1, 10)),
        );
        let prior = parse_with_estimates(&before)?;
        let after = format!(
            "{first}{second}process_start_time_seconds 10\n{}{}",
            service_counters(0, (0.01, 10), (0.6, 20)),
            service_counters(1, (1.4, 110), (0.5, 20)),
        );
        let now = Instant::now();
        let current = parse_with_estimates(&after)?;
        let obs = current.observation(now, Some(&prior));
        assert!(obs.prefill_seconds_per_token.is_none());
        near(
            obs.decode_seconds_per_token.ok_or(Invalid::Malformed)?,
            0.025,
        );
        for changed in [
            after.replace("seconds 10\n", "seconds 11\n"),
            after.replace("engine=\"1\"", "engine=\"2\""),
        ] {
            let sample = parse_with_estimates(&changed)?;
            assert!(sample.reset_since(&prior));
            let obs = sample.observation(now, Some(&prior));
            assert!(obs.prefill_seconds_per_token.is_none());
            assert!(obs.decode_seconds_per_token.is_none());
        }
        Ok(())
    }

    #[test]
    fn detects_new_process_engine_change_and_per_engine_counter_reset() -> Result<(), Invalid> {
        let core_a = gauges("chat-test", "0", 1, 0, 0.2);
        let core_b = gauges("chat-test", "1", 2, 1, 0.3);
        let base = format!(
            "{core_a}{core_b}{}{}",
            counters(0, 10, 1.0),
            counters(1, 10, 2.0)
        );
        let old = parse(&format!("{base}process_start_time_seconds 10\n"))?;
        let new_process = parse(&format!("{base}process_start_time_seconds 11\n"))?;
        let new_engine = parse(&format!(
            "{core_a}{}process_start_time_seconds 10\n",
            counters(0, 10, 1.0)
        ))?;
        let reset = parse(&format!(
            "{core_a}{core_b}{}{}process_start_time_seconds 10\n",
            counters(0, 1, 0.5),
            counters(1, 50, 5.0)
        ))?;
        assert!(new_process.reset_since(&old));
        assert!(new_engine.reset_since(&old));
        assert!(reset.reset_since(&old));
        Ok(())
    }
}
