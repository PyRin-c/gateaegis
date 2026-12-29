//! Bounded local service projection on a worker's virtual service clock.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::super::EstimatedTime;
use super::super::telemetry::Observation;

// Bound projections by the maximum inference request lifetime supported by the gateway.
const MAX_SERVICE_US: u64 = 86_400_000_000;

#[derive(Clone, Copy, Default)]
pub(super) struct Rates {
    prefill: Option<Rate>,
    decode: Option<Rate>,
}

#[derive(Clone, Copy)]
struct Rate {
    micros: f64,
    measured_at: Instant,
}

impl Rate {
    fn fresh(self, now: Instant, stale_after: Duration) -> bool {
        now.checked_duration_since(self.measured_at)
            .is_some_and(|age| age < stale_after)
    }
}

impl Rates {
    pub(super) fn observe(
        self,
        cfg: &EstimatedTime,
        obs: Observation,
        stale_after: Duration,
    ) -> Self {
        Self {
            prefill: update_rate(
                self.prefill,
                cfg.prefill_us_per_token,
                obs.prefill_seconds_per_token,
                obs.prefill_rate_idle,
                obs.scraped_at,
                stale_after,
            ),
            decode: update_rate(
                self.decode,
                cfg.decode_us_per_token,
                obs.decode_seconds_per_token,
                obs.decode_rate_idle,
                obs.scraped_at,
                stale_after,
            ),
        }
    }

    pub(super) fn duration(
        self,
        cfg: &EstimatedTime,
        input: u64,
        output: u64,
        now: Instant,
        stale_after: Duration,
    ) -> (f64, f64) {
        let tokens = |n| f64::from(u32::try_from(n).unwrap_or(u32::MAX));
        let prefill = self
            .prefill
            .filter(|rate| rate.fresh(now, stale_after))
            .map_or_else(|| f64::from(cfg.prefill_us_per_token), |rate| rate.micros);
        let decode = self
            .decode
            .filter(|rate| rate.fresh(now, stale_after))
            .map_or_else(|| f64::from(cfg.decode_us_per_token), |rate| rate.micros);
        (prefill * tokens(input), decode * tokens(output))
    }
}

fn update_rate(
    previous: Option<Rate>,
    fallback: u32,
    measured: Option<f64>,
    idle: bool,
    now: Instant,
    stale_after: Duration,
) -> Option<Rate> {
    let previous = previous.filter(|rate| rate.fresh(now, stale_after));
    let Some(seconds) = measured.filter(|value| value.is_finite() && *value > 0.0) else {
        return idle.then_some(previous).flatten();
    };
    let nominal_seconds = f64::from(fallback) / 1_000_000.0;
    let micros = seconds.clamp(nominal_seconds / 8.0, nominal_seconds * 8.0) * 1_000_000.0;
    Some(Rate {
        micros: previous.map_or(micros, |old| 0.75 * old.micros + 0.25 * micros),
        measured_at: now,
    })
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
pub(super) fn estimate_us(micros: f64) -> u64 {
    micros.ceil().clamp(1.0, MAX_SERVICE_US as f64) as u64
}

#[derive(Default)]
struct Bucket {
    requests: u32,
    overrun_us: u64,
}

#[derive(Default)]
pub(super) struct ServiceQueue {
    updated_at: Option<Instant>,
    virtual_us: u64,
    dispatched: u32,
    accounted: u32,
    sum_deadlines_us: u128,
    pending_us: u64,
    overdue_us: u64,
    // At most one bucket per active reservation. Each expiry is retired once and queries
    // use aggregate totals, so ranking never walks jobs that are still on the clock.
    deadlines: BTreeMap<u64, Bucket>,
}

impl ServiceQueue {
    pub(super) fn advance(&mut self, now: Instant, local_slots: u32) {
        let Some(updated) = self.updated_at.replace(now) else {
            return;
        };
        if self.dispatched == 0 {
            self.virtual_us = 0;
            return;
        }
        let elapsed = now.saturating_duration_since(updated).as_micros();
        let progress = elapsed.saturating_mul(u128::from(local_slots.min(self.dispatched)))
            / u128::from(self.dispatched);
        self.virtual_us = self
            .virtual_us
            .saturating_add(u64::try_from(progress).unwrap_or(u64::MAX));
        while let Some(entry) = self.deadlines.first_entry() {
            if *entry.key() > self.virtual_us {
                break;
            }
            let (deadline, bucket) = entry.remove_entry();
            self.accounted -= bucket.requests;
            self.sum_deadlines_us -= u128::from(deadline) * u128::from(bucket.requests);
            self.overdue_us += bucket.overrun_us;
        }
    }

    pub(super) fn reserve(&mut self, estimate: u64) {
        self.pending_us += estimate;
    }

    pub(super) fn dispatch(&mut self, estimate: u64) -> u64 {
        self.pending_us -= estimate;
        self.dispatched += 1;
        self.accounted += 1;
        let deadline = self.virtual_us.saturating_add(estimate);
        let bucket = self.deadlines.entry(deadline).or_default();
        bucket.requests += 1;
        bucket.overrun_us += overrun(estimate);
        self.sum_deadlines_us += u128::from(deadline);
        deadline
    }

    pub(super) fn release(&mut self, estimate: u64, deadline: Option<u64>) {
        let Some(deadline) = deadline else {
            self.pending_us -= estimate;
            return;
        };
        self.dispatched -= 1;
        if let Some(bucket) = self.deadlines.get_mut(&deadline) {
            bucket.requests -= 1;
            bucket.overrun_us -= overrun(estimate);
            if bucket.requests == 0 {
                self.deadlines.remove(&deadline);
            }
            self.accounted -= 1;
            self.sum_deadlines_us -= u128::from(deadline);
        } else {
            self.overdue_us -= overrun(estimate);
        }
    }

    pub(super) fn remaining_us(&self) -> u64 {
        let progress = u128::from(self.virtual_us) * u128::from(self.accounted);
        let remaining = u64::try_from(self.sum_deadlines_us - progress).unwrap_or(u64::MAX);
        remaining
            .saturating_add(self.pending_us)
            .saturating_add(self.overdue_us)
    }
}

fn overrun(estimate: u64) -> u64 {
    estimate.div_ceil(8).clamp(1_000, 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_intervals_keep_the_original_measurement_age_and_invalid_counters_clear_it() {
        let start = Instant::now();
        let stale_after = Duration::from_millis(100);
        let measured = update_rate(None, 200, Some(0.001), false, start, stale_after);
        let later = start + Duration::from_millis(70);
        let retained = update_rate(measured, 200, None, true, later, stale_after);
        assert_eq!(retained.map(|rate| rate.measured_at), Some(start));
        assert!(update_rate(measured, 200, None, false, later, stale_after).is_none());
        let expired_at = start + stale_after;
        assert!(update_rate(retained, 200, None, true, expired_at, stale_after).is_none());
    }

    #[test]
    fn pending_work_does_not_decay_and_overrun_releases_without_a_ghost() {
        let epoch = Instant::now();
        let mut service = ServiceQueue::default();
        service.advance(epoch, 1);
        service.reserve(200_000);
        service.reserve(50_000);
        service.advance(epoch + Duration::from_millis(100), 1);
        assert_eq!(service.remaining_us(), 250_000);
        let deadline = service.dispatch(200_000);
        service.advance(epoch + Duration::from_millis(160), 1);
        assert_eq!(service.remaining_us(), 190_000);
        service.advance(epoch + Duration::from_millis(320), 1);
        assert_eq!(service.remaining_us(), 75_000);
        service.release(50_000, None);
        service.release(200_000, Some(deadline));
        assert_eq!(service.remaining_us(), 0);
    }

    #[test]
    fn simultaneously_dispatched_jobs_share_slots_and_release_exactly() {
        let epoch = Instant::now();
        let mut service = ServiceQueue::default();
        service.advance(epoch, 1);
        service.reserve(100_000);
        service.reserve(100_000);
        let first = service.dispatch(100_000);
        let second = service.dispatch(100_000);
        assert_eq!(first, second);
        service.advance(epoch + Duration::from_millis(50), 1);
        assert_eq!(service.remaining_us(), 150_000);
        service.release(100_000, Some(first));
        assert_eq!(service.remaining_us(), 75_000);
        service.advance(epoch + Duration::from_millis(125), 1);
        assert_eq!(service.remaining_us(), 12_500);
        service.release(100_000, Some(second));
        assert_eq!(service.remaining_us(), 0);
    }
}
