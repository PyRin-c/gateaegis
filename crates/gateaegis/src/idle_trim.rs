//! Optional standalone GNU/Linux CLI policy. No per-request hooks or global timers.
use std::sync::Arc;
use std::time::Duration;

use gateaegis_core::ServerHandle;
use gateaegis_core::compression::compression_release_generation;
use tokio::time::Instant;

// Allow the ordinary 60 s upstream idle lifetime and one 5 s maintenance tick.
// Downstream idleness is only a scheduling hint. Live allocations remain valid.
const QUIET: Duration = Duration::from_secs(65);
// Large encoder arrays and segmented inputs have been freed. Allow a further
// 10 s for blocking workers to retire plus a maintenance tick.
const BATCH_QUIET: Duration = Duration::from_secs(15);
const SAMPLE: Duration = Duration::from_secs(5);
const MIN_ACCEPTS: u64 = 32;

#[derive(Default)]
struct IdleTrim {
    last_attempt: (u64, usize),
    quiet_since: Option<((u64, usize), Instant)>,
}

impl IdleTrim {
    fn due(&mut self, now: Instant, accepted: u64, batches: usize, active: usize) -> bool {
        let activity = (accepted, batches);
        let large_batch = batches != self.last_attempt.1;
        if active != 0 || (!large_batch && accepted.wrapping_sub(self.last_attempt.0) < MIN_ACCEPTS)
        {
            self.quiet_since = None;
            return false;
        }
        let Some((previous, since)) = self.quiet_since.filter(|(n, _)| *n == activity) else {
            self.quiet_since = Some((activity, now));
            return false;
        };
        if now.duration_since(since) < if large_batch { BATCH_QUIET } else { QUIET } {
            return false;
        }
        // Even an unsuccessful trim must not cause repeated scans while idle.
        self.last_attempt = previous;
        self.quiet_since = None;
        true
    }
}

/// Polled alongside the CLI's signal listener. No maintenance task outlives it.
pub(crate) async fn run(handle: &ServerHandle) {
    let mut policy = IdleTrim::default();
    let metrics = handle.metrics();
    loop {
        tokio::time::sleep(SAMPLE).await;
        let accepted = metrics.snapshot().connections_accepted;
        let batches = compression_release_generation();
        if !policy.due(
            Instant::now(),
            accepted,
            batches,
            handle.active_connections(),
        ) {
            continue;
        }
        let counters = Arc::clone(&metrics);
        // A busy blocking pool can delay the job. Recheck for new arrivals
        // before scanning arenas. A concurrent accept is always safe.
        let attempt = tokio::task::spawn_blocking(move || {
            (counters.snapshot().connections_accepted == accepted
                && compression_release_generation() == batches)
                .then(gateaegis_platform::trim_idle_heap)
        });
        match attempt.await {
            Ok(Some(released)) => tracing::debug!(released, "idle heap trim attempted"),
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "idle heap maintenance failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_batches_allow_one_early_attempt_after_all_activity_stops() {
        let mut policy = IdleTrim::default();
        let t = Instant::now();
        assert!(!policy.due(t, 12, 1, 1));
        assert!(!policy.due(t + BATCH_QUIET, 12, 1, 0));
        assert!(!policy.due(t + BATCH_QUIET * 2, 12, 2, 0));
        assert!(!policy.due(t + BATCH_QUIET * 3, 13, 2, 0));
        assert!(!policy.due(t + BATCH_QUIET * 4 - Duration::from_millis(1), 13, 2, 0));
        assert!(policy.due(t + BATCH_QUIET * 4, 13, 2, 0));
        assert!(!policy.due(t + QUIET * 2, 13, 2, 0));
        assert!(!policy.due(t + QUIET * 3, 44, 2, 0));
    }

    #[test]
    fn requires_quiet_after_enough_connections_and_runs_only_once() {
        let mut policy = IdleTrim::default();
        let t = Instant::now();
        assert!(!policy.due(t, 0, 0, 0));
        assert!(!policy.due(t + QUIET, 31, 0, 0));
        assert!(!policy.due(t + QUIET, 32, 0, 0));
        assert!(!policy.due(t + QUIET * 2 - Duration::from_millis(1), 32, 0, 0));
        assert!(policy.due(t + QUIET * 2, 32, 0, 0));
        assert!(!policy.due(t + QUIET * 3, 32, 0, 0));
        assert!(!policy.due(t + QUIET * 4, 63, 0, 0));
        assert!(!policy.due(t + QUIET * 5, 64, 0, 0));
        assert!(policy.due(t + QUIET * 6, 64, 0, 0));
    }

    #[test]
    fn busy_slots_and_short_connections_restart_the_quiet_period() {
        let mut policy = IdleTrim::default();
        let t = Instant::now();
        assert!(!policy.due(t, 32, 0, 0));
        assert!(!policy.due(t + QUIET, 32, 0, 1));
        assert!(!policy.due(t + QUIET * 2, 32, 0, 0));
        assert!(!policy.due(t + QUIET * 3, 33, 0, 0));
        assert!(policy.due(t + QUIET * 4, 33, 0, 0));
    }
}
