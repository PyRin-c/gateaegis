//! Short-lived workers for overlapping dynamic Brotli jobs. The caller always
//! holds a shared CPU permit before enqueueing. Only a weak reference to
//! request data crosses this queue until an encoder takes ownership.
use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

type Job = Box<dyn FnOnce() + Send>;
const IDLE: Duration = Duration::from_millis(50);
const BURST_IDLE: Duration = Duration::from_millis(250);

// Retain only workers that were actually used. Concurrent encodes on larger
// hosts otherwise spend a substantial part of short bursts starting threads.
fn remaining_idle(width: usize, elapsed: Duration) -> Duration {
    let limit = if width >= 4 { BURST_IDLE } else { IDLE };
    limit.saturating_sub(elapsed)
}

struct State {
    pending: VecDeque<Job>,
    live: usize,
    idle: usize,
}

pub(super) struct Dispatch {
    state: Mutex<State>,
    ready: Condvar,
    pub(super) width: usize,
}

impl Dispatch {
    pub(super) const fn new(width: usize) -> Self {
        Self {
            state: Mutex::new(State {
                pending: VecDeque::new(),
                live: 0,
                idle: 0,
            }),
            ready: Condvar::new(),
            width,
        }
    }

    pub(super) fn submit(
        &'static self,
        job: Job,
        concurrent: impl FnOnce() -> bool,
    ) -> Result<(), Job> {
        // The async caller must not wait for thread creation or a busy worker.
        let Ok(mut state) = self.state.try_lock() else {
            return Err(job);
        };
        // Do not start a pool for an isolated request. Cancelled requests
        // can leave empty jobs behind, so bound the queue independently.
        if (state.live == 0 && !concurrent()) || state.pending.len() >= self.width {
            return Err(job);
        }
        if state.idle <= state.pending.len() && state.live < self.width {
            if std::thread::Builder::new()
                .name("gateaegis-encode".into())
                .spawn(|| self.serve())
                .is_err()
            {
                return Err(job);
            }
            state.live += 1;
        }
        state.pending.push_back(job);
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    fn serve(&self) {
        let mut last_job = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(job) = state.pending.pop_front() {
                drop(state);
                // A panic drops the result sender. The caller still holds
                // the original response for uncompressed fallback.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                last_job = Instant::now();
                state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                continue;
            }
            let remaining = remaining_idle(self.width, last_job.elapsed());
            if remaining.is_zero() {
                state.live -= 1;
                return;
            }
            state.idle += 1;
            let (mut next, _) = self
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            next.idle -= 1;
            state = next;
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn inter_burst_retention_is_bounded_and_does_not_restart_on_wakeup() {
        for width in [1, 2, 3] {
            assert!(remaining_idle(width, IDLE).is_zero());
        }
        for width in 4..=8 {
            assert_eq!(remaining_idle(width, IDLE), Duration::from_millis(200));
            assert!(remaining_idle(width, BURST_IDLE).is_zero());
        }
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn windows_observes_the_smaller_runtime_or_host_budget() {
        assert_eq!(super::super::windows_worker_limit(24), 4);
        assert_eq!(super::super::windows_worker_limit(2), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_slot_reuses_a_worker_only_after_waiting_for_the_slot() {
        use super::super::CompressionWorkers;
        static CPU: CompressionWorkers = CompressionWorkers::new(1);
        let worker = |()| std::thread::current().name() == Some("gateaegis-encode");
        assert_eq!(CPU.run_inner((), worker, true).await, Some(false));
        let busy = CPU.permits.try_acquire().expect("first encoder");
        let mut next = std::pin::pin!(CPU.run_inner((), worker, true));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        drop(busy);
        assert_eq!(next.await, Some(true));
        assert_eq!(CPU.permits.available_permits(), 1);
    }

    #[test]
    fn a_warm_pool_releases_captures_and_retires_after_the_last_burst() {
        static POOL: Dispatch = Dispatch::new(8);
        let sentinel = std::sync::Arc::new(());
        let held = sentinel.clone();
        let (tx, rx) = mpsc::channel();
        assert!(
            POOL.submit(
                Box::new(move || {
                    drop(held);
                    tx.send(()).expect("first job");
                }),
                || true
            )
            .is_ok()
        );
        rx.recv_timeout(Duration::from_secs(5)).expect("worker");
        assert_eq!(std::sync::Arc::strong_count(&sentinel), 1);
        let start = Instant::now();
        while POOL.state.lock().expect("state").live != 0 {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(POOL.state.lock().expect("state").pending.is_empty());
    }

    #[test]
    fn idle_workers_retire_and_pending_jobs_are_bounded() {
        static POOL: Dispatch = Dispatch::new(1);
        let (release, blocked) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        assert!(POOL.submit(Box::new(|| {}), || false).is_err());
        let next = tx.clone();
        assert!(
            POOL.submit(
                Box::new(move || {
                    tx.send(1).expect("running");
                    blocked
                        .recv_timeout(Duration::from_secs(5))
                        .expect("release");
                }),
                || true
            )
            .is_ok()
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(1));
        assert!(
            POOL.submit(Box::new(move || next.send(2).expect("pending")), || true)
                .is_ok()
        );
        assert!(POOL.submit(Box::new(|| {}), || true).is_err());
        release.send(()).expect("unblock");
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(2));
        let start = std::time::Instant::now();
        while POOL.state.lock().expect("state").live > 0 {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(POOL.state.lock().expect("state").pending.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_before_pickup_returns_input_without_waiting_for_dispatch() {
        use super::super::CompressionWorkers;
        static CPU: CompressionWorkers = CompressionWorkers::new(2);
        let (started, rx) = mpsc::channel();
        let mut gates = Vec::new();
        // Occupy the two dispatch threads without taking CPU permits.
        for _ in 0..2 {
            let tx = started.clone();
            let (release, wait) = mpsc::channel();
            gates.push(release);
            assert!(
                CPU.brotli
                    .submit(
                        Box::new(move || {
                            tx.send(()).expect("start");
                            wait.recv_timeout(Duration::from_secs(5)).expect("release");
                        }),
                        || true
                    )
                    .is_ok()
            );
            rx.recv_timeout(Duration::from_secs(5))
                .expect("blocked worker");
        }
        let data = std::sync::Arc::new(());
        let (ran, observed) = mpsc::channel();
        {
            let mut task = std::pin::pin!(CPU.run_inner(data.clone(), move |_| ran.send(()), true));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(CPU.permits.available_permits(), 1);
            assert_eq!(std::sync::Arc::strong_count(&data), 2);
        }
        assert_eq!(CPU.permits.available_permits(), 2);
        assert_eq!(std::sync::Arc::strong_count(&data), 1);
        for gate in gates {
            gate.send(()).expect("release");
        }
        assert_eq!(
            observed.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_dynamic_encode_holds_both_permits_until_worker_finishes() {
        use super::super::CompressionWorkers;
        static CPU: CompressionWorkers = CompressionWorkers::new(2);
        static BYTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8192);
        let other = CPU.permits.try_acquire().expect("other encoder");
        let (release, blocked) = mpsc::channel();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(CPU.run_inner(
            BYTES.try_acquire_many(8192).expect("bytes"),
            move |charge| {
                tx.send(std::thread::current().name() == Some("gateaegis-encode"))
                    .expect("start");
                blocked
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release");
                drop(charge);
            },
            true,
        ));
        assert!(rx.await.expect("on worker"));
        task.abort();
        assert!(task.await.expect_err("cancelled").is_cancelled());
        assert_eq!(CPU.permits.available_permits(), 0);
        assert_eq!(BYTES.available_permits(), 0);
        release.send(()).expect("unblock");
        assert_eq!(
            CPU.run_inner(42, std::convert::identity, true).await,
            Some(42)
        );
        assert_eq!(BYTES.available_permits(), 8192);
        drop(other);
        assert_eq!(CPU.permits.available_permits(), 2);
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn brotli_wait_does_not_occupy_shared_slots_or_block_other_codecs() {
        use super::super::CompressionWorkers;
        static CPU: CompressionWorkers = CompressionWorkers::new(8);
        assert_eq!(CPU.brotli.width, 6);
        assert_eq!(CompressionWorkers::new(4).brotli.width, 4);
        assert_eq!(CompressionWorkers::new(24).brotli.width, 8);
        let all = CPU.br_slots.try_acquire_many(6).expect("saturated Brotli");
        {
            let mut task = std::pin::pin!(CPU.run_inner((), |()| (), true));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(CPU.permits.available_permits(), 8);
            assert_eq!(CPU.run(1, std::convert::identity).await, Some(1));
        }
        drop(all);
        assert_eq!(CPU.br_slots.available_permits(), 6);
        assert_eq!(CPU.permits.available_permits(), 8);
    }
}
