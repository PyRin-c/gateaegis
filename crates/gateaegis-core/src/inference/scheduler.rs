//! Bounded admission with a FIFO queue per tenant and round-robin dispatch between tenants.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AcquireError {
    Full,
    Timeout,
}

#[derive(Debug)]
pub(crate) struct Scheduler {
    shared: Arc<Shared>,
}

#[derive(Debug)]
struct Shared {
    max_running: usize,
    max_pending: usize,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    running: usize,
    pending: usize,
    next_id: u64,
    tenants: HashMap<Arc<str>, VecDeque<Entry>>,
    rotation: VecDeque<Arc<str>>,
}

#[derive(Debug)]
struct Entry {
    id: u64,
    deadline: Instant,
    grant: oneshot::Sender<Permit>,
}

impl Scheduler {
    pub(crate) fn new(max_running: usize, max_pending: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                max_running,
                max_pending,
                state: Mutex::new(State::default()),
            }),
        }
    }

    pub(crate) fn running(&self) -> usize {
        self.shared.lock().running
    }

    pub(crate) fn waiting(&self) -> usize {
        self.shared.lock().pending
    }

    pub(crate) fn try_acquire(&self, _tenant: &str) -> Option<Permit> {
        let mut state = self.shared.lock();
        self.shared.try_acquire(&mut state)
    }

    pub(crate) async fn acquire(
        &self,
        tenant: &str,
        deadline: Instant,
    ) -> Result<Permit, AcquireError> {
        let (waiter, receive) = {
            let mut state = self.shared.lock();
            if Instant::now() >= deadline {
                return Err(AcquireError::Timeout);
            }
            if let Some(permit) = self.shared.try_acquire(&mut state) {
                return Ok(permit);
            }
            if state.pending >= self.shared.max_pending {
                return Err(AcquireError::Full);
            }
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let (grant, receive) = oneshot::channel();
            let entry = Entry {
                id,
                deadline,
                grant,
            };
            let tenant = if let Some((tenant, _)) = state.tenants.get_key_value(tenant) {
                let tenant = Arc::clone(tenant);
                if let Some(queue) = state.tenants.get_mut(&tenant) {
                    queue.push_back(entry);
                }
                tenant
            } else {
                let tenant: Arc<str> = Arc::from(tenant);
                state.rotation.push_back(Arc::clone(&tenant));
                state
                    .tenants
                    .insert(Arc::clone(&tenant), VecDeque::from([entry]));
                tenant
            };
            state.pending += 1;
            (
                Waiter {
                    id,
                    tenant,
                    shared: Arc::clone(&self.shared),
                },
                receive,
            )
        };
        let result = timeout_at(deadline, receive).await;
        drop(waiter);
        match result {
            Ok(Ok(permit)) if Instant::now() < deadline => Ok(permit),
            _ => Err(AcquireError::Timeout),
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_acquire(self: &Arc<Self>, state: &mut State) -> Option<Permit> {
        if state.pending > 0 || state.running >= self.max_running {
            return None;
        }
        state.running += 1;
        Some(self.permit())
    }

    fn permit(self: &Arc<Self>) -> Permit {
        Permit {
            shared: Some(Arc::clone(self)),
        }
    }

    fn dispatch(self: &Arc<Self>, state: &mut State) {
        while state.running < self.max_running {
            let Some(tenant) = state.rotation.pop_front() else {
                return;
            };
            let Some(queue) = state.tenants.get_mut(&tenant) else {
                continue;
            };
            let Some(entry) = queue.pop_front() else {
                state.tenants.remove(&tenant);
                continue;
            };
            state.pending -= 1;
            if queue.is_empty() {
                state.tenants.remove(&tenant);
            } else {
                state.rotation.push_back(tenant);
            }
            if Instant::now() >= entry.deadline || entry.grant.is_closed() {
                continue;
            }
            if let Err(mut returned) = entry.grant.send(self.permit()) {
                // A concurrent cancellation can close the receiver during send. This permit
                // never entered the running count and must not reacquire the scheduler lock.
                returned.shared.take();
            } else {
                state.running += 1;
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Permit {
    shared: Option<Arc<Shared>>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            let mut state = shared.lock();
            state.running -= 1;
            shared.dispatch(&mut state);
        }
    }
}

struct Waiter {
    id: u64,
    tenant: Arc<str>,
    shared: Arc<Shared>,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if let Some(queue) = state.tenants.get_mut(&self.tenant)
            && let Some(index) = queue.iter().position(|entry| entry.id == self.id)
        {
            queue.remove(index);
            let tenant_finished = queue.is_empty();
            state.pending -= 1;
            if tenant_finished {
                state.tenants.remove(&self.tenant);
                state.rotation.retain(|tenant| *tenant != self.tenant);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::future::{Future, poll_fn};
    use std::pin::Pin;
    use std::task::Poll;
    use std::time::Duration;

    async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
        poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    #[tokio::test(start_paused = true)]
    async fn rotates_tenants_and_preserves_each_tenants_fifo() {
        let scheduler = Scheduler::new(1, 4);
        let occupied = scheduler.try_acquire("large").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut large_first = Box::pin(scheduler.acquire("large", deadline));
        let mut large_second = Box::pin(scheduler.acquire("large", deadline));
        let mut large_third = Box::pin(scheduler.acquire("large", deadline));
        let mut small = Box::pin(scheduler.acquire("small", deadline));
        assert!(poll_once(large_first.as_mut()).await.is_pending());
        assert!(poll_once(large_second.as_mut()).await.is_pending());
        assert!(poll_once(large_third.as_mut()).await.is_pending());
        assert!(poll_once(small.as_mut()).await.is_pending());
        assert_eq!(scheduler.waiting(), 4);
        assert!(matches!(
            scheduler.acquire("third", deadline).await,
            Err(AcquireError::Full)
        ));

        drop(occupied);
        assert!(scheduler.try_acquire("new").is_none());
        assert!(poll_once(large_second.as_mut()).await.is_pending());
        assert!(poll_once(small.as_mut()).await.is_pending());
        let first = large_first.await.unwrap();
        drop(first);

        let small = small.await.unwrap();
        assert!(poll_once(large_second.as_mut()).await.is_pending());
        assert_eq!(scheduler.running(), 1);
        drop(small);

        let second = large_second.await.unwrap();
        assert!(poll_once(large_third.as_mut()).await.is_pending());
        drop(second);
        drop(large_third.await.unwrap());
        assert_eq!(scheduler.running(), 0);
        assert_eq!(scheduler.waiting(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_waiters_and_undelivered_permits_return_capacity() {
        let scheduler = Scheduler::new(1, 2);
        let occupied = scheduler.try_acquire("active").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut abandoned = Box::pin(scheduler.acquire("same", deadline));
        let mut still_waiting = Box::pin(scheduler.acquire("same", deadline));
        assert!(poll_once(abandoned.as_mut()).await.is_pending());
        assert!(poll_once(still_waiting.as_mut()).await.is_pending());
        drop(abandoned);
        assert_eq!(scheduler.waiting(), 1);

        let mut next_tenant = Box::pin(scheduler.acquire("next", deadline));
        assert!(poll_once(next_tenant.as_mut()).await.is_pending());
        drop(occupied);
        assert_eq!(scheduler.waiting(), 1);
        assert_eq!(scheduler.running(), 1);
        drop(still_waiting);

        let next_tenant = next_tenant.await.unwrap();
        assert_eq!(scheduler.waiting(), 0);
        assert_eq!(scheduler.running(), 1);
        drop(next_tenant);
        assert_eq!(scheduler.running(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entries_never_take_a_running_slot() {
        let scheduler = Scheduler::new(1, 2);
        let occupied = scheduler.try_acquire("active").unwrap();
        let soon = Instant::now() + Duration::from_millis(10);
        let later = soon + Duration::from_secs(1);
        let mut expired = Box::pin(scheduler.acquire("expiring", soon));
        let mut waiting = Box::pin(scheduler.acquire("next", later));
        assert!(poll_once(expired.as_mut()).await.is_pending());
        assert!(poll_once(waiting.as_mut()).await.is_pending());
        tokio::time::advance(Duration::from_millis(11)).await;
        drop(occupied);
        let running = waiting.await.unwrap();
        assert!(matches!(expired.await, Err(AcquireError::Timeout)));
        assert_eq!(scheduler.waiting(), 0);
        drop(running);
        assert_eq!(scheduler.running(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_reclaims_pending_capacity_while_the_existing_run_continues() {
        let scheduler = Scheduler::new(1, 1);
        let occupied = scheduler.try_acquire("existing").unwrap();
        let soon = Instant::now() + Duration::from_millis(10);
        assert!(matches!(
            scheduler.acquire("expiring", soon).await,
            Err(AcquireError::Timeout)
        ));
        assert_eq!(scheduler.running(), 1);
        assert_eq!(scheduler.waiting(), 0);
        assert!(matches!(
            scheduler.acquire("already expired", soon).await,
            Err(AcquireError::Timeout)
        ));
        drop(occupied);
    }
}
