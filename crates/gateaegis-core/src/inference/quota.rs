use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle;
use tokio::sync::OwnedSemaphorePermit;

use super::Usage;
use super::gateway::ControlCall;

mod remote;
mod shared;
use remote::{RemoteLedger, RemoteReservation};
use shared::SharedLedger;

const MILLIS_PER_SECOND: u64 = 1_000;
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_DAY: u64 = 86_400;
const MAX_TENANTS: usize = 1_024;
const MAX_TENANT_ID_BYTES: usize = 256;
const MAX_RESERVATIONS: usize = 4_096;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const OVER_BUDGET: StatusCode = StatusCode::TOO_MANY_REQUESTS;

/// Admission limits and token prices for one authenticated inference tenant.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Budget {
    /// Requests admitted per rolling minute. Zero removes this limit.
    pub requests_per_minute: u64,
    /// Combined input and output tokens admitted per rolling minute. Zero removes this limit.
    pub tokens_per_minute: u64,
    /// Inference requests that may hold simultaneous reservations. Zero removes this limit.
    pub max_concurrent: u32,
    /// Maximum spend in integer cost units per UTC day. Zero removes this limit.
    pub daily_cost_limit: u64,
    /// Cost units charged per input token.
    pub input_cost_per_token: u64,
    /// Cost units charged per output token.
    pub output_cost_per_token: u64,
}

/// Tracks when the proxy has reached an actual upstream send attempt.
#[derive(Clone, Default)]
pub(crate) struct Dispatch(Arc<AtomicBool>);

impl Dispatch {
    pub(crate) fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn sent(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(crate) struct Ledger(Backend);

enum Backend {
    Local(Mutex<State>),
    Shared(Arc<SharedLedger>),
    Remote(Arc<RemoteLedger>),
}

impl Ledger {
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        Self(match path {
            Some(path) => Backend::Shared(Arc::new(SharedLedger::new(path))),
            None => Backend::Local(Mutex::new(State::default())),
        })
    }

    pub(crate) fn with_remote() -> Self {
        Self(Backend::Remote(Arc::new(RemoteLedger::new())))
    }

    pub(crate) async fn reserve(
        self: &Arc<Self>,
        tenant: &str,
        budget: &Budget,
        predicted: Usage,
        ttl: Duration,
    ) -> Result<Reservation, StatusCode> {
        if tenant.is_empty() || tenant.len() > MAX_TENANT_ID_BYTES {
            return Err(UNAVAILABLE);
        }
        let tenant = tenant.to_owned();
        match &self.0 {
            Backend::Local(state) => {
                let id = state.lock().map_err(|_| UNAVAILABLE)?.reserve(
                    now_millis()?,
                    &tenant,
                    budget,
                    &predicted,
                    None,
                )?;
                Ok(Reservation::new(ReservationBackend::Local {
                    ledger: Arc::clone(self),
                    key: ReservationKey { tenant, id },
                }))
            }
            Backend::Shared(shared) => shared.reserve(tenant, budget.clone(), predicted, ttl).await,
            Backend::Remote(_) => Err(UNAVAILABLE),
        }
    }

    pub(crate) async fn reserve_remote(
        &self,
        target: ControlCall,
        metrics: Arc<crate::ServerMetrics>,
        tenant: &str,
        budget: &Budget,
        predicted: Usage,
        ttl: Duration,
    ) -> Result<Reservation, StatusCode> {
        let Backend::Remote(remote) = &self.0 else {
            return Err(UNAVAILABLE);
        };
        if tenant.is_empty() || tenant.len() > MAX_TENANT_ID_BYTES {
            return Err(UNAVAILABLE);
        }
        remote
            .reserve(target, metrics, tenant, budget, predicted, ttl)
            .await
    }

    pub(crate) fn render_metrics(&self, out: &mut String) {
        let snapshot = match &self.0 {
            Backend::Local(state) => state.lock().ok().and_then(|mut state| {
                state.advance(now_millis().ok()?, false);
                Some(state.snapshot())
            }),
            Backend::Shared(shared) => shared.metrics(out),
            Backend::Remote(remote) => {
                remote.render_metrics(out);
                None
            }
        };
        if let Some(snapshot) = snapshot {
            snapshot.render(out);
        }
    }
}

pub(crate) struct Reservation {
    backend: Option<ReservationBackend>,
    dispatched: bool,
}

enum ReservationBackend {
    Local {
        ledger: Arc<Ledger>,
        key: ReservationKey,
    },
    Shared {
        ledger: Arc<SharedLedger>,
        key: ReservationKey,
        permit: OwnedSemaphorePermit,
        runtime: Handle,
    },
    Remote(Box<RemoteReservation>),
}

impl Reservation {
    fn new(backend: ReservationBackend) -> Self {
        Self {
            backend: Some(backend),
            dispatched: false,
        }
    }

    pub(crate) fn mark_dispatched(&mut self) {
        self.dispatched = true;
    }

    pub(crate) fn finish(mut self, usage: Option<Usage>) {
        self.settle(usage);
    }

    fn settle(&mut self, usage: Option<Usage>) {
        let Some(backend) = self.backend.take() else {
            return;
        };
        let settlement = match (self.dispatched, usage) {
            (false, _) => Settlement::NotSent,
            (true, Some(usage)) => Settlement::Measured(usage),
            (true, None) => Settlement::Unconfirmed,
        };
        match backend {
            ReservationBackend::Local { ledger, key } => {
                if let Backend::Local(state) = &ledger.0
                    && let Ok(mut state) = state.lock()
                {
                    let now = now_millis().unwrap_or(state.observed_at_ms);
                    state.settle(now, &key, &settlement, false);
                }
            }
            ReservationBackend::Shared {
                ledger,
                key,
                permit,
                runtime,
            } => ledger.settle(key, settlement, permit, &runtime),
            ReservationBackend::Remote(remote) => remote.settle(settlement),
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.settle(None);
    }
}

struct ReservationKey {
    tenant: String,
    id: u64,
}

enum Settlement {
    NotSent,
    Measured(Usage),
    Unconfirmed,
}

#[derive(Default, Deserialize, Serialize)]
struct State {
    observed_at_ms: u64,
    last_id: u64,
    unconfirmed_total: u64,
    tenants: HashMap<String, Tenant>,
    #[serde(skip)]
    active: usize,
    #[serde(skip)]
    last_swept_second: Option<u64>,
}

#[derive(Default, Deserialize, Serialize)]
struct Tenant {
    pending: BTreeMap<u64, Hold>,
    recent: BTreeMap<u64, MinuteUsage>,
    today: DailyUsage,
}

#[derive(Default, Deserialize, Serialize)]
struct MinuteUsage {
    requests: u128,
    tokens: u128,
}

#[derive(Default, Deserialize, Serialize)]
struct DailyUsage {
    day: u64,
    measured: Charge,
    unconfirmed: Charge,
    unconfirmed_requests: u64,
}

#[derive(Deserialize, Serialize)]
struct Hold {
    second: u64,
    expires_at_ms: Option<u64>,
    predicted: Charge,
    input_price: u64,
    output_price: u64,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
struct Charge {
    input: u128,
    output: u128,
    cost: u128,
}

impl Charge {
    fn new(usage: &Usage, input_price: u64, output_price: u64) -> Self {
        let input = u128::from(usage.input_tokens);
        let output = u128::from(usage.output_tokens);
        let cost =
            (input * u128::from(input_price)).saturating_add(output * u128::from(output_price));
        Self {
            input,
            output,
            cost,
        }
    }

    fn add(&mut self, other: Self) {
        self.input = self.input.saturating_add(other.input);
        self.output = self.output.saturating_add(other.output);
        self.cost = self.cost.saturating_add(other.cost);
    }

    fn tokens(self) -> u128 {
        self.input + self.output
    }
}

impl State {
    fn reserve(
        &mut self,
        now_ms: u64,
        tenant: &str,
        budget: &Budget,
        predicted: &Usage,
        ttl_ms: Option<u64>,
    ) -> Result<u64, StatusCode> {
        self.advance(now_ms, ttl_ms.is_some());
        let second = self.observed_at_ms / MILLIS_PER_SECOND;
        let charge = Charge::new(
            predicted,
            budget.input_cost_per_token,
            budget.output_cost_per_token,
        );
        let next_id = self.last_id.checked_add(1).ok_or(UNAVAILABLE)?;
        if self.active >= MAX_RESERVATIONS {
            return Err(UNAVAILABLE);
        }
        if let Some(entry) = self.tenants.get(tenant) {
            entry.check_budget(second, budget, charge)?;
        } else {
            Tenant::default().check_budget(second, budget, charge)?;
            if self.tenants.len() >= MAX_TENANTS {
                return Err(UNAVAILABLE);
            }
        }
        let expires_at_ms = ttl_ms
            .map(|ttl| self.observed_at_ms.checked_add(ttl).ok_or(UNAVAILABLE))
            .transpose()?;
        let entry = self.tenants.entry(tenant.to_owned()).or_default();
        entry.today.day = second / SECONDS_PER_DAY;
        entry.pending.insert(
            next_id,
            Hold {
                second,
                expires_at_ms,
                predicted: charge,
                input_price: budget.input_cost_per_token,
                output_price: budget.output_cost_per_token,
            },
        );
        self.last_id = next_id;
        self.active += 1;
        Ok(next_id)
    }

    fn advance(&mut self, now_ms: u64, expire_leases: bool) {
        self.observed_at_ms = self.observed_at_ms.max(now_ms);
        let second = self.observed_at_ms / MILLIS_PER_SECOND;
        if !expire_leases && self.last_swept_second == Some(second) {
            return;
        }
        self.last_swept_second = Some(second);
        self.tenants.retain(|_, tenant| {
            let today = second / SECONDS_PER_DAY;
            if tenant.today.day < today {
                tenant.today = DailyUsage {
                    day: today,
                    ..DailyUsage::default()
                };
            }
            let first_recent = second.saturating_sub(SECONDS_PER_MINUTE);
            if tenant
                .recent
                .first_key_value()
                .is_some_and(|(&at, _)| at < first_recent)
            {
                tenant.recent = tenant.recent.split_off(&first_recent);
            }
            if expire_leases {
                let Tenant {
                    pending,
                    recent,
                    today,
                } = tenant;
                pending.retain(|_, hold| {
                    if hold
                        .expires_at_ms
                        .is_some_and(|expires| expires <= self.observed_at_ms)
                    {
                        self.active -= 1;
                        self.unconfirmed_total = self.unconfirmed_total.saturating_add(1);
                        record_charge(recent, today, second, hold.second, hold.predicted, true);
                        return false;
                    }
                    true
                });
            }
            !tenant.is_empty()
        });
    }

    fn settle(
        &mut self,
        now_ms: u64,
        key: &ReservationKey,
        settlement: &Settlement,
        expire_leases: bool,
    ) {
        self.advance(now_ms, expire_leases);
        let Some(tenant) = self.tenants.get_mut(&key.tenant) else {
            return;
        };
        let Some(hold) = tenant.pending.remove(&key.id) else {
            return;
        };
        self.active -= 1;
        let (charge, unconfirmed) = match settlement {
            Settlement::NotSent => {
                if tenant.is_empty() {
                    self.tenants.remove(&key.tenant);
                }
                return;
            }
            Settlement::Measured(usage) => (
                Charge::new(usage, hold.input_price, hold.output_price),
                false,
            ),
            Settlement::Unconfirmed => {
                self.unconfirmed_total = self.unconfirmed_total.saturating_add(1);
                (hold.predicted, true)
            }
        };
        record_charge(
            &mut tenant.recent,
            &mut tenant.today,
            self.observed_at_ms / MILLIS_PER_SECOND,
            hold.second,
            charge,
            unconfirmed,
        );
    }

    fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot {
            observed_at_ms: self.observed_at_ms,
            unconfirmed_total: self.unconfirmed_total,
            active: self.active,
            ..Snapshot::default()
        };
        for tenant in self.tenants.values() {
            snapshot.measured.add(tenant.today.measured);
            snapshot.unconfirmed.add(tenant.today.unconfirmed);
            snapshot.unconfirmed_today = snapshot
                .unconfirmed_today
                .saturating_add(tenant.today.unconfirmed_requests);
            for hold in tenant.pending.values() {
                if hold.second / SECONDS_PER_DAY == tenant.today.day {
                    snapshot.reserved.add(hold.predicted);
                }
            }
        }
        snapshot
    }
}

impl Tenant {
    fn is_empty(&self) -> bool {
        self.pending.is_empty()
            && self.recent.is_empty()
            && self.today.measured.input == 0
            && self.today.measured.output == 0
            && self.today.unconfirmed_requests == 0
    }

    fn check_budget(
        &self,
        second: u64,
        budget: &Budget,
        predicted: Charge,
    ) -> Result<(), StatusCode> {
        if budget.max_concurrent != 0 && self.pending.len() >= budget.max_concurrent as usize {
            return Err(OVER_BUDGET);
        }
        let mut requests = 1_u128;
        let mut tokens = predicted.tokens();
        let mut cost = self
            .today
            .measured
            .cost
            .saturating_add(self.today.unconfirmed.cost);
        for entry in self.recent.values() {
            requests = requests.saturating_add(entry.requests);
            tokens = tokens.saturating_add(entry.tokens);
        }
        for hold in self.pending.values() {
            if second.saturating_sub(hold.second) <= SECONDS_PER_MINUTE {
                requests = requests.saturating_add(1);
                tokens = tokens.saturating_add(hold.predicted.tokens());
            }
            if second / SECONDS_PER_DAY == hold.second / SECONDS_PER_DAY {
                cost = cost.saturating_add(hold.predicted.cost);
            }
        }
        if exceeds(requests, budget.requests_per_minute)
            || exceeds(tokens, budget.tokens_per_minute)
            || exceeds(cost.saturating_add(predicted.cost), budget.daily_cost_limit)
        {
            return Err(OVER_BUDGET);
        }
        Ok(())
    }
}

fn record_charge(
    recent: &mut BTreeMap<u64, MinuteUsage>,
    today: &mut DailyUsage,
    second: u64,
    admitted_at: u64,
    charge: Charge,
    unconfirmed: bool,
) {
    if second.saturating_sub(admitted_at) <= SECONDS_PER_MINUTE {
        let entry = recent.entry(admitted_at).or_default();
        entry.requests = entry.requests.saturating_add(1);
        entry.tokens = entry.tokens.saturating_add(charge.tokens());
    }
    if today.day == admitted_at / SECONDS_PER_DAY {
        if unconfirmed {
            today.unconfirmed.add(charge);
            today.unconfirmed_requests = today.unconfirmed_requests.saturating_add(1);
        } else {
            today.measured.add(charge);
        }
    }
}

fn exceeds(value: u128, limit: u64) -> bool {
    limit != 0 && value > u128::from(limit)
}

fn now_millis() -> Result<u64, StatusCode> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UNAVAILABLE)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| UNAVAILABLE)
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    observed_at_ms: u64,
    active: usize,
    reserved: Charge,
    measured: Charge,
    unconfirmed: Charge,
    unconfirmed_today: u64,
    unconfirmed_total: u64,
}

impl Snapshot {
    fn render(self, out: &mut String) {
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_active gauge\ngateaegis_inference_quota_active {}",
            self.active
        );
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_snapshot_timestamp_seconds gauge\ngateaegis_inference_quota_snapshot_timestamp_seconds {}",
            self.observed_at_ms / MILLIS_PER_SECOND
        );
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_unconfirmed_today gauge\ngateaegis_inference_quota_unconfirmed_today {}",
            self.unconfirmed_today
        );
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_unconfirmed_total counter\ngateaegis_inference_quota_unconfirmed_total {}",
            self.unconfirmed_total
        );
        let _ = writeln!(out, "# TYPE gateaegis_inference_quota_tokens_today gauge");
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_cost_units_today gauge"
        );
        for (state, charge) in [
            ("reserved", self.reserved),
            ("measured", self.measured),
            ("unconfirmed", self.unconfirmed),
        ] {
            let _ = writeln!(
                out,
                "gateaegis_inference_quota_tokens_today{{state=\"{state}\",direction=\"input\"}} {}",
                charge.input
            );
            let _ = writeln!(
                out,
                "gateaegis_inference_quota_tokens_today{{state=\"{state}\",direction=\"output\"}} {}",
                charge.output
            );
        }
        for (state, charge) in [
            ("reserved", self.reserved),
            ("measured", self.measured),
            ("unconfirmed", self.unconfirmed),
        ] {
            let _ = writeln!(
                out,
                "gateaegis_inference_quota_cost_units_today{{state=\"{state}\"}} {}",
                charge.cost
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
        Usage {
            input_tokens,
            output_tokens,
        }
    }

    #[tokio::test]
    async fn quota_reservation_refunds_before_dispatch_and_settles_measured_usage() {
        let ledger = Arc::new(Ledger::new(None));
        let budget = Budget {
            tokens_per_minute: 20,
            max_concurrent: 1,
            daily_cost_limit: 50,
            input_cost_per_token: 2,
            output_cost_per_token: 3,
            ..Budget::default()
        };
        let ttl = Duration::from_secs(60);
        let reserved = ledger
            .reserve("tenant-a", &budget, usage(10, 10), ttl)
            .await
            .expect("reserve");
        assert_eq!(
            ledger
                .reserve("tenant-a", &budget, usage(1, 1), ttl)
                .await
                .err(),
            Some(OVER_BUDGET)
        );
        assert!(
            ledger
                .reserve("tenant-b", &budget, usage(1, 1), ttl)
                .await
                .is_ok()
        );
        drop(reserved);
        let mut reserved = ledger
            .reserve("tenant-a", &budget, usage(10, 10), ttl)
            .await
            .expect("full pre-dispatch refund");
        reserved.mark_dispatched();
        reserved.finish(Some(usage(2, 3)));
        let mut reserved = ledger
            .reserve("tenant-a", &budget, usage(10, 5), ttl)
            .await
            .expect("refund reserved tokens and cost");
        reserved.mark_dispatched();
        drop(reserved);
        assert_eq!(
            ledger
                .reserve("tenant-a", &budget, usage(1, 0), ttl)
                .await
                .err(),
            Some(OVER_BUDGET)
        );
        let mut metrics = String::new();
        ledger.render_metrics(&mut metrics);
        assert!(metrics.contains("gateaegis_inference_quota_active 0"));
        assert!(
            metrics.contains("gateaegis_inference_quota_cost_units_today{state=\"measured\"} 13")
        );
        assert!(
            metrics
                .contains("gateaegis_inference_quota_cost_units_today{state=\"unconfirmed\"} 35")
        );
        assert!(metrics.contains("gateaegis_inference_quota_unconfirmed_total 1"));
        assert!(!metrics.contains("tenant-a"));
    }

    #[test]
    fn quota_rolls_minutes_and_utc_days_and_settles_only_once() {
        let mut state = State::default();
        let before_midnight = SECONDS_PER_DAY * MILLIS_PER_SECOND - 1;
        let budget = Budget {
            requests_per_minute: 1,
            daily_cost_limit: 12,
            input_cost_per_token: 3,
            ..Budget::default()
        };
        let id = state
            .reserve(before_midnight, "a", &budget, &usage(4, 0), None)
            .expect("first reservation");
        let key = ReservationKey {
            tenant: "a".into(),
            id,
        };
        for _ in 0..2 {
            state.settle(
                before_midnight,
                &key,
                &Settlement::Measured(usage(2, 0)),
                false,
            );
        }
        assert_eq!(state.snapshot().measured.cost, 6);
        assert_eq!(
            state.reserve(before_midnight + 1, "a", &budget, &usage(4, 0), None),
            Err(OVER_BUDGET)
        );
        assert_eq!(state.snapshot().measured.cost, 0);
        assert!(
            state
                .reserve(before_midnight + 61_000, "a", &budget, &usage(4, 0), None)
                .is_ok()
        );
    }
}
