use std::sync::atomic::AtomicU64;

use bytes::Bytes;
use tokio::sync::Semaphore;

use super::*;
use crate::ServerMetrics;

const CONCURRENT_SETTLEMENTS: usize = 16;
const SETTLEMENT_ATTEMPTS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_millis(100);

pub(super) struct RemoteLedger {
    capacity: Arc<Semaphore>,
    settlements: Semaphore,
    accepted: AtomicU64,
    denied: AtomicU64,
    reserve_failures: AtomicU64,
    settled: AtomicU64,
    settlement_failures: AtomicU64,
}

impl RemoteLedger {
    pub(super) fn new() -> Self {
        Self {
            capacity: Arc::new(Semaphore::new(MAX_RESERVATIONS)),
            settlements: Semaphore::new(CONCURRENT_SETTLEMENTS),
            accepted: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            reserve_failures: AtomicU64::new(0),
            settled: AtomicU64::new(0),
            settlement_failures: AtomicU64::new(0),
        }
    }

    pub(super) async fn reserve(
        self: &Arc<Self>,
        target: ControlCall,
        metrics: Arc<ServerMetrics>,
        tenant: &str,
        budget: &Budget,
        predicted: Usage,
        ttl: Duration,
    ) -> Result<Reservation, StatusCode> {
        let permit = Arc::clone(&self.capacity)
            .try_acquire_owned()
            .map_err(|_| UNAVAILABLE)?;
        let ttl_ms = u64::try_from(ttl.as_millis())
            .map_err(|_| UNAVAILABLE)?
            .max(1);
        let payload = Operation::Reserve {
            tenant,
            request_id: target.request_id(),
            predicted: WireUsage::from(predicted),
            ttl_ms,
            budget,
        }
        .encode()?;
        match target.send_json(payload, &metrics).await {
            Ok((status, _)) if status == OVER_BUDGET => {
                self.denied.fetch_add(1, Ordering::Relaxed);
                return Err(OVER_BUDGET);
            }
            Ok((status, body)) if accepted(status, &body) => {
                self.accepted.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.reserve_failures.fetch_add(1, Ordering::Relaxed);
                return Err(UNAVAILABLE);
            }
        }
        Ok(Reservation::new(ReservationBackend::Remote(Box::new(
            RemoteReservation {
                ledger: Arc::clone(self),
                tenant: tenant.to_owned(),
                target,
                metrics,
                permit,
                runtime: Handle::current(),
            },
        ))))
    }

    pub(super) fn render_metrics(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_remote_operations_total counter"
        );
        for (operation, result, count) in [
            ("reserve", "accepted", &self.accepted),
            ("reserve", "denied", &self.denied),
            ("reserve", "error", &self.reserve_failures),
            ("settle", "accepted", &self.settled),
            ("settle", "error", &self.settlement_failures),
        ] {
            let _ = writeln!(
                out,
                "gateaegis_inference_quota_remote_operations_total{{operation=\"{operation}\",result=\"{result}\"}} {}",
                count.load(Ordering::Relaxed)
            );
        }
    }
}

pub(super) struct RemoteReservation {
    ledger: Arc<RemoteLedger>,
    tenant: String,
    target: ControlCall,
    metrics: Arc<ServerMetrics>,
    // Admission owns this permit through the end of asynchronous settlement.
    permit: OwnedSemaphorePermit,
    runtime: Handle,
}

impl RemoteReservation {
    pub(super) fn settle(self, settlement: Settlement) {
        let Self {
            ledger,
            tenant,
            target,
            metrics,
            permit,
            runtime,
        } = self;
        runtime.spawn(async move {
            let _permit = permit;
            let (status, usage) = match settlement {
                Settlement::NotSent => ("not_sent", None),
                Settlement::Measured(usage) => ("measured", Some(WireUsage::from(usage))),
                Settlement::Unconfirmed => ("unconfirmed", None),
            };
            let payload = Operation::Settle {
                tenant: &tenant,
                request_id: target.request_id(),
                status,
                usage,
            }
            .encode();
            if let Ok(payload) = payload
                && let Ok(_network_slot) = ledger.settlements.acquire().await
            {
                for attempt in 0..SETTLEMENT_ATTEMPTS {
                    if attempt > 0 {
                        tokio::time::sleep(RETRY_DELAY).await;
                    }
                    if target
                        .send_json(payload.clone(), &metrics)
                        .await
                        .is_ok_and(|(status, body)| accepted(status, &body))
                    {
                        ledger.settled.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
            }
            ledger.settlement_failures.fetch_add(1, Ordering::Relaxed);
        });
    }
}

#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Operation<'a> {
    Reserve {
        tenant: &'a str,
        request_id: &'a str,
        predicted: WireUsage,
        ttl_ms: u64,
        budget: &'a Budget,
    },
    Settle {
        tenant: &'a str,
        request_id: &'a str,
        status: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<WireUsage>,
    },
}

impl Operation<'_> {
    fn encode(&self) -> Result<Bytes, StatusCode> {
        serde_json::to_vec(self)
            .map(Bytes::from)
            .map_err(|_| UNAVAILABLE)
    }
}

#[derive(Serialize)]
struct WireUsage {
    input_tokens: u64,
    output_tokens: u64,
}

impl From<Usage> for WireUsage {
    fn from(usage: Usage) -> Self {
        Self {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    ok: bool,
}

fn accepted(status: StatusCode, body: &[u8]) -> bool {
    status.is_success() && serde_json::from_slice::<Ack>(body).is_ok_and(|ack| ack.ok)
}
