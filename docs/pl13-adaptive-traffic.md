# PL-13 Adaptive Traffic Control

GateAegis can apply a bounded, per-upstream controller with `[upstreams.adaptive]`.
The feature is disabled by default, so existing configurations keep the historical
admission and retry behavior.

```toml
[[upstreams]]
id = "api"
endpoints = [{ addr = "192.0.2.10:8080" }, { addr = "192.0.2.11:8080" }]
retry.max_retries = 1
retry.retry_budget_percent = 10

[upstreams.adaptive]
enabled = true
mode = "enforce" # or "observe"
min_concurrency = 8
initial_concurrency = 32
max_concurrency = 256
target_p99_ms = 150
target_success_rate_percent = 99
window_ms = 10000
queue_capacity = 512
queue_timeout_ms = 100
priority_header = "x-gateaegis-priority"
default_priority = 128
deadline_ms = 5000
retry_budget_percent = 5
hedge_delay_ms = 75
max_hedges = 1
hedge_only_idempotent = true
```

The controller stores ten time buckets and a small latency histogram (including
5 s, 30 s, and an explicit overflow bucket). It adjusts
the limit only after `min_samples` observations and no more often than
`adjust_interval_ms`. Bad latency or success-rate samples reduce concurrency,
while healthy samples increase it gradually. Queue capacity and the hard
`MAX_ADAPTIVE_QUEUE` (65,536) bound cap memory use. Each queued request has an
individual wakeup, and canceled waiters are removed before a later request can
reuse the slot.

`mode = "observe"` records the same SLO signal and reports a suggested limit,
without changing deadlines, retry budgets or admission. Hedging remains disabled in observe mode. Priority is an unsigned value from 0 to
255. Larger values run first, with FIFO order among equal values. Malformed or
missing priority headers use `default_priority`.

`deadline_ms` caps the total admission, upstream attempt, and retry budget. A
queue timeout cannot extend that deadline. A parsed gRPC timeout is also included
in the same absolute deadline. `retry_budget_percent` can only lower the existing
retry budget. Hedging is opt-in, limited to one additional attempt per request, consumes a
retry token and a second adaptive slot, and is restricted to empty-body
idempotent requests. Non-idempotent hedging is rejected. Sticky-cookie and gRPC requests cannot be hedged. If the second slot
or another healthy endpoint is unavailable, the primary attempt continues.

`GET /upstreams` includes the adaptive snapshot for enabled clusters, and
`GET /metrics` exports the current limit, in-flight count, queue depth, p99,
success rate, and rejection counters. Reloading a configuration creates a new
controller and therefore starts its SLO window at `initial_concurrency`.

## Safety review

- All limits are validated before a configuration snapshot is published.
- Disabled and observe-only defaults do not reject requests.
- Queue memory and hedge count are bounded independently of user input.
- A request body is never replayed by a hedge.
- A canceled or failed attempt releases its slot and records a failed sample.
- The controller is local to one upstream cluster. It does not add labels based
  on URLs, client addresses, or arbitrary header values.

Configure the priority header only behind a trusted ingress that replaces any
client value. An empty header name uses the configured default priority.
Queue waiting is bounded by the earliest of the queue, gRPC and retry
deadlines. Low-priority requests may time out under sustained high-priority
load. Latency decisions use the upper edge of the p99 histogram bucket.
The observed success rate covers admitted requests. Rejections are counted
separately. Hedging also consumes one of the request's allowed retries.
