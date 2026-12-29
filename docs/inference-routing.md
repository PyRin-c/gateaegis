# Routing across vLLM workers

[日本語](inference-routing_ja.md) · [Admission and quotas](inference.md) · [Two-worker configuration](../examples/gateaegis.inference-routing.toml)

## Start in observation mode

Use one static, private pool per deployment, trust boundary and region. Every worker must serve the same model revision, adapters and chat template. The model label is a consistency check. Verify the deployed artifacts separately. An omitted routing table disables this monitor.

```sh
cargo build --release --locked -p gateaegis
target/release/gateaegis check --config examples/gateaegis.inference-routing.toml
target/release/gateaegis run --config examples/gateaegis.inference-routing.toml
```

Append `.exe` on Windows. The example listens on loopback port 8181. Run the trusted authentication service on 9001 and two workers serving `chat-small` on 8000 and 8001. Only an authorized caller should receive `X-Verified-Tenant: team_a` from the authentication service. Keep the worker ports, especially `/metrics`, private. Configure upstream TLS with server verification and use mutual authentication as appropriate across hosts.

```toml
[server.inference.routes.chat.routing]
model = "chat-small"
mode = "observe"
metrics_path = "/metrics"
poll_interval_ms = 1000
scrape_timeout_ms = 500
stale_after_ms = 3000
```

- The selected model has to match both the routing model and the tenant's allowed models. If the route has a model list, it must contain just that one model. Use identical routing settings across routes sharing the upstream.
- Use `lb_policy = "p2c_least_requests"` and 1–32 distinct literal IP and port pairs per pool, up to 1,024 across pools. Disable SRV discovery and sticky cookies for these pools.
- The default `observe` mode records the recommendation and sends the weighted power-of-two-choices (P2C) decision. Use `enforce` only after validating a benefit for the intended workload. Neither mode sends a second inference request.
- The gateway polls the fixed path on each worker separately. GET requests carry no client credentials or prompt. Polling reuses the upstream transport policy and limits concurrency to eight scrapes per server. A response must fit within 1 MiB without compression. The poll interval may be 100–60,000 ms. The scrape deadline must be positive and at most one poll interval. Staleness starts no earlier than the interval plus the deadline and no later than 300,000 ms.

- For `h3`, each scrape uses a separate QUIC connection. With `prefer_h3`, the QUIC handshake can use up to half of the scrape timeout, capped by the upstream connect timeout. Only a handshake timeout allows a retry over TLS with negotiated HTTP/2, within the same scrape deadline.

## Decision and failure behavior

Pin the [vLLM production metrics](https://docs.vllm.ai/en/stable/usage/metrics/) contract to the deployed version. Check for these three series per engine.

```text
vllm:num_requests_running{model_name="chat-small",engine="0"} 4
vllm:num_requests_waiting{model_name="chat-small",engine="0"} 1
vllm:kv_cache_usage_perc{model_name="chat-small",engine="0"} 0.65
```

Counts are summed across engines on a worker. KV pressure uses the maximum fraction, where 1 means full. Optional interval statistics come from deltas in `vllm:prefix_cache_hits_total`, `vllm:prefix_cache_queries_total` and the histogram sums and counts for `vllm:request_queue_time_seconds` and `vllm:time_to_first_token_seconds`. Aggregate prefix hit rates cannot establish where a particular prompt is cached.

### Reacting to bursts between scrapes

The gateway authorizes the model and reserves quota before selection. For eligible workers in the same priority tier, it immediately counts each assignment and releases it on completion, cancellation or failure before dispatch. A burst arriving between two scrapes therefore changes the next decision.

```text
observed = running + waiting
external = max(0, observed - local_dispatches_active_at_scrape_start)
score = (1 + current_local_requests + external + adjustments) / effective_weight
```

The lowest score wins. The P2C choice breaks ties when among the best candidates. The 1 represents the incoming request. Only active dispatches strictly before the scrape start count toward overlap. The captured count remains fixed if one finishes during the scrape. The external count is an estimate because dispatch and engine sampling are asynchronous. Other gateways' new assignments may remain invisible until a subsequent scrape.

The [adjustments](../crates/gateaegis-core/src/inference/routing.rs) together contribute at most 0.875 request equivalents. For equal weights, a one-request difference in estimated occupancy takes precedence.

| Signal | Maximum contribution | Treatment |
|---|---:|---|
| External work and queue | 0.25 | Cap the first term at one external request and the second at two waiting requests within that external estimate |
| KV occupancy | 0.25 | Square the fraction and reduce the coefficient to a quarter of its maximum as observed work finishes |
| Queue time and TTFT | 0.125 each | Use a series only when all candidates have it. Cap the interval mean at one second and scale by the remaining fraction of observed work |
| Reserved tokens | 0.125 | Cap the sum of active and incoming estimates at 32,768 for ranking. Admission limits and billing remain unchanged |

### Fallback and exclusion

Missing, invalid, stale or reset telemetry returns selection to P2C within the healthy authorized tier. A confirmed different model excludes that peer until a valid matching sample arrives. When no authorized live candidate remains the gateway rejects the request. An unsampled pool still relies on the operator's deployment boundary. Drain workloads before repurposing addresses and update the declared configuration when changing membership.

Both modes honor `ejection_fail_closed`. By default, when passive ejection leaves no available worker, baseline P2C can still select an authorized worker that passes active health checks and is not marked `down`. Set `ejection_fail_closed = true` to return 503 in that case. A recovered worker is eligible for new requests. An already selected backup or fail-open target can proceed if it still passes the dispatch checks.

### Scheduling by estimated completion time

Omitting `estimated_time` retains the count-based ranking above. To compare workers with different prefill and decode speeds, start with this [observation configuration](../examples/gateaegis.inference-estimated.toml). Remove the last three lines for time-based scheduling alone. Switch the parent routing mode to `enforce` to change dispatch.

```toml
[server.inference.routes.chat.routing.estimated_time]
prefill_us_per_token = 500
decode_us_per_token = 4000
parallelism = 2
kv_revision = "chat-small-r1"
kv_block_tokens = 16
kv_max_age_ms = 500
```

1. Calibrate each phase in microseconds per token (1–60,000,000). Set `parallelism` to the effective number of concurrent service slots per worker (1–4,096), shared across the pool. Measure under representative load. This setting leaves admission concurrency unchanged.
2. For each worker, divide the sum of compatible per-engine numerator deltas by the sum of denominator deltas across consecutive [vLLM scrapes](https://docs.vllm.ai/en/stable/usage/metrics/). Clamp each measurement to ⅛–8 times the configured cost, initialize from the first measurement and give subsequent measurements 25% weight. An idle interval with two zero deltas preserves the previous measurement's original expiry. Missing, inconsistent or stale phase data uses the configured cost for that phase. Missing required worker load still triggers P2C.
3. **Service time** uses uncached input tokens times prefill cost plus the reserved output limit times decode cost, capped at 24 hours per request. Early completion may make the estimate conservative.
4. **Queue time** uses projected remaining service divided by slots once the slots are full. Local reservations count in full until dispatch. Dispatched work decreases with elapsed time and available slots, retaining a small charge for overruns until release. External work uses the incoming request's uncached full cost as a proxy. Observed external waiting imposes a minimum even below the configured slot count. Completion, failure and cancellation release the reservation.
5. Add a correction for measured queue time when available on every candidate, capped at the full service time, and a KV occupancy penalty up to one quarter of full prefill time. Divide the resulting total by effective weight and prefer the smallest value, breaking ties with P2C. This ranks workers only. Tenant rotation and per-tenant FIFO remain in effect.

| Phase | Numerator | Denominator |
|---|---|---|
| Prefill | `vllm:request_prefill_time_seconds_sum` | `vllm:request_prefill_kv_computed_tokens_sum` |
| Decode | `vllm:inter_token_latency_seconds_sum` | `vllm:inter_token_latency_seconds_count` |

### Supplying per-request KV reuse information

Setting `kv_revision` requires a [trusted tokenizer](inference.md). The existing counting POST carries the verified `X-GateAegis-KV-Tenant`, configured `X-GateAegis-KV-Revision` and gateway-generated `X-Request-Id`. Client claims do not influence these values. The example uses `127.0.0.1:9002/count`. Echo the actual request ID in the response.

```json
{
  "input_tokens": 257,
  "kv": {
    "request_id": "4b71825d118ce7fd92854a392531bc26-1",
    "tenant": "team_a",
    "revision": "chat-small-r1",
    "workers": [{
      "endpoint": "127.0.0.1:8000",
      "process_start_time_seconds": 1730000000.25,
      "cached_tokens": 224,
      "age_ms": 5
    }]
  }
}
```

- Pin a deployment ID of 1–128 ASCII letters, digits or `._-`. Change it when weights, tokenizer, template, adapters or cache format change. Report only full, contiguous, reusable prefix blocks for this tenant and exact input. At the configured costs, reducing prefill from 257 to 33 tokens saves 112 ms. With other factors equal, a queue delay difference above 112 ms outweighs that saving.
- Call `tokenizer_response` in the [example adapter](../examples/inference_kv_adapter.py) with exact token IDs after templating and engine-confirmed `ResidentPrefix` records. The example excludes the final token and rounds down to a full block. Supply a residency feed for the deployed engine. Return just `{"input_tokens":257}` if evictions cannot be tracked or synchronization is lost. Keep token sequences out of logs.
- Set `kv_block_tokens` to 1–4,096 (default 16) and `kv_max_age_ms` to 1–300,000 (default 1,000). Add elapsed time since the counting call began to `age_ms` since confirmation. A worker receives no discount at or beyond expiry or without an exact, fresh `process_start_time_seconds` match. Dispatch checks the estimate again to update remaining work.
- The response is limited to 16 KiB with at most 32 workers. Discard all hints on scope mismatch, unknown or duplicate addresses, misalignment or lengths beyond the input. A valid count remains usable. Counting failure, oversized responses and missing or zero counts prevent dispatch. The full input always counts toward limits and reservations.
- The gateway stores no KV data, response cache or prefix index for this feature. Configure [engine-side prefix isolation](https://docs.vllm.ai/en/stable/design/prefix_caching/) independently. GateAegis does not inject `cache_salt`. Omit `kv_revision` if tenant isolation or reliable worker process identity is unavailable.

## Operate and verify

Inspect the private gateway metrics under `gateaegis_inference_routing_`.

| Metric | Interpretation |
|---|---|
| `decisions_total{mode,result}` | Agreement, different recommendation, P2C fallback or unavailable |
| `scrapes_total{result}` | Success, transport or response failure, invalid sample, reset or model mismatch |
| `workers{state}` | Worker observation states |
| `running_requests`, `waiting_requests`, `maximum_kv_usage_ratio` | Fresh worker counts and maximum occupancy |
| `outstanding_tokens` | Held request estimates for routed work |
| `mean_worker_prefill_seconds_per_token`, `mean_worker_decode_seconds_per_token` | Average of available worker interval measurements, before smoothing |
| `estimates_total{mode,stage,kind}` | Time-based recommendations and enforced dispatches. `kv_reuse` counts a subset of `estimated_time`. Confirm actual reuse at the engine |
| `mean_worker_prefix_hit_ratio`, `mean_worker_queue_seconds`, `mean_worker_ttft_seconds` | Means over workers with the relevant interval measurements |

Avoid double-counting the same workers across gateway replicas. Verify remaining requests on the old worker when replacing endpoints. Keep quotas and authentication enabled during comparisons. Monitor client-side first visible output, gaps and completion alongside engine metrics.

## Compare before activating

See the [time and KV comparison](benchmarks/inference-estimated_ja.md), [routing comparison](benchmarks/inference-routing_ja.md) and [initial single-GPU and simulated worker results](benchmarks/inference-p1_ja.md) for trial settings, limitations and raw data.

These Bash examples use Python 3.11+ from the repository root. For downloaded releases, set `--gateaegis-bin` to the extracted binary. Use new output paths for each trial.

```sh
python scripts/inference_bench.py compare \
  --gateaegis-bin target/release/gateaegis --scenario recovery \
  --workers 2 --worker-slots 2 --mode open --rate 22 --concurrency 10 \
  --duration 5 --repetitions 5 --warmup 4 --window-seconds 1 \
  --workload short:32:8:3 --workload long:256:16:1 \
  --slo-ttft-ms 150 --slo-completion-ms 500 --slo-tpot-ms 40 \
  --raw recovery.jsonl --windows windows.jsonl --output summary.json
```

The loopback fixture runs P2C, observe and enforce against the same simulated worker pool. To compare a trusted local previous build, add `--reference-gateaegis-bin ./previous/gateaegis --baseline reference`. This compares current P2C, previous enforce and current enforce. Check executable SHA-256 digests and mode assignments under `settings.mock.release_comparison`.

The `steady` scenario has evenly available workers. The `skew` scenario reserves one slot on a worker. In `recovery` the fixture reserves a slot at 15% of each measurement, drops telemetry at 35%, restores telemetry and moves the reservation at 55%, and replaces a worker via authenticated reload at 75%. No GPU is involved.

Use `--scenario heterogeneous` for different prefill and decode costs or `--scenario locality` for two workers with one resident prefix each. These scenarios compare `pressure`, `estimated` and `kv` on the same binary with the same tokenizer call. Each workload name produces a distinct synthetic prefix. Each run's `loopback_observations.measured_work` excludes warm-up activity. Compare `kv_reuse_dispatches` with worker-side `cache_hits` and `reused_input_tokens`, which include incidental hits under the baseline policy.

Check `targets[].runs[].loopback_observations` for `control_succeeded`, generation changes, old worker completions, arrivals after reload acknowledgment and released reservations. Use longer streams if no requests spanned the transition. Windows group results by the time the outcome was observed.

For real deployments, supply complete HTTPS Chat Completions URLs and a test credential via environment variables. Match the engine version, model, GPU pool, authentication, quotas, logging, TLS, connection behavior and cache state. Avoid competing traffic during each trial.

```sh
python scripts/inference_bench.py compare --baseline p2c \
  --endpoint "p2c=$P2C_CHAT_URL" --endpoint "enforce=$ENFORCE_CHAT_URL" \
  --gpus p2c=2 --gpus enforce=2 --api-key-env BENCH_API_KEY \
  --model chat-small --prompt-style exact_reply \
  --workload short:32:64:3 --workload long:256:64:1 \
  --mode open --rate 12 --concurrency 16 --duration 120 --repetitions 5 \
  --slo-ttft-ms 1000 --slo-tpot-ms 50 --slo-completion-ms 10000 \
  --raw site.jsonl --windows site-windows.jsonl --output site.json
```

Workload fields specify label, repeated word count, output token limit and relative weight. Exact reply mode checks a short fixed answer. Measure long generations and application-specific quality separately. Use non-sensitive labels. Keep results in an operator-only directory and delete according to the site's retention policy. Request records omit prompts, output content and credentials.

Goodput measures successful requests satisfying first visible text, estimated time per output token and completion including EOF, divided by the longer of the offer horizon and last outcome time. The TPOT estimate uses the span of useful events and reported output length. Apart from scheduled cancellations, unsuccessful offers count against attainment. Each workload needs 99% attainment and 95% of the baseline mean output length by default.

Start a limited `enforce` deployment only after reproducing an improvement on real GPUs with the hardware count specified, all quality checks passing and a positive lower bound for the paired 95% interval over at least five repetitions. Repeat the comparison across days and load levels. Keep `observe` where evidence is inconclusive.

## Verify deployment files

[Verify the release and SBOM](security/release-verification.md) before using the tools. Put site-specific files in an immutable deployment tree. Replace the example source and revision in `inventory.json` with approved values.

```json
{
  "version": 1,
  "artifacts": [{
    "role": "policy",
    "path": "examples/gateaegis.inference-routing.toml",
    "source": "platform/gateway-policies",
    "revision": "git:0123456789abcdef0123456789abcdef01234567"
  }]
}
```

```sh
python scripts/inference_manifest.py create --root . --inventory inventory.json --output deployment.json
# On the deployment host
python scripts/inference_manifest.py verify --root . --manifest deployment.json --expected-sha256 "$APPROVED_SHA256"
```

Creation prints the manifest's SHA-256. Supply that reviewed digest independently as `APPROVED_SHA256`, for example from signed deployment configuration. Stop deployment or reload on verification failure. Protect the tree against changes through startup. The CLI checks listed files only. Source approval, signatures and invoking verification in the deployment pipeline remain operator responsibilities.

- Supported roles are `tokenizer`, `template`, `model_mapping`, `pricing`, `policy` and `plugin`. Use logical source names without credentials or personal information.
- Pin the origin with a full Git commit or `sha256:` followed by 64 lowercase hex digits. The tool hashes deployed bytes separately. The limits are 1 MiB for the manifest, 256 files, 1 GiB per file and 4 GiB total. Verify model weights separately.

### External data and retention

The following example is for synthetic trials. Set deletion responsibilities, locations and deadlines including backups with each processor. Include logs and traces. The gateway cannot enforce deletion in other services.

| Recipient | Data | Example upper limit |
|---|---|---|
| Engine and optional tokenizer | Validated request body and gateway request ID. KV mode also sends the verified tenant and revision to the tokenizer | Process in memory. Keep content out of logs. Review engine caches and residency records separately |
| Cancellation service | Gateway request ID | Until cancellation or request expiry |
| Quota service | Tenant, request ID, estimates, TTL, limits, prices, outcome and usage | Allow for duplicate handling and reconciliation, then remove within seven days after the test |
| Engine metrics endpoint | Fixed-path GET without caller credentials or inference content | No individual access logs, 30 days for aggregate monitoring |
| Benchmark operator | Timings, status, output count, quality result and mock worker label | Seven days for individual results and 30 days for anonymous summaries. Review synthetic publication data separately |

Review versions, permissions, visible headers, destinations and retention for each [WASM plugin](wasm-plugins.md). These examples give plugins no additional access to inference bodies.

## Upgrade, roll back and review

1. Save the previous configuration. Check the new configuration and approved inventory. Keep administration private. For a binary upgrade verify shared accounting across processes and gradually move traffic to prepared members.
2. Stop new assignments to the retiring pool. Keep old workers alive until their streams, reservations, engine queues and active work drain. Revert to `observe` if latency or failures increase. For a model mismatch stop routing to that pool and recheck deployment identity.
3. For a soak use `--duration 86400 --repetitions 1 --window-seconds 60` on the external example. Budget 24 hours per target. Reserve storage or omit `--raw`. Capture CPU, RSS, file descriptors, KV use, GPU power and generation after disconnects separately. Coordinate and timestamp worker changes and telemetry outages externally in this mode.
4. Give independent reviewers the revision, binary digests, deployment manifest, trial settings, results, [SEC-008](security/requirements.md) and [threat model](threat-model/threat_model.md). Include access control, pool isolation, bounded inputs and telemetry, accounting, logs, upgrade and rollback. Record an owner, fix and retest for each finding. Distinguish automated results from independent sign-off.
