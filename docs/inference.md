# Inference gateway

**English** | [日本語](inference_ja.md) · [Loopback example](../examples/gateaegis.inference.toml)

For replicas of the same model, see [vLLM worker routing and comparison](inference-routing.md). The optional completion-time scheduler can use a tokenizer's per-request KV information. The entire input still counts toward limits and reservations.

Use `[server.inference.routes.<id>]` to attach a profile to an existing exact
POST proxy route. General HTTP routes skip inference admission and JSON
parsing. For `text/event-stream`, GateAegis skips dynamic response compression
and body substitution even on ordinary proxy routes. Check buffering and
compression on every other hop too.

## Start locally

```sh
cargo run --locked -p gateaegis -- check --config examples/gateaegis.inference.toml
cargo run --locked -p gateaegis -- explain request --config examples/gateaegis.inference.toml --host localhost --path /v1/chat/completions --method POST
cargo run --release --locked -p gateaegis -- run --config examples/gateaegis.inference.toml
```

The first two commands work without a running model. To serve requests,
provide a trusted identity service on 9001 and an inference engine on 8000.
The identity service must verify the caller and return a 2xx with
`X-Verified-Tenant: team_a` or `team_b` from `GET /verify`. Deny other callers.
Adjust the configured model names to match the engine. Send an authenticated
POST with `Content-Type: application/json` to
`http://127.0.0.1:8181/v1/chat/completions`.

```json
{
  "model": "chat-small",
  "messages": [{"role": "user", "content": "Introduce yourself in a sentence."}],
  "max_tokens": 128,
  "stream": true,
  "stream_options": {"include_usage": true}
}
```

## Trust and resource limits

- Use a `tenant_header` produced by the same route's verified JWT claim
  mapping or external authentication result. Use `fixed_tenant` for one
  authenticated group. The tenant's exact model allowlist applies across
  routes. An optional route `models` list further restricts it.
- JWT tenant IDs must be strings. Duplicate top-level keys in the JWT
  header or payload are rejected when a JWT supplies an identity.
- A POST continuity rule on a protected inference route fails configuration
  validation. Publication windows are supported. When a window closes
  before the upstream HTTP/2 request can start, the gateway preserves the
  publication response and releases the reservation. Support receipts
  distinguish an unsent request from a send without response headers.
- Use one static upstream per protected route. Configuration validation
  limits transformations and dynamic routing. Custom Rust `ProxyHandler`
  instances cannot be combined with this profile. Make the model private
  and avoid unprotected alternate paths. See the [threat model](threat-model/threat_model.md).
- Use dedicated upstream IDs. Leave the query empty. The gateway builds
  request headers afresh without client credentials. It sets `no-store`,
  strips response cookies and skips header overlays, `expires` and error
  page substitution. Check required browser headers when deploying.
- The supported subset is stateless text JSON. For `chat`, specify one of
  `max_tokens` and `max_completion_tokens`. For `responses`, use
  `max_output_tokens` and `store: false`. For `messages`, use `max_tokens`.
  For `embeddings`, submit one or more strings without generation controls.
  The gateway validates compatible tool declarations but does not execute them.
  Unsupported extensions, duplicate keys, external state, remote media and
  compressed request bodies are rejected. Caps include 1 MiB of JSON, 24
  levels, 4,096 nodes and 256 entries per container.
- Configure `max_input_tokens`, `max_output_tokens` and `max_choices`.
  The aggregate output reservation includes all choices. Enforce model
  context limits on the engine as well. The fallback input estimate charges
  the serialized bytes plus twice the non-ASCII byte count, 16 per JSON
  node and 64 fixed units. Templates and tokenizers vary. For an exact
  deployment-specific limit, use the counter described below.
- `max_in_flight` and `max_pending` limit running and waiting requests.
  Queued requests alternate between tenants and keep FIFO order within
  a tenant. A full queue returns 503. A tenant budget denial returns 429.
  Each process reserves up to 32 MiB for inference request bodies.
  `queue_timeout_ms` bounds admission wait. `first_output_timeout_ms`
  includes the wait and time to first useful SSE output. Comments and role
  announcements do not count. `progress_timeout_ms` limits stalled
  generation. `total_timeout_ms` applies across the request lifetime.
  Existing dial, header and idle timers also apply.
- Tenant `budget` controls requests and tokens per rolling minute,
  concurrent reservations and daily spend in integer cost units. The
  minute window uses second buckets and may retain up to one extra second.
  A zero limit disables that individual limit. Enable at least one limit
  per tenant and set a positive price when enforcing a daily cost limit.
  The day is UTC at admission. Set input and output unit prices to match
  your contract. Failed attempts before upstream send release the hold.
  A confirmed usage report reconciles the reservation once. Missing usage
  after dispatch keeps the estimate as unconfirmed consumption.
- The default ledger survives configuration reloads in memory. Use an
  absolute `ledger_path` in a private directory for persistence and
  same-host sharing. This trades disk I/O and lock contention for durable
  reservations. The gateway fails closed on storage errors, and final
  settlement runs asynchronously. Keep prices, limits, clock and ledger
  path consistent. Independent hosts need separate budget allocations or
  an external authority. Changing the ledger path, quota service, admission capacities or
  enabling/disabling the profile requires a restart.

## Optional service contracts

Add these entries to the route profile and configure the corresponding
trusted upstream. Protect service communication with TLS or mTLS when
crossing hosts.

```toml
tokenizer = { upstream = "control", path = "/count", timeout_ms = 1000 }
cancel = { upstream = "control", path = "/cancel", timeout_ms = 1000 }
```

The counter receives the full validated request via POST and returns
`{"input_tokens":123}`. With `kv_revision` configured, the counter can add
[worker-specific prefix information](inference-routing.md#supplying-per-request-kv-reuse-information).
Match the deployed model, chat template, system prefixes and tools.
Counting failures prevent dispatch. The optional
cancellation endpoint receives a POST of `{"request_id":"…"}` corresponding
to the gateway-generated `X-Request-Id` on the inference call. It must safely
map that identifier to one worker and one request. Use an adapter for
engines with different APIs. Acknowledgement records delivery. Confirm
actual compute release at the engine.

### Multi-host transactions

Set `quota_service = { upstream = "quota", path = "/transactions", timeout_ms = 1000 }`
under `[server.inference]` instead of `ledger_path`. Provide an independent
service with a common transactional store across replicas. Require mutual
authentication and align tenant prices and limits. The gateway sends JSON
POSTs to one path, without prompt content or customer credentials.

```json
{"operation":"reserve","request_id":"example-1","tenant":"team_a","predicted":{"input_tokens":100,"output_tokens":200},"ttl_ms":180000,"budget":{"requests_per_minute":120,"tokens_per_minute":120000,"max_concurrent":12,"daily_cost_limit":2000000,"input_cost_per_token":1,"output_cost_per_token":3}}
```

```json
{"operation":"settle","request_id":"example-1","tenant":"team_a","status":"measured","usage":{"input_tokens":90,"output_tokens":40}}
```

Check limits and reserve atomically. Return 2xx with `application/json`
and exactly `{"ok":true}` after committing, or 429 on denial. Lack of an
acknowledgement blocks dispatch. Deduplicate operations by tenant and
request ID and reject conflicting replays. Apply measured usage, release
a `not_sent` hold, or account for the estimate on `unconfirmed`. The last
two statuses omit `usage`. Settlement runs asynchronously and makes up to
three attempts. On expiry (total deadline plus 60 seconds), free concurrency
and retain unconfirmed usage. Monitor balances and expiry at the service and
`gateaegis_inference_quota_remote_operations_total` at each gateway.

## Observability and verification

Look under `gateaegis_inference_` on the private metrics endpoint.
`ttft_seconds` records the first useful text or tool output seen by the
gateway. `event_interval_seconds` measures gaps between useful SSE events.
`estimated_tpot_seconds` uses the first-to-last output span and final
reported token count. `estimated_itl_seconds` needs an increase in explicit
cumulative output counts between successive outputs. Batching, hidden
tokens and downstream backpressure affect the estimates. A stream event
may contain multiple tokens. Request duration and outcomes include the
stream lifetime. Monitor `observation_limited_total`, `quota_tokens_today`,
`quota_cost_units_today` and unconfirmed usage. Avoid summing snapshots
of the same shared ledger across replicas.

```sh
cargo test --locked -p gateaegis-core --lib inference::
cargo test --locked -p gateaegis-core --test inference_gateway
cargo build --release --locked -p gateaegis
python scripts/inference_sse_probe.py --gateaegis-bin target/release/gateaegis --repeat 7
python scripts/inference_bench.py --gateaegis-bin target/release/gateaegis --mode open --rate 16 --requests 16 --concurrency 6 --workload short:32:8:3 --workload long:128:16:1 --repetitions 2 --slo-ttft-ms 500 --slo-completion-ms 1500 --output target/mock.json
```

Append `.exe` to the binary path on Windows. The SSE probe checks transport
timing against a synthetic local origin. Use the dedicated inference
benchmark for end-to-end tests with a fixed workload and SLOs.

In a seven-run Windows loopback check with global compression enabled,
the median time from first content to EOF changed from 0 to 301.31 ms.
The synthetic origin deliberately waits around 300 ms after first content.
See the [baseline](benchmarks/inference-sse-f9cf27a.csv) and
[post-change measurements](benchmarks/inference-sse-p0.csv).

The Python 3.11+ benchmark uses `--gateaegis-bin` to start a temporary
loopback gateway with a synthetic authentication service and compare it
with a direct connection to the same mock origin. This mode rejects
credentials and external endpoints. Omitting both `--gateaegis-bin` and
`--endpoint` runs the built-in mock alone. To compare
a private Chat Completions server and the example gateway on one GPU,
set `GATEWAY_BENCH_KEY` to a test credential recognized by the identity
service. This sends real requests that can incur charges.

```sh
python scripts/inference_bench.py --endpoint direct=http://127.0.0.1:8000/v1/chat/completions --endpoint gateway=http://127.0.0.1:8181/v1/chat/completions --endpoint-key-env gateway=GATEWAY_BENCH_KEY --model chat-small --gpus direct=1 --gpus gateway=1 --requests 16 --rate 4 --repetitions 2 --workload short:32:16:3 --workload long:128:64:1 --output target/comparison.json
```

Each workload specifies its label, input word count, maximum output tokens
and weight. Compare p99 and SLO-compliant requests per second by workload.
Open-loop timing starts at scheduled arrival and counts client-side shedding
against the SLO. Closed-loop mode sends new work as slots become available.
Use `--cancel-fraction 0.1 --cancel-after 0.05` to exercise disconnects.
Planned cancellations are excluded from the SLO denominator. Set
`--slo-tpot-ms` to require an estimated TPOT target. GPU counts come from
the command line. Verify device utilization and cancellation at the engine.

Before production, check every exposed path and allowed model with test
identities, match tokenizer results against the deployed engine, and verify
log redaction on each hop. Test cancellations while queued, awaiting the
engine and during generation across each deployed HTTP version. Correlate
client disconnects with scheduler removal and compute release on the model
server. Also check expiry, restart and outage accounting on the durable
backend. Evaluate short-request p99 and minimum long-request goodput under
mixed load. Round-robin admission cannot guarantee a GPU time share.
