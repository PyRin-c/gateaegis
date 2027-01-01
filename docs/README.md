# GateAegis documentation

**English** | [日本語](README_ja.md) · [Project overview](../README.md) · [Changelog](../CHANGELOG.md) · [All examples](../examples/)

**First run** · [Start a local server](../README.md#quickstart) → [Forward requests to an app](operations/cli.md) → [Inspect a route or compare configurations](config-inspection.md).

**Evaluating GateAegis** · The [feature map (Japanese)](feature-map_ja.md) links to evidence and limitations for each feature. Download the [offline HTML](feature-map_ja.html) to filter by product, including Pingora, or show only differences.

[Serving traffic](#serving-traffic) · [nginx migration](#nginx-migration) · [Inference](#inference) · [Deployment and audit](#deployment-and-audit) · [Embedding](#embedding) · [Verification](#verification)

## Serving traffic

| Goal | Guides and examples |
| --- | --- |
| Configure listeners, routes, authentication and limits | [Configuration reference (Japanese)](operations/configuration_ja.md) · [Request explanations and configuration diffs](config-inspection.md) · [Multi-site example](../examples/operations/gateaegis.toml) |
| Serve static sites, SPAs, APIs and PHP | [Site recipes (Japanese)](operations/README_ja.md#サイト別の設定) · [Static files](../examples/operations/sites.toml) · [API](../examples/operations/api.toml) · [PHP-FPM](../examples/operations/php.toml) |
| Set up HTTPS, HTTP/3, ACME and mTLS | [Production TOML](../examples/gateaegis.production.toml) · [TLS inventory and post-quantum migration](pqc-operations.md) |
| Balance traffic and share cached responses | [Adaptive upstream limits](adaptive-traffic.md) · [Streaming fill, origin shields and distributed purge](distributed-cache.md) |
| Start, reload and recover a service | [Admin commands and restart requirements](operations/cli.md) · [systemd and recovery (Japanese)](operations/README_ja.md) · [Service unit](../examples/operations/gateaegis.service) |
| Publish Kubernetes routes | [Gateway API and xDS](gateway-api-xds.md) · [Validate and publish an HTTPRoute](gateway-publishing.md) · [Python companion](../operator/) |

For local HTTPS sites, device enrollment, revocation and renewal, start with `gateaegis site --help`. For separate customer sites, see `gateaegis site tenant --help`.

## nginx migration

1. Define the expected response, authentication, upstream and rollback conditions for each site. See the [staged migration guide (Japanese)](operations/README_ja.md).
2. [Convert and replay requests](config-inspection.md#migrating-nginx) and review the diagnostics from `migrate nginx --strict`. Use the [migration security guide](nginx-migration-security.md) and [example policy and baseline](../examples/nginx-security/) to check which protections would change.
3. [Compare live responses](nginx-parity.md) for both allowed and rejected requests using the [example cases](../examples/nginx-parity/). Successful conversion and validation alone cannot establish equivalent behavior.
4. Rehearse the cutover and record the outcome. The [local rehearsal](operations/rehearsal_ja.md), [site acceptance guide](operations/nginx-p2_ja.md) and [checklist](operations/nginx-p2-checklist.csv) are in Japanese.

<details>
<summary>Try the migration diagnostics without running nginx</summary>

Run this command from the repository root with the [v0.1.0 CLI](operations/cli.md) and the [static site example](../examples/operations/migrate-static.nginx.conf). Without `--output`, the command prints a report and writes no TOML.

```sh
gateaegis migrate nginx --strict examples/operations/migrate-static.nginx.conf --json
```

In this example, `status` is `ok` while `nginx_semantics` is `nginx_runtime_not_verified`. Check which virtual server nginx actually selects in a separate live comparison.

</details>

## Inference

| Goal | Guide | Example |
| --- | --- | --- |
| Set model access, authentication, budgets and streaming deadlines | [Inference gateway](inference.md) | [Loopback configuration](../examples/gateaegis.inference.toml) |
| Observe vLLM workers before routing requests | [Worker selection and rollout](inference-routing.md) | [Two workers](../examples/gateaegis.inference-routing.toml) |
| Evaluate completion time and KV reuse | [Estimated completion scheduling](inference-routing.md#scheduling-by-estimated-completion-time) | [Scheduling configuration](../examples/gateaegis.inference-estimated.toml) · [Tokenizer adapter](../examples/inference_kv_adapter.py) |

## Deployment and audit

The [end-to-end deployment guide](guard-deployment.md) covers live nginx comparison, policy approval, rollout and delivery of audit records.

| Goal | Guides and examples |
| --- | --- |
| Enforce common requirements across applications | [Aegis Guard](aegis-guard.md) · [Presets](aegis-presets.md) · [Policy signatures and trusted keys](signed-aegis-policy.md) |
| Deploy to a few nodes first and roll back if needed | [Fleet rollout](fleet-rollout.md) · [Example plan](../examples/fleet-integrity.plan.toml) |
| Detect lost contact or configuration drift | [Watcher expiry and recovery](fleet-integrity.md) · [Node configuration](../examples/fleet-integrity.node.toml) · [Candidate](../examples/fleet-integrity.candidate.toml) |
| Record, verify and export audit events | [Logging and redaction](security-logging.md) · [Retention and rotation](audit-lifecycle.md) · [External delivery](audit-delivery.md) |

In `fleet status`, `freshness` tells you how recently the watcher reported and `receipt.ok` tells you whether the observation succeeded. Check both even after a rollout has completed.

## Embedding

| Goal | Guides and examples |
| --- | --- |
| Modify requests and responses in Rust | [Minimal server](../crates/gateaegis-core/README.md) · [Runnable example](../crates/gateaegis-core/examples/programmable_proxy.rs) · [ProxyHandler](../crates/gateaegis-core/src/handler.rs) · [Custom load balancer and cache storage](../crates/gateaegis-core/src/server.rs) |
| Start the proxy from Python | [Installation and Python API](../python/README.md) · [Run the app and proxy in one process](../examples/python_proxy.py) |
| Extend HTTP and TCP with WASM | [Sign, install and roll back plugins](wasm-plugins.md) · [Rust SDK](../crates/gateaegis-wasm-sdk/) · [Runtime limits](../crates/gateaegis-core/src/wasm_plugin.rs) |

Run the Rust example from the repository root with `cargo run --locked -p gateaegis-core --example programmable_proxy`.

## Verification

Each report describes its own revision and test environment. Use the guides above for current procedures.

| Question | Evidence and tools |
| --- | --- |
| How do I verify a release or review security controls? | [Release verification](security/release-verification.md) · [Security policy](../SECURITY.md) · [Threat model](threat-model/threat_model.md) · [Requirements and tests](security/requirements.md) |
| Which nginx cases were tested? (Japanese) | [Test history](nginx-compatibility/README_ja.md#検証記録の一覧) · [Final audit](nginx-compatibility/final-audit/README_ja.md) · [Follow-up acceptance results](nginx-compatibility/final-audit/acceptance_ja.md) |
| Where can I reproduce performance measurements? | [Loopback baseline](benchmarks/pure-rust-baseline.md) · [Benchmark code](../benches/src/main.rs) · [Connection capacity](benchmarks/connection-capacity.md) · [OSS comparisons (Japanese)](../benches/oss-comparison/README.md) |
| How did inference routing behave under load? (Japanese) | [Initial assessment](inference-gateway-assessment_ja.md) · [Load and upgrades](benchmarks/inference-p1_ja.md) · [Routing](benchmarks/inference-routing_ja.md) · [Completion time and KV reuse](benchmarks/inference-estimated_ja.md) |
| How do I contribute and test changes? | [Contributing](../CONTRIBUTING.md) · [Dependency policy](../deny.toml) · [Fuzzing](../fuzz/README.md) · [h2spec](../scripts/h2spec_conformance.py) · [Soak tests](../scripts/soak_test.py) |
| How do I publish packages? | [crates.io](crates-io.md) · [PyPI](pypi.md) |

For TLS and QUIC, GateAegis uses the [QuantAegis](https://github.com/PyRin-c/quantaegis) cryptographic implementation through the [quantaegis-rustls](https://github.com/PyRin-c/quantaegis-rustls) Policy B provider.
