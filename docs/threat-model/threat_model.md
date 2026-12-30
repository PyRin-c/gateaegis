# GateAegis Threat Model

**English** | [日本語](threat_model_ja.md)

> **Maturity Status**: Stage 2 (`v0.1.0-alpha.1` Early Public Preview). Core protocol, TLS/PQC, L4 stream proxy, uWSGI/SCGI/Memcached gateways, VOD/live video streaming optimizations & quiescent L2 cache, circuit breaking, outlier detection, sandboxed Pure-Rust WASM plugins, cache, auth, compression, observability, internal conformance, external strict `h2spec` conformance, isolated 12-target `cargo-fuzz` suite, and multi-protocol soak stability suites are implemented; multi-host Linux comparative benchmarks and independent third-party cryptographic/security audits of `QuantAegis`, `quantaegis-rustls`, and `GateAegis` are planned prior to `v1.0.0`. See [SECURITY.md](../../SECURITY.md) for full maturity definitions.

---

## 1. Scope & Security Objectives

GateAegis is a 100% Pure-Rust reverse proxy, web server, load balancer, and hierarchical HTTP cache powered by `QuantAegis` and `quantaegis-rustls`. Its core security objectives are:

1. **Memory Safety & Supply-Chain Purity (Policy B)**:
   - `#![forbid(unsafe_code)]` across all data-plane, protocol, TLS, cache, ACME, config, and CLI crates (`gateaegis-tls`, `gateaegis-core`, `gateaegis`, `benches`).
   - `#![deny(unsafe_code)]` in `gateaegis-platform` (isolating individually `// SAFETY:`-documented OS boundaries for Linux systemd FD adoption and the opt-in GNU/Linux `idle-trim` feature).
   - Zero native C/C++/ASM cryptography or compression dependencies (`openssl*`, `aws-lc*`, `ring`, `boring`, `zstd-sys`, `libz-sys`), zero `sha1`, zero `num-bigint-dig`, and zero QuantAegis/RSA `hazmat` feature propagation on all supported native server targets (Linux / Windows / macOS)—enforced by `deny.toml` and `scripts/policy_b_check.py`. *(Note: `quinn-proto 0.11` declares `ring` exclusively under `cfg(wasm32-unknown-unknown)` in `Cargo.lock`, which is never compiled on native server targets.)*
2. **Post-Quantum Cryptography Integrity**:
   - Strict policy separation across `Compatible` (edge migration), `HybridRequired` (PQ hybrid KX mandatory), and `PqcStrict` (`ML-KEM` + `ML-DSA-65/87` zero-trust mTLS).
   - No implicit downgrade from `HybridRequired` / `PqcStrict` to classical key exchange, RSA, or TLS 1.2.
   - Enforcement of negotiated TLS/QUIC parameters before any HTTP request executes.
3. **Fail-Closed Parsing & Boundary Isolation**:
   - Every external boundary (HTTP/1.1, HTTP/2, HTTP/3, QUIC, FastCGI, ACME, TOML, static filesystem, cache storage, Admin IPC) uses bounded buffers, explicit timeouts, and `#[serde(deny_unknown_fields)]`.
   - Zero secret leakage (private keys, ACME keys, bearer tokens, `Authorization`, `Cookie`, `Set-Cookie`) into logs, metrics, error bodies, or admin responses.

---

## 2. Trust Boundaries & Mitigations

### Configuration publication

Aegis Guard treats an ordinary configuration editor or Fleet publisher as a separate role from the administrator who controls the service launch definition and policy. This limits configuration changes that remove route authentication, weaken TLS or upstream verification, broaden an ordered ACL beyond its approved client or proxy ranges, or remove required audit, security events, or path masking. The same gate checks startup and serialized reloads before publication. Enforcement retains the last good generation on policy rejection.

The trust boundary includes the policy's file and directory permissions, the service manager, and the integrity of referenced trust roots, authentication data and log material. Scope selection identifies entry points by listener, normalized host and path. Backend aliases, external authentication decisions, and L4 stream listeners are outside this assessment. Strict mode rejects unknowns when rewrites or other dynamic behavior prevents a static conclusion. [Aegis Guard operations](../aegis-guard.md)

The nginx migration gate checks the serialized candidate before writing it. A manipulated, lossy, or ambiguous source can remove a protection or change the winning route. The independently controlled policy can reject the candidate. A separately trusted pre-migration baseline exposes changes in configured protections through runtime routing and ACL evaluation. Diagnostics carry fixed codes, line numbers and indexes to avoid disclosing credentials, paths, origins and log destinations. The candidate file can contain those values and requires restricted storage. Operators must verify nginx-specific behavior, baseline provenance and referenced assets before cutover. [nginx migration security](../nginx-migration-security.md)


Signed-policy mode checks Ed25519 signatures and binds the raw policy bytes to a protected policy ID, key and strictly increasing local revision floor. A deployer who replaces or replays distributed artifacts cannot override these checks through ordinary configuration or Fleet. The service rejects application destinations that overlap the policy inputs, reads administrator-owned trust and syncs its protected revision state before activation. The Fleet reload precondition binds a candidate to a verified policy and the observed startup instance. An interrupted switch across restart requires reconciliation. Stolen signing keys, host or administrative compromise, and restoration of older protected storage require operator response. [Signed policy operations](../signed-aegis-policy.md)

Managed audit journals detect missing, reordered, or altered segments and check the verified tail against an independent checkpoint. A required intent is persisted on both stores before publishing its management change. The operator investigates an unmatched intent after a crash or unavailable completion write. Keep checkpoint history outside the authority of the local journal writer. HMAC signing keys and trusted checkpoint state together define the integrity boundary. Storage denial can prevent administrative updates and startup, so the operations guide covers a separate recovery role and checks before resuming. [Audit journal operations](../audit-lifecycle.md)

Signed migration and preflight inspect the revision floor before evaluating the candidate. Activation commits the approved revision before serving. The strict preset requires both logs. Use separate destinations for durable audit records and bounded security events, and retain the independent audit pins outside the policy deployer's control. [Combined deployment workflow](../guard-deployment.md)

Live nginx comparison binds probes to designated loopback listeners and uses independent expectations for the supplied synthetic HTTP/1.1 cases. Trust the case manifest, fixture origins and HTTPS trust roots separately. Both sides can reproduce the same incorrect behavior, so the declared expectations participate in cutover approval. The report carries case positions and fixed diagnostics. [Live nginx comparison](../nginx-parity.md)

The delivery sender verifies the checkpoint-committed prefix before exporting sealed segments and sends a reduced event stream to an authenticated HTTPS receiver. Source retention and a durable spool allow retry during destination failure. Preserve independently administered vault snapshots and checkpoint pins. A sender with HMAC verification keys can sign records, so restrict its source access and keep separate authority over independent history. Delivery can lag local management decisions while a segment is open or when polling, retry, or sink capacity delays acknowledgement. [External audit delivery](../audit-delivery.md)

```text
  [Untrusted Internet]
          │  (Boundary 1: Listener / TLS / QUIC / HTTP Parser)
          ▼
  ┌───────────────────┐     (Boundary 2: TLS SNI ↔ Routing / Auth / Telemetry)
  │ GateAegis Data    │────────────────────────────────────────────────────────┐
  │ Plane (TCP / UDP) │                                                        │
  └───────┬───────────┘                                                        │
          │                                                                    ▼
          ├── (Boundary 3: Outbound Upstream / FastCGI / ACME) ──► [Backends / ACME CA]
          ├── (Boundary 4: Static Root & L1/L2 Cache Storage)  ──► [cap-std Dir / Disk L2]
          └── (Boundary 5: Isolated Admin Control Plane IPC)   ◄── [Local Operator CLI]
              (Boundary 6: Build & Dependency Supply Chain)    ◄── [Cargo.lock / deny.toml]
```

### Boundary 1: Untrusted Internet → Listener (TCP / UDP / TLS / HTTP)

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| Slowloris / connection exhaustion | Holding thousands of idle or slow-header sockets | Bounded `max_connections` semaphore, `header_read_timeout_ms`, `idle_timeout_ms`, `max_header_bytes`, `max_body_bytes` (checked on both `Content-Length` and chunked/streaming bodies). |
| PQC CPU DoS (Handshake storm) | Flooding ML-KEM / ML-DSA handshakes to starve active traffic | Two-stage Admission Control (`max_handshakes` semaphore + `tls_handshake_timeout_ms`) and optional dedicated `handshake_pool_threads` Tokio runtime isolating TCP TLS handshake CPU from active data-plane workers (HTTP/3 QUIC handshakes run on Quinn/Tokio). |
| HTTP/1.1 Request Smuggling / Desync | Duplicate `Content-Length`, simultaneous `CL`+`TE`, stacked/obfuscated `TE`, malformed framing, `Connection` header-deletion gadgets | Strict RFC 9110/9112 `validate_content_length` (rejecting duplicate/stacked/unknown `Transfer-Encoding`), Hyper strict H1 framing, raw-byte `Connection` hop-by-hop stripping with protected framing/telemetry headers. |
| HTTP/2 Rapid Reset (CVE-2023-44487) | Bursting `HEADERS` + `RST_STREAM` frames | Bounded `h2_max_concurrent_streams`, Hyper H2 reset limits (`.max_pending_accept_reset_streams(20)`), graceful `GOAWAY` drain on shutdown (separated accept-drain vs forced-cancel deadline). |
| QUIC UDP Amplification (ML-DSA flights) | Spoofed UDP source IP triggering large PQC ServerHello/Certificate flights | `quic_require_retry = true` enforces RFC 9000 Retry address validation prior to sending ServerHello/Certificate; `gateaegis check` warns when certificate flight exceeds IW10 or QUIC 3x amplification budget. |
| QUIC/TLS Policy Bypass (0-RTT / Downgrade) | Attempting 0-RTT replay or classical KX under `HybridRequired`/`PqcStrict` | 0-RTT disabled by default (`max_early_data_size = 0`); `verify_quic_connection_policy` inspects `quinn` handshake data and aborts with `PROTOCOL_VIOLATION` before serving any H3 stream. |
| HTTP/3 Pseudo-Header / Framing Injection | `Connection`/`Upgrade`/`Keep-Alive` headers or oversized bodies over H3 | Explicit RFC 9114 §4.2 forbidden header rejection, bounded H3 header-read timeout, and bounded streaming body pump enforcing `max_body_bytes` (`413`). |

### Boundary 2: TLS Termination → Routing, Auth & Telemetry

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| Credentials in diagnostics | A Rust hook formats an HTTP header map with `Debug` | Mark every `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` value sensitive during request sanitization and before response filters. The same protection applies to outbound proxy requests, final response headers and admin requests. Hooks retain access to the bytes and must avoid logging them directly. |
| HTTP/2 & HTTP/3 Connection Coalescing Bypass | Reusing a TLS connection authenticated for `a.example` to request `b.example` | `check_sni_host_coalescing` verifies both the handshake-time resolver AND the latest hot-reloaded listener resolver (without `default_cert` fallback), returning `421 Misdirected Request` on any mismatch or post-reload vhost revocation. |
| Path Canonicalization / ACL Confusion | `/%61dmin`, `/api/..;/secret`, `/api//v1`, `%2f`, `%5c`, `%00`, `\` | Single canonical RFC 3986 §6.2.2.2 normalization (`validate_and_normalize_path`) applied once before routing, ACLs, static lookup, cache keying, and upstream forwarding. |
| `Host` / `:authority` Disagreement & Open Redirect | Conflicting `:authority` and `Host`, ports mismatch, `evil?.example.com`, unbracketed IPv6 | Strict RFC 1123/5952 allowlist (`extract_and_validate_host`) enforcing exact host and port equality (`400 Bad Request`). |
| Spoofed Forwarding & PQC Headers | Untrusted client sending `X-Forwarded-For`, `Forwarded`, `Sec-GateAegis-PQC-KX`, or mixed `-`/`_` variants (`Sec-GateAegis_Pqc-Kx`, `X-Forwarded_For`) | `sanitize_incoming_headers` unconditionally strips all external `Sec-GateAegis-*` headers across all `-`/`_` separator permutations and strips forwarding headers (all `-`/`_` variants) outside validated `server.trusted_proxies` CIDRs (with IPv4-mapped IPv6 canonicalization). |
| Route-Level Abuse & Memory Exhaustion in Rate Limiter | High-cardinality spoofed headers/IPs causing unbounded state or lock failure | Fixed 32-byte SHA-256 keys, IPv6 `/64` prefix canonicalization, `max_entries` cap (`>= 64`) with non-resetting overflow bucket, O(1)-amortized ring expiration, and fail-closed rejection on poisoned lock in GCRA `RateLimiter`. |

Migrated nginx routes apply the same trusted-proxy checks before forwarding
client-supplied headers. Access rules, authentication and request hooks run
before a route's local slash redirect. Internal error-page targets apply their
own access checks. The global body limit still applies to migrated locations,
and internal routing can tighten the limit. The bounded HTTP buffers share a
process-wide budget of 128 MiB and 32 slots, with at most 64 MiB per buffer.

### Boundary 3: GateAegis → Upstreams, Application/Cache Gateways & ACME CA

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| SSRF & DNS Rebinding | Hostname resolving to `127.0.0.1`, `169.254.169.254`, RFC 1918, `fc00::/7`, or IPv4-mapped IPv6 | `SsrfPolicy` rejects private/loopback/link-local/unspecified/multicast IPs by default (`allow_private_ips = false`), pins the validated resolved IP directly into the TCP dialer (eliminating TOCTOU DNS rebinding), and enforces `allowed_cidrs` allowlists on HTTP upstreams, FastCGI/uWSGI/SCGI/Memcached `tcp:` gateways, and ACME HTTP clients. |
| Upstream TLS Downgrade / MITM | Weak upstream certificate or classical KX on internal cluster links | Explicit `trust_bundle` + `sni_server_name` + `tls_profile` (`PqcStrict` enforces `ML-KEM` + `ML-DSA-65/87` + mutual TLS); zero skip-verify escape hatches. |
| Connection Pool Stale Trust / Exhaustion | Reloaded trust bundle leaving stale pooled connections alive; slow backend exhausting sockets | Generation-tagged bounded connection pool evicting old-generation idle connections on reload, bounded `max_connections_per_endpoint` + `max_pending_requests`, and retry budget (`retry_budget_percent`) preventing retry amplification storms. |
| Gateway Path, Header & Command Injection | Escaping `document_root`, injecting `HTTP_PROXY` (httpoxy) or CGI vars via underscores, smuggling CR/LF/whitespace into Memcached ASCII `get` commands | Canonicalized path confinement inside `document_root` (FastCGI), strict segment validation, underscore/`HTTP_PROXY` stripping and NUL-byte rejection (FastCGI/uWSGI/SCGI), strict `0x21..=0x7e` Memcached key validation (`1..=250` bytes, zero whitespace/CR/LF/control bytes) + exact `\r\nEND\r\n` framing before idle pooling, and bounded gateway header/body/concurrency limits. |
| ACME TLS-ALPN-01 Isolation & Account Key Compromise | Serving TLS-ALPN-01 challenge certs on normal HTTPS traffic or exposing keys on disk | Strict sole-ALPN (`acme-tls/1`) isolation (rejected on non-challenge handshakes and disallowed on mTLS listeners), atomic `0600` key/cert writes, SSRF-guarded ACME client, and `Zeroizing` key buffers. |

### Boundary 4: Static File Serving & L1/L2 Hierarchical Cache

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| Symlink / TOCTOU Path Traversal & Windows NTFS Traps | Swapping symlinks mid-open, `..`, ADS (`file:stream`), reserved DOS names (`CON`, `NUL`) | Directory-handle capability confinement via `cap-std` (`Dir::open_ambient_dir`), explicit rejection of symlinks, `:` characters, and Windows reserved device names on all platforms. |
| Cache Poisoning / Cross-Tenant Leakage | Sharing `Set-Cookie`, `Authorization`, `Cache-Control: private` responses across collapsed waiters; `strip_prefix` or origin-change collision; unsafe-method stale reads | Cache key scopes `upstream_id + origin_fingerprint + forwarded_path + host + public_path`; non-cacheable responses (`private`, `no-store`, `Set-Cookie`, authenticated requests) NEVER populate cache and NEVER fan out via Collapsed Forwarding; RFC 9111 §4.4 unsafe-method invalidation, §4.2.3 initial `Age`/`Date`, `purge_epoch` fencing, and bounded `max_vary_variants` (`1..=32`) with `Vary: *` non-storable. |
| Disk L2 Data Exposure / Corruption | Reading plaintext cached responses on shared disk, file swapping, or crash-torn writes | Chunked 64 KiB L2 format supporting plaintext `GAP3` and optional Pure-Rust ChaCha20-Poly1305 AEAD encryption at rest (`encrypt_l2_at_rest = true`, `GAE3`, ephemeral per-start `Zeroizing` key or persistent 32-byte `l2_key_file`) with per-chunk random 96-bit nonce and explicit filename-stem + generation + chunk-index AAD binding (rejecting tampered, truncated, or swapped files); atomic temp-file write + rename; quiescent `QuiescentIoGate` + `reconcile_l2_blocking` reload/restart state machine with pre-publication durability checks; bounded `disk_max_bytes` and `max_object_bytes`. |
| Media Streaming Abuse (MP4 Atom Bombs, CMCD Amplification, Signed Cookie Bypass, MoQ Unauthorized Publish) | Malformed ISO BMFF box counts/offsets causing OOM, spoofed CMCD `nor` traversal/amplification, cross-user signed-cookie cache leakage, or unauthenticated MoQ publish | Zero-allocation ISO BMFF working-memory estimator (`estimate_mp4_working_memory_bytes`) + bounded Pure-Rust MP4 trimmer; per-client sliding-window & global semaphore caps on credential-stripped same-route CMCD `nor` prefetch; constant-time prefix HMAC-SHA256 `signed_cookie` verification marking `RouteAuthenticated` (suppressing RWW/SWR and blocking shared caching unless the origin explicitly grants `public` or `s-maxage` per RFC 9111); fail-closed MoQ (`moq-00`) namespace/mTLS/SPIFFE allowlists with bounded read/object memory budgets and hot-reload trust-fingerprint draining. |

### Boundary 5: Administrative Control Plane → Data Plane

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| Interrupted admin startup | A second process tries to start on an occupied admin address | `LoopbackToken` binds the listener and obtains its local address before publishing a token. A bind failure leaves the existing token file unchanged. |
| Unauthorized Reload / Cache Purge | Exposing `/reload` or `/cache/purge` on public listeners or world-writable IPC | Strictly isolated `AdminTransport`: Unix `0600` UDS (staged in private `0700` dir before atomic rename, refusing to unlink non-sockets), Windows local-only Named Pipe (`reject_remote_clients(true)`), or `LoopbackToken` (loopback-only TCP + CSPRNG 256-bit bearer token verified in constant time; written atomically with `0600` on Unix and inheriting parent directory NTFS ACLs on Windows — place inside an owner-only directory or prefer `windows_named_pipe` on multi-user Windows hosts). |
| Broken Reload Taking Down Traffic | Invalid config/cert, L2 wipe, or key mismatch during live reload | Full preflight validation (TOML parse, semantics, restart-only limit guards, leaf SPKI + dummy sign verification, upstream/static build BEFORE cache creation) before atomic `ArcSwap` publish; failure leaves active generation & L2 disk files untouched. Listener TLS session state & QUIC Retry token key preserved when cryptographic & transport identity are unchanged, rotated immediately when changed or forced. |

### Boundary 6: Sandboxed WASM Plugins → Host Data Plane

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| CPU Starvation / Infinite Loops | Malicious or buggy plugin spinning in an infinite loop | Pure-Rust `wasmi` interpreter offloaded via `tokio::task::spawn_blocking` with mandatory per-invocation fuel metering (`max_fuel`, bounded `1..=100_000_000`), trapping deterministically without starving Tokio async workers. |
| Linear Memory / OOM Exhaustion | Plugin issuing unbounded `memory.grow` or spawning excessive concurrent stores | Per-store `wasmi::ResourceLimiter` enforcing `max_memory_bytes` (64 KiB..=64 MiB), single memory, bounded tables, plus per-plugin `max_concurrent_invocations` semaphore. |
| Privilege Escalation & Smuggling | Unauthorized header rewriting, short-circuiting, or bypassing TLS/ACL/Auth gates | Fail-closed capability allowlist (`allowed_capabilities` defaults empty); framing/smuggling headers (`host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`) unconditionally blocked; both `on_request` and `on_response` hooks execute strictly *after* TLS/421, path normalization, ACL, Auth, and Rate-Limit gates pass (never on pre-route rejections), and exported hook ABI signatures are strictly validated at load time. |

### Boundary 7: Build & Dependency Supply Chain

| Threat | Attack Vector | GateAegis Mitigation |
|---|---|---|
| Unverified origin | A download cannot be tied to the intended build | [SEC-007](../security/release-verification.md) binds each archive to a CycloneDX inventory. Only tag-triggered signing jobs receive OIDC and attestation write permissions. Publication requires verification against the workflow, ref and commit. |
| Unintended release contents | Archive set differs from the download list or changes after checksumming | Require exactly the expected nonempty regular files, recheck SHA-256 before upload and pass only the named archives and manifest to the release CLI. These hashes check consistency and do not establish build provenance. |
| Silent Native C Crypto / Unsafe Dep Intrusion | Transitive dependency enabling `ring`, `aws-lc-rs`, `openssl-sys`, `sha1`, or `hazmat` | CI checks the resolved packages and enabled features for every native target in `deny.toml` with [the Policy B checker](../../scripts/policy_b_check.py). Each release build also checks normal and build dependencies for the selected binary with its default features. |

---

## 3. Explicit Non-Goals & Accepted Residual Risks (Pre-Audit)

- **No Independent Third-Party Audit Yet**: Cryptographic primitives (`QuantAegis`, `quantaegis-rustls`) and GateAegis protocol code have undergone internal adversarial reviews and conformance testing, but have **not yet** completed an external third-party cryptographic audit. Regulated production environments requiring formal external certification should wait for `v1.0.0` (Stage 4 Audited).
- **No Unbounded Dynamic Scripting in Data Plane**: Unbounded Lua/`njs` execution and native JIT engines are excluded from the data plane; extensibility is provided via type-safe compiled Rust (`ProxyHandler`) and fuel-/memory-/capability-bounded Pure-Rust interpreter WASM plugins (`wasmi`).
- **Side-Channel Hardening Beyond Rust Compiler Guarantees**: While `QuantAegis` and `quantaegis-rustls` use constant-time algorithms where applicable and avoid secret-dependent branches, compiler-level microarchitectural side channels (e.g., Spectre/Meltdown or LLVM codegen regressions) require continuous hardware-level validation and formal audit.
- **OS Kernel / Volumetric L3/L4 DDoS**: GateAegis mitigates L7 Slowloris, H2 Rapid Reset, PQC handshake storms, and QUIC amplification, but volumetric network-layer floods still require upstream network/BGP/XDP filtering.

---

## Fleet management

Treat writers to the [fleet store](../fleet-rollout.md) as fully trusted configuration
administrators. The store contains complete configurations. Restrict access and
protect transport, retained versions, receipts and local backups. Generation and
digest checks detect stale or mismatched publication. Treat the confirmed
startup instance, generation, and applied-file digest as private Admin data.
Protect external files and dynamic upstream state independently. A controller
uses the observations watchers have written to the store. Already issued work
can remain in flight when later publication or rollback is held. The Admin API
remains local. A readiness probe uses a preconfigured loopback endpoint.
Freshness relies on synchronized clocks and atomic receipt replacement.
A failed probe can trigger rollback, but losing a confirmed observation or
letting it expire suspends automatic rollback even during a concurrent failure.
An explicitly accepted untimed legacy receipt provides no liveness assurance.
[Fleet configuration integrity](../fleet-integrity.md)

### Distributed cache

Trust the configured HTTP shield as an origin. Only share purge directories among
nodes in the same administrative boundary. The latest record contains a purge
key or tag in plaintext, which may include query parameters. Require filesystem
access controls, coherent locks and atomic replacement. Keep the L2 directories
local. A generation gap invalidates all local entries. Never reset the head
without draining the fleet and clearing persistent entries.

### WASM lifecycle

The [plugin store](../wasm-plugins.md) and signer trust file are operator
assets. Restrict writes and use immutable versions. Signed modules still execute
under the configured fuel, memory and capability limits. HTTP and TCP share
the same invocation limit. TCP hooks only receive read access to metadata.
Revocation takes effect on a successful reload or restart.

### Gateway API and xDS

The optional [operator](../gateway-api-xds.md) trusts the API server, permitted
HTTPRoute, Gateway and Service writers, and the configured ADS control plane.
Confine ConfigMap writes to controlled namespaces. The publisher holds local
reload authority. Only mount artifacts from a trusted namespace. Restrict egress
when enabling private upstreams. Cluster status and projected volumes can lag
the data plane. Verify serving behavior after a deployment or withdrawal.

### Inference routes

The [inference profile](../../examples/gateaegis.inference.toml) trusts the
configured identity service or JWT issuer to bind callers to tenant names.
Only use a fixed tenant for a single authenticated group. Keep the model
server private and avoid unprotected alternate routes to the same pool.
Model names are exact allowlist entries. The engine must enforce the same
request interpretation and generation limits. Operators must independently
authorize tool execution, isolate model memory across trust domains, and
restrict the engine's network and filesystem access.

The optional tokenizer receives the full validated prompt. Treat it as a
processor of the same sensitive data as the inference server. Pin the model,
tokenizer and chat template together. A local token estimate cannot guarantee
an arbitrary engine's token count. The cancellation service must correlate
the gateway's request ID with the right worker and scope. A transport close
or cancellation acknowledgement alone cannot prove GPU work has stopped.
Measure the release at the engine.

Budget reservations rely on trusted upstream usage and operator-defined
prices. Restrict write access to the persistent ledger and its directory.
Use a consistent clock and configuration across processes. Keep the ledger
on a local filesystem with reliable locking. For independent hosts, allocate
disjoint shares of the total budget or use an external authority. Disable
prompt capture in the gateway, identity, tokenizer and engine logs.

The [optional selector](../inference-routing.md) relies on trusted pool membership.
An engine can bias load reports or serve a different model under the same name.
Verify model placement and pin the deployment inventory independently before admitting traffic.
Keep engine metrics private and use an authenticated transport between hosts. Missing data
allows ordinary P2C within the eligible pool. A reported model mismatch excludes the worker
until a matching sample arrives. Drain before reusing a socket. Restrict benchmark output
to operators since timings and queue depths reveal capacity.

When KV estimates are enabled, the trusted tokenizer sees the verified tenant and the
deployment revision. Limit access to resident token sequences as strictly as to prompts.
Apply tenant isolation at the engine and the inventory source. Purge entries on eviction,
restart or loss of synchronization. The gateway checks request scope, endpoint, freshness
and process identity before applying a discount to predicted prefill time. It cannot attest
residency, prevent eviction during dispatch or isolate a shared engine's cache. A false
positive may increase latency. The full count still applies to admission and quota.

## 4. Security Verification & Conformance Coverage

- **HTTP/1.1 Smuggling & Desync Corpus**: 15+ raw-wire desync, duplicate `CL`, `CL+TE`, path traversal, and spoofed-header tests (`crates/gateaegis-core/tests/conformance_harness.rs`).
- **HTTP/2 & HTTP/3 Parity & External `h2spec` Conformance**: Internal multiplexing, `:authority`/Host mismatch (`400`), SNI coalescing (`421`), Rapid Reset recovery, H1==H2==H3 byte parity, and graceful `GOAWAY` drain tests, plus external `h2spec` (v2.6.0 `-S` strict RFC mode over Pure-Rust Policy B TLS 1.3 across both `fixed_response` and `reverse_proxy` routes via [`scripts/h2spec_conformance.py`](../../scripts/h2spec_conformance.py) in CI).
- **Continuous Fuzzing (`fuzz/`)**: 12 isolated `cargo-fuzz` / libFuzzer + AddressSanitizer targets covering HTTP security normalization, TOML config, Nginx migration, PROXY protocol v1/v2, FastCGI CGI/path confinement, uWSGI/SCGI/Memcached gateway parsers, MP4/CMCD/RFC 9218/signed-cookie media parsers, cache headers, TLS `ClientHello`/JA4/`ssl_preread`, PKCS#8 PBES2, `wasmi` plugin loading, and auth parsers ([`fuzz/README.md`](../../fuzz/README.md), scheduled in `.github/workflows/fuzz.yml`).
- **Multi-Protocol Soak Stability**: Automated concurrent HTTP/1.1, HTTPS TLS 1.3, L1/L2 cache + purge, L4 TCP/UDP stream, and live hot-reload soak verification asserting zero errors and bounded RSS/FD counts ([`scripts/soak_test.py`](../../scripts/soak_test.py), smoke-tested in CI).
- **TLS & PQC Negative Matrix**: `ML-DSA-44` rejection under `PqcStrict`, RSA/TLS 1.2 opt-in isolation, QUIC `PROTOCOL_VIOLATION` on policy mismatch, and ACME `tls-alpn-01` isolation.
- **Vulnerability Reporting**: See [SECURITY.md](../../SECURITY.md).
