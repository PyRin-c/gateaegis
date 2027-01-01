# Changelog

**English** | [日本語](CHANGELOG_ja.md)

All notable changes to **GateAegis** are documented in this file.

## [Unreleased]

## [0.1.1] - 2027-01-02

- Published the first Rust packages on crates.io. Use [`gateaegis-core`](https://crates.io/crates/gateaegis-core/0.1.1) for embedding, [`gateaegis`](https://crates.io/crates/gateaegis/0.1.1) for the CLI and [`gateaegis-wasm-sdk`](https://crates.io/crates/gateaegis-wasm-sdk/0.1.1) for guest plugins. The release also includes `gateaegis-tls` and `gateaegis-platform`. GateAegis remains a Stage 2 public preview.
- Added tested README examples, archive checks and a [dedicated Rust release workflow](docs/crates-io.md).

## [0.1.0] - 2026-12-30

GateAegis 0.1.0 brings fleet management, inference routing and streaming improvements to the standalone CLI. It remains a Stage 2 public preview pending independent security audits.

**Upgrading from 0.1.0-alpha.1** — Check the Rust API changes below before rebuilding. In particular, `CachedEntry::body` now uses `bytes::Bytes`. Review [watcher expiry and rollout recovery](docs/fleet-integrity.md) before upgrading Fleet nodes.

### Added
- Install the CLI and the [Python API](python/README.md) together with `python -m pip install gateaegis==0.1.0` on CPython 3.11 or later.
- Apply signed policies with [Aegis Guard](docs/guard-deployment.md), roll out configuration in [Fleet waves](docs/fleet-rollout.md) and track watcher health on each node.
- Manage site certificates, tenant access and publication windows. Inspect request routing offline with [`gateaegis explain request`](docs/operations/cli.md).
- Route traffic to HTTP/3 upstreams, coordinate [cache purges across nodes](docs/distributed-cache.md) and apply [Gateway API and xDS updates](docs/gateway-api-xds.md).
- Find examples in the [documentation index](docs/README.md) and compare 330 features in the [Japanese OSS feature map](docs/feature-map_ja.md).
- Compare live nginx and GateAegis responses against declared access, response and upstream expectations before approving a cutover candidate. [nginx parity guide](docs/nginx-parity.md)
- Verify the running single-file TOML and startup instance during Fleet rollout and re-observe settled revisions. Hold further deployment or rollback on observed drift. [Fleet integration guide](docs/fleet-integrity.md)
- Verify and deliver sealed managed audit segments to independently administered storage, redacted events to an HTTPS SIEM, and incidents to a webhook. [Audit delivery guide](docs/audit-delivery.md) · [Combined workflow](docs/guard-deployment.md)
- Inference routing now accounts for live assignments and completions between scrapes, with bounded corrections for engine pressure. The comparison tool can run a previous executable alongside the new build and P2C.
- [vLLM worker routing](docs/inference-routing.md) with observation before activation, bounded background collection, P2C fallback, and model isolation across reloads.
- [Optional completion-time scheduling](examples/gateaegis.inference-estimated.toml) learns worker prefill and decode costs separately, tracks remaining work and accepts tenant-scoped KV reuse estimates from a trusted tokenizer.
- Paired SSE comparisons with per-workload SLOs, GPU counts, raw samples and worker replacement exercises. Release SBOMs now include file digests. A deployment manifest tool checks site-specific inference assets.
- [Inference gateway profiles](docs/inference.md) for text Chat Completions, Responses, Messages and Embeddings. Profiles authorize tenant models, cap request and generation costs, schedule queued tenants in rotation, and support external token counting, cancellation and shared budget services.
- Inference completion and timing metrics, a synthetic SSE delivery probe, a load benchmark and inference guidance in request explanations and NGINX migration reports.
- A security requirements register and per-OS CI reports with commit, mapped test outcomes and Policy B results.
- Target-specific CycloneDX 1.6 inventories and tag-only GitHub attestations for build provenance and SBOMs, verified before publication.
- **VOD & Ultra-Low-Latency Live Video Streaming Optimizations (`gateaegis-core::cache`, `media`, `mp4`, `moq`, `auth`, `traffic`, `static_files`, `server`, `gateaegis-tls`)**:
  - **Transport & HTTP Tuning**: Added QUIC BBR congestion control, QUIC datagram buffer sizing and TCP listener socket buffer tuning (`SO_SNDBUF`/`SO_RCVBUF`), HTTP/2 adaptive flow-control windows and frame tuning (`Http2TuningConfig`), large-chunk static/throttled streaming, per-route `response_header_timeout_ms` overrides for LL-HLS / LL-DASH blocking playlist reloads, default media/caption MIME types, and dynamic HLS manifest compression.
  - **VOD & Live Caching**: Added zero-copy `Bytes` L1 serving, query parameter normalization (`ignore_query_params` / `keep_query_params`), cache byte-hit-ratio (measured at polled response body boundaries; proportional attribution when content-encoded) & header-ready TTFB histograms, VOD byte-range slice caching (`slice_size`) with strong `ETag` / `Content-Range` consistency guards and 1-slice async lookahead, Read-While-Writer (RWW) live chunk fan-out with bounded tail backpressure, chunked plaintext `GAP3` and ChaCha20-Poly1305 AEAD-encrypted `GAE3` L2 direct partial-range reads, and configurable L2 write policies (`Always` / `MinUses` / `Never`).
  - **Quiescent L2 Cache State Machine**: Unified L2 reconciliation (`QuiescentIoGate` + `reconcile_l2_blocking`) across startup, hot reload, and shutdown with pre-publication durability checks and fail-closed degraded reporting (`reload_config_detailed`), fully integrated with `ExternalStorageCoordinator` and programmable `CachePolicyDecision` hooks.
  - **Media Security, Intelligence & MoQ**: Added prefix-scoped HMAC-SHA256 signed streaming cookies (`signed_cookie`) with optional IP binding and `RouteAuthenticated` marking (unconditionally suppressing RWW/SWR and blocking shared caching unless the origin explicitly grants `public` or `s-maxage` per RFC 9111), media CORS / `Timing-Allow-Origin` presets, CTA-5004 CMCD parsing with dynamic bitrate pacing and bounded `nor` prefetch, CTA-5006 CMSD headers, RFC 9218 `Priority` derivation, Pure Safe Rust ISO BMFF / MP4 keyframe pseudo-streaming (`?start=` / `?end=`), and native Media over QUIC (`moq-00` ALPN) pub/sub relay with namespace / mTLS / SPIFFE authorization.
  - **Fuzzing & Benchmarks**: Added a 12th `cargo-fuzz` target (`fuzz/fuzz_targets/media_parsers.rs`) covering MP4, CMCD, RFC 9218, signed streaming cookies, and query normalization, plus an 8-scenario release benchmark example (`crates/gateaegis-core/examples/video_streaming_bench.rs`).

### Changed
- Check the resolved Cargo packages and features for every native target in `deny.toml` and for each release binary.
- Validate the release archive list and recheck SHA-256 before uploading the named assets.
- **Rust API Migration Notes (`gateaegis-core` library consumers; TOML configs remain backwards-compatible via `serde` defaults)**:
  - `CachedEntry::body` changed from `Vec<u8>` to `bytes::Bytes` for zero-copy L1 serving (`Bytes::from(vec)` when constructing entries directly).
  - TOML `serde` defaults for new fields: `CacheConfig.read_while_writer` defaults to `true`, `CacheConfig.l2_write_policy` defaults to `CacheL2WritePolicy::Always`, `ListenerConfig.http2` / `UpstreamConfig.http2` default to `Http2TuningConfig::default()`, and `ListenerConfig.quic` defaults to `QuicTransportTuning::default()`.
  - Direct Rust struct literals must now supply the new fields (`CacheConfig` does not implement `Default` — add `read_while_writer: true` and `l2_write_policy: CacheL2WritePolicy::Always`; `UpstreamRuntimeSpec` added `http2: Http2TuningConfig::default()`; `HierarchicalCacheSpec`, `ListenerConfig`, and `UpstreamConfig` implement `Default` so `..HierarchicalCacheSpec::default()` / `..ListenerConfig::default()` / `..UpstreamConfig::default()` remain valid).

### Fixed
- Fleet rechecks prior waves through commit and requests rollback on late readiness failures when integrity permits. Watchers renew timestamped receipts. Expired observations block progress and clear current acceptance. [Rollout and upgrade guidance](docs/fleet-integrity.md)
- Preserve the outcome and generation of audited local reloads when a journal write fails. [Fleet integration guide](docs/fleet-integrity.md)
- Compare complete nginx and GateAegis responses across transfer framing and use the same diagnostic codes in text and JSON. [nginx parity guide](docs/nginx-parity.md)
- Retry live checkpoint contention, clear recovered spool pressure, refresh credentials between delivery polls, and finish active receipts on shutdown. [Audit delivery guide](docs/audit-delivery.md)
- Ordinary proxy responses marked `text/event-stream` now skip dynamic compression and body substitution so early events can reach the client before EOF.
- Preserve the current loopback admin token file when the new listener cannot bind.
- Mask credential and cookie header values in Rust `Debug` output, including repeated headers. Forwarding preserves their bytes and order.

## [0.1.0-alpha.1] - 2026-12-28

### Added
- **Multi-Target Prebuilt GitHub Releases (`.github/workflows/release.yml`)**:
  - Automated SHA-pinned release workflow building and smoke-testing standalone `gateaegis` binaries for `x86_64`/`aarch64` Linux (`gnu` and static `musl`), `aarch64`/`x86_64` macOS, and `x86_64` Windows with Policy B supply-chain verification and `SHA256SUMS.txt`.
- **L4 TCP & UDP Stream Proxy (`gateaegis-core::stream`, `gateaegis-tls::parse_client_hello_preread`)**:
  - Declarative `[[stream_upstreams]]` and `[[stream_listeners]]` supporting plain TCP forwarding, L4 TLS 1.3 termination (`Compatible` / `HybridRequired` / `PqcStrict` + mTLS/CRL), non-destructive TLS `ClientHello` SNI (exact & wildcard) & ALPN passthrough (`ssl_preread` with verbatim byte replay), and UDP datagram forwarding with a memory-bounded NAT session table and idle reaper.
  - L4 IP/CIDR ACLs, per-listener & per-IP concurrency caps, inbound (trusted-proxy gated) and outbound HAProxy PROXY protocol v1/v2, SSRF validation, structured JSON stream session logging, Prometheus stream counters, atomic hot reload of stream routes/ACLs/TLS, and `gateaegis migrate nginx` conversion for Nginx `stream {}` blocks.
- **Advanced Resilience (`gateaegis-core::lb`, `proxy`, `metrics`)**:
  - Cluster-wide Circuit Breaker (`Closed` / `Open` / `HalfOpen`, sliding-window error-rate trip, fast `503` rejection, cluster concurrency cap, Prometheus gauge & Admin `GET /upstreams` visibility).
  - Per-endpoint Statistical Outlier Detection (sliding-window error-rate and relative peer-median latency-outlier ejection bounded by `max_ejection_percent`).
- **Full Pingora-Class `ProxyHandler` Hooks & Custom Component Injection (`gateaegis-core::handler`, `server`, `lb`, `cache`)**:
  - Added defaulted `upstream_peer`, `upstream_request_filter`, `cache_key`, `cache_policy`, and `fail_to_proxy` lifecycle hooks on `ProxyHandler` (preserving RFC 9111 non-cacheable security invariants).
  - Added `ServerBuilder::with_load_balancer` (with `SelectedEndpoint::new_external`) and `ServerBuilder::with_cache_storage` preserving injected `LoadBalancer` and `CacheStorage` implementations across hot reloads.
- **Pure-Rust Sandboxed WASM Plugins (`gateaegis-core::wasm_plugin`)**:
  - 100% Pure-Rust `wasmi` interpreter-based `[wasm_plugins.<id>]` request/response plugin runtime (`#![forbid(unsafe_code)]`, zero JIT / W^X pages, zero C dependencies) with deterministic fuel metering, `ResourceLimiter` linear-memory & table caps, bounded concurrent invocations, explicit least-privilege capabilities (`read_request`, `mutate_request_headers`, `mutate_response_headers`, `short_circuit_response`), framing-header protection, fail-closed/fail-open error handling, Prometheus telemetry, and hot reload.
- **Continuous Fuzzing (`fuzz/`, `.github/workflows/fuzz.yml`)**:
  - Added an isolated 11-target `cargo-fuzz` / libFuzzer + AddressSanitizer workspace covering HTTP security normalization, TOML config parsing/validation, Nginx migration, PROXY protocol v1/v2, FastCGI CGI/path confinement, HTTP cache headers, TLS `ClientHello`/JA4/`ssl_preread`, PKCS#8 PBES2 decryption, `wasmi` plugin loading, auth parsers, and uWSGI/SCGI/Memcached gateway parsers.
- **Pure-Rust uWSGI, SCGI 1.0, and Memcached Gateways (`gateaegis-core::gateway`, `config`, `server`, `migrate_nginx`)**:
  - Added declarative `[[uwsgi_upstreams]]`, `[[scgi_upstreams]]`, and `[[memcached_upstreams]]` plus `RouteAction::{Uwsgi, Scgi, Memcached}` with SSRF IP pinning, underscore/`HTTP_PROXY` (httpoxy) header hygiene, bounded response headers/bodies (including chunked uWSGI transfer encoding), optional RFC 9111 L1/L2 caching (`Uwsgi` / `Scgi`) with reload-scoped origin fingerprints, Memcached ASCII command-injection defense, bounded idle keepalive pooling with transparent stale-socket redial, `gzip_flag` (`Content-Encoding: gzip`), `404` miss `error_page` fallback chaining, and `gateaegis migrate nginx` translation (`uwsgi_pass`/`uwsgi_param`/`uwsgi_modifier*`/`uwsgi_cache*`, `scgi_pass`/`scgi_param`/`scgi_cache*`, `memcached_pass`/`memcached_gzip_flag`/`set $memcached_key`).
- **External HTTP/2 Conformance & Multi-Protocol Soak Harnesses (`scripts/h2spec_conformance.py`, `scripts/soak_test.py`, `.github/workflows/ci.yml`)**:
  - Added automated external `h2spec` (v2.6.0, standard and `-S` strict RFC mode over Pure-Rust Policy B TLS 1.3) covering both `fixed_response` and `reverse_proxy` routes and wired into GitHub Actions CI.
  - Added a multi-protocol stability soak harness exercising concurrent HTTP/1.1, HTTPS TLS 1.3, L1/L2 caching + live purge, L4 TCP/UDP streams, and live hot reloads with zero-error and RSS/FD-bound assertions.

### Changed
- **Cryptographic Stack Upgrade (`quantaegis-rustls 0.1.0-alpha.3` & QuantAegis `0.3.1`)**:
  - Upgraded `quantaegis-rustls` from `0.1.0-alpha.2` to `0.1.0-alpha.3` and QuantAegis PQC primitives (`quantaegis-core`, `quantaegis-ml-dsa`, `quantaegis-ml-kem`, `quantaegis-sha3`) from `0.3.0` to `0.3.1`, bringing reduced buffer copies/allocations/stack usage and zeroized FIPS hash/SHAKE intermediate hardening.

### Fixed
- **HTTP/2 Tail Latency Under TLS 1.3 PQC Handshake Bursts (`gateaegis-core::server`)**:
  - Split inline TLS handshakes with `tokio_rustls::LazyConfigAcceptor` so concurrent `ClientHello` reads run within `max_handshakes` without extra crypto serialization while the synchronous in-memory PQC crypto step is paced to runtime worker count with cooperative yielding (plus listener accept-burst yielding), reducing Docker 1-vCPU HTTPS HTTP/2 `h2_4k_2000` p99 tail latency under VU ramp bursts from `4.34 ms` to `1.09 ms` (`-74.9%`) without regressing cold handshake throughput.
- **HTTP/2 `FixedResponse` Request Stream Draining (`gateaegis-core::body`, `server`)**:
  - Added zero-buffering `RequestBody::drain` and drained unread HTTP/2 request streams before completing `FixedResponse` routes so `h2` strictly enforces RFC 9113 §5.1/§8.1.2 `Content-Length`, trailer pseudo-header, and stream-state rules (`h2spec --strict` 147/147 pass across both fixed-response and reverse-proxy paths) as well as `max_body_bytes` (`413`).
- **Cross-Platform `upstream_pool` Test Determinism**:
  - Raised the `/too-big-head` integration test payload from 72 KiB to 96 KiB for deterministic rejection above Hyper's 64 KiB read buffer cap across Linux, macOS, and Windows.

## [0.1.0-alpha.0] - 2026-12-27 (Early Public Preview)

Initial public preview across the 4-crate Pure-Rust workspace (`gateaegis-tls`, `gateaegis-platform`, `gateaegis-core`, `gateaegis`) plus isolated `benches/` and `benches/oss-comparison/` benchmark suites.

### Added
- **Pure-Rust Policy B TLS, PQC & Identity (`gateaegis-tls`)**:
  - Published crates.io `quantaegis-rustls 0.1.0-alpha.2` integration supporting `Compatible` (edge hybrid PQ KX + opt-in safe ECDHE+AEAD TLS 1.2 + opt-in Pure-Rust RSA `2048..=4096` signing), `HybridRequired`, and `PqcStrict` (`ML-KEM` + `ML-DSA-65/87` mTLS).
  - Multi-host SNI certificate table (`SniCertTable`, `GateAegisCertResolver`) with dual/multi-algorithm certificates per SNI host, OCSP stapling (`ocsp_staple_file`), inbound mTLS CRL revocation (`client_auth_crl_files`), RFC 8018 PBES2 encrypted private keys (`private_key_password_file`), SPIFFE/SPIRE ML-DSA-65/87 X.509-SVID verification, non-destructive JA4 + PQC ClientHello fingerprinting, leaf SPKI pairwise signing preflight verification, IW10 & QUIC amplification flight diagnostics, and RFC 8737 `tls-alpn-01` sole-ALPN isolation.
  - 100% Pure-Rust QUIC cryptographic bridge (`quinn-proto` + `aes-gcm` + HMAC-SHA256 + RFC 9001 Retry Integrity Tag + pre-dispatch `verify_quic_connection_policy`) with zero `ring` / `aws-lc-rs` on native Linux/Windows/macOS targets.
- **Library-First Programmable Core (`gateaegis-core`)**:
  - Pingora-style `ProxyHandler` trait (`new_ctx`, `early_request_filter`, `handle_request`, `response_filter`, `logging`) with zero process-global mutation and runnable embedding example (`examples/programmable_proxy.rs`).
  - HTTP/1.1, HTTP/2 (Rapid Reset limits, `421` SNI/`:authority` coalescing across hot reloads, graceful `GOAWAY` drain), Pure-Rust HTTP/3 (QUIC), HAProxy PROXY protocol v1/v2 (inbound trusted-peer gated & outbound), client Unix Domain Socket listeners, and low-level TCP socket tuning (`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`).
  - Reverse proxy with 4 LB algorithms (`WeightedRr`, `P2cLeastRequests`, `PeakEwma`, `ConsistentHash`) plus `backup`/`down`/`slow_start`, HMAC-SHA256 sticky cookies, UDP DNS SRV discovery, live Admin API upstream mutation, concurrent active health probes, generation-aware bounded H1/H2 pooling with vectored write delegation, absolute attempt/gRPC deadlines, retry budget, SSRF/DNS-rebinding defense, WebSocket (RFC 6455 & 8441), SSE, gRPC trailers, and Pure-Rust FastCGI v1 (PHP-FPM) with adaptive lookahead.
  - RFC 9111 W-TinyLFU L1 (memory) + L2 (disk, optional ephemeral or persistent `l2_key_file` ChaCha20-Poly1305 AEAD with explicit AAD binding) hierarchical HTTP & FastCGI cache with non-shared-safe Collapsed Forwarding, `Vary`/`Accept-Encoding` normalization, `304` merge, `GET`-only `Range` (`206`), `cache_rules`, and exact/prefix/tag Purge.
  - Declarative Nginx-compatible web operations: `path_exact`, `^~`, bounded linear-time regex routing, `alias`, `try_files`, `rewrite`, `redirect`, `add_header`/`add_trailer`/`expires`, `proxy_*`, custom `error_page`, IP ACLs, `limit_conn`/`limit_rate`, `geo`/`map`/`split_clients`/`valid_referers`/`mirror`/`103 Early Hints`, Pure-Rust auth (`auth_basic`, `auth_jwt` + JWKS, `auth_request`, `secure_link`), Pure-Rust bounded dynamic compression (`zstd` via `ruzstd`, `br`, `gzip`) + `sub_filter`, and capability-confined (`cap-std`) static file serving (`autoindex` HTML/JSON, custom MIME, multipart Range).
  - Memory-bounded GCRA rate limiting (IPv6 `/64`, non-resetting overflow bucket, fail-closed lock-poison policy) and bounded cumulative config loader limits (64 MiB / 4,096 files default).
  - Pure-Rust RFC 8555 ACME (`http-01`, `tls-alpn-01`, and `dns-01` wildcards) with ES256 JWS, cert+key pairing verification, and atomic bundle persistence.
  - Structured access logging (synchronous default + explicit opt-in bounded `async_file` sink), lock-free Prometheus histograms/3-way KX/upstream health gauges, and Pure-Rust W3C TraceContext + OTLP/HTTP JSON span export.
  - Atomic zero-downtime `ArcSwap` reload (`POST /reload` & Unix `SIGHUP`), systemd socket activation (`LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`), and isolated cross-platform Admin IPC (`LoopbackToken`, Unix `0600` UDS, Windows local-only Named Pipe) + typed `AdminClient`.
- **Standalone CLI (`gateaegis`)**:
  - Subcommands: `run`, `check [--syntax-only]`, `migrate nginx [--strict]`, `reload [--force-ticket-rotation]`, `status [--raw-metrics]`, `upstream`, `cache purge`, and `version`.
  - Optional Linux/glibc `idle-trim` feature (`--features idle-trim`) for post-inactivity allocator page reclamation.
- **Verification, Benchmarks & Supply Chain**:
  - Comprehensive unit, integration, smuggling/desync, H2/H3 parity, auth, cache, FastCGI, ACME, edge TLS/PQC, and upstream pool test suites; isolated Pure-Rust benchmark suite (`benches/`) and Docker-based multi-suite OSS comparison harness (`benches/oss-comparison/`); Threat Model, Quickstart & Production TOML examples, native-target `deny.toml`, SHA-pinned GitHub Actions CI, and standalone `cargo package` builds.
