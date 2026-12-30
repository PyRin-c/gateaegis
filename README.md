# GateAegis

**English** | [日本語](README_ja.md)

**GateAegis** is a high-performance, memory-safe, 100% Pure-Rust web server, reverse proxy, load balancer, and hierarchical HTTP cache server—built as a modern alternative to Nginx with Cloudflare Pingora-class programmable Rust extensibility, powered by the [QuantAegis](https://github.com/PyRin-c/quantaegis) and [`quantaegis-rustls`](https://github.com/PyRin-c/quantaegis-rustls) post-quantum cryptography stack.

> **Current Status: Early Public Preview (`v0.1.0-alpha.1`, Stage 2)**
>
> GateAegis implements HTTP/1.1, HTTP/2, Pure-Rust HTTP/3 (QUIC), L4 TCP/UDP stream proxying (TLS termination & `ssl_preread` SNI/ALPN passthrough), TLS 1.3 with hybrid/strict post-quantum cryptography, declarative Nginx-style routing and migration (including `stream {}`), cluster circuit breaking and statistical outlier detection, full Pingora-class programmable Rust hooks plus custom `LoadBalancer`/`CacheStorage` injection, Pure-Rust fuel-metered sandboxed WASM plugins (`wasmi`), W-TinyLFU L1 + optional encrypted L2 HTTP/FastCGI caching, Pure-Rust edge auth and dynamic `zstd`/`br`/`gzip` compression, traffic control, PROXY protocol v1/v2, client UDS & OS socket tuning, atomic reload + systemd FD activation, lock-free Prometheus histograms/gauges, and Pure-Rust W3C TraceContext + OTLP/HTTP JSON tracing. **Independent third-party security and cryptographic audits have not yet been completed.** See [SECURITY.md](SECURITY.md) and the [Threat Model](docs/threat-model/threat_model.md) for maturity definitions and security invariants.

## Core Pillars

1. **Memory Safety & Policy B Supply-Chain Purity (Zero Native C Crypto)**:
   - `#![forbid(unsafe_code)]` across all data-plane, protocol, TLS, cache, ACME, config, and CLI crates (`gateaegis-tls`, `gateaegis-core`, `gateaegis`, `benches`), with `unwrap_used` / `expect_used` / `panic` denied by Clippy.
   - Zero OpenSSL, AWS-LC, BoringSSL, `ring`, `sha1`, `num-bigint-dig`, `zstd-sys`, `libz-sys`, or QuantAegis/RSA `hazmat` feature propagation on all supported native server targets (Linux / Windows / macOS)—enforced by [`deny.toml`](deny.toml) and native-target `cargo tree` CI checks. *(Note: `quinn-proto 0.11` declares `ring` exclusively under `cfg(wasm32-unknown-unknown)` in `Cargo.lock`; it is never compiled on native server targets.)*
2. **Post-Quantum Cryptography Ready**:
   - Seamless Nginx migration (`Compatible`: RSA/ECDSA/Ed25519/ML-DSA certs, TLS 1.3 default + opt-in safe ECDHE+AEAD TLS 1.2) with automatic RFC 10024 hybrid key exchange (`X25519MLKEM768` / `SecP256r1MLKEM768`) at the edge.
   - Zero-trust internal cluster mTLS (`PqcStrict`: `ML-KEM` + `ML-DSA-65/87` only, zero classical downgrade).
   - Pure-Rust HTTP/3 (QUIC) via `quinn-proto` cryptographic bridge with RFC 9000 Retry address validation and pre-dispatch policy enforcement.
3. **Full-Featured Nginx Alternative + Programmable Rust Library**:
   - **Protocols**: HTTP/1.1, HTTP/2 (Rapid Reset protection, `421` SNI coalescing, graceful `GOAWAY` drain, worker-bounded TLS handshake burst pacing, adaptive flow-control windows), HTTP/3 (QUIC with BBR congestion control, datagram buffer tuning, and native Media over QUIC `moq-00` ALPN pub/sub relay), L4 TCP & UDP stream proxy (plain TCP forwarding, L4 TLS termination, non-destructive `ssl_preread` SNI/ALPN passthrough, bounded UDP NAT session tracking, L4 IP ACLs, per-IP caps, structured stream JSON logs, and hot reload), WebSocket (RFC 6455 & 8441), SSE, gRPC trailers, Pure-Rust application/cache gateways (**FastCGI v1** for PHP-FPM, **uWSGI** with custom modifiers/params/chunked responses, **SCGI 1.0**, and **Memcached** ASCII with keepalive pooling, `gzip_flag`, and `404` fallback chaining), HAProxy PROXY protocol v1/v2 (inbound trusted-peer gated & outbound across L7 and L4), client Unix Domain Socket listeners, and low-level TCP socket tuning (`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`).
   - **Edge TLS/PQC & Identity**: Dual/multi-algorithm certificates per SNI host (e.g., ML-DSA-65/87 + ECDSA/Ed25519/RSA on one SNI), OCSP stapling (`ocsp_staple_file`), inbound mTLS CRL revocation (`client_auth_crl_files`), RFC 8018 PBES2 encrypted private keys (`private_key_password_file`), SPIFFE/SPIRE ML-DSA-65/87 X.509-SVID mTLS policy enforcement (inbound & outbound), non-destructive JA4 + PQC ClientHello fingerprinting, and Pure-Rust RFC 8555 ACME (`http-01`, RFC 8737 `tls-alpn-01`, and `dns-01` wildcards).
   - **Traffic, Resilience, Caching, Media Streaming & Ops**: WRR / P2C / Peak EWMA / Consistent Hashing LB (with `backup` / `down` / `slow_start`, HMAC-SHA256 sticky cookies, UDP DNS SRV discovery, and live Admin API upstream mutation), Cluster Circuit Breaker (`Closed`/`Open`/`HalfOpen` + cluster concurrency cap), Statistical Outlier Detection (rolling error-rate & relative latency-outlier ejection bounded by `max_ejection_percent`), Active & Passive health checks, SSRF / DNS-rebinding defense, RFC 9111 L1 (W-TinyLFU) + optional chunked ChaCha20-Poly1305 AEAD L2 (`GAP3`/`GAE3` direct Range reads, quiescent hot-reload reconciliation, `Always`/`MinUses`/`Never` write policies, VOD byte-range slice caching, Read-While-Writer live chunk fan-out, query normalization) HTTP/FastCGI/uWSGI/SCGI cache, media streaming features (prefix HMAC-SHA256 `signed_cookie`, media CORS/`Timing-Allow-Origin`, CTA-5004 CMCD dynamic pacing & bounded `nor` prefetch, CTA-5006 CMSD, RFC 9218 `Priority`, Pure-Rust ISO BMFF/MP4 keyframe pseudo-streaming, per-route `response_header_timeout_ms`), declarative routing (`path_exact`/`^~`/`regex`/`alias`/`try_files`/`rewrite`/`redirect`/`add_header`/`add_trailer`/`proxy_*`/`error_page`/IP ACL/`limit_conn`/`limit_rate`/`access_log`/`include`), Pure-Rust auth (`auth_basic`, `auth_jwt` + JWKS, `auth_request`, `secure_link`), `geo`/`map`/`split_clients`/`valid_referers`/`mirror`/`103 Early Hints`, `cap-std` TOCTOU-safe static files (`autoindex` HTML/JSON, multipart Range) + Pure-Rust dynamic `zstd` (`ruzstd`) / `br` / `gzip` compression + `sub_filter`, memory-bounded GCRA rate limiting, atomic zero-downtime `ArcSwap` reload (`POST /reload` & Unix `SIGHUP`), systemd socket activation (`LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`), lock-free Prometheus histograms/gauges (TTFB, cache byte hit ratio, upstream health & circuit breaker)/counters (3-way KX, stream, WASM) + Pure-Rust W3C TraceContext & OTLP/HTTP JSON span export, isolated cross-platform Admin IPC, and `gateaegis migrate nginx [--strict]` (including `stream {}`, `uwsgi_pass`, `scgi_pass`, and `memcached_pass`).
   - **Programmable Library-First Core & Sandboxed WASM Plugins**: Typed Rust lifecycle hooks ([`ProxyHandler`](crates/gateaegis-core/src/handler.rs): `new_ctx`, `early_request_filter`, `upstream_peer`, `upstream_request_filter`, `cache_key`, `cache_policy`, `handle_request`, `fail_to_proxy`, `response_filter`, `logging`) plus custom `LoadBalancer` / `CacheStorage` injection (`ServerBuilder::with_load_balancer`, `ServerBuilder::with_cache_storage`) with zero process-global side effects, alongside 100% Pure-Rust interpreter-based sandboxed WebAssembly plugins ([`wasmi`](crates/gateaegis-core/src/wasm_plugin.rs)) with deterministic instruction fuel metering, `ResourceLimiter` linear-memory caps, concurrency caps, and least-privilege capability gates.

### Operational Notes (Policy B & Reload)
- **Configuration limits and logging**: The default loader counts the root and repeated includes toward 64 MiB and 4,096 files. Library callers can use `Config::load_file_with_limits`. Nginx import accepts up to 128 nested blocks. File logging remains synchronous by default. The optional `async_file` sink requires explicit `overflow = "drop_newest"` and can drop records under sustained backpressure.
- **Optional Linux/glibc memory reclamation**: Build the CLI with `cargo build --release --locked -p gateaegis --features idle-trim` to request page reclamation after at least 32 accepted connections and 65 seconds of observed inactivity (or 15 seconds after a dynamic Brotli/gzip compression burst releasing at least 1 MiB). This experimental feature is off by default and applies only to the standalone GNU/Linux binary.
- **Explicit `trust_bundle` required for outbound HTTPS**: Under Pure-Rust Policy B (no OS CA store / `webpki-roots`), every `scheme = "https"` upstream and `https://` ACME provider must configure `trust_bundle = "/path/to/roots.pem"`.
- **Restart-only limits**: Changes to `[admin]`, listener bind topology, `[acme]` initial activation, `limits.{max_connections, max_handshakes, handshake_pool_threads}`, or `server.graceful_shutdown_timeout_ms` are explicitly rejected on hot reload (restart required). `handshake_pool_threads` offloads TCP TLS handshakes; HTTP/3 QUIC handshakes run on the Quinn/Tokio runtime.
- **Encrypted L2 cache lifetime**: Enabling `encrypt_l2_at_rest = true` uses a fresh CSPRNG 256-bit key on each cold start by default (ephemeral across restarts), or persists encrypted L2 entries across restarts when configured with a raw 32-byte `l2_key_file`. Plaintext `.cache` files are strictly rejected when `encrypt_l2_at_rest = true`.

## Quickstart

### Prebuilt Binaries

Prebuilt release archives (`x86_64`/`aarch64` Linux `gnu` & static `musl`, Apple Silicon & Intel macOS, and Windows `x86_64`) with `SHA256SUMS.txt` are published on the [GitHub Releases](https://github.com/PyRin-c/gateaegis/releases) page.

For releases after `v0.1.0-alpha.1`, [verify the signed build provenance and CycloneDX inventory](docs/security/release-verification.md) before extracting the archive. See [security requirements and CI evidence](docs/security/requirements.md) for the checks on each commit.

### Standalone CLI (From Source)

```bash
# 1. Validate & run the self-contained local quickstart immediately on a fresh clone
cargo run -p gateaegis -- check --config examples/gateaegis.quickstart.toml
cargo run --release -p gateaegis -- run --config examples/gateaegis.quickstart.toml

# 2. Validate production reference schema/semantics without local PEMs on disk
cargo run -p gateaegis -- check --syntax-only --config examples/gateaegis.production.toml

# 3. Convert an existing nginx.conf into gateaegis.toml with line-numbered diagnostics
cargo run -p gateaegis -- migrate nginx /etc/nginx/nginx.conf -o gateaegis.toml

# 4. Zero-downtime reload, live status/metrics, upstream pool control, and instant cache purge (via isolated Admin IPC)
cargo run -p gateaegis -- reload --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- status --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- upstream list --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- cache purge --config gateaegis.toml --cache edge_cache --mode prefix --key "api.example.com/v1/"
```

### Install the CLI and Python API with pip

From an active virtual environment at the repository root, build with CPython 3.11+ and Rust 1.88+.

```bash
python -m pip install .
gateaegis check --config examples/gateaegis.python.toml
gateaegis run --config examples/gateaegis.python.toml
```

This forwards traffic from `127.0.0.1:8080` to an application on `127.0.0.1:8000`. To try embedding, stop the CLI and run `python examples/python_proxy.py`. The example starts the application and proxy in one process and handles `/healthz` in a Python hook. See the [Python API guide](python/README.md) for lifecycle and reload examples.

### Library-First Programmable Proxy

See [`crates/gateaegis-core/examples/programmable_proxy.rs`](crates/gateaegis-core/examples/programmable_proxy.rs):

```bash
cargo run -p gateaegis-core --example programmable_proxy
```

## Pure-Rust Performance Highlights (Loopback Baseline)

Measured via the isolated open-loop & throughput harness ([`benches/`](benches/src/main.rs)) on 100% Pure Safe Rust (`quantaegis-rustls` Policy B, 0 errors across all scenarios):

- **HTTP/1.1 Keep-Alive (100-vhost O(1) Router)**: `73,641 RPS` (`p50 = 100 us`, `p99.9 = 276 us`)
- **HTTPS HTTP/2 (`Compatible` X25519MLKEM768+Ed25519)**: `73,687 RPS` max (`p50 = 107 us`); `53 us` open-loop p50 @ 8k RPS
- **HTTPS HTTP/2 (`PqcStrict` ML-KEM+ML-DSA-65)**: `70,649 RPS` max (`p50 = 110 us`); `50 us` open-loop p50 @ 8k RPS
- **HTTP/3 QUIC (`HybridRequired` Pure-Rust)**: `34,646 RPS` (`p50 = 219 us`, zero `ring`/`aws-lc-rs` on native targets)
- **RFC 9111 L1 Cache Hit (4 KiB, Verified `X-Cache: HIT`)**: `70,982 RPS` (`p50 = 106 us`, `p99.9 = 272 us`)
- **TLS 1.3 Cold Full Handshake (Resumption Off)**: `601 us` median / `2,125 HS/s` (`Compatible` Hybrid+Ed25519) | `870 us` median / `1,737 HS/s` (`PqcStrict` ML-KEM+ML-DSA-65)

Full methodology and tables: [Pure-Rust Baseline Benchmark Report](docs/benchmarks/pure-rust-baseline.md). For reproducible Docker-isolated comparisons against Nginx, Pingora, HAProxy, OpenResty, Envoy, Caddy, Varnish, and H2O, see [`benches/oss-comparison/`](benches/oss-comparison/README.md).

## Position in the QuantAegis Stack

```text
QuantAegis (Pure-Rust PQC primitives: ML-KEM / ML-DSA / SLH-DSA)
  └── quantaegis-rustls (Pure-Rust Policy B CryptoProvider for rustls: TLS 1.3 / safe TLS 1.2 / QUIC)
        └── GateAegis (Library-First programmable Rust core + standalone `gateaegis` binary)
```

## Documentation

- [Changelog](CHANGELOG.md)
- [Self-Contained Quickstart Configuration](examples/gateaegis.quickstart.toml)
- [Production Reference Configuration](examples/gateaegis.production.toml)
- [Programmable Proxy Example](crates/gateaegis-core/examples/programmable_proxy.rs)
- [Pure-Rust Baseline Benchmark Report](docs/benchmarks/pure-rust-baseline.md)
- [Reproducible OSS Comparison Harness](benches/oss-comparison/README.md)
- [Threat Model](docs/threat-model/threat_model.md)
- [Fuzzing Workspace (`cargo-fuzz`)](fuzz/README.md)
- [External `h2spec` Conformance Harness](scripts/h2spec_conformance.py)
- [Multi-Protocol Stability Soak Harness](scripts/soak_test.py)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

### Operations guides

- [Staged nginx migration, configuration reference, and local rehearsal (Japanese)](docs/operations/README_ja.md)
- [Inference admission, streaming deadlines, quotas and benchmarks](docs/inference.md) · [Loopback configuration](examples/gateaegis.inference.toml)
- [vLLM worker routing, comparison and rollout](docs/inference-routing.md) · [Two-worker configuration](examples/gateaegis.inference-routing.toml)
- [Estimated completion time and KV reuse](examples/gateaegis.inference-estimated.toml) · [Tokenizer adapter example](examples/inference_kv_adapter.py)
- [Connection capacity and tail latency](docs/benchmarks/connection-capacity.md)
- [Request explanations and migration replay](docs/config-inspection.md)
- [Aegis Guard configuration policy and operations](docs/aegis-guard.md)
- [Aegis Guard deployment presets](docs/aegis-presets.md)
- [Deploying Aegis Guard with signed policy, live nginx comparison, Fleet and managed audit delivery](docs/guard-deployment.md)
- [Live nginx cutover rehearsal](docs/nginx-parity.md) · [Fleet running configuration integrity](docs/fleet-integrity.md) · [External audit delivery](docs/audit-delivery.md)
- [Adaptive traffic control](docs/adaptive-traffic.md)
- [TLS inventory and PQC readiness](docs/pqc-operations.md)
- [Fleet rollout and rollback](docs/fleet-rollout.md)
- [Audit logs, security events, and log redaction](docs/security-logging.md)
- [Streaming fill, origin shield and shared purge](docs/distributed-cache.md)
- [Signed WASM plugins and TCP hooks](docs/wasm-plugins.md)
- [Gateway API controller and xDS](docs/gateway-api-xds.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
