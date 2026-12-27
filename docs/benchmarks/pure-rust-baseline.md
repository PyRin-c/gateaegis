# GateAegis Pure-Rust Performance Benchmark Report

**English** | [日本語](pure-rust-baseline_ja.md)

This report records the reproducible release-mode loopback benchmarks for **GateAegis** running on 100% Pure Safe Rust (`quantaegis-rustls` Policy B, `#![forbid(unsafe_code)]`, zero native C cryptography or compression).

## Test Methodology

- **Harness**: Isolated benchmark crate [`benches/`](../../benches/src/main.rs) (excluded from the main workspace so benchmark dependencies never pollute production builds).
- **Coordinated Omission Defense**: Includes true open-loop paced HTTP/2 workloads (8,000 RPS target, scheduled arrival timestamps measured independently of service completion, with yield-assisted sub-ms pacing to eliminate OS timer quantization) alongside unthrottled concurrent max-throughput runs.
- **Cryptography Stack**: `quantaegis-rustls` Policy B (Pure-Rust ML-KEM-768/1024, ML-DSA-65, X25519, Ed25519, AES-GCM/ChaCha20-Poly1305) — zero OpenSSL, AWS-LC, BoringSSL, or `ring`.
- **Environment**: Windows (x86_64), `rustc 1.100.1`, `--release` profile, loopback (`127.0.0.1`) with client and server sharing the same machine.

### How to Reproduce

```bash
cd benches
cargo run --release
```

---

## Pure-Rust Hot-Path Optimizations

1. **O(1) Listener & Host Routing Index (`RouteTable`)**: Replaced linear route scans with per-listener exact-host and single-label wildcard `HashMap` indexes, eliminating O(N) scaling across 100+ virtual hosts.
2. **Pre-Compiled `FixedResponse` Payloads**: Pre-validated `StatusCode`, shared O(1)-clone `Bytes`, and pre-parsed `HeaderValue` built at route compilation time.
3. **Zero-Alloc Dispatch Fast Paths (`server.rs`, `http_sec.rs`, `proxy.rs`)**:
   - Borrowed `MatchedRoute<'a>` (`Cow<'a, str>` `forwarded_path`), executing rate limits, `FixedResponse`, and `RedirectHttps` before allocating `RequestMeta` or cloning `RouteAction`.
   - Skip `rewrite_uri_path` when `parts.uri.path() == normalized_path`.
   - Skip percent-decoding loop when `!path.contains('%')`.
   - Zero-alloc fast paths in `sanitize_incoming_headers` and `copy_end_to_end_headers` when `Connection` or spoofed `Sec-GateAegis-*` headers are absent.

---

## Results (Release Mode, Verified Bodies & Guaranteed-Cold Full Handshakes, 0 Errors)

> Every scenario verifies exact HTTP status, full response body bytes, normal stream termination, and (for L1 Cache) `X-Cache: HIT` with `origin_hits == 1` over a true 4,096-byte payload. Note: client and server share the same loopback host; isolated multi-host Linux comparisons are planned separately.

| Scenario | Requests | Throughput (RPS / HS/s) | p50 (us) | p95 (us) | p99 (us) | p99.9 (us) | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| **HTTP/1.1 Keep-Alive (100-vhost Router)** | 20,000 | **73,641 RPS** | 100 | 171 | 212 | 276 | 0 |
| **HTTPS H2 Open-Loop 8k/s (`Compatible` X25519MLKEM768+Ed25519)** | 4,000 | **7,988 RPS** | 53 | 110 | 170 | 434 | 0 |
| **HTTPS H2 Max-Throughput (`Compatible` X25519MLKEM768+Ed25519)** | 16,000 | **73,687 RPS** | 107 | 150 | 172 | 301 | 0 |
| **HTTPS H2 Open-Loop 8k/s (`PqcStrict` ML-KEM+ML-DSA-65)** | 4,000 | **7,987 RPS** | 50 | 87 | 158 | 501 | 0 |
| **HTTPS H2 Max-Throughput (`PqcStrict` ML-KEM+ML-DSA-65)** | 16,000 | **70,649 RPS** | 110 | 161 | 189 | 323 | 0 |
| **HTTP/3 QUIC (`HybridRequired` Pure-Rust)** | 2,000 | **34,646 RPS** | 219 | 370 | 483 | 625 | 0 |
| **RFC 9111 L1 Cache Hit (4 KiB, Verified)** | 12,000 | **70,982 RPS** | 106 | 168 | 206 | 272 | 0 |
| **TLS 1.3 Cold Full HS (`Compatible` Hybrid+Ed25519, Resumption Off)** | 200 | **2,125 HS/s** | 601 | 1,931 | 14,562 | 21,089 | 0 |
| **TLS 1.3 Cold Full HS (`PqcStrict` ML-KEM+ML-DSA-65, Resumption Off)** | 120 | **1,737 HS/s** | 870 | 1,561 | 22,536 | 24,626 | 0 |

### Before vs. After Hot-Path Optimization Highlights

| Metric | Pre-Optimization | Post-Optimization (Verified) | Delta |
|---|---:|---:|---:|
| **HTTP/1.1 100-vhost Router** | 70,087 RPS (p99.9 379 us) | **73,641 RPS** (p99.9 276 us) | **+5.1% RPS**, **-27.2% p99.9** |
| **RFC 9111 L1 Cache Hit (4 KiB)** | 69,398 RPS (p99.9 381 us) | **70,982 RPS** (p99.9 272 us) | **+2.3% RPS**, **-28.6% p99.9** |
| **HTTPS H2 Open-Loop 8k/s (`PqcStrict` vs `Compatible`)** | — | **50 us vs 53 us p50** | **~0% steady-state PQC penalty** |

## Key Engineering Takeaways

1. **Near-Zero Steady-State PQC Penalty**: Once a TLS 1.3 session is established, `PqcStrict` (`ML-KEM` + `ML-DSA-65`) sustains **70,649 RPS** max throughput and **50 us** open-loop p50 latency—on par with `Compatible` (**73,687 RPS**, **53 us** p50).
2. **Sub-Millisecond Pure-Rust Cold PQC Handshakes**: With client session resumption explicitly disabled (`Resumption::disabled()`), cold full TLS 1.3 handshakes complete in **601 us** median (`Compatible` X25519MLKEM768+Ed25519, **2,125 HS/s**) and **870 us** median (`PqcStrict` ML-KEM+ML-DSA-65, **1,737 HS/s**) in 100% safe Pure Rust. For handshake-heavy edge loads, enable `limits.handshake_pool_threads > 0` to isolate TCP TLS handshake CPU from data-plane workers.
3. **Pure-Rust HTTP/3 Without `ring` / `aws-lc-rs`**: The `quinn-proto` Pure-Rust cryptographic bridge sustains **34,646 RPS** with **219 us** p50 latency over hybrid post-quantum QUIC.
4. **Next Benchmarking Step (Multi-Host Linux Lab)**: Multi-host Linux comparative benchmarks against Nginx (OpenSSL 3.5+ with `keepalive`) and Pingora using `wrk2` / `oha --rate` over 10GbE+ NICs, publishing raw latency histograms and RSS/CPU profiles. For Docker-isolated comparative workloads on a single host, see [`benches/oss-comparison/`](../../benches/oss-comparison/README.md).

## Stability Soak & External Conformance Snapshot (Linux / WSL2 Release Build)

- **Multi-Protocol 60-Second Soak ([`scripts/soak_test.py`](../../scripts/soak_test.py))**: **599,500** total concurrent operations across HTTP/1.1 reverse proxy (`2,694`), RFC 9111 L1/L2 cache (`578,913`), HTTPS TLS 1.3 (`1,346`), L4 TCP stream (`10,707`), L4 UDP NAT stream (`5,830`), and `10` verified admin operations (5 live zero-downtime hot reloads verified via updated response generation headers + 5 dedicated-key exact cache purges removing `5` entries and verified `MISS -> HIT -> purge -> MISS`) — **0 errors**, all workers exited cleanly, peak RSS **17,632 KiB** (+844 KiB from warmup to post-load settle), FD count **23 -> 18** after settle, graceful shutdown exit code `0` (observed within this 60-second run).
- **External `h2spec` v2.6.0 (`-S` Strict RFC Mode over TLS 1.3, [`scripts/h2spec_conformance.py`](../../scripts/h2spec_conformance.py))**: **147 / 147 passed (0 failed)** on both `fixed_response` (`/`) and `reverse_proxy` (`/proxy`) routes.
- **Continuous `cargo-fuzz` + ASan ([`fuzz/`](../../fuzz/README.md))**: **15,911,209** total executions across all 10 isolated parser/boundary targets — **0 crashes, 0 panics, 0 invariant violations**.
