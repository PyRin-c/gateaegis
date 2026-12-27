# Changelog

**English** | [日本語](CHANGELOG_ja.md)

All notable changes to **GateAegis** are documented in this file.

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
