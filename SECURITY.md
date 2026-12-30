# Security Policy

**English** | [日本語](SECURITY_ja.md)

## Maturity & Production Readiness Status

> **Current Maturity: Stage 2 (`v0.1.0-alpha.1` Early Public Preview)**
>
> GateAegis implements a 100% Pure-Rust Policy B TLS/QUIC/ACME stack (dual certificates per host, OCSP stapling, mTLS CRL revocation, PBES2 encrypted keys, SPIFFE/SPIRE ML-DSA-65/87 mTLS, ACME `http-01`/`tls-alpn-01`/`dns-01`, JA4 + PQC fingerprinting), HTTP/1.1–3 reverse proxy, L4 TCP/UDP stream proxy (TLS termination & `ssl_preread` SNI/ALPN passthrough), Pure-Rust FastCGI/uWSGI/SCGI/Memcached gateways, PROXY protocol v1/v2, client UDS & low-level TCP socket tuning, `SIGHUP` + systemd socket activation, LB (with cluster circuit breaking, statistical outlier detection, live Admin API mutation, and DNS SRV), W-TinyLFU L1 + strict encrypted L2 HTTP/FastCGI/uWSGI/SCGI cache, Pure-Rust auth (`auth_basic` / `auth_jwt` / `auth_request` / `secure_link`), Pure-Rust dynamic `zstd`/`br`/`gzip` + `sub_filter`, declarative Nginx web operations, full Pingora-class Rust hooks + sandboxed Pure-Rust `wasmi` WASM plugins, lock-free Prometheus histograms/gauges + Pure-Rust W3C TraceContext / OTLP JSON tracing, Nginx migration tool, internal HTTP smuggling/H2/H3 conformance tests, external `h2spec` strict RFC conformance, isolated 12-target `cargo-fuzz` suite, multi-protocol stability soak testing, and open-loop Pure-Rust benchmarks.
>
> **Important Disclosure**: Neither GateAegis nor its upstream cryptographic dependencies (`quantaegis`, `quantaegis-rustls`) have completed an independent third-party cryptographic/security audit or FIPS 140-3 CMVP validation. Multi-host Linux comparative benchmarks, public API freeze, and independent third-party audits are planned ahead of `v1.0.0`.

| Stage | Label | Meaning |
| :--- | :--- | :--- |
| **Stage 0** | `design` | Architecture, threat model, and upstream integration design |
| **Stage 1** | `experimental` | Core TLS 1.3 / safe TLS 1.2 / HTTP 1.1–3 / proxy / LB / cache / FastCGI implementation passing interop tests |
| **Stage 2** (Current) | `preview / hardened` | Feature-complete public preview (`v0.1.x` Pre-Audit Preview) with internal & external `h2spec` conformance, `cargo-fuzz` suite, soak testing, and Policy B supply-chain gates |
| **Stage 3** | `pre-audit` | Public library & config APIs frozen, multi-host Linux benchmarks complete, independent security audit underway |
| **Stage 4** | `audited` | Independent third-party security & cryptographic audit completed and critical/high findings resolved (`>= 1.0.0`) |

## Core Security Invariants

- **Memory safety**: All data-plane, protocol, TLS, cache, configuration, and CLI crates enforce `#![forbid(unsafe_code)]`, with Clippy `unwrap_used`, `expect_used`, and `panic` denied. Any unavoidable OS-specific FFI (such as Linux FD passing or optional `idle-trim`) is strictly isolated to `gateaegis-platform` (`#![deny(unsafe_code)]` with dedicated safety proofs and review).
- **Pure-Rust Policy B supply chain**: Standard builds integrate `quantaegis-rustls` (Policy B) and Pure-Rust crates (`ruzstd`, `brotli`, `flate2/rust_backend`, `p256`, `p384`, `ed25519-dalek`, `rsa`, `regex`), strictly forbidding native C TLS/crypto/compression backends (`openssl`, `openssl-sys`, `boring`, `boring-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `zstd-sys`, `libz-sys`), `sha1`, `num-bigint-dig`, and `hazmat` feature propagation (`quantaegis-sdk` / `quantaegis-hybrid` / `rsa`) via `deny.toml` and CI dependency inspection. HTTP/3 uses a Pure-Rust `quinn-proto` cryptographic bridge rather than `quinn`'s native-crypto features.
- **Fail-closed TLS & migration boundaries**:
  - TLS 1.3 is the default and recommended protocol. Opt-in TLS 1.2 (for Nginx migration under `compatible` only) is strictly restricted to forward-secret ECDHE + AEAD cipher suites (no CBC, SHA-1, RC4, 3DES, or static RSA key exchange).
  - Opt-in Pure-Rust RSA server signing (`2048..=4096` bits) is permitted only under `AllowClassical` (`compatible` / `hybrid_required`) and is strictly rejected under `pqc_strict`.
  - `hybrid_required` and `pqc_strict` are TLS 1.3-only, forbid implicit downgrades, and enforce fail-closed validation.
- **Proxy & cache isolation**: SNI / `Host` / `:authority` mismatches across security policies return `421 Misdirected Request`; collapsed cache forwarding never shares uncacheable (`private`, `no-store`, `Set-Cookie`) responses; upstream DNS resolution blocks private/link-local IPs by default unless explicitly permitted; static file serving uses capability-based opens (`cap-std`).
- **Secret hygiene**: Private keys, ACME account keys, TLS session secrets, `Authorization`, `Cookie`, and `Set-Cookie` headers are never emitted to standard/debug logs, metrics, traces, or admin status responses.

## Verification records

The [requirements register](docs/security/requirements.md) links controls to their implementation and CI checks. The [release guide](docs/security/release-verification.md) explains how to verify signed provenance and compare an archive's signed SBOM with the published inventory.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report findings privately via [GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/gateaegis/security/advisories/new).
