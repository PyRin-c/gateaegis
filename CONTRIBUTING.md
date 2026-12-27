# Contributing to GateAegis

**English** | [日本語](CONTRIBUTING_ja.md)

Thank you for your interest in GateAegis. This repository is currently at **Stage 2 (`v0.1.0-alpha.0` Early Public Preview)**.

## Alignment with the QuantAegis Ecosystem

GateAegis shares engineering and supply-chain standards with [`quantaegis`](https://github.com/PyRin-c/quantaegis) and [`quantaegis-rustls`](https://github.com/PyRin-c/quantaegis-rustls):

- **Rust Edition & MSRV**: Edition `2024`, MSRV `1.88`.
- **License**: Apache-2.0.
- **Safety Lints**: `#![forbid(unsafe_code)]` across all data-plane, protocol, TLS, cache, config, and CLI crates (with unavoidable OS-specific FFI isolated to `gateaegis-platform` under `#![deny(unsafe_code)]`), plus Clippy `all`, `pedantic`, and `deny` on `unwrap_used`, `expect_used`, and `panic`.
- **Supply Chain**: Standard builds must pass `cargo deny check` against [`deny.toml`](deny.toml) and must not pull in forbidden native C TLS/crypto backends or `hazmat` features.

## Security & Trust-Boundary Changes

When modifying protocol parsing, TLS policy defaults, caching isolation, authentication, or admin control-plane trust boundaries, update [docs/threat-model/threat_model.md](docs/threat-model/threat_model.md) and include regression tests covering both positive and negative cases.

## Standard Verification Commands

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path benches/Cargo.toml -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --manifest-path benches/Cargo.toml --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check --locked
```
