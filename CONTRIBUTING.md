# Contributing to GateAegis

**English** | [日本語](CONTRIBUTING_ja.md)

Thank you for your interest in GateAegis. This repository is currently at **Stage 2 (`v0.1.0-alpha.1` Early Public Preview)**.

## Alignment with the QuantAegis Ecosystem

GateAegis shares engineering and supply-chain standards with [`quantaegis`](https://github.com/PyRin-c/quantaegis) and [`quantaegis-rustls`](https://github.com/PyRin-c/quantaegis-rustls):

- **Rust Edition & MSRV**: Edition `2024`, MSRV `1.88`.
- **License**: Apache-2.0.
- **Safety Lints**: `#![forbid(unsafe_code)]` across all data-plane, protocol, TLS, cache, config, and CLI crates (with unavoidable OS-specific FFI isolated to `gateaegis-platform` under `#![deny(unsafe_code)]`), plus Clippy `all`, `pedantic`, and `deny` on `unwrap_used`, `expect_used`, and `panic`.
- **Supply Chain**: Standard builds must pass `cargo deny check` against [`deny.toml`](deny.toml) and must not pull in forbidden native C TLS/crypto backends or `hazmat` features.

## Security & Trust-Boundary Changes

When modifying protocol parsing, TLS policy defaults, caching isolation, authentication, or admin control-plane trust boundaries, update [docs/threat-model/threat_model.md](docs/threat-model/threat_model.md) and include regression tests covering both positive and negative cases.

## Standard Verification Commands

For the Python package, see [building, testing and publishing the distributions](docs/pypi.md).

Security evidence and release scripts use the Python 3.11+ standard library. Update the [requirements register](docs/security/requirements.md) when renaming tests or changing controls. The evidence command below runs the locked workspace tests and all-target Policy B check.

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path benches/Cargo.toml -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --manifest-path benches/Cargo.toml --all-targets --locked -- -D warnings
python scripts/security_evidence.py --report target/security-evidence.json
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check --locked
python -m unittest discover -s scripts -p "test_*.py"
```

For extended verification on Linux/WSL, see [`fuzz/README.md`](fuzz/README.md) (`cargo +nightly fuzz`), [`scripts/h2spec_conformance.py`](scripts/h2spec_conformance.py) (external strict `h2spec`), and [`scripts/soak_test.py`](scripts/soak_test.py) (multi-protocol stability soak).
