# gateaegis-tls

GateAegis uses this library to select TLS policies, resolve certificates by
SNI and integrate QUIC with `quantaegis-rustls`. For the programmable server,
start with [gateaegis-core](https://crates.io/crates/gateaegis-core).

**Stage 2 public preview.** Independent security and cryptographic audits are
pending. See the [security policy](https://github.com/PyRin-c/gateaegis/blob/main/SECURITY.md)
and [TLS operations guide](https://github.com/PyRin-c/gateaegis/blob/main/docs/pqc-operations.md).

Add the library with `cargo add gateaegis-tls`. Validate a profile before
constructing the transport configuration.

```rust
use gateaegis_tls::{TlsPolicySpec, TlsProfileKind};

let profile = TlsPolicySpec {
    policy: TlsProfileKind::HybridRequired,
    ..Default::default()
};
assert!(profile.to_tcp_policy().is_ok());
```

Rust 1.88 or later · Apache-2.0
