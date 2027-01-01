# gateaegis-wasm-sdk

Write guest logic for [GateAegis](https://github.com/PyRin-c/gateaegis)
WebAssembly plugins. This `no_std` crate has no dependencies. It provides
typed request, response and TCP stream contexts with bounded field access.

**Stage 2 public preview.** Independent audits are pending. Review the
[security policy](https://github.com/PyRin-c/gateaegis/blob/main/SECURITY.md).

Add the SDK with `cargo add gateaegis-wasm-sdk`. For example, an HTTP request
hook can answer a health check when its host grants the required capabilities.

```rust
use gateaegis_wasm_sdk::{Error, Host, RequestContext, MAX_FIELD_BYTES};

fn health<H: Host>(host: &H) -> Result<(), Error> {
    let request = RequestContext::new(host);
    let mut path = [0; MAX_FIELD_BYTES];
    let len = request.path(&mut path)?;
    if &path[..len] == b"/healthz" {
        request.respond(200, b"ok\n")?;
    }
    Ok(())
}
```

Supply the ABI bindings that implement `Host` and export the hooks from
your guest module. The [plugin guide](https://github.com/PyRin-c/gateaegis/blob/main/docs/wasm-plugins.md)
describes capabilities, signing, installation and rollback.

Rust 1.88 or later · Apache-2.0
