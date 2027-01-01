# gateaegis-platform

OS integration for [GateAegis](https://github.com/PyRin-c/gateaegis).
This crate handles listener socket options, admin IPC, shutdown and reload
signals, and Linux systemd socket activation. Applications embedding the
server can usually depend on [gateaegis-core](https://crates.io/crates/gateaegis-core) alone.

**Stage 2 public preview.** Independent audits are pending. See the
[security policy](https://github.com/PyRin-c/gateaegis/blob/main/SECURITY.md).

Use `cargo add gateaegis-platform` for direct access to the OS helpers.
Call the listener helper inside a Tokio runtime with I/O enabled.

```rust
use gateaegis_platform::{SocketOptionsConfig, bind_tcp_listener_with_options};

async fn listen() -> std::io::Result<()> {
    let addr = ([127, 0, 0, 1], 0).into();
    let listener = bind_tcp_listener_with_options(addr, &SocketOptionsConfig::default())?;
    println!("{}", listener.local_addr()?);
    Ok(())
}
```

The optional `idle-trim` feature exposes process-wide heap trimming on
Linux with glibc. Rust 1.88 or later · Apache-2.0
