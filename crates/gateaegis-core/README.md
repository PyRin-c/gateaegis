# gateaegis-core

Embed GateAegis in a Rust application. Use `ServerBuilder` to start a server
on your Tokio runtime and `ProxyHandler` to customize each request. You can
also supply your own load balancer and cache storage. The library leaves the
process logger, default rustls provider and exit handling to the application.

**Stage 2 public preview.** GateAegis and its cryptographic dependencies
are awaiting independent audits. Read the [security policy](https://github.com/PyRin-c/gateaegis/blob/main/SECURITY.md).

## Serve a request from Rust

Start a binary project with Rust 1.88 or later. In `Cargo.toml`, use these dependencies.

```toml
[dependencies]
gateaegis-core = "0.1.1"
http = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
```

Put this in `src/main.rs`. The listener uses a free loopback port.

```rust,no_run
use gateaegis_core::config::{ListenerConfig, RouteConfig};
use gateaegis_core::handler::BoxFuture;
use gateaegis_core::{
    Config, ConnectionInfo, GateBody, ProxyHandler, RequestBody, RequestMeta, ServerBuilder,
};
use http::{Request, Response};

struct Hello;

impl ProxyHandler for Hello {
    type Ctx = ();

    fn new_ctx(&self) {}

    fn handle_request<'a>(
        &'a self, _: &'a ConnectionInfo, meta: &'a RequestMeta,
        _: &'a mut (), _: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let message = format!("Hello from {}\n", meta.normalized_path);
            Response::new(GateBody::full(message))
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config {
        listeners: vec![ListenerConfig {
            id: "web".into(),
            bind: "127.0.0.1:0".parse()?,
            ..Default::default()
        }],
        routes: vec![RouteConfig {
            listener: "web".into(),
            host: "*".into(),
            path_prefix: Some("/".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = ServerBuilder::new(config).with_handler(Hello).build()?.start().await?;
    println!("http://{}/hello", server.bound_listeners()[0].local_addr);
    tokio::signal::ctrl_c().await?;
    server.shutdown_gracefully().await?;
    Ok(())
}
```

Run `cargo run`, open the printed URL and expect `Hello from /hello`. Press
Ctrl+C to drain the server. The default route action calls your handler.
Fixed responses and HTTPS redirects run before the handler hooks.

The [programmable proxy example](https://github.com/PyRin-c/gateaegis/blob/main/crates/gateaegis-core/examples/programmable_proxy.rs)
adds per-request state, early rejection, response headers and access logging.
See the [project](https://github.com/PyRin-c/gateaegis) for CLI and Python usage.

During the preview, compatible fixes and additions use patch releases.
Breaking Rust API changes move to a new minor version. Use `..Default::default()`
for optional configuration fields. Licensed under Apache-2.0.
