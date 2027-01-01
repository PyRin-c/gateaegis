# GateAegis CLI

Run a standalone web server, reverse proxy, load balancer and HTTP cache.
For an embedded Rust server and request hooks, use
[gateaegis-core](https://crates.io/crates/gateaegis-core).

**Stage 2 public preview.** Independent audits of GateAegis and its
cryptographic dependencies are pending. Read the
[security policy](https://github.com/PyRin-c/gateaegis/blob/main/SECURITY.md).

## Try a local HTTP server

Install the CLI with Rust 1.88 or later and a native linker.

```sh
cargo install gateaegis --locked
```

Save the following as `gateaegis.toml`.

```toml
[[listeners]]
id = "web"
bind = "127.0.0.1:8080"
protocol = "http"

[[routes]]
listener = "web"
host = "*"
path_exact = "/healthz"

[routes.action]
type = "fixed_response"
status = 200
body = "ok\n"
```

```sh
gateaegis check --config gateaegis.toml
gateaegis run --config gateaegis.toml
```

Run `curl -i http://127.0.0.1:8080/healthz` in a second terminal. Expect
HTTP 200 and the body `ok`. Press Ctrl+C to stop the server.

[CLI guide](https://github.com/PyRin-c/gateaegis/blob/main/docs/operations/cli.md) ·
[Configuration examples](https://github.com/PyRin-c/gateaegis/tree/main/examples) ·
[Prebuilt binaries](https://github.com/PyRin-c/gateaegis/releases)

Apache-2.0. The included `LICENSE-webpki-roots` covers the bundled trust roots.
