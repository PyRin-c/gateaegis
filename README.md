# <img src="assets/banner.svg" alt="GateAegis — Pure Rust web server, reverse proxy and load balancer" width="100%" />

**English** | [日本語](README_ja.md) · [Documentation](docs/README.md) · [Feature map (Japanese)](docs/feature-map_ja.md) · [Releases](https://github.com/PyRin-c/gateaegis/releases) · [Changelog](CHANGELOG.md)

**GateAegis** is a Rust web server and reverse proxy with load balancing, HTTP caching and post-quantum TLS support. It serves static files and proxies HTTP/1.1 through HTTP/3, TCP and UDP. Run it as a standalone CLI with a TOML file or embed it in a Rust or Python application.

> **v0.1.x · Early Public Preview (Stage 2)** · GateAegis and its cryptographic dependencies have yet to complete an independent security audit. Review the [security policy](SECURITY.md) and [threat model](docs/threat-model/threat_model.md).

## Quickstart

The [local example](examples/gateaegis.quickstart.toml) returns a fixed response without certificates or a backend application. It uses `127.0.0.1:8080` for HTTP and `127.0.0.1:19099` for administration. Choose one way to start it.

**Prebuilt binary** · Download a [release](https://github.com/PyRin-c/gateaegis/releases) for Linux, macOS or Windows. Check the [supported targets](.github/release-targets.json) and [verification instructions](docs/security/release-verification.md) before extracting the archive. Run these commands in the extracted directory. On Windows, use `./gateaegis.exe`.

```sh
./gateaegis check --config examples/gateaegis.quickstart.toml
./gateaegis run --config examples/gateaegis.quickstart.toml
```

**Install from [crates.io](https://crates.io/crates/gateaegis)** · With Rust 1.88 or later and a linker, install the CLI and run it from the directory containing the example configuration.

```sh
cargo install gateaegis --locked
gateaegis check --config examples/gateaegis.quickstart.toml
gateaegis run --config examples/gateaegis.quickstart.toml
```

**Source build** · With Rust 1.88 or later and Cargo installed, run these commands at the repository root.

```sh
cargo run --locked -p gateaegis -- check --config examples/gateaegis.quickstart.toml
cargo run --locked -p gateaegis -- run --config examples/gateaegis.quickstart.toml
```

**Check the response** in a second terminal while the server is running. In Windows PowerShell, use `curl.exe`.

```sh
curl -i http://127.0.0.1:8080/healthz
```

Expect `200 OK` and the body `ok`. You can also [open the endpoint in a browser](http://127.0.0.1:8080/healthz). Press `Ctrl+C` in the server terminal to stop it.

## Embed GateAegis in Rust

Add [`gateaegis-core`](https://crates.io/crates/gateaegis-core) to your Tokio application to serve requests with your own Rust handlers.

```sh
cargo add gateaegis-core
```

Start with the [minimal server](crates/gateaegis-core/README.md) and [API documentation](https://docs.rs/gateaegis-core/). To try a complete handler from the repository root, run the example below.

```sh
cargo run --locked -p gateaegis-core --example programmable_proxy
```

Open the printed loopback URL. The [handler](crates/gateaegis-core/examples/programmable_proxy.rs) adds a response header and returns `403` for `/pq-only` over plain HTTP. Press Ctrl+C to stop.

For WebAssembly guest plugins, use [`cargo add gateaegis-wasm-sdk`](https://crates.io/crates/gateaegis-wasm-sdk).

## What to try next

| Goal | Start here |
| --- | --- |
| Forward requests to a local app | [From a fixed response to a reverse proxy](docs/operations/cli.md) · [Example configuration](examples/gateaegis.python.toml) |
| Migrate from nginx | [Inspect the conversion](docs/config-inspection.md#migrating-nginx) · [Compare live responses](docs/nginx-parity.md) |
| Configure HTTPS and caching | [Production configuration](examples/gateaegis.production.toml) · [TLS inventory and post-quantum migration](docs/pqc-operations.md) |
| Serve inference APIs | [Model access and quotas](docs/inference.md) · [Route to vLLM workers](docs/inference-routing.md) |
| Deploy a configuration across nodes | [Aegis Guard](docs/guard-deployment.md) · [Fleet rollout](docs/fleet-rollout.md) · [Watcher health and configuration integrity](docs/fleet-integrity.md) |
| Embed or extend GateAegis | [Rust example](crates/gateaegis-core/examples/programmable_proxy.rs) · [Python installation and API](python/README.md) · [WASM plugins](docs/wasm-plugins.md) |

## Compare features and performance

<details>
<summary>Protocols, integrations and controls</summary>

| Area | Capabilities |
| --- | --- |
| HTTP and streaming | HTTP/2, HTTP/3 over QUIC, WebSocket, SSE, gRPC trailers, byte ranges, MP4 seeking and Media over QUIC |
| TCP and UDP | TLS termination, SNI/ALPN passthrough, PROXY protocol v1/v2, Unix sockets and per-IP limits |
| Web applications | Static files, rewrites, FastCGI, uWSGI, SCGI, Memcached, gzip, Brotli and Zstandard |
| Identity | ACME, mutual TLS, SPIFFE, Basic authentication, JWT with JWKS and external authorization |
| Upstream health | Weighted round robin, P2C, Peak EWMA, consistent hashing, active and passive health checks, circuit breakers and outlier detection |
| Cache | W-TinyLFU in memory, optional encrypted disk storage, request collapsing, streaming fill and shared purge |
| Operations | Atomic configuration reloads, isolated admin endpoints, Prometheus metrics, W3C Trace Context and OTLP export |
| Extensions | Typed Rust hooks, custom load balancers and cache stores, Python embedding and signed WASM plugins |

</details>

The [feature map (Japanese)](docs/feature-map_ja.md) compares GateAegis with seven open-source alternatives. Select a ○ to inspect its source. Download the [offline HTML](docs/feature-map_ja.html) and open it in a browser to search or compare two products.

The [loopback report](docs/benchmarks/pure-rust-baseline.md) includes throughput and latency measurements with the client and server on one machine. Use the [comparison harness (Japanese)](benches/oss-comparison/README.md) to run common workloads against other servers.

[All guides and examples](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Apache License 2.0](LICENSE)
