# From a fixed response to a reverse proxy

**English** | [日本語](cli_ja.md) · [Documentation](../README.md) · [Quickstart](../../README.md#quickstart)

First inspect a route offline, then query the running server. Finally, use the same HTTP port to reach a local application through GateAegis.

Run the commands from the repository root with the CLI from this checkout. Build it with `cargo build --locked -p gateaegis`. Use `./target/debug/gateaegis` for `gateaegis` below, or `./target/debug/gateaegis.exe` on Windows.

**Release `v0.1.0-alpha.1`** predates `explain request`. If you use this archive, run the [quickstart](../../README.md#quickstart) and skip to step 2, substituting `./gateaegis` from the extracted directory. Step 3 uses additional files from the repository.

## 1. Inspect a route before startup

```sh
gateaegis explain request --config examples/gateaegis.quickstart.toml --host localhost --path /healthz
```

Look for `route: healthz` and `action: fixed_response status=200`. The `explain request` command makes no network requests. To check that the listener actually responds, run the [quickstart](../../README.md#quickstart) and use `curl`.

## 2. Inspect the running configuration

Leave the quickstart running and open a second terminal in **the same working directory**.

```sh
gateaegis status --config examples/gateaegis.quickstart.toml
gateaegis status --raw-metrics --config examples/gateaegis.quickstart.toml
gateaegis upstream list --config examples/gateaegis.quickstart.toml
```

- `status` reports the active configuration generation. Add `--raw-metrics` for Prometheus metrics.
- Expect `(no upstreams configured)`. GateAegis answers `/healthz` itself, so this probe tells you nothing about backend availability.
- The admin commands connect to `127.0.0.1:19099` as specified in `[admin]`. If authentication fails, check the working directory and read permissions on `.gateaegis-quickstart-admin.token`. Keep its contents private.

To rehearse a reload locally, run `check` and proceed only if it succeeds.

```sh
gateaegis check --config examples/gateaegis.quickstart.toml
gateaegis reload --config examples/gateaegis.quickstart.toml
gateaegis status --config examples/gateaegis.quickstart.toml
```

Confirm that `generation` increased and `/healthz` still responds. Stop the server with `Ctrl+C` before reusing port 8080 in the next example.

## 3. Forward requests to a local app

The `proxy` route in the [proxy example](../../examples/gateaegis.python.toml) forwards traffic from port 8080 to the `app` upstream on port 8000. The Python extension is optional.

**Terminal 1** · Serve the [sample page](../../examples/operations/www/docs/index.html) using the Python standard library. Skip this step if you already have an app on `127.0.0.1:8000`.

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory examples/operations/www/docs
```

**Terminal 2** · Validate the configuration, look for `proxy upstream=app` in the route explanation and start GateAegis.

```sh
gateaegis check --config examples/gateaegis.python.toml
gateaegis explain request --config examples/gateaegis.python.toml --host localhost --path /
gateaegis run --config examples/gateaegis.python.toml
```

**Terminal 3** · Compare the responses. In Windows PowerShell, use `curl.exe`.

```sh
curl -i http://127.0.0.1:8000/
curl -i http://127.0.0.1:8080/
```

Both requests should return `200 OK` with `GateAegis 運用資料` in the sample page. If port 8000 fails, check the app first. If only port 8080 fails, inspect the listener and route. This configuration omits `[admin]`, so the admin commands above are unavailable. Use `Ctrl+C` to stop each process you started.

## 4. Prepare a deployment configuration

The [production example](../../examples/gateaegis.production.toml) assumes you will provision certificates, keys and directories for your environment.

```sh
gateaegis check --syntax-only --config examples/gateaegis.production.toml
```

`--syntax-only` validates syntax and configuration semantics while skipping disk preflight. Run a full `check` on the actual configuration on the deployment host. Review the [configuration diff and replay](../config-inspection.md) before deployment.

| Change | What to check before scheduling a reload |
| --- | --- |
| Listeners and admin API | Adding or removing listeners, changing addresses, protocols, HTTP/3 socket activation, socket options or `[admin]` requires a restart. |
| Capacity | `max_connections`, `max_handshakes` and `handshake_pool_threads` in `[limits]` and `server.graceful_shutdown_timeout_ms` are fixed at startup. The handshake pool handles TCP TLS. QUIC handshakes run on Quinn/Tokio. |
| Logging and inference | Restart to change audit or security log settings, toggle inference or change inference `max_in_flight`, `max_pending`, `ledger_path` or `quota_service`. |
| HTTPS and ACME | Provide a trusted CA PEM file in `trust_bundle` for HTTPS upstreams and HTTPS ACME providers. Enabling ACME when it was off at startup requires a restart. [TLS inventory](../pqc-operations.md) |
| Encrypted disk cache | With `encrypt_l2_at_rest = true`, GateAegis rejects plaintext cache files. By default each cold start generates a fresh key. To read entries across restarts, configure `l2_key_file` with the same 32 raw bytes. [Distributed cache](../distributed-cache.md) |

### Limits and operational notes

- **Configuration files.** By default the loader allows 64 MiB and 4,096 files, counting the root and repeated includes. The include depth limit is 16. Rust callers can set loading limits with `Config::load_file_with_limits`. The nginx importer accepts up to 128 nested blocks.
- **File logging.** Writes are synchronous by default. The optional `async_file` sink requires explicit `overflow = "drop_newest"` and can drop new records if the writer falls behind. [Log settings (Japanese)](configuration_ja.md#アクセスログ)
- **Cache purges.** `cache purge` changes live cache contents. Verify the configuration, cache ID and key, then use `gateaegis cache purge --help` to choose the scope (`exact`, `prefix` or `tag`). The quickstart has no cache.
- **Memory reclamation.** The standalone GNU/Linux CLI offers an experimental option, disabled by default. Build with `cargo build --release --locked -p gateaegis --features idle-trim` to request page reclamation after at least 32 accepted connections and 65 seconds of inactivity, or 15 seconds of inactivity after a Brotli or gzip compression burst releases at least 1 MiB.

[Configuration reference (Japanese)](configuration_ja.md) · [Cutover and recovery (Japanese)](README_ja.md) · [Fleet rollout](../fleet-rollout.md)
