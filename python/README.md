# GateAegis for Python

**English** | [日本語](README_ja.md)

From an active virtual environment in the repository root, run the following commands. Building from source requires CPython 3.11+, Rust 1.88+ and a linker. Installing a matching prebuilt wheel needs no Rust toolchain.

```sh
python -m pip install .
gateaegis --version
gateaegis check --config examples/gateaegis.python.toml
```

The wheel installs the standalone Rust CLI and an importable extension backed by the same GateAegis core. Neither requires nginx.

## Run the CLI

With an HTTP app on `127.0.0.1:8000`, start the proxy in the foreground.

```sh
gateaegis run --config examples/gateaegis.python.toml
```

Requests to `http://127.0.0.1:8080/` now reach the app. Press Ctrl+C to stop. To migrate nginx configuration, review the diagnostics from `gateaegis migrate nginx nginx.conf -o gateaegis.toml` and validate the converted configuration.

## Embed the proxy

Stop the CLI before running the [self-contained example](../examples/python_proxy.py) with `python examples/python_proxy.py`. The app and proxy share a process and communicate over loopback HTTP. You can keep using your own application server.

```python
from gateaegis import Response, Server, Upstream, proxy_config

config = proxy_config(8000)  # 127.0.0.1:8080 → 127.0.0.1:8000
config["upstreams"].append({
    "id": "preview",
    "allowed_cidrs": ["127.0.0.1/32"],
    "endpoints": [{"addr": "127.0.0.1:8001"}],
})

def dispatch(request):
    if request.path == "/healthz":
        return Response(200, "ok\n")
    if request.path.startswith("/preview/"):
        return Upstream("preview")
    return None

with Server(config, on_request=dispatch) as server:
    print(server.addresses["http"])
    input("Press Enter to stop\n")
```

You can also use `Server("examples/gateaegis.python.toml", on_request=dispatch)`. Add the `preview` upstream to the TOML file to use that branch of the example.

### Lifecycle

- `start()` returns the instance once the listeners are bound. Each instance owns a background Tokio runtime. Embedding leaves Python signal handlers alone.
- `server.running` reports the lifecycle state. While running, `server.addresses` maps HTTP(S) listener IDs to address pairs. Use `bind="127.0.0.1:0"` to request an available port.
- `server.reload()` re-reads the TOML file and its includes or snapshots the current contents of the original dict. Use JSON-compatible data in dicts and file mode for `include`. Reload returns the new generation. Validation errors preserve the previous configuration. Inspect `server.generation` for the active generation. Changing bind addresses requires a restart.
- `stop()` closes listeners and drains requests within the configured grace period. Use `with` for cleanup even on exceptions. Serialize lifecycle calls outside request hooks.
- In an asyncio app, use `await asyncio.to_thread(server.start)` at startup and `await asyncio.to_thread(server.stop)` at shutdown. Avoid binding the same port in multiple app workers.

### Request hooks

With no hook, the data path stays in Rust. Supply a short, thread-safe synchronous `on_request` callback. Up to 16 callbacks may run concurrently per instance. Already running Python code can outlive the shutdown deadline.

- Inspect `request.method`, `host`, normalized `path`, `query`, `route_id` and `headers`. Headers are a list of lowercase name and byte value pairs. Request bodies stay in Rust.
- Return `None` to continue, `Response(status, body)` for a UTF-8 text reply or, on proxy routes, `Upstream("id")` to choose a configured upstream.
- Exceptions and invalid returns are reported to `sys.unraisablehook`. The proxy sends a generic HTTP 500 and skips forwarding.
- The Rust `ProxyHandler` dispatch rules apply. Fixed responses and redirects bypass the hook. Use declarative policies for access controls covering all routes. Inference routes cannot be combined with a hook.

## Tests

In the environment containing the installed wheel, run `python -m unittest discover -s python/tests -v` from the repository root.
