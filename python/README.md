# GateAegis for Python

**English** | [日本語](https://github.com/PyRin-c/gateaegis/blob/v0.1.0/python/README_ja.md)

Install the CLI and Python API in an active virtual environment with CPython 3.11 or later. A matching wheel includes both components and needs no Rust toolchain.

```sh
python -m pip install --only-binary=:all: gateaegis==0.1.0
gateaegis --version
```

GateAegis is a Stage 2 public preview. Independent security audits are pending. See the [security policy](https://github.com/PyRin-c/gateaegis/blob/v0.1.0/SECURITY.md).

Run the examples below from the [v0.1.0 source tree](https://github.com/PyRin-c/gateaegis/tree/v0.1.0). To build from source, run `python -m pip install .` there with Rust 1.88 or later and a linker.

```sh
gateaegis check --config examples/gateaegis.python.toml
```

## Run the CLI

With an HTTP app on `127.0.0.1:8000`, start the proxy in the foreground.

```sh
gateaegis run --config examples/gateaegis.python.toml
```

Requests to `http://127.0.0.1:8080/` now reach the app. Press Ctrl+C to stop.

## Embed the proxy

Stop the CLI before running the [self-contained example](https://github.com/PyRin-c/gateaegis/blob/main/examples/python_proxy.py) with `python examples/python_proxy.py`. The app and proxy share a process and communicate over loopback HTTP. You can keep using your own application server.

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
- `stop()` stops accepting new connections and gives in-flight requests the configured grace period to finish. By default the caller waits for shutdown, except when a Python hook is executing. In that case shutdown continues in the background so the hook can finish even if it is waiting for the caller.
- Use `stop(wait=False)` to request shutdown from inside a hook. Calling `stop()` or `stop(wait=True)` directly in a hook raises `RuntimeError`. To wait for shutdown, use `with Server(...)` or call `stop(wait=True)` from a thread the hook does not depend on. Both also wait for a shutdown already in progress.
- During shutdown, `running` is false. The last `addresses` and `generation` remain readable until shutdown finishes. Wait for completion before calling `start()` again. Both `start()` and `reload()` raise `RuntimeError` while the server is stopping.
- If shutdown fails, callers waiting for it receive the exception. A background failure with no waiting caller is reported via `threading.excepthook`.
- In an asyncio app, use `await asyncio.to_thread(server.start)` at startup and `await asyncio.to_thread(server.stop, wait=True)` at shutdown. Avoid binding the same port in multiple app workers.

### Request hooks

With no hook, the data path stays in Rust. Supply a short, thread-safe synchronous `on_request` callback. Up to 16 callbacks may run concurrently per instance. Already running Python code can outlive the shutdown deadline.

- After a restart, a hook from the previous run cannot call `start()`, `reload()` or `stop()` on that server. These calls raise `RuntimeError`. If you delegate lifecycle calls to a thread pool, use `pool.submit(copy_context().run, server.stop)` with `copy_context` from `contextvars` to preserve this check. A worker without the hook's context acts as an independent caller.
- `Server` checks nested `__call__` objects and `functools.partial` wrappers at registration. Async functions, async generator functions and circular chains of callables raise `TypeError`. If a synchronous hook returns a coroutine, the server closes it and reports an invalid return.
- Inspect `request.method`, `host`, normalized `path`, `query`, `route_id` and `headers`. Headers are a list of lowercase name and byte value pairs. Request bodies stay in Rust.
- Return `None` to continue, `Response(status, body)` for a UTF-8 text reply or, on proxy routes, `Upstream("id")` to choose a configured upstream.
- Exceptions and invalid returns are reported to `sys.unraisablehook`. The proxy sends a generic HTTP 500 and skips forwarding.
- The Rust `ProxyHandler` dispatch rules apply. Fixed responses and redirects bypass the hook. Use declarative policies for access controls covering all routes. Inference routes cannot be combined with a hook.

## Tests

In the environment containing the installed wheel, run `python -m unittest discover -s python/tests -v` from the repository root.
