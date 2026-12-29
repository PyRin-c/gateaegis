"""Embed the GateAegis reverse proxy in a Python application."""

import inspect
import json
import os
import weakref
from collections.abc import Callable
from concurrent.futures import Future
from contextvars import ContextVar
from functools import partial
from pathlib import Path
from threading import Lock, Thread, get_ident
from types import TracebackType
from typing import Any, Self

from ._native import NativeServer, Request, Response, Upstream

__all__ = ["Request", "Response", "Server", "Upstream", "proxy_config"]

Config = dict[str, Any]
RequestHook = Callable[[Request], Response | Upstream | None]


def _validate_hook(hook: RequestHook) -> None:
    target: object = hook
    seen: set[int] = set()
    while callable(target) and id(target) not in seen:
        seen.add(id(target))
        if inspect.iscoroutinefunction(target) or inspect.isasyncgenfunction(target):
            break
        if isinstance(target, partial):
            target = target.func
        elif inspect.isroutine(target):
            return
        else:
            # __call__ can itself be a callable instance, including a cycle.
            target = type(target).__call__
    raise TypeError("on_request must be a synchronous callable")


class _Hook:
    """The Python side owns the callable. Rust receives only a weak proxy."""

    def __init__(
        self, callback: RequestHook, origin: ContextVar[object | None]
    ) -> None:
        self.callback = callback
        self.origin = origin
        self.run_id = object()
        self.lock = Lock()
        self.threads: set[int] = set()

    def __call__(self, request: Request) -> Response | Upstream | None:
        thread = get_ident()
        with self.lock:
            self.threads.add(thread)
        token = self.origin.set(self.run_id)
        try:
            result = self.callback(request)
            # A sync wrapper can still return a native coroutine. Close it
            # before reporting the contract violation via sys.unraisablehook.
            if inspect.iscoroutine(result):
                result.close()
                raise TypeError("on_request returned a coroutine")
            return result
        finally:
            self.origin.reset(token)
            with self.lock:
                self.threads.remove(thread)

    def should_wait(self, wait: bool | None) -> bool:
        with self.lock:
            if get_ident() in self.threads and wait is not False:
                raise RuntimeError("use stop(wait=False) inside a request hook")
            # A hook can be waiting for the thread calling stop(), including
            # a pool worker that has no Tokio or Python callback context.
            return not self.threads if wait is None else wait


class _Drain:
    """Keep reads independent of the exclusive native borrow during shutdown."""

    def __init__(self, server: NativeServer) -> None:
        self.addresses = server.addresses
        self.generation = server.generation
        self.done: Future[None] = Future()
        self.has_waiter = False


def proxy_config(upstream_port: int, *, bind: str = "127.0.0.1:8080") -> Config:
    """Forward HTTP to a local application on 127.0.0.1. Use port 0 for a free listener."""
    if type(upstream_port) is not int or not 1 <= upstream_port <= 65535:
        raise ValueError("upstream_port must be an integer in 1..65535")
    return {
        "listeners": [{"id": "http", "bind": bind, "protocol": "http"}],
        "upstreams": [
            {
                "id": "app",
                "allowed_cidrs": ["127.0.0.1/32"],
                "endpoints": [{"addr": f"127.0.0.1:{upstream_port}"}],
            }
        ],
        "routes": [
            {
                "id": "proxy",
                "listener": "http",
                "host": "*",
                "path_prefix": "/",
                "action": {"type": "proxy", "upstream": "app"},
            }
        ],
    }


class Server:
    """An in-process GateAegis instance. Pass a TOML path or a configuration dict.

    Use as a context manager, or pair start() with stop(wait=True) in a finally block.
    Optional on_request callbacks run synchronously on background threads.
    """

    def __init__(
        self,
        config: Config | str | os.PathLike[str],
        *,
        on_request: RequestHook | None = None,
    ) -> None:
        if on_request is not None:
            _validate_hook(on_request)
        self._config = config if isinstance(config, dict) else Path(config).absolute()
        self._on_request = on_request
        self._server = NativeServer()
        self._lock = Lock()
        # A hook may outlive its runtime. Only carry an opaque token into
        # copied contexts so they cannot keep the server or callback alive.
        self._origin: ContextVar[object | None] = ContextVar(
            "gateaegis_run", default=None
        )
        self._hook: _Hook | None = None
        self._drain: _Drain | None = None

    def _source(self) -> str | Path:
        if isinstance(self._config, Path):
            return self._config
        return json.dumps(self._config, allow_nan=False)

    def _check_origin(self) -> None:
        origin = self._origin.get()
        if origin is not None and (
            self._hook is None or origin is not self._hook.run_id
        ):
            raise RuntimeError("request hook belongs to a previous server run")

    def start(self) -> Self:
        """Bind listeners and return once the server is ready."""
        source = self._source()
        with self._lock:
            self._check_origin()
            if self._drain is not None:
                raise RuntimeError("server is stopping")
            hook = (
                _Hook(self._on_request, self._origin)
                if self._on_request is not None
                else None
            )
            self._server.start(
                source, weakref.proxy(hook) if hook is not None else None
            )
            self._hook = hook
        return self

    def reload(self) -> int:
        """Re-read the file or current dict and return the published generation."""
        source = self._source()
        with self._lock:
            self._check_origin()
            if self._drain is not None:
                raise RuntimeError("server is stopping")
            return self._server.reload(source)

    def stop(self, *, wait: bool | None = None) -> None:
        """Stop once. By default wait unless a Python hook is in flight.

        Use wait=False to request shutdown from a hook. A control thread
        independent of the hooks can call stop(wait=True) to join the drain.
        """
        with self._lock:
            self._check_origin()
            if self._hook is not None:
                wait = self._hook.should_wait(wait)
            drain = self._drain
            begin = drain is None
            if drain is None:
                if not self._server.running:
                    return
                drain = self._drain = _Drain(self._server)
                if wait is False:
                    try:
                        Thread(
                            target=self._finish_stop, args=(drain,), daemon=False
                        ).start()
                    except BaseException:
                        self._drain = None
                        raise
                    return
            if wait is not False:
                drain.has_waiter = True
        if begin:
            self._finish_stop(drain)
        if wait is not False:
            drain.done.result()

    def _finish_stop(self, drain: _Drain) -> None:
        try:
            try:
                self._server.stop()
            finally:
                # Publish the final state before a joiner can restart.
                with self._lock:
                    self._drain = None
                    if not self._server.running:
                        self._hook = None
        except BaseException as exc:
            drain.done.set_exception(exc)
            # A caller waiting on the Future will receive the error. Only an
            # unattended background failure needs threading.excepthook.
            if not drain.has_waiter:
                raise
        else:
            drain.done.set_result(None)

    @property
    def running(self) -> bool:
        with self._lock:
            return self._drain is None and self._server.running

    @property
    def addresses(self) -> dict[str, tuple[str, int]]:
        """Bound HTTP(S) addresses by listener ID, including assigned ports."""
        with self._lock:
            if self._drain is not None:
                return self._drain.addresses.copy()
            return self._server.addresses

    @property
    def generation(self) -> int:
        """Currently active configuration generation."""
        with self._lock:
            if self._drain is not None:
                return self._drain.generation
            return self._server.generation

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stop(wait=True)
