"""Embed the GateAegis reverse proxy in a Python application."""

import inspect
import json
import os
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from ._native import NativeServer, Request, Response, Upstream

__all__ = ["Request", "Response", "Server", "Upstream", "proxy_config"]

Config = dict[str, Any]
RequestHook = Callable[[Request], Response | Upstream | None]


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

    Use as a context manager, or pair start() with stop() in a finally block.
    Optional on_request callbacks run synchronously on background threads.
    """

    def __init__(
        self,
        config: Config | str | os.PathLike[str],
        *,
        on_request: RequestHook | None = None,
    ) -> None:
        if on_request is not None and (
            not callable(on_request) or inspect.iscoroutinefunction(on_request)
        ):
            raise TypeError("on_request must be a synchronous callable")
        self._config = config if isinstance(config, dict) else Path(config).absolute()
        self._on_request = on_request
        self._server = NativeServer()

    def _source(self) -> str | Path:
        if isinstance(self._config, Path):
            return self._config
        return json.dumps(self._config, allow_nan=False)

    def start(self) -> Self:
        """Bind listeners and return once the server is ready."""
        self._server.start(self._source(), self._on_request)
        return self

    def reload(self) -> int:
        """Re-read the file or current dict and return the published generation."""
        return self._server.reload(self._source())

    def stop(self) -> None:
        """Drain requests and release the listeners. Safe to call twice."""
        self._server.stop()

    @property
    def running(self) -> bool:
        return self._server.running

    @property
    def addresses(self) -> dict[str, tuple[str, int]]:
        """Bound HTTP(S) addresses by listener ID, including assigned ports."""
        return self._server.addresses

    @property
    def generation(self) -> int:
        """Currently active configuration generation."""
        return self._server.generation

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stop()
