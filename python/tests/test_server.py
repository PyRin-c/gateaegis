"""Loopback tests using only the standard library and the installed wheel."""

import asyncio
import gc
import os
import re
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
import warnings
import weakref
from concurrent.futures import Future, ThreadPoolExecutor
from contextvars import copy_context
from functools import partial
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import distribution
from pathlib import Path
from unittest.mock import patch

from gateaegis import Response, Server, Upstream, proxy_config

TOML = Path(__file__).resolve().parents[2] / "examples" / "gateaegis.python.toml"
CLI = Path(sysconfig.get_path("scripts")) / (
    "gateaegis.exe" if os.name == "nt" else "gateaegis"
)


class App(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        self.server.requests.append((self.path, body))
        data = self.server.label + body
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def request(address, path="/", body=b""):
    client = HTTPConnection(*address, timeout=5)
    try:
        client.request("POST", path, body, {"X-Test": "value"})
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


class ServerTests(unittest.TestCase):
    def app(self, label=b"app:"):
        app = ThreadingHTTPServer(("127.0.0.1", 0), App)
        app.label = label
        app.requests = []
        thread = threading.Thread(target=app.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(app.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(app.shutdown)
        return app

    def setUp(self):
        self.origin = self.app()
        self.config = proxy_config(self.origin.server_port, bind="127.0.0.1:0")

    def test_installed_wheel_includes_cli_notices(self):
        package = distribution("gateaegis")
        for name in ("LICENSE", "crates/gateaegis/LICENSE-webpki-roots"):
            with self.subTest(name=name):
                self.assertIn(name, package.metadata.get_all("License-File", []))
                notice = next(
                    p
                    for p in package.files
                    if str(p).endswith(f".dist-info/licenses/{name}")
                )
                original = Path(__file__).resolve().parents[2] / name
                self.assertEqual(
                    notice.read_text(encoding="utf-8"),
                    original.read_text(encoding="utf-8"),
                )

    def test_installed_cli_and_python_share_toml(self):
        """Exercise the executable installed by pip, even when cargo is on PATH."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "proxy.toml"
            template = TOML.read_text(encoding="utf-8")
            path.write_text(
                template.replace("127.0.0.1:8080", "127.0.0.1:0").replace(
                    "127.0.0.1:8000", f"127.0.0.1:{self.origin.server_port}"
                ),
                encoding="utf-8",
            )
            with Server(str(path)) as server:
                self.assertEqual(request(server.addresses["http"]), (200, b"app:"))
            subprocess.run(
                [CLI, "check", "--config", path],
                timeout=10,
                check=True,
                capture_output=True,
            )
            log = path.with_suffix(".log")
            with (
                log.open("wb") as output,
                subprocess.Popen(
                    [CLI, "run", "--config", path],
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    env={**os.environ, "RUST_LOG": "info"},
                ) as proc,
            ):
                try:
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline and proc.poll() is None:
                        match = re.search(rb"127\.0\.0\.1:(\d+)", log.read_bytes())
                        if match:
                            self.assertEqual(
                                request(("127.0.0.1", int(match[1]))), (200, b"app:")
                            )
                            break
                        time.sleep(0.02)
                    else:
                        self.fail(f"CLI failed to start: {log.read_bytes()!r}")
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()

    def test_context_manager_forwards_binary_post_and_releases_port(self):
        server = Server(self.config)
        self.assertFalse(server.running)
        with self.assertRaisesRegex(LookupError, "inside"), server:
            address = server.addresses["http"]
            self.assertTrue(server.running)
            self.assertNotEqual(address[1], 0)
            with self.assertRaises(RuntimeError):
                server.start()
            self.assertEqual(
                request(address, "/api?q=1", b"\x00\xff"), (200, b"app:\x00\xff")
            )
            self.assertEqual(self.origin.requests, [("/api?q=1", b"\x00\xff")])
            raise LookupError("inside")
        server.stop()
        self.assertFalse(server.running)
        with self.assertRaises(OSError):
            socket.create_connection(address, timeout=1).close()
        with self.assertRaises(RuntimeError):
            server.reload()
        with server:
            self.assertEqual(request(server.addresses["http"]), (200, b"app:"))

    def test_reload_rejects_invalid_change_then_switches_upstream(self):
        other = self.app(b"other:")
        with Server(self.config) as server:
            address = server.addresses["http"]
            original = server.generation
            self.config["routes"][0]["action"]["upstream"] = "missing"
            with self.assertRaises(ValueError):
                server.reload()
            self.assertEqual(server.generation, original)
            self.assertEqual(request(address), (200, b"app:"))
            self.config["routes"][0]["action"]["upstream"] = "app"
            self.config["upstreams"] = proxy_config(other.server_port)["upstreams"]
            self.assertGreater(server.reload(), original)
            self.assertEqual(server.addresses["http"], address)
            self.assertEqual(request(address), (200, b"other:"))

    def test_file_source_and_includes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gateaegis.toml"
            template = TOML.read_text(encoding="utf-8").replace(
                "127.0.0.1:8080", "127.0.0.1:0"
            )
            main, routes = template.split("[[routes]]")
            path.write_text(
                'include = ["routes.toml"]\n'
                + main.replace(
                    "127.0.0.1:8000", f"127.0.0.1:{self.origin.server_port}"
                ),
                encoding="utf-8",
            )
            fragment = path.with_name("routes.toml")
            fragment.write_text("[[routes]]" + routes, encoding="utf-8")
            with Server(path) as server:
                address = server.addresses["http"]
                self.assertEqual(request(address), (200, b"app:"))
                fragment.write_text(
                    '[[routes]]\nlistener="http"\nhost="*"\npath_prefix="/"\n'
                    'action={type="fixed_response",status=200,body="updated"}',
                    encoding="utf-8",
                )
                server.reload()
                self.assertEqual(request(address), (200, b"updated"))

    def test_request_hook_can_reply_or_select_a_configured_upstream(self):
        other = self.app(b"other:")
        canary = proxy_config(other.server_port)["upstreams"][0]
        canary["id"] = "canary"
        self.config["upstreams"].append(canary)
        calls = []

        def dispatch(req):
            calls.append((os.getpid(), req))
            if req.path == "/maintenance":
                return Response(503, "お休み")
            if req.path == "/preview":
                return Upstream("canary")
            return None

        with Server(self.config, on_request=dispatch) as server:
            address = server.addresses["http"]
            self.assertEqual(
                request(address, "/maintenance?a=2"), (503, "お休み".encode())
            )
            self.assertEqual(request(address, "/preview"), (200, b"other:"))
            self.assertEqual(request(address, "/normal"), (200, b"app:"))
            self.assertEqual(self.origin.requests, [("/normal", b"")])
            pid, req = calls[0]
            self.assertEqual(pid, os.getpid())
            self.assertEqual(
                (req.method, req.query, req.route_id), ("POST", "a=2", "proxy")
            )
            self.assertIn(("x-test", b"value"), req.headers)

    def test_hook_error_is_local_and_does_not_forward(self):
        def broken(req):
            if req.path == "/error":
                raise ValueError("private error details")
            if req.path == "/wrong":
                return False
            return None

        with Server(self.config, on_request=broken) as server:
            address = server.addresses["http"]
            with patch.object(sys, "unraisablehook") as errors:
                for path in ("/error", "/wrong"):
                    self.assertEqual(
                        request(address, path), (500, b"request hook failed\n")
                    )
                self.assertEqual(errors.call_count, 2)
            self.assertEqual(self.origin.requests, [])
            self.assertEqual(request(address), (200, b"app:"))

    def test_async_hooks_are_rejected_at_registration(self):
        async def function(req):
            return None

        async def generator(req):
            yield None

        class AsyncHook:
            async def __call__(self, req):
                return None

        class Nested:
            __call__ = AsyncHook()

        class Cyclic:
            pass

        cycle = Cyclic()
        Cyclic.__call__ = cycle
        for hook in (function, generator, AsyncHook(), Nested(), cycle):
            for candidate in (hook, partial(hook)):
                with (
                    self.subTest(hook=candidate),
                    self.assertRaisesRegex(TypeError, "synchronous"),
                ):
                    Server(self.config, on_request=candidate)

    def test_nested_sync_hook_still_runs(self):
        class Inner:
            def __call__(self, req):
                return Response(200, "nested")

        class Outer:
            __call__ = Inner()

        with Server(self.config, on_request=partial(Outer())) as server:
            self.assertEqual(request(server.addresses["http"]), (200, b"nested"))

    def test_coroutine_from_sync_hook_is_closed_and_reported(self):
        async def function(req):
            return None

        class Hook:
            __slots__ = ()  # The callback itself need not support weak references.

            def __call__(self, req):
                return function(req) if req.path == "/async" else None

        with (
            warnings.catch_warnings(record=True) as caught,
            patch.object(sys, "unraisablehook") as errors,
            Server(self.config, on_request=Hook()) as server,
        ):
            warnings.simplefilter("always", RuntimeWarning)
            address = server.addresses["http"]
            self.assertEqual(
                request(address, "/async"), (500, b"request hook failed\n")
            )
            errors.assert_called_once()
            self.assertIs(errors.call_args.args[0].exc_type, TypeError)
            errors.reset_mock()
            gc.collect()
            self.assertFalse(any("never awaited" in str(w.message) for w in caught))
            self.assertEqual(request(address), (200, b"app:"))
            self.assertEqual(self.origin.requests, [("/", b"")])

    def test_hook_capturing_server_does_not_retain_listener(self):
        def start():
            def dispatch(req):
                return Response(200, str(server.generation))

            server = Server(self.config, on_request=dispatch).start()
            return weakref.ref(server), server.addresses["http"]

        ref, address = start()
        gc.collect()
        self.assertIsNone(ref())
        # The runtime releases its sockets in the background during GC.
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                socket.create_connection(address, timeout=0.2).close()
            except OSError:
                return
            time.sleep(0.01)
        self.fail("listener still accepting connections after collection")

    def test_no_deadlock_when_callback_attempts_shutdown(self):
        def dispatch(req):
            try:
                server.stop()
            except RuntimeError:
                return Response(200, "rejected")
            return None

        with Server(self.config, on_request=dispatch) as server:
            self.assertEqual(request(server.addresses["http"]), (200, b"rejected"))
            self.assertTrue(server.running)

    def test_hook_can_request_stop_directly_or_via_another_thread(self):
        def dispatch(req):
            if req.path == "/direct":
                server.stop(wait=False)
            else:
                pool.submit(server.stop).result(timeout=2)
            return Response(200, "done")

        self.config["server"] = {"graceful_shutdown_timeout_ms": 1000}
        server = Server(self.config, on_request=dispatch)
        with ThreadPoolExecutor(max_workers=1) as pool:
            for path in ("/delegated", "/direct"):
                with self.subTest(path=path), server:
                    server.reload()
                    self.assertEqual(
                        request(server.addresses["http"], path), (200, b"done")
                    )
                    self.assertFalse(server.running)

    def test_expired_hook_cannot_stop_a_restarted_server(self):
        old_entered, new_entered = threading.Event(), threading.Event()
        resume_old, resume_new = threading.Event(), threading.Event()
        finished = threading.Event()
        rejected = []

        def dispatch(req):
            if req.path == "/old":
                old_entered.set()
                try:
                    if resume_old.wait(5):
                        for options in ({"wait": False}, {}, {"wait": True}):
                            try:
                                server.stop(**options)
                            except RuntimeError as exc:
                                rejected.append(str(exc))
                finally:
                    finished.set()
            if req.path == "/new":
                new_entered.set()
                resume_new.wait(5)
            return Response(200, "ok")

        self.config["server"] = {"graceful_shutdown_timeout_ms": 150}
        with (
            Server(self.config, on_request=dispatch) as server,
            ThreadPoolExecutor(2) as pool,
        ):
            try:
                old = pool.submit(request, server.addresses["http"], "/old")
                self.assertTrue(old_entered.wait(5))
                server.stop(wait=True)
                with self.assertRaises(OSError):
                    old.result(timeout=3)
                server.start()
                address = server.addresses["http"]
                new = pool.submit(request, address, "/new")
                self.assertTrue(new_entered.wait(5))
                resume_old.set()
                self.assertTrue(finished.wait(5))
                self.assertEqual(len(rejected), 3)
                self.assertTrue(all("previous server run" in msg for msg in rejected))
                self.assertTrue(server.running)
            finally:
                resume_old.set()
                resume_new.set()
            self.assertEqual(new.result(timeout=5), (200, b"ok"))
            self.assertEqual(request(address), (200, b"ok"))

    def test_copied_hook_context_expires_only_on_restart(self):
        contexts = []

        def dispatch(req):
            contexts.append(copy_context())
            return Response(200, "ok")

        with Server(self.config, on_request=dispatch) as server:
            self.assertEqual(request(server.addresses["http"]), (200, b"ok"))
            server.reload()
            contexts[0].run(server.stop, wait=True)
            server.start()
            for operation in (server.start, server.reload, server.stop):
                with self.assertRaisesRegex(RuntimeError, "previous server run"):
                    contexts[0].run(operation)
            self.assertTrue(server.running)

    def test_stop_failure_reaches_only_the_waiter_or_thread_excepthook(self):
        joined = threading.Event()

        class JoinFuture(Future):
            def result(self, timeout=None):
                joined.set()
                return super().result(timeout=5)

        def fail():
            worker.set_result(threading.current_thread())
            if wait:
                self.assertTrue(joined.wait(5))
            raise failure

        for wait in (True, False):
            worker = Future()
            failure = RuntimeError("stop failed")
            with (
                self.subTest(wait=wait),
                patch("gateaegis.NativeServer") as native,
                patch("gateaegis.Future", JoinFuture),
                patch.object(threading, "excepthook") as report,
            ):
                native.return_value.stop.side_effect = fail
                server = Server(self.config).start()
                server.stop(wait=False)
                thread = worker.result(timeout=5)
                if wait:
                    with self.assertRaises(RuntimeError) as raised:
                        server.stop(wait=True)
                    self.assertIs(raised.exception, failure)
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
                if wait:
                    report.assert_not_called()
                else:
                    report.assert_called_once()
                    self.assertIs(report.call_args.args[0].exc_value, failure)

    def test_hook_can_read_state_during_blocking_shutdown(self):
        entered = threading.Event()
        release = threading.Event()
        observed = []

        def dispatch(req):
            entered.set()
            if not release.wait(5):
                return Response(503, "timeout")
            observed.append((server.running, server.addresses, server.generation))
            return Response(200, "done")

        with (
            Server(self.config, on_request=dispatch) as server,
            ThreadPoolExecutor(2) as pool,
        ):
            addresses = server.addresses
            generation = server.reload()
            response = pool.submit(request, addresses["http"])
            try:
                self.assertTrue(entered.wait(5))
                stopping = pool.submit(server.stop, wait=True)
                deadline = time.monotonic() + 3
                while server.running and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertFalse(server.running)
                self.assertFalse(stopping.done())
                server.addresses.clear()  # Readers must receive independent snapshots.
                for operation in (server.start, server.reload):
                    with self.assertRaisesRegex(RuntimeError, "stopping"):
                        operation()
            finally:
                release.set()
            self.assertEqual(response.result(timeout=5), (200, b"done"))
            stopping.result(timeout=5)
            self.assertEqual(observed, [(False, addresses, generation)])
            with self.assertRaises(RuntimeError):
                _ = server.addresses
            with self.assertRaises(RuntimeError):
                _ = server.generation
            server.start()
            self.assertTrue(server.running)

    @unittest.skipUnless(sys.platform == "linux", "Linux worker stacks")
    def test_lifecycle_on_a_small_python_worker_stack(self):
        # Exercise the musl-sized worker stack on glibc CI too. Isolate the
        # stack setting and any stack-overflow regression from the test runner.
        subprocess.run(
            [
                sys.executable,
                "-c",
                """
import threading
from concurrent.futures import ThreadPoolExecutor
from gateaegis import Server, proxy_config

def exercise():
    with Server(proxy_config(8000, bind="127.0.0.1:0")) as server:
        server.reload()

threading.stack_size(128 * 1024)
with ThreadPoolExecutor(max_workers=1) as pool:
    pool.submit(exercise).result()
""",
            ],
            check=True,
            timeout=30,
        )

    def test_asyncio_can_drain_an_in_flight_request(self):
        entered = threading.Event()
        release = threading.Event()

        def dispatch(req):
            entered.set()
            return (
                Response(200, "done") if release.wait(5) else Response(503, "timeout")
            )

        async def exercise():
            server = Server(self.config, on_request=dispatch)
            await asyncio.to_thread(server.start)
            try:
                response = asyncio.create_task(
                    asyncio.to_thread(request, server.addresses["http"])
                )
                self.assertTrue(await asyncio.to_thread(entered.wait, 5))
                server.stop(wait=False)
                self.assertFalse(server.running)
                asyncio.get_running_loop().call_later(0.1, release.set)
                await asyncio.to_thread(server.stop, wait=True)
                self.assertTrue(release.is_set())
                self.assertEqual(await response, (200, b"done"))
            finally:
                release.set()
                await asyncio.to_thread(server.stop, wait=True)

        asyncio.run(exercise())

    def test_invalid_config_and_bind_failure(self):
        for key, value in (("include", ["other.toml"]), ("typo", True)):
            with self.assertRaises(ValueError):
                Server({**self.config, key: value}).start()
        with self.assertRaises(ValueError):
            proxy_config(0)
        with self.assertRaises(TypeError):
            Server(self.config, on_request=True)
        with socket.socket() as occupied:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            self.config["listeners"][0]["bind"] = (
                f"127.0.0.1:{occupied.getsockname()[1]}"
            )
            server = Server(self.config)
            with self.assertRaises(OSError):
                server.start()
            self.assertFalse(server.running)
