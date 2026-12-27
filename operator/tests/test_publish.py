"""Exercise publication with actual Gateway artifacts and Envoy EDS messages."""

import contextlib
import http.server
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import tomllib
import unittest
from unittest.mock import patch

from gateaegis_operator.model import translate_http_route
from gateaegis_operator.publish import EDS, publish, read_route, render
from gateaegis_operator.xds import XdsSnapshot

BASE = b"""[[listeners]]
id = "edge"
protocol = "http"
bind = "127.0.0.1:8080"
"""
SERVICE = "web.default.svc.cluster.local:8080"


def translation():
    return translate_http_route({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "test", "namespace": "default", "uid": "abc", "generation": 1},
        "spec": {
            "hostnames": ["example.com"],
            "parentRefs": [{"name": "public", "sectionName": "http"}],
            "rules": [{
                "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                "backendRefs": [{"name": "web", "port": 8080}],
            }],
        },
    })


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class PublicationTest(unittest.TestCase):
    def test_mounted_document_and_path_element_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "route.json"
            path.write_text(json.dumps(translation().as_document()), encoding="utf-8")
            value = read_route(path, "default", "public", "http")
            cfg = tomllib.loads(render(BASE, "edge", value, True).decode())
            self.assertEqual(cfg["upstreams"][0]["endpoints"][0]["addr"], SERVICE)
            paths = {r.get("path_prefix") or r["path_exact"] for r in cfg["routes"]}
            self.assertEqual(paths, {"/api", "/api/", "/"})
            with self.assertRaises(ValueError):
                read_route(path, "default", "public", "other")

    def test_bootstrap_without_route_then_recover_interrupted_reload(self):
        import asyncio
        from argparse import Namespace
        from gateaegis_operator.publish import run
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            args = Namespace(binary=root / "server", base=root / "base.toml", artifact=root / "route.json",
                             namespace="default", gateway="public", section="http", listener="edge",
                             allow_private=False, output=root / "live.toml", watch=False, ads=None, bootstrap=True)
            args.binary.touch()
            args.base.write_bytes(BASE)
            with patch("gateaegis_operator.publish._call") as call:
                asyncio.run(run(args))
                self.assertIn(b"status=404", args.output.read_bytes())
                args.bootstrap = False
                args.watch = True
                with patch("gateaegis_operator.publish.asyncio.sleep", side_effect=asyncio.CancelledError):
                    with self.assertRaises(asyncio.CancelledError):
                        asyncio.run(run(args))
                self.assertEqual(call.call_args.args[1], "reload")

    def test_unhealthy_endpoints_are_withdrawn(self):
        from envoy.config.endpoint.v3.endpoint_pb2 import ClusterLoadAssignment
        resource = ClusterLoadAssignment(cluster_name=SERVICE)
        endpoint = resource.endpoints.add().lb_endpoints.add()
        socket_address = endpoint.endpoint.address.socket_address
        socket_address.address = "192.0.2.1"
        socket_address.port_value = 8081
        snapshot = XdsSnapshot(EDS, "1", "nonce", {SERVICE: resource})
        data = render(BASE, "edge", translation(), False, snapshot)
        self.assertIn(b"192.0.2.1:8081", data)
        endpoint.health_status = 2
        data = render(BASE, "edge", translation(), False, snapshot)
        self.assertNotIn(b"192.0.2.1:8081", data)
        self.assertIn(b"status=503", data)
        resource.endpoints[0].priority = 1
        with self.assertRaises(ValueError):
            render(BASE, "edge", translation(), False, snapshot)

    def test_unmanaged_file_and_rollback_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "live.toml"
            output.write_bytes(BASE)
            data = render(BASE, "edge", translation(), False)
            with self.assertRaisesRegex(ValueError, "unmanaged"):
                publish(Path("gateaegis"), output, data)
            self.assertEqual(output.read_bytes(), BASE)
            output.write_bytes(render(BASE, "edge", None, False))
            with patch("gateaegis_operator.publish._call",
                       side_effect=[None, ValueError("reload"), None, ValueError("rollback")]):
                with self.assertRaisesRegex(RuntimeError, "rollback failed"):
                    publish(Path("gateaegis"), output, data)

    def test_failed_reload_restores_previous_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "live.toml"
            initial = render(BASE, "edge", None, False)
            output.write_bytes(initial)
            with patch("gateaegis_operator.publish._call",
                       side_effect=[None, ValueError("rejected"), None, None]) as call:
                with self.assertRaises(ValueError):
                    publish(Path("gateaegis"), output, render(BASE, "edge", translation(), False))
                self.assertEqual(call.call_count, 4)
            self.assertEqual(output.read_bytes(), initial)

    @unittest.skipUnless(os.getenv("GATEAEGIS_BIN"), "requires local GateAegis binary")
    def test_real_reload_and_withdrawal(self):
        binary = Path(os.environ["GATEAEGIS_BIN"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "live.toml"
            port, admin = free_port(), free_port()
            while admin == port:
                admin = free_port()
            base = BASE.replace(b":8080", f":{port}".encode()) + (
                f'\n[admin]\ntype="loopback_token"\nbind="127.0.0.1:{admin}"\ntoken_file="admin.token"\n'
            ).encode()
            first = render(base, "edge", None, True)
            publish(binary, output, first, bootstrap=True)

            class OriginHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802 - stdlib handler API
                    body = b"origin-ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, _format, *_args):
                    return

            origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
            origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
            origin_thread.start()

            def status(path):
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    client.request("GET", path, headers={"Host": "example.com"})
                    response = client.getresponse()
                    response.read()
                    return response.status
                finally:
                    client.close()

            process = subprocess.Popen([binary, "run", "--config", output], cwd=temp,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(150):
                    try:
                        self.assertEqual(status("/api"), 404)
                        break
                    except OSError:
                        if process.poll() is not None:
                            self.fail("server exited during startup")
                        time.sleep(0.02)
                else:
                    self.fail("server did not start")

                from envoy.config.endpoint.v3.endpoint_pb2 import ClusterLoadAssignment

                healthy_resource = ClusterLoadAssignment(cluster_name=SERVICE)
                healthy_endpoint = healthy_resource.endpoints.add().lb_endpoints.add()
                healthy_endpoint.endpoint.address.socket_address.address = "127.0.0.1"
                healthy_endpoint.endpoint.address.socket_address.port_value = origin.server_address[1]
                healthy = render(
                    base,
                    "edge",
                    translation(),
                    True,
                    XdsSnapshot(EDS, "3", "healthy", {SERVICE: healthy_resource}),
                )
                inactive = render(base, "edge", translation(), True, XdsSnapshot(EDS, "2", "n", {}))
                # The CLI and server must resolve relative secret paths identically.
                with contextlib.chdir(temp):
                    publish(binary, output, healthy)
                    healthy_status = None
                    for _ in range(150):
                        code = status("/api/item")
                        if code in (200, 204):
                            healthy_status = code
                            break
                        time.sleep(0.02)
                    self.assertIn(healthy_status, (200, 204))

                    publish(binary, output, inactive)
                    self.assertEqual(status("/api"), 503)
                    self.assertEqual(status("/api/item"), 503)
                    self.assertEqual(status("/apix"), 404)
                    self.assertFalse(publish(binary, output, inactive))
                    with self.assertRaises(ValueError):
                        publish(binary, output, inactive + b"\nmalformed =")
                    self.assertEqual(status("/api"), 503)
                    publish(binary, output, first)
                    self.assertEqual(status("/api"), 404)
            finally:
                process.terminate()
                process.wait(timeout=10)
                origin.shutdown()
                origin.server_close()
                origin_thread.join(timeout=5)
