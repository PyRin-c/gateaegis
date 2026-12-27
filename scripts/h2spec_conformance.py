#!/usr/bin/env python3
"""External h2spec (RFC 7540 / RFC 9113) HTTP/2 conformance harness for GateAegis.

Starts a local HTTP/1.1 origin, generates an ephemeral ECDSA P-256 certificate,
launches `gateaegis run` with a Pure-Rust Policy B TLS 1.3 + HTTP/2 listener, and
runs `h2spec` against both the direct fixed-response path (`/`) and the reverse
proxy path (`/proxy`).
"""

from __future__ import annotations

import argparse
import http.server
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port_open(host: str, port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {host}:{port} to open")


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _reply(self, send_body: bool) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        payload = b"ok-proxy\n"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if send_body:
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        self._reply(True)

    def do_POST(self) -> None:
        self._reply(True)

    def do_HEAD(self) -> None:
        self._reply(False)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def generate_self_signed_ecdsa(cert_path: Path, key_path: Path) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl binary is required to generate ephemeral test certificate")
    cmd = [
        openssl,
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "2",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    subprocess.run(
        cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
    )


def write_config(
    cfg_path: Path,
    *,
    https_port: int,
    admin_port: int,
    origin_port: int,
    token_file: Path,
    cert_path: Path,
    key_path: Path,
) -> None:
    toml_text = f"""[server]
graceful_shutdown_timeout_ms = 5000

[admin]
type = "loopback_token"
bind = "127.0.0.1:{admin_port}"
token_file = "{token_file.as_posix()}"

[limits]
max_connections = 1024
max_handshakes = 256
max_header_bytes = 65536
max_body_bytes = 1048576
h2_max_concurrent_streams = 128

[tls_profiles.edge]
policy = "compatible"
min_version = "1.3"
allow_rsa_signing = false

[[listeners]]
id = "https_h2spec"
bind = "127.0.0.1:{https_port}"
protocol = "https"
tls_profile = "edge"
strict_sni = false
certificates = ["local_ecdsa"]

[[certificates]]
id = "local_ecdsa"
server_names = ["localhost", "127.0.0.1"]
[certificates.source]
type = "files"
certificate = "{cert_path.as_posix()}"
private_key = "{key_path.as_posix()}"

[[upstreams]]
id = "local_origin"
scheme = "http"
allow_private_ips = true
http_version = "h1"
connect_timeout_ms = 2000
response_header_timeout_ms = 10000
stream_idle_timeout_ms = 15000
max_connections_per_endpoint = 64
max_pending_requests = 128
[[upstreams.endpoints]]
addr = "127.0.0.1:{origin_port}"
weight = 1

[[routes]]
id = "proxy_route"
listener = "https_h2spec"
host = "*"
path_prefix = "/proxy"
[routes.action]
type = "proxy"
upstream = "local_origin"

[[routes]]
id = "root_fixed"
listener = "https_h2spec"
host = "*"
path_prefix = "/"
[routes.action]
type = "fixed_response"
status = 200
body = "ok-fixed\\n"
content_type = "text/plain; charset=utf-8"
"""
    cfg_path.write_text(toml_text, encoding="utf-8")


def run_h2spec_suite(
    h2spec_bin: str, port: int, path: str, strict: bool, timeout_sec: int
) -> tuple[int, str]:
    cmd = [
        h2spec_bin,
        "-t",
        "-k",
        "-h",
        "127.0.0.1",
        "-p",
        str(port),
        "-P",
        path,
        "-o",
        str(timeout_sec),
    ]
    if strict:
        cmd.append("-S")
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=max(60, timeout_sec * 60),
    )
    return proc.returncode, proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="Run external h2spec conformance tests against GateAegis.")
    parser.add_argument(
        "--gateaegis-bin",
        required=True,
        help="Path to the compiled gateaegis binary",
    )
    parser.add_argument(
        "--h2spec-bin",
        default=shutil.which("h2spec") or "h2spec",
        help="Path to the h2spec binary (default: search PATH)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Also enable h2spec strict (-S) RFC mode",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=3,
        help="Per-test h2spec timeout in seconds (default: 3)",
    )
    args = parser.parse_args()

    if not Path(args.gateaegis_bin).is_file():
        print(f"ERROR: gateaegis binary not found: {args.gateaegis_bin}", file=sys.stderr)
        return 2
    if not shutil.which(args.h2spec_bin) and not Path(args.h2spec_bin).is_file():
        print(f"ERROR: h2spec binary not found: {args.h2spec_bin}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="gateaegis-h2spec-") as tmp:
        tmp_dir = Path(tmp)
        cert_path = tmp_dir / "localhost.pem"
        key_path = tmp_dir / "localhost.key"
        cfg_path = tmp_dir / "gateaegis.toml"
        token_file = tmp_dir / "admin.token"

        generate_self_signed_ecdsa(cert_path, key_path)

        origin_port = pick_free_port()
        https_port = pick_free_port()
        admin_port = pick_free_port()

        origin = ThreadedHTTPServer(("127.0.0.1", origin_port), OriginHandler)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()

        write_config(
            cfg_path,
            https_port=https_port,
            admin_port=admin_port,
            origin_port=origin_port,
            token_file=token_file,
            cert_path=cert_path,
            key_path=key_path,
        )

        # Preflight config before launching server.
        subprocess.run(
            [args.gateaegis_bin, "check", "--config", str(cfg_path)],
            check=True,
            timeout=30,
        )

        log_path = tmp_dir / "gateaegis.log"
        failures = 0
        with log_path.open("w", encoding="utf-8") as log_fp:
            server = subprocess.Popen(
                [args.gateaegis_bin, "run", "--config", str(cfg_path)],
                stdout=log_fp,
                stderr=subprocess.STDOUT,
            )
            try:
                wait_port_open("127.0.0.1", https_port, timeout=15.0)
                wait_port_open("127.0.0.1", admin_port, timeout=15.0)

                for label, route_path in [("fixed_response", "/"), ("reverse_proxy", "/proxy")]:
                    print(f"\n=== h2spec [{label}] (path={route_path}, strict={args.strict}) ===")
                    rc, output = run_h2spec_suite(
                        args.h2spec_bin, https_port, route_path, args.strict, args.timeout
                    )
                    lines = output.splitlines()
                    if rc != 0:
                        print(output)
                        failures += 1
                    else:
                        summary = [
                            ln
                            for ln in lines
                            if "tests," in ln or "passed," in ln or "Finished" in ln
                        ]
                        for ln in summary[-5:]:
                            print(ln)
                return 0 if failures == 0 else 1
            except Exception:
                failures = max(failures, 1)
                raise
            finally:
                if server.poll() is None:
                    if os.name == "nt":
                        server.terminate()
                    else:
                        server.send_signal(signal.SIGTERM)
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=5)
                origin.shutdown()
                origin.server_close()
                log_fp.flush()
                if failures > 0 and log_path.is_file():
                    tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                    if tail:
                        print("=== gateaegis output ===", file=sys.stderr)
                        print(tail, file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
