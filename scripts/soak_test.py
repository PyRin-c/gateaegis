#!/usr/bin/env python3
"""Multi-protocol long-running stability & resource-leak soak harness for GateAegis.

Exercises concurrent HTTP/1.1 reverse proxying, RFC 9111 L1/L2 caching + live cache
purges, HTTPS (TLS 1.3 Pure-Rust PQC hybrid), L4 TCP stream proxying, L4 UDP stream
proxying, and live zero-downtime `gateaegis reload` operations while sampling Linux
`/proc/<pid>` RSS/FD/Thread telemetry and verifying zero errors and bounded memory.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path


def pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pick_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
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
    raise RuntimeError(f"timed out waiting for {host}:{port}")


class SoakOriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    payload_4k = b"G" * 4096

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/cache/"):
            body = self.payload_4k
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "public, max-age=30")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = self.payload_4k
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TcpEchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        try:
            while True:
                chunk = self.request.recv(4096)
                if not chunk:
                    break
                self.request.sendall(chunk)
        except OSError:
            pass


class ThreadedTcpEchoServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_udp_echo(port: int, stop_ev: threading.Event) -> tuple[socket.socket, threading.Thread]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(0.2)

    def loop() -> None:
        while not stop_ev.is_set():
            try:
                data, addr = sock.recvfrom(4096)
                sock.sendto(data, addr)
            except TimeoutError:
                continue
            except OSError:
                break

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return sock, th


def generate_self_signed_ecdsa(cert_path: Path, key_path: Path) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl binary is required for soak test TLS certificate generation")
    subprocess.run(
        [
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
            "7",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )


def render_config(
    *,
    http_port: int,
    https_port: int,
    tcp_stream_port: int,
    udp_stream_port: int,
    admin_port: int,
    origin_port: int,
    tcp_echo_port: int,
    udp_echo_port: int,
    token_file: Path,
    cert_path: Path,
    key_path: Path,
    cache_dir: Path,
    gen_tag: str,
) -> str:
    return f"""[server]
graceful_shutdown_timeout_ms = 10000

[admin]
type = "loopback_token"
bind = "127.0.0.1:{admin_port}"
token_file = "{token_file.as_posix()}"

[limits]
max_connections = 2048
max_handshakes = 256
max_header_bytes = 16384
max_body_bytes = 1048576
h2_max_concurrent_streams = 128

[tls_profiles.edge]
policy = "compatible"
min_version = "1.3"
allow_rsa_signing = false

[[listeners]]
id = "http_soak"
bind = "127.0.0.1:{http_port}"
protocol = "http"

[[listeners]]
id = "https_soak"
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

[caches.soak_cache]
memory_max_bytes = 8388608
disk_dir = "{cache_dir.as_posix()}"
disk_max_bytes = 33554432
max_object_bytes = 1048576
collapsed_forwarding = true
max_vary_variants = 4

[[upstreams]]
id = "http_origin"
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
id = "http_cached"
listener = "http_soak"
host = "*"
path_prefix = "/cache/"
add_headers = [{{ name = "x-soak-gen", value = "{gen_tag}", always = true }}]
[routes.action]
type = "proxy"
upstream = "http_origin"
cache = "soak_cache"

[[routes]]
id = "http_proxy"
listener = "http_soak"
host = "*"
path_prefix = "/proxy/"
add_headers = [{{ name = "x-soak-gen", value = "{gen_tag}", always = true }}]
[routes.action]
type = "proxy"
upstream = "http_origin"

[[routes]]
id = "https_proxy"
listener = "https_soak"
host = "*"
path_prefix = "/"
add_headers = [{{ name = "x-soak-gen", value = "{gen_tag}", always = true }}]
[routes.action]
type = "proxy"
upstream = "http_origin"

[[stream_upstreams]]
id = "tcp_echo"
allow_private_ips = true
connect_timeout_ms = 2000
idle_timeout_ms = 10000
[[stream_upstreams.endpoints]]
addr = "127.0.0.1:{tcp_echo_port}"
weight = 1

[[stream_upstreams]]
id = "udp_echo"
allow_private_ips = true
connect_timeout_ms = 2000
idle_timeout_ms = 5000
[[stream_upstreams.endpoints]]
addr = "127.0.0.1:{udp_echo_port}"
weight = 1

[[stream_listeners]]
id = "stream_tcp"
bind = "127.0.0.1:{tcp_stream_port}"
protocol = "tcp"
upstream = "tcp_echo"
max_connections = 256

[[stream_listeners]]
id = "stream_udp"
bind = "127.0.0.1:{udp_stream_port}"
protocol = "udp"
upstream = "udp_echo"
max_connections = 256
idle_timeout_ms = 3000
"""


def sample_proc(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    status_path = Path(f"/proc/{pid}/status")
    if status_path.is_file():
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            for key in ("VmRSS", "VmHWM", "RssAnon", "RssFile", "Threads"):
                if line.startswith(f"{key}:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        out[key] = int(parts[1])
    fd_dir = Path(f"/proc/{pid}/fd")
    if fd_dir.is_dir():
        try:
            out["fd_count"] = len(os.listdir(fd_dir))
        except OSError:
            pass
    return out


@dataclass
class WorkerStats:
    ok: int = 0
    errors: int = 0
    crashed: bool = False
    sample_errors: list[str] = field(default_factory=list)

    def record_err(self, msg: str) -> None:
        self.errors += 1
        if len(self.sample_errors) < 5:
            self.sample_errors.append(msg)

    def record_crash(self, exc: BaseException) -> None:
        self.crashed = True
        self.record_err(f"unhandled worker exception: {exc!r}")


def http_get_with_headers(port: int, path: str, host: str = "localhost") -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": host})
        resp = conn.getresponse()
        body = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run multi-protocol stability soak test for GateAegis.")
    parser.add_argument("--gateaegis-bin", required=True, help="Path to gateaegis binary")
    parser.add_argument("--duration", type=int, default=45, help="Active soak duration in seconds (default: 45)")
    parser.add_argument("--reload-interval", type=int, default=10, help="Hot reload interval in seconds (default: 10)")
    parser.add_argument("--max-rss-growth-kib", type=int, default=24576, help="Max allowed RSS growth after warmup in KiB")
    parser.add_argument("--max-fd-growth", type=int, default=32, help="Max allowed FD growth after settle")
    parser.add_argument("--workers", type=int, help="Number of GateAegis Tokio workers")
    parser.add_argument("--stall-seconds", type=int, default=30, help="Maximum interval without progress per worker")
    parser.add_argument("--output-json", help="Optional path to write JSON soak report")
    args = parser.parse_args()
    if min(args.duration, args.reload_interval, args.stall_seconds) <= 0 or (
        args.workers is not None and args.workers <= 0
    ):
        parser.error("durations and worker counts must be positive")

    if not Path(args.gateaegis_bin).is_file():
        print(f"ERROR: gateaegis binary not found: {args.gateaegis_bin}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="gateaegis-soak-") as tmp:
        tmp_dir = Path(tmp)
        cert_path = tmp_dir / "localhost.pem"
        key_path = tmp_dir / "localhost.key"
        cfg_path = tmp_dir / "gateaegis.toml"
        token_file = tmp_dir / "admin.token"
        cache_dir = tmp_dir / "l2cache"
        cache_dir.mkdir(parents=True, exist_ok=True)

        generate_self_signed_ecdsa(cert_path, key_path)

        origin_port = pick_free_tcp_port()
        tcp_echo_port = pick_free_tcp_port()
        udp_echo_port = pick_free_udp_port()
        http_port = pick_free_tcp_port()
        https_port = pick_free_tcp_port()
        tcp_stream_port = pick_free_tcp_port()
        udp_stream_port = pick_free_udp_port()
        admin_port = pick_free_tcp_port()

        stop_backends = threading.Event()
        origin = ThreadedHTTPServer(("127.0.0.1", origin_port), SoakOriginHandler)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        tcp_echo = ThreadedTcpEchoServer(("127.0.0.1", tcp_echo_port), TcpEchoHandler)
        threading.Thread(target=tcp_echo.serve_forever, daemon=True).start()
        udp_sock, _ = start_udp_echo(udp_echo_port, stop_backends)

        cfg_kwargs = dict(
            http_port=http_port,
            https_port=https_port,
            tcp_stream_port=tcp_stream_port,
            udp_stream_port=udp_stream_port,
            admin_port=admin_port,
            origin_port=origin_port,
            tcp_echo_port=tcp_echo_port,
            udp_echo_port=udp_echo_port,
            token_file=token_file,
            cert_path=cert_path,
            key_path=key_path,
            cache_dir=cache_dir,
        )
        cfg_path.write_text(render_config(**cfg_kwargs, gen_tag="gen-0"), encoding="utf-8")

        subprocess.run(
            [args.gateaegis_bin, "check", "--config", str(cfg_path)],
            check=True,
            timeout=30,
        )
        log_path = tmp_dir / "gateaegis.log"
        log_fp = log_path.open("w", encoding="utf-8")
        env = os.environ.copy()
        if args.workers is not None:
            env["TOKIO_WORKER_THREADS"] = str(args.workers)
        server = subprocess.Popen(
            [args.gateaegis_bin, "run", "--config", str(cfg_path)],
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            env=env,
        )

        stop_load = threading.Event()
        stats = {
            "http_proxy_0": WorkerStats(),
            "http_proxy_1": WorkerStats(),
            "http_cache": WorkerStats(),
            "https_tls": WorkerStats(),
            "stream_tcp": WorkerStats(),
            "stream_udp": WorkerStats(),
            "admin_ops": WorkerStats(),
        }
        samples: list[dict[str, int | float]] = []

        def http_proxy_worker(worker_id: int) -> None:
            st = stats[f"http_proxy_{worker_id}"]
            conn: http.client.HTTPConnection | None = None
            try:
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
                seq = 0
                while not stop_load.is_set():
                    try:
                        conn.request("GET", f"/proxy/w{worker_id}/{seq}", headers={"Host": "localhost"})
                        resp = conn.getresponse()
                        body = resp.read()
                        if resp.status != 200 or body != SoakOriginHandler.payload_4k:
                            st.record_err(f"status={resp.status} len={len(body)} payload_match={body == SoakOriginHandler.payload_4k}")
                        else:
                            st.ok += 1
                        seq += 1
                    except Exception as exc:
                        st.record_err(str(exc))
                        conn.close()
                        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
            except BaseException as exc:
                st.record_crash(exc)
            finally:
                if conn is not None:
                    conn.close()

        def http_cache_worker(worker_id: int) -> None:
            st = stats["http_cache"]
            conn: http.client.HTTPConnection | None = None
            try:
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
                seq = 0
                while not stop_load.is_set():
                    try:
                        key_id = seq % 32
                        conn.request("GET", f"/cache/item-{key_id}", headers={"Host": "localhost"})
                        resp = conn.getresponse()
                        body = resp.read()
                        if resp.status != 200 or body != SoakOriginHandler.payload_4k:
                            st.record_err(f"status={resp.status} len={len(body)} payload_match={body == SoakOriginHandler.payload_4k}")
                        else:
                            st.ok += 1
                        seq += 1
                    except Exception as exc:
                        st.record_err(str(exc))
                        conn.close()
                        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
            except BaseException as exc:
                st.record_crash(exc)
            finally:
                if conn is not None:
                    conn.close()

        def https_worker(worker_id: int) -> None:
            st = stats["https_tls"]
            conn: http.client.HTTPSConnection | None = None
            try:
                ctx = ssl.create_default_context(cafile=str(cert_path))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                conn = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=5)
                seq = 0
                while not stop_load.is_set():
                    try:
                        conn.request("GET", f"/tls/w{worker_id}/{seq}", headers={"Host": "localhost"})
                        resp = conn.getresponse()
                        body = resp.read()
                        if resp.status != 200 or body != SoakOriginHandler.payload_4k:
                            st.record_err(f"status={resp.status} len={len(body)} payload_match={body == SoakOriginHandler.payload_4k}")
                        else:
                            st.ok += 1
                        seq += 1
                    except Exception as exc:
                        st.record_err(str(exc))
                        conn.close()
                        conn = http.client.HTTPSConnection("127.0.0.1", https_port, context=ctx, timeout=5)
            except BaseException as exc:
                st.record_crash(exc)
            finally:
                if conn is not None:
                    conn.close()

        def tcp_stream_worker() -> None:
            st = stats["stream_tcp"]
            try:
                seq = 0
                while not stop_load.is_set():
                    try:
                        payload = f"tcp-soak-{seq:08d}".encode()
                        with socket.create_connection(("127.0.0.1", tcp_stream_port), timeout=5) as s:
                            s.settimeout(5)
                            s.sendall(payload)
                            got = b""
                            while len(got) < len(payload):
                                chunk = s.recv(len(payload) - len(got))
                                if not chunk:
                                    break
                                got += chunk
                            if got != payload:
                                st.record_err(f"mismatch got={got!r}")
                            else:
                                st.ok += 1
                        seq += 1
                    except Exception as exc:
                        st.record_err(str(exc))
                    time.sleep(0.005)
            except BaseException as exc:
                st.record_crash(exc)

        def udp_stream_worker() -> None:
            st = stats["stream_udp"]
            sock: socket.socket | None = None
            try:
                seq = 0
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(3.0)
                while not stop_load.is_set():
                    try:
                        payload = f"udp-soak-{seq:08d}".encode()
                        sock.sendto(payload, ("127.0.0.1", udp_stream_port))
                        got, _ = sock.recvfrom(4096)
                        if got != payload:
                            st.record_err(f"mismatch got={got!r}")
                        else:
                            st.ok += 1
                        seq += 1
                    except Exception as exc:
                        st.record_err(str(exc))
                    time.sleep(0.01)
            except BaseException as exc:
                st.record_crash(exc)
            finally:
                if sock is not None:
                    sock.close()

        try:
            wait_port_open("127.0.0.1", http_port)
            wait_port_open("127.0.0.1", https_port)
            wait_port_open("127.0.0.1", tcp_stream_port)
            wait_port_open("127.0.0.1", admin_port)

            workers: list[tuple[str, threading.Thread]] = [
                ("http_proxy_0", threading.Thread(target=http_proxy_worker, args=(0,), daemon=True)),
                ("http_proxy_1", threading.Thread(target=http_proxy_worker, args=(1,), daemon=True)),
                ("http_cache", threading.Thread(target=http_cache_worker, args=(0,), daemon=True)),
                ("https_tls", threading.Thread(target=https_worker, args=(0,), daemon=True)),
                ("stream_tcp", threading.Thread(target=tcp_stream_worker, daemon=True)),
                ("stream_udp", threading.Thread(target=udp_stream_worker, daemon=True)),
            ]
            if len({id(stats[name]) for name, _ in workers}) != len(workers):
                raise RuntimeError("each worker requires independent progress counters")
            for _, w in workers:
                w.start()

            t0 = time.monotonic()
            progress = {name: (0, t0) for name, _ in workers}
            stalled = set()
            end_time = t0 + args.duration
            next_reload = t0 + args.reload_interval
            reload_gen = 0
            purged_entries_total = 0
            while True:
                now = time.monotonic()
                elapsed = now - t0
                if now >= end_time:
                    break
                if server.poll() is not None:
                    raise RuntimeError(f"GateAegis exited early: {server.returncode}")
                for name, thread in workers:
                    prev, last = progress[name]
                    count = stats[name].ok
                    if not thread.is_alive() or (prev == count and now - last >= args.stall_seconds):
                        stalled.add(name)
                    if count != prev:
                        progress[name] = (count, now)
                if stalled:
                    break

                s = sample_proc(server.pid)
                s["t_sec"] = round(elapsed, 2)
                samples.append(s)

                if now >= next_reload:
                    reload_gen += 1
                    expected_gen = f"gen-{reload_gen}"
                    cfg_path.write_text(
                        render_config(**cfg_kwargs, gen_tag=expected_gen),
                        encoding="utf-8",
                    )
                    res_reload = subprocess.run(
                        [args.gateaegis_bin, "reload", "--config", str(cfg_path)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        timeout=15,
                    )
                    if res_reload.returncode != 0:
                        stats["admin_ops"].record_err(f"reload failed: {res_reload.stdout.strip()}")
                    else:
                        # Verify the newly published generation header is live on the data plane.
                        try:
                            st_code, hdrs, body = http_get_with_headers(
                                http_port, f"/proxy/gen-check-{reload_gen}"
                            )
                            got_gen = hdrs.get("x-soak-gen")
                            if st_code != 200 or len(body) != 4096 or got_gen != expected_gen:
                                stats["admin_ops"].record_err(
                                    f"reload verification mismatch: status={st_code} x-soak-gen={got_gen!r} expected={expected_gen!r}"
                                )
                            else:
                                stats["admin_ops"].ok += 1
                        except Exception as exc:
                            stats["admin_ops"].record_err(f"reload probe error: {exc}")

                    # Exercise a dedicated cache key: MISS -> HIT -> exact purge (>= 1) -> MISS.
                    probe_path = f"/cache/purge-probe-{reload_gen}"
                    probe_key = f"http://localhost:{http_port}{probe_path}"
                    try:
                        s1, h1, b1 = http_get_with_headers(http_port, probe_path)
                        s2, h2, b2 = http_get_with_headers(http_port, probe_path)
                        if (
                            s1 != 200
                            or len(b1) != 4096
                            or h1.get("x-cache") != "MISS"
                            or s2 != 200
                            or len(b2) != 4096
                            or h2.get("x-cache") != "HIT"
                        ):
                            stats["admin_ops"].record_err(
                                f"pre-purge probe failed: s1={s1} x1={h1.get('x-cache')} s2={s2} x2={h2.get('x-cache')}"
                            )
                        else:
                            res_purge = subprocess.run(
                                [
                                    args.gateaegis_bin,
                                    "cache",
                                    "purge",
                                    "--config",
                                    str(cfg_path),
                                    "--cache",
                                    "soak_cache",
                                    "--mode",
                                    "exact",
                                    "--key",
                                    probe_key,
                                ],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                text=True,
                                timeout=15,
                            )
                            m_purged = re.search(r"purged=(\d+)", res_purge.stdout)
                            purged_n = int(m_purged.group(1)) if m_purged else 0
                            if res_purge.returncode != 0 or purged_n < 1:
                                stats["admin_ops"].record_err(
                                    f"purge failed or zero entries: rc={res_purge.returncode} out={res_purge.stdout.strip()}"
                                )
                            else:
                                s3, h3, b3 = http_get_with_headers(http_port, probe_path)
                                if s3 != 200 or len(b3) != 4096 or h3.get("x-cache") != "MISS":
                                    stats["admin_ops"].record_err(
                                        f"post-purge probe did not MISS: s3={s3} x3={h3.get('x-cache')}"
                                    )
                                else:
                                    purged_entries_total += purged_n
                                    stats["admin_ops"].ok += 1
                    except Exception as exc:
                        stats["admin_ops"].record_err(f"purge probe error: {exc}")

                    next_reload = now + args.reload_interval

                after_loop = time.monotonic()
                sleep_for = min(2.0, next_reload - after_loop, end_time - after_loop)
                if sleep_for > 0:
                    time.sleep(sleep_for)

            stop_load.set()
            stuck_workers: list[str] = []
            for w_name, w in workers:
                w.join(timeout=10)
                if w.is_alive():
                    stuck_workers.append(w_name)

            # Allow idle UDP sessions (3s idle_timeout_ms) and pooled conns to settle.
            time.sleep(4.0)
            settled = sample_proc(server.pid)
            settled["t_sec"] = round(time.monotonic() - t0, 2)
            samples.append(settled)

            # Graceful shutdown check.
            if os.name == "nt":
                server.terminate()
            else:
                server.send_signal(signal.SIGTERM)
            try:
                shutdown_rc = server.wait(timeout=15)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
                shutdown_rc = -1

            warmup_idx = min(3, max(0, len(samples) - 2))
            warmup_rss = int(samples[warmup_idx].get("VmRSS", 0)) if samples else 0
            settled_rss = int(settled.get("VmRSS", 0))
            peak_rss = max((int(x.get("VmHWM", x.get("VmRSS", 0))) for x in samples), default=0)
            warmup_fd = int(samples[warmup_idx].get("fd_count", 0)) if samples else 0
            settled_fd = int(settled.get("fd_count", 0))

            rss_growth = settled_rss - warmup_rss
            fd_growth = settled_fd - warmup_fd
            total_ok = sum(st.ok for st in stats.values())
            total_err = sum(st.errors for st in stats.values())

            report = {
                "duration_sec": args.duration,
                "tokio_workers": env.get("TOKIO_WORKER_THREADS", "auto"),
                "stalled": sorted(stalled),
                "reloads_attempted": reload_gen,
                "purged_entries_total": purged_entries_total,
                "shutdown_exit_code": shutdown_rc,
                "total_ok": total_ok,
                "total_errors": total_err,
                "stuck_workers": stuck_workers,
                "workers": {
                    k: {
                        "ok": v.ok,
                        "errors": v.errors,
                        "crashed": v.crashed,
                        "sample_errors": v.sample_errors,
                    }
                    for k, v in stats.items()
                },
                "memory_kib": {
                    "warmup_rss": warmup_rss,
                    "settled_rss": settled_rss,
                    "peak_hwm": peak_rss,
                    "rss_growth_after_warmup": rss_growth,
                },
                "fds": {
                    "warmup_fd": warmup_fd,
                    "settled_fd": settled_fd,
                    "fd_growth_after_settle": fd_growth,
                },
                "samples": samples,
            }

            print(json.dumps({k: v for k, v in report.items() if k != "samples"}, indent=2))
            if args.output_json:
                out_p = Path(args.output_json)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(report, indent=2), encoding="utf-8")

            failed = False
            if stalled:
                print(f"FAIL: workers stopped making progress: {sorted(stalled)}", file=sys.stderr)
                failed = True
            if total_err > 0:
                print(f"FAIL: observed {total_err} total errors during soak", file=sys.stderr)
                failed = True
            if stuck_workers:
                print(f"FAIL: workers did not exit cleanly: {stuck_workers}", file=sys.stderr)
                failed = True
            expect_reload_cycle = args.duration > args.reload_interval
            for name, st in stats.items():
                if st.crashed:
                    print(f"FAIL: worker '{name}' exited abnormally: {st.sample_errors}", file=sys.stderr)
                    failed = True
                if name == "admin_ops" and not expect_reload_cycle:
                    continue
                if st.ok == 0:
                    print(f"FAIL: worker '{name}' completed 0 operations", file=sys.stderr)
                    failed = True
            if expect_reload_cycle and (reload_gen == 0 or purged_entries_total == 0):
                print(
                    f"FAIL: expected reloads and cache purges (reloads={reload_gen}, purged={purged_entries_total})",
                    file=sys.stderr,
                )
                failed = True
            if shutdown_rc != 0:
                print(f"FAIL: graceful shutdown returned exit code {shutdown_rc}", file=sys.stderr)
                failed = True
            if sys.platform.startswith("linux"):
                if warmup_rss <= 0 or settled_rss <= 0 or warmup_fd <= 0 or settled_fd <= 0:
                    print(
                        f"FAIL: missing Linux /proc metrics (warmup_rss={warmup_rss}, settled_rss={settled_rss}, warmup_fd={warmup_fd}, settled_fd={settled_fd})",
                        file=sys.stderr,
                    )
                    failed = True
            if warmup_rss > 0 and rss_growth > args.max_rss_growth_kib:
                print(
                    f"FAIL: RSS grew by {rss_growth} KiB (> {args.max_rss_growth_kib} KiB)",
                    file=sys.stderr,
                )
                failed = True
            if warmup_fd > 0 and fd_growth > args.max_fd_growth:
                print(
                    f"FAIL: FD count grew by {fd_growth} (> {args.max_fd_growth})",
                    file=sys.stderr,
                )
                failed = True
            if failed:
                log_fp.flush()
                if log_path.is_file():
                    tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                    if tail:
                        print("=== gateaegis output ===", file=sys.stderr)
                        print(tail, file=sys.stderr)
            return 1 if failed else 0
        finally:
            stop_load.set()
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
            log_fp.close()
            stop_backends.set()
            udp_sock.close()
            origin.shutdown()
            origin.server_close()
            tcp_echo.shutdown()
            tcp_echo.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
