"""Compare SSE delivery milestones on a synthetic, loopback-only GateAegis route.

Python 3.11+. No model, GPU, external service, or existing configuration needed.
Only the fixed events below are understood. This is not a general SSE parser.
"""

import argparse
import json
import socket
import subprocess
import tempfile
import threading
import time
import zlib
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
ROUTE = "/v1/chat/completions"
EVENTS = [
    (0.0, b": ping\n\n"),
    (0.1, b'data: {"choices":[{"index":0,"delta":{"role":"assistant"}}]}\n\n'),
    (0.2, b'data: {"choices":[{"index":0,"delta":{"content":"hello"}}]}\n\n'),
    (0.2, b'data: {"choices":[{"index":0,"delta":{"content":" world"}}]}\n\n'),
    (0.1, b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'),
    (0.0, b'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}\n\n'),
    (0.0, b"data: [DONE]\n\n"),
]
METRICS = ("http_ttfb", "http_request_duration", "upstream_request_duration")


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != ROUTE:
            self.send_error(404)
            return
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for delay, event in EVENTS:
            if delay:
                time.sleep(delay)
            self.wfile.write(f"{len(event):x}\r\n".encode() + event + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")


def measure(port):
    data = json.dumps({"model": "mock", "stream": True, "messages": [{"role": "user", "content": "hi"}]})
    with closing(HTTPConnection(HOST, port, timeout=5)) as conn:
        start = time.perf_counter()

        def ms():
            return round((time.perf_counter() - start) * 1000, 2)

        conn.request("POST", ROUTE, data, {"Content-Type": "application/json", "Accept-Encoding": "gzip"})
        response = conn.getresponse()
        result = {"headers_ms": ms(), "encoding": response.getheader("Content-Encoding", "identity")}
        if response.status != 200:
            raise RuntimeError(f"unexpected HTTP {response.status}")
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS) if result["encoding"] == "gzip" else None
        received = bytearray()
        while chunk := response.read1(4096):
            received.extend(inflater.decompress(chunk) if inflater else chunk)
            if received:
                result.setdefault("body_ms", ms())
            if "content_ms" not in result and EVENTS[2][1] in received:
                result["content_ms"] = ms()
        result["eof_ms"] = ms()
        if (inflater and not inflater.eof) or received != b"".join(event for _, event in EVENTS):
            raise RuntimeError("SSE payload did not match the fixture")
        return result


def configuration(origin, proxy, admin, compression, override):
    return f"""
[server.compression]
enabled = {str(compression).lower()}

[admin]
type = "loopback_token"
bind = "{HOST}:{admin}"
token_file = "probe.token"

[[listeners]]
id = "local"
bind = "{HOST}:{proxy}"
protocol = "http"

[[upstreams]]
id = "mock"
scheme = "http"
http_version = "h1"
allow_private_ips = true
endpoints = [{{ addr = "{HOST}:{origin}" }}]

[[routes]]
id = "chat"
listener = "local"
host = "*"
path_exact = "{ROUTE}"
allowed_methods = ["POST"]
{override}
[routes.action]
type = "proxy"
upstream = "mock"
"""


def metrics(admin, directory):
    token = (directory / "probe.token").read_text(encoding="ascii").strip()
    with closing(HTTPConnection(HOST, admin, timeout=3)) as conn:
        conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"metrics returned HTTP {response.status}")
        return dict(line.split() for line in response.read().decode().splitlines()
                    if line.startswith("gateaegis_") and "{" not in line)


def run_profile(binary, origin, name, compression, override, count):
    with socket.socket() as front, socket.socket() as control:
        front.bind((HOST, 0))
        control.bind((HOST, 0))
        proxy, admin = front.getsockname()[1], control.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        config = configuration(origin, proxy, admin, compression, override)
        (directory / "probe.toml").write_text(config, encoding="utf-8")
        with subprocess.Popen([binary, "run", "--config", "probe.toml"], cwd=directory,
                              stdout=subprocess.DEVNULL) as process:
            try:
                deadline = time.monotonic() + 10
                while True:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("local GateAegis startup failed")
                    try:
                        base = metrics(admin, directory)
                        with socket.create_connection((HOST, proxy), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.05)
                for _ in range(count):
                    row = measure(proxy)
                    current = metrics(admin, directory)
                    for key in METRICS:
                        metric = f"gateaegis_{key}_seconds"
                        if int(current[metric + "_count"]) - int(base[metric + "_count"]) != 1:
                            raise RuntimeError(f"expected one sample of {metric}")
                        delta = float(current[metric + "_sum"]) - float(base[metric + "_sum"])
                        row[key + "_ms"] = round(delta * 1000, 3)
                    print(json.dumps({"profile": name, **row}), flush=True)
                    base = current
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis-bin", required=True, type=Path)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    binary = args.gateaegis_bin.resolve(strict=True)
    with ThreadingHTTPServer((HOST, 0), Origin) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for name, enabled, override in [
                ("off", False, ""),
                ("global", True, ""),
                ("route_off", True, "compression = { enabled = false }"),
            ]:
                run_profile(binary, server.server_port, name, enabled, override, args.repeat)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
