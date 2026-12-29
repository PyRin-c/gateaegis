"""Loopback origin, uploads and lifecycle observations for the P1 harness."""

from collections import Counter
import http.client
import http.server
import json
from pathlib import Path
import socket
from threading import Lock
from time import monotonic, sleep

from compare import IP


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.connection.settimeout(4)
        self.server.note("upload_started")
        self.server.note("active", 1)
        try:
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                size = 0
                while True:
                    line = self.rfile.readline(4096)
                    if not line:
                        raise ConnectionError("client ended the chunked request")
                    chunk = int(line.strip().split(b";", 1)[0], 16)
                    if not chunk:
                        self.rfile.readline(4096)
                        break
                    if len(self.rfile.read(chunk)) != chunk or self.rfile.read(2) != b"\r\n":
                        raise ConnectionError("client ended a chunk")
                    size += chunk
            else:
                size = int(self.headers.get("Content-Length", "0"))
                if len(self.rfile.read(size)) != size:
                    raise ConnectionError("client ended the upload")
        except (ConnectionError, TimeoutError):
            self.server.note("upload_incomplete")
            self.close_connection = True
            return
        finally:
            self.server.note("active", -1)
        self.server.note("upload_completed")
        self.reply(json.dumps({"bytes": size}).encode())

    def do_GET(self):
        self.server.note("active", 1)
        try:
            if self.path == "/slow-headers":
                self.server.note("slow_headers")
                sleep(0.9)
            if self.path in ("/slow-body", "/cancel-download"):
                self.server.note(self.path[1:])
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.end_headers()
                self.wfile.write(b"abc")
                self.wfile.flush()
                sleep(0.9)
                self.wfile.write(b"def")
            else:
                self.reply(b"x" * (256 * 1024) if self.path == "/download" else b"healthy")
        finally:
            self.server.note("active", -1)


class OriginServer(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__((IP, 0), Origin)
        self.stats = Counter()
        self.lock = Lock()

    def note(self, tag, amount=1):
        with self.lock:
            self.stats[tag] += amount

    def snapshot(self):
        with self.lock:
            return dict(self.stats)


def response_fields(response, body):
    names = ("Content-Type", "Content-Length", "Content-Range", "Content-Encoding", "Vary",
             "ETag", "Last-Modified", "Allow", "Location")
    decoded = body.decode("utf-8", errors="backslashreplace")
    if response.status == 200:
        try:
            received_bytes = json.loads(decoded).get("bytes")
        except (ValueError, AttributeError):
            received_bytes = None
    else:
        received_bytes = None
    return {"status": response.status, "body_bytes": len(body), "body_preview": decoded[:160],
            "upstream_bytes": received_bytes,
            **{name.lower(): response.getheader(name) for name in names}}


def upload(port, path, size, *, chunked=False, delay=0):
    conn = http.client.HTTPConnection(IP, port, timeout=5)
    started = monotonic()
    try:
        conn.putrequest("POST", path, skip_host=True)
        conn.putheader("Host", "app.test")
        conn.putheader("Connection", "close")
        conn.putheader("Transfer-Encoding" if chunked else "Content-Length", "chunked" if chunked else str(size))
        conn.endheaders()
        remaining = size
        try:
            while remaining:
                n = min(8192, remaining)
                conn.send(f"{n:x}\r\n".encode() + b"x" * n + b"\r\n" if chunked else b"x" * n)
                remaining -= n
                if remaining and delay:
                    sleep(delay)
            if chunked:
                conn.send(b"0\r\n\r\n")
        except ConnectionError:
            # A receiver may reject from the header and close before the body finishes.
            pass
        response = conn.getresponse()
        return {**response_fields(response, response.read()), "elapsed_ms": round((monotonic() - started) * 1000)}
    except (OSError, http.client.HTTPException) as exc:
        return {"status": None, "io_error": type(exc).__name__}
    finally:
        conn.close()


def get(port, path, *, pace=0, cancel=False):
    started = monotonic()
    conn = http.client.HTTPConnection(IP, port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": "app.test", "Connection": "close"})
        response = conn.getresponse()
        header_ms = round((monotonic() - started) * 1000)
        parts = bytearray()
        incomplete = False
        try:
            if cancel:
                parts.extend(response.read(3))
            else:
                while chunk := response.read(4096):
                    parts.extend(chunk)
                    if pace:
                        sleep(pace)
                length = response.getheader("Content-Length")
                incomplete = length is not None and len(parts) != int(length)
        except (http.client.IncompleteRead, TimeoutError, ConnectionError) as exc:
            if isinstance(exc, http.client.IncompleteRead):
                parts.extend(exc.partial)
            incomplete = True
        return {**response_fields(response, parts), "header_ms": header_ms,
                "elapsed_ms": round((monotonic() - started) * 1000), "incomplete": incomplete,
                "client_cancelled": cancel}
    except (OSError, http.client.HTTPException) as exc:
        return {"status": None, "io_error": type(exc).__name__, "elapsed_ms": round((monotonic() - started) * 1000)}
    finally:
        conn.close()


def partial_upload(port, *, stall):
    with socket.create_connection((IP, port), timeout=4) as conn:
        conn.sendall(b"POST /upload HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\nContent-Length: 8192\r\n\r\nx")
        if not stall:
            return {"client_cancelled": True}
        try:
            with conn.makefile("rb") as stream:
                line = stream.readline(4096).decode().strip()
            return {"wire_status_line": line}
        except TimeoutError:
            return {"wire_status_line": None, "io_error": "TimeoutError"}


def process_sample(pid):
    root = Path(f"/proc/{pid}")
    children = (root / f"task/{pid}/children").read_text().split()
    result = []
    for pid in [pid, *children]:
        process = Path(f"/proc/{pid}")
        try:
            mem = next(line for line in (process / "status").read_text().splitlines() if line.startswith("VmRSS:"))
            result.append({"fd": len(list((process / "fd").iterdir())), "rss_kib": int(mem.split()[1])})
        except (OSError, StopIteration):
            result.append(None)
    return result


def lifecycle(port, process, origin):
    baseline = origin.snapshot()
    before = process_sample(process.pid)
    requests = {"paced-upload": upload(port, "/upload", 64 * 1024, delay=0.04),
                "paced-client-read": get(port, "/download", pace=0.005),
                "cancel-upload": partial_upload(port, stall=False),
                "cancel-download": get(port, "/cancel-download", cancel=True),
                "slow-upstream-headers": get(port, "/slow-headers"),
                "slow-upstream-body": get(port, "/slow-body"),
                "stalled-upload": partial_upload(port, stall=True),
                "post-failure-upload": upload(port, "/upload", 4096),
                "post-failure-get": get(port, "/health")}
    deadline = monotonic() + 5
    while origin.snapshot().get("active", 0) and monotonic() < deadline:
        sleep(0.05)
    final = origin.snapshot()
    return {"requests": requests, "process_before": before, "process_after": process_sample(process.pid),
            "origin_delta": {key: final.get(key, 0) - baseline.get(key, 0) for key in final},
            "origin_active_after": final.get("active", 0)}
