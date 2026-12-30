#!/usr/bin/env python3
"""Run the operations examples against local HTTP and FastCGI fixtures on Linux."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from typing import Optional
from urllib.parse import urlsplit


LOCAL = "127.0.0.1"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "operations"
EVENTS = b"data: one\n\ndata: two\n\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def eventually(probe, message, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = probe()
            if result:
                return result
        except OSError:
            pass
        time.sleep(0.025)
    raise RuntimeError(message)


class Observation:
    def __init__(self):
        self.lock = threading.Lock()
        self.counts = Counter()
        self.release_stream = threading.Event()

    def record(self, key):
        with self.lock:
            self.counts[key] += 1

    def snapshot(self):
        with self.lock:
            return self.counts.copy()


class HttpFixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass  # Only the fixture route and response decisions are recorded.

    def do_POST(self):
        url = urlsplit(self.path)
        if url.path != "/upload":
            self.reply(404, b"fixture origin miss")
            return
        if self.headers.get("Transfer-Encoding") == "chunked":
            payload = bytearray()
            while line := self.rfile.readline():
                length = int(line.strip(), 16)
                if length == 0:
                    self.rfile.readline()
                    break
                data = self.rfile.read(length)
                if len(data) != length or self.rfile.read(2) != b"\r\n":
                    return
                payload.extend(data)
            else:
                return
        else:
            length = int(self.headers.get("Content-Length", "0"))
            payload = self.rfile.read(length)
        self.server.observation.record("http POST /upload")
        response = b"x" * 8193 if url.query == "oversize=1" else payload
        if url.query == "size=1":
            response = str(len(payload)).encode()
        self.reply(200, response, {"Content-Type": "application/octet-stream"})

    def do_GET(self):
        path = urlsplit(self.path).path
        obs = self.server.observation
        obs.record("http " + path)
        if path == "/verify":
            decision = self.headers.get("X-Fixture-Decision")
            if self.headers.get("X-Fixture-User"):
                obs.record("auth spoof received")
            if decision == "allow":
                obs.record("auth allow")
                self.reply(204, b"", {"X-Fixture-User": "fixture-user"})
            elif decision == "unavailable":
                obs.record("auth unavailable")
                self.reply(503, b"")
            else:
                obs.record("auth deny")
                self.reply(401, b"", {"WWW-Authenticate": 'Basic realm="fixture"'})
        elif path == "/feed":
            self.reply(200, b"public feed\n", {"Cache-Control": "public, max-age=300"})
        elif path == "/echo":
            body = json.dumps({
                "host": self.headers.get("Host"),
                "target": self.path,
                "user": self.headers.get("X-Fixture-User"),
            }, sort_keys=True).encode()
            self.reply(200, body, {"Cache-Control": "private, no-store"})
        elif path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(EVENTS)))
            self.end_headers()
            self.wfile.write(b"data: one\n\n")
            self.wfile.flush()
            if self.path == "/events?hold=1":
                obs.release_stream.wait(timeout=10)
            else:
                time.sleep(0.06)
            self.wfile.write(b"data: two\n\n")
        else:
            self.reply(404, b"fixture origin miss")

    def reply(self, status, body, headers=None):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


def fcgi_parameters(payload):
    params = {}
    pos = 0
    while pos < len(payload):
        sizes = []
        for _ in range(2):
            size = payload[pos]
            if size & 128:
                size = int.from_bytes(payload[pos:pos + 4], "big") & 0x7fffffff
                pos += 4
            else:
                pos += 1
            sizes.append(size)
        name_size, value_size = sizes
        name = payload[pos:pos + name_size]
        pos += name_size
        params[name] = payload[pos:pos + value_size]
        pos += value_size
    return params


def fcgi_record(kind, request_id, data):
    return struct.pack("!BBHHBB", 1, kind, request_id, len(data), 0, 0) + data


class FastCgiFixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        params = bytearray()
        while header := self.rfile.read(8):
            version, kind, request_id, size, padding, _ = struct.unpack("!BBHHBB", header)
            require(version == 1, "unexpected FastCGI version")
            data = self.rfile.read(size)
            self.rfile.read(padding)
            if kind == 4:  # FCGI_PARAMS
                params.extend(data)
            if kind == 5 and not data:  # Final FCGI_STDIN record
                fields = fcgi_parameters(bytes(params))
                expected_script = os.fsencode(self.server.script)
                script = fields.get(b"SCRIPT_FILENAME", b"")
                # GateAegis can pass a path relative to its working directory.
                script = os.path.normpath(os.path.join(os.fsencode(self.server.cwd), script))
                valid = (
                    script == expected_script
                    and fields.get(b"SCRIPT_NAME") == b"/index.php"
                    and fields.get(b"REQUEST_METHOD") == b"GET"
                    and not fields.get(b"PATH_INFO")
                )
                self.server.observation.record("fastcgi valid" if valid else "fastcgi mismatch")
                body = (
                    b"Content-Type: text/plain; charset=utf-8\r\n\r\nphp entry\n" if valid
                    else b"Status: 500 Invalid fixture parameters\r\n\r\ninvalid FastCGI parameters"
                )
                self.wfile.write(fcgi_record(6, request_id, body))
                self.wfile.write(fcgi_record(6, request_id, b""))
                self.wfile.write(fcgi_record(3, request_id, bytes(8)))
                return


class FastCgiServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextmanager
def running_fixture(server, observation):
    with server:
        server.observation = observation
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            observation.release_stream.set()
            server.shutdown()
            thread.join()


@dataclass(frozen=True)
class Edge:
    port: int
    tls: Optional[ssl.SSLContext] = None

    def request(self, host, path, headers=None, keep_alive=False, body=None):
        connection = http.client.HTTPConnection(LOCAL, self.port, timeout=6)
        wire = {"Host": host}
        if not keep_alive:
            wire["Connection"] = "close"
        wire.update(headers or {})
        try:
            if self.tls is not None:
                connection.connect()
                connection.sock = self.tls.wrap_socket(connection.sock, server_hostname=host)
            connection.request("GET" if body is None else "POST", path, body=body, headers=wire)
            return connection, connection.getresponse()
        except BaseException:
            connection.close()
            raise

    def fetch(self, host, path, headers=None, *, body=None):
        connection, response = self.request(host, path, headers, body=body)
        try:
            return response.status, response.headers, response.read()
        finally:
            connection.close()


def command(argv, cwd, *, expected_success=True):
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=15)
    require((result.returncode == 0) == expected_success,
            f"{argv[1:]} exited {result.returncode}: {result.stdout}{result.stderr}")
    return result.stdout + result.stderr


def create_test_pki(cwd, names):
    # cwd is private and temporary. Each run receives a new ECDSA CA and two
    # leaf keys with separate server/client extended key usages.
    pki = cwd / "tls"
    pki.mkdir(mode=0o700)
    openssl = shutil.which("openssl")
    require(openssl, "--https requires openssl on PATH")
    command([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-noenc", "-subj", "/CN=GateAegis local rehearsal CA", "-days", "1", "-sha256",
             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", "ca.key", "-out", "ca.pem"], pki)
    for serial, role, subject in ((2, "server", "health.test"), (3, "client", "operations-rehearsal")):
        command([openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-noenc", "-subj", f"/CN={subject}", "-keyout", f"{role}.key", "-out", f"{role}.csr"], pki)
        extensions = f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={role}Auth\n"
        if role == "server":
            extensions += "subjectAltName=" + ",".join(f"DNS:{name}" for name in names) + "\n"
        (pki / f"{role}.ext").write_text(extensions, encoding="ascii")
        command([openssl, "x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                 "-set_serial", str(serial), "-days", "1", "-sha256",
                 "-extfile", f"{role}.ext", "-out", f"{role}.pem"], pki)
    (pki / "ca.key").unlink()
    return pki


def client_tls(pki, *, trust=True, identity=True):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    if trust:
        context.load_verify_locations(cafile=str(pki / "ca.pem"))
    if identity:
        context.load_cert_chain(str(pki / "client.pem"), str(pki / "client.key"))
    return context


def gateaegis_tls_config(config, names):
    config = config.replace('protocol = "http"',
                            'protocol = "https"\ntls_profile = "fixture"\nstrict_sni = true\n'
                            'certificates = ["fixture"]\nclient_auth_trust_bundle = "tls/ca.pem"')
    config = config.replace('$request_time"', '$request_time $tls_protocol"')
    return config + f"""
[tls_profiles.fixture]
policy = "compatible"
min_version = "1.3"

[[certificates]]
id = "fixture"
server_names = {json.dumps(names)}

[certificates.source]
type = "files"
certificate = "tls/server.pem"
private_key = "tls/server.key"
"""


def check_tls(edges, pki):
    missing_trust = client_tls(pki, trust=False)
    missing_identity = client_tls(pki, identity=False)
    for name, edge in edges.items():
        try:
            Edge(edge.port, missing_trust).fetch("health.test", "/healthz")
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise RuntimeError(f"{name} unexpectedly accepted an untrusted server certificate")
        try:
            status, _, _ = Edge(edge.port, missing_identity).fetch("health.test", "/healthz")
        except ssl.SSLError:
            pass
        else:
            require(status in (400, 403), f"{name} returned HTTP {status} without a client certificate")

    # nginx's default TLS server presents its certificate even for a different
    # SNI, which allows an independent hostname verification check.
    try:
        edges["nginx"].fetch("name-mismatch.test", "/healthz")
    except ssl.SSLCertVerificationError as err:
        require("hostname mismatch" in err.verify_message.lower(),
                f"unexpected certificate error for name mismatch: {err.verify_message}")
    else:
        raise RuntimeError("client unexpectedly accepted a certificate for a different name")
    try:
        edges["gateaegis"].fetch("name-mismatch.test", "/healthz")
    except ssl.SSLError:
        pass
    else:
        raise RuntimeError("GateAegis unexpectedly accepted an unknown SNI")
    return {
        "server_trust": "untrusted certificate rejected on both edges",
        "host_verification": "client rejected wrong certificate name on nginx",
        "sni": "GateAegis rejected unknown SNI",
        "client_authentication": "missing client certificate rejected on both edges",
    }


@contextmanager
def child(argv, cwd, logfile, stop_signal):
    with logfile.open("wb") as log:
        process = subprocess.Popen(argv, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.send_signal(stop_signal)
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def read_log(path):
    return path.read_text(encoding="utf-8", errors="replace")


def has_diagnostic(log, message, *, reason, generation=None):
    return any(message in line and f'reason="{reason}"' in line.split()
               and (generation is None or f"generation={generation}" in line.split())
               for line in log.splitlines())


def fd_snapshot(process, port):
    proc = Path(f"/proc/{process.pid}")
    descriptors = list((proc / "fd").iterdir())
    socket_inodes = set()
    for descriptor in descriptors:
        try:
            target = os.readlink(descriptor)
        except FileNotFoundError:
            continue  # A closing connection may disappear while /proc is being read.
        if target.startswith("socket:["):
            socket_inodes.add(target[8:-1])

    clients = {}
    with (proc / "net/tcp").open() as table:
        next(table)
        for line in table:
            fields = line.split()
            if fields[9] in socket_inodes and int(fields[1].split(":")[1], 16) == port and fields[3] != "0A":
                clients[int(fields[2].split(":")[1], 16)] = fields[3]
    return len(descriptors), clients


def fd_recovery(process, edge, count=12):
    def settled(limit=None):
        current, clients = fd_snapshot(process, edge.port)
        return (current,) if not clients and (limit is None or current <= limit) else None

    # The last one-shot request can still own a closing server-side FD.
    before, = eventually(settled, "previous client sockets did not drain before the FD probe")
    with ExitStack() as opened:
        peers = set()
        for _ in range(count):
            connection, response = edge.request("health.test", "/healthz", keep_alive=True)
            opened.callback(connection.close)
            require(response.status == 200 and response.read(), "keep-alive probe failed")
            require(connection.sock is not None, "fixture closed a keep-alive connection")
            peers.add(connection.sock.getsockname()[1])
        held, clients = fd_snapshot(process, edge.port)
        established = sum(clients.get(peer) == "01" for peer in peers)
        require(established == count, f"server holds {established} of {count} established keep-alive sockets")

    after, = eventually(lambda: settled(before), f"client sockets and FDs did not return to baseline {before}")
    return {"before": before, "held": held, "settled": after, "held_established": established}


CASES = (
    ("docs", "docs.test", "/", 200, EXAMPLES / "www/docs/index.html", {}),
    ("spa", "app.test", "/settings/team", 200, EXAMPLES / "www/spa/index.html", {}),
    ("asset", "app.test", "/assets/app.js", 200, EXAMPLES / "www/spa/assets/app.js", {}),
    ("asset_miss", "app.test", "/assets/missing.js", 404, None, {}),
    ("unknown_host", "missing.test", "/", 404, b"unknown site", {}),
    ("public", "api.test", "/feed", 200, b"public feed\n", {}),
    ("auth_denied", "api.test", "/v1/echo", 401, None, {"X-Fixture-User": "spoof"}),
    ("auth_allowed", "api.test", "/v1/echo?q=one", 200,
     b'{"host": "api.test", "target": "/echo?q=one", "user": "fixture-user"}',
     {"X-Fixture-Decision": "allow", "X-Fixture-User": "spoof"}),
    ("sse", "api.test", "/events", 200, EVENTS, {}),
    ("php", "php.test", "/index.php", 200, b"php entry\n", {}),
    ("php_redirect", "php.test", "/", 302, None, {}),
    ("php_unknown", "php.test", "/hidden.php", 404, b"unknown PHP route", {}),
)


def sample(edge, case, revision):
    name, host, path, status, body, headers = case
    start = time.perf_counter()
    try:
        actual, response_headers, payload = edge.fetch(host, path, headers)
        elapsed_ms = (time.perf_counter() - start) * 1000
        expected = body.read_bytes() if isinstance(body, Path) else body
        valid = (
            actual == status
            and (expected is None or payload == expected)
            and (status >= 400 or response_headers.get("X-Config-Revision") == revision)
            and (name != "sse" or response_headers.get_content_type() == "text/event-stream")
            and (name != "php_redirect" or response_headers.get("Location") == "/index.php")
            and (name != "auth_denied" or response_headers.get("WWW-Authenticate") == 'Basic realm="fixture"')
        )
        error = None if valid else f"{name}: HTTP {actual}, contract mismatch"
        server_error = actual >= 500
    except (OSError, http.client.HTTPException) as err:
        elapsed_ms = (time.perf_counter() - start) * 1000
        error = f"{name}: {type(err).__name__}"
        server_error = False
    return elapsed_ms, error, server_error


def summarize(rows):
    durations = sorted(row[0] for row in rows)
    errors = Counter(row[1] for row in rows if row[1])
    return {
        "requests": len(rows),
        "contract_failures": sum(errors.values()),
        "failure_rate": sum(errors.values()) / len(rows),
        "http_5xx": sum(row[2] for row in rows),
        "p95_ms": round(durations[math.ceil(0.95 * len(rows)) - 1], 3),
        "p99_ms": round(durations[math.ceil(0.99 * len(rows)) - 1], 3),
        "max_ms": round(durations[-1], 3),
        "errors": dict(errors),
    }


def run_phase(pool, edges, gate_share, cycles, gate_revision="revision-a"):
    # Move complete sets of requests so both edges see the same app mix.
    futures = {"nginx": [], "gateaegis": []}
    for cycle in range(cycles):
        edge = "gateaegis" if cycle % 4 < round(gate_share * 4) else "nginx"
        revision = gate_revision if edge == "gateaegis" else "nginx"
        for case in CASES:
            futures[edge].append(pool.submit(sample, edges[edge], case, revision))
    reports = {
        edge: summarize([future.result() for future in jobs])
        for edge, jobs in futures.items() if jobs
    }
    return reports


def atomic_write(path, text):
    candidate = path.with_suffix(".next")
    candidate.write_text(text, encoding="utf-8")
    candidate.replace(path)


def generation(gateaegis, cwd):
    status = command([gateaegis, "status", "--config", "observer.toml", "--raw-metrics"], cwd)
    match = re.search(r"generation=(\d+)", status)
    require(match, "admin did not report an active generation")
    return int(match[1]), status


def check_log(path, expected, tls_label=None):
    records = set()
    for line in read_log(path).splitlines():
        fields = line.split()
        if len(fields) == (7 if tls_label else 6) and fields[3].isdecimal():
            source, method, uri, status = fields[:4]
            require("?" not in uri, f"query in access log {path.name}")
            if tls_label and fields[-1] != tls_label:
                continue
            records.add((source, method, uri, status))
    require(expected <= records, f"access log {path.name} lacks {sorted(expected - records)}")
    return len(records)


def check_migration_source(nginx, cwd, source):
    nginx_check = cwd / "migration-syntax-test.conf"
    temp_paths = "\n".join(f"    {name}_temp_path migration_{name}_temp;"
                           for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    nginx_check.write_text("pid migration-nginx.pid;\n"
                           + source.replace("http {", f"http {{\n    access_log off;\n{temp_paths}"),
                           encoding="utf-8")
    command([nginx, "-e", "stderr", "-p", str(cwd) + "/", "-c", str(nginx_check), "-t"], cwd)


def check_p1_examples(args, cwd, http_port, obs):
    ga = args.gateaegis
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        edge = Edge(sock.getsockname()[1])
    config = cwd / "buffered-upload.toml"
    config.write_text(read_log(config).replace(f"{LOCAL}:38081", f"{LOCAL}:{edge.port}")
                      .replace(f"{LOCAL}:38100", f"{LOCAL}:{http_port}"), encoding="utf-8")
    command([ga, "check", "--config", config.name], cwd)

    nginx_sample = cwd / "migrate-static.nginx.conf"
    source = read_log(nginx_sample).replace(f"{LOCAL}:38082", f"{LOCAL}:{edge.port}")
    nginx_sample.write_text(source, encoding="utf-8")
    check_migration_source(args.nginx, cwd, source)
    command([ga, "migrate", "nginx", "--strict", "migrate-static.nginx.conf", "-o", "migrated.toml"], cwd)
    command([ga, "check", "--config", "migrated.toml"], cwd)

    with child([ga, "run", "--config", config.name], cwd, cwd / "buffered-upload.log", signal.SIGTERM) as proc:
        def ready():
            require(proc.poll() is None, "buffered upload edge exited before readiness")
            return edge.fetch("upload.test", "/missing")[0] == 404

        eventually(ready, "buffered upload edge readiness timed out")
        before = obs.snapshot()["http POST /upload"]
        payload = b"x" * 4096
        status, _, body = edge.fetch("upload.test", "/upload", body=payload)
        require(status == 200 and body == payload, "buffered upload was not echoed intact")
        require(edge.fetch("upload.test", "/upload", body=payload + b"x")[0] == 413,
                "request exceeding the example's buffer did not receive HTTP 413")
        require(obs.snapshot()["http POST /upload"] == before + 1, "oversized upload reached the origin")
        require(edge.fetch("upload.test", "/upload?oversize=1", body=payload)[0] == 502,
                "response exceeding the example's buffer did not receive HTTP 502")
        require(obs.snapshot()["http POST /upload"] == before + 2, "unexpected origin count for buffered response")

    with child([ga, "run", "--config", "migrated.toml"], cwd, cwd / "migrated.log", signal.SIGTERM) as proc:
        def static_ready():
            require(proc.poll() is None, "migrated static edge exited before readiness")
            return edge.fetch("docs.test", "/")

        status, headers, body = eventually(static_ready, "migrated static edge readiness timed out")
        require(status == 200 and headers.get("Content-Type") == "text/html"
                and body == (cwd / "www/docs/index.html").read_bytes(), "migrated index or MIME mismatch")
        require(edge.fetch("docs.test", "/limited/", body=b"x" * 4097)[0] == 413,
                "migrated location's smaller body limit was not applied")
    return {
        "native_check": "passed", "nginx_syntax_check": "passed", "strict_migration_and_check": "passed",
        "buffer_probe": {"accepted": 200, "request_overflow": 413, "response_overflow": 502},
        "migrated_probe": {"index_and_mime": 200, "scoped_body_overflow": 413},
    }


def check_upgrade(args, cwd, http_port):
    ga = args.gateaegis
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        edge = Edge(sock.getsockname()[1])
    sample = cwd / "migrate-upgrade.nginx.conf"
    source = (read_log(sample).replace(f"{LOCAL}:38083", f"{LOCAL}:{edge.port}")
              .replace(f"{LOCAL}:38100", f"{LOCAL}:{http_port}"))
    sample.write_text(source, encoding="utf-8")
    check_migration_source(args.nginx, cwd, source)
    fixture = cwd / "www/docs"
    plain = b"upgrade fixture\n"
    compressed = gzip.compress(plain)
    (fixture / "note.txt").write_bytes(plain)
    (fixture / "note.txt.gz").write_bytes(compressed)
    (fixture / "unknown.fixture").write_bytes(plain)
    variants = ((args.p0_gateaegis, "existing.toml", True), (ga, "renewed.toml", False))
    for converter, config, legacy in variants:
        command([converter, "migrate", "nginx", "--strict", sample.name, "-o", config], cwd)
        command([ga, "check", "--config", config], cwd)
        lines = read_log(cwd / config).splitlines()
        require(("static_representations = true" in lines) == (not legacy)
                and ("max_body_bytes = 1048576" in lines) == (not legacy),
                f"unexpected migration markers: {config}")
    diff = command([ga, "config", "diff", "existing.toml", "renewed.toml", "--json"], cwd)
    require(all(field in diff for field in ("static_representations", "max_body_bytes", "default_type")),
            "config diff did not show migration policy changes")
    output = {}
    mib = 1024 * 1024
    for _, config, legacy in variants:
        with child([ga, "run", "--config", config], cwd,
                   cwd / f"{Path(config).stem}.log", signal.SIGTERM) as proc:
            def ready():
                require(proc.poll() is None, f"{config} exited before readiness")
                return edge.fetch("docs.test", "/note.txt")

            status, headers, body = eventually(ready, f"{config} readiness timed out")
            mime = "text/plain; charset=utf-8" if legacy else "text/plain"
            vary = "Accept-Encoding" if legacy else None
            require((status, headers.get("Content-Type"), headers.get("Vary"), body)
                    == (200, mime, vary, plain), f"{config}: unexpected identity response")
            status, headers, body = edge.fetch("docs.test", "/note.txt", {"Accept-Encoding": "gzip"})
            encoding = "gzip" if legacy else None
            require((status, headers.get("Content-Encoding"), body)
                    == (200, encoding, compressed if legacy else plain), f"{config}: unexpected encoding")
            unknown_mime = "application/octet-stream" if legacy else "text/plain"
            status, headers, body = edge.fetch("docs.test", "/unknown.fixture")
            require((status, headers.get("Content-Type"), body) == (200, unknown_mime, plain),
                    f"{config}: unexpected MIME fallback")
            status, _, body = edge.fetch("docs.test", "/upload?size=1", body=b"x" * (mib + 1))
            require(status == (200 if legacy else 413) and (not legacy or body == str(mib + 1).encode()),
                    f"{config}: incorrect effective upload limit")
            cap = 10 * mib if legacy else mib
            chunked = iter((b"x" * cap, b"x"))
            rejected, _, _ = edge.fetch("docs.test", "/upload?size=1", body=chunked)
            require(rejected == 413, f"{config}: oversized chunked upload returned HTTP {rejected}")
            output[Path(config).stem] = {"identity_type": mime, "identity_vary": vary, "gzip": encoding,
                                         "unknown_type": unknown_mime, "upload_1mib_plus_1": status,
                                         "chunked_cap_plus_1": rejected}
    return output


def rehearse(args, root, report):
    cwd = root / "operations"
    shutil.copytree(EXAMPLES, cwd)
    names = sorted({"health.test"} | {case[1] for case in CASES})
    pki = create_test_pki(cwd, names) if args.https else None
    context = client_tls(pki) if pki else None
    origin = ThreadingHTTPServer((LOCAL, 0), HttpFixture)
    fcgi = FastCgiServer((LOCAL, 0), FastCgiFixture)
    fcgi.cwd = cwd
    fcgi.script = cwd / "www/php/index.php"
    obs = Observation()
    with ExitStack() as stack:
        http_port = stack.enter_context(running_fixture(origin, obs))
        fcgi_port = stack.enter_context(running_fixture(fcgi, obs))
        # Reserve two different ports together. A bind race after release is a run failure.
        with socket.socket() as first, socket.socket() as second:
            first.bind((LOCAL, 0))
            second.bind((LOCAL, 0))
            edges = {"gateaegis": Edge(first.getsockname()[1], context),
                     "nginx": Edge(second.getsockname()[1], context)}
        ga_edge, ng_edge = edges["gateaegis"], edges["nginx"]
        config = cwd / "gateaegis.toml"
        original = read_log(config).replace(f"{LOCAL}:38080", f"{LOCAL}:{ga_edge.port}")
        if pki:
            original = gateaegis_tls_config(original, names)
        config.write_text(original, encoding="utf-8")
        candidate = original.replace("revision-a", "revision-b")
        for fragment, example_port, actual in (("api.toml", 38100, http_port), ("php.toml", 38101, fcgi_port)):
            path = cwd / fragment
            path.write_text(read_log(path).replace(f"{LOCAL}:{example_port}", f"{LOCAL}:{actual}"),
                            encoding="utf-8")
        (cwd / "observer.toml").write_text('[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n')
        (cwd / "candidate.toml").write_text(candidate, encoding="utf-8")
        check = [args.gateaegis, "check", "--config"]
        for name in ("gateaegis.toml", "candidate.toml"):
            command([*check, name], cwd)
        for fragment in ("sites.toml", "api.toml", "php.toml"):
            standalone = re.sub(r"^include = .*", f'include = ["{fragment}"]', original, count=1)
            (cwd / "application.toml").write_text(standalone, encoding="utf-8")
            command([*check, "application.toml"], cwd)
        report["gateaegis_check"] = ["all applications", "candidate", "static/SPA", "API", "PHP"]

        nginx = cwd / "nginx.conf"
        nginx_text = (read_log(nginx).replace("@NGINX_PORT@", str(ng_edge.port))
                      .replace("@HTTP_PORT@", str(http_port)).replace("@FCGI_PORT@", str(fcgi_port))
                      .replace("@RUN_DIR@", str(cwd)))
        if pki:
            nginx_text = (nginx_text.replace("http {", """http {
    ssl_protocols TLSv1.3;
    ssl_certificate tls/server.pem;
    ssl_certificate_key tls/server.key;
    ssl_client_certificate tls/ca.pem;
    ssl_verify_client on;""")
                          .replace(f"listen {LOCAL}:{ng_edge.port}", f"listen {LOCAL}:{ng_edge.port} ssl")
                          .replace("$request_time';", "$request_time $ssl_protocol';"))
        nginx.write_text(nginx_text, encoding="utf-8")
        nginx_argv = [args.nginx, "-e", "stderr", "-p", str(cwd) + "/", "-c", str(nginx)]
        command([*nginx_argv, "-t"], cwd)
        gate_log = cwd / "gateaegis.log"
        gate = stack.enter_context(child([args.gateaegis, "run", "--config", config.name],
                                         cwd, gate_log, signal.SIGTERM))
        ng = stack.enter_context(child(nginx_argv, cwd, cwd / "nginx.log", signal.SIGQUIT))
        for name, process, revision in (("gateaegis", gate, b"revision-a"), ("nginx", ng, b"nginx")):
            edge = edges[name]

            def ready():
                require(process.poll() is None, f"{name} exited before readiness")
                status, _, payload = edge.fetch("health.test", "/healthz")
                return status == 200 and payload == revision

            eventually(ready, f"{name} readiness timed out")
            before = obs.snapshot()
            for _ in range(2):
                status, _, payload = edge.fetch("api.test", "/feed?key=cache-probe")
                require(status == 200 and payload == b"public feed\n", f"{name} cached body")
            require((obs.snapshot() - before)["http /feed"] == 1, f"{name}: expected one cache miss")
            status, _, payload = edge.fetch("api.test", "/feed?key=cache-probe", {"Cookie": "fixture=synthetic"})
            require(status == 200 and payload == b"public feed\n", f"{name} cache bypass body")
            require((obs.snapshot() - before)["http /feed"] == 2, f"{name}: expected cookie bypass")
            status, _, _ = edge.fetch("api.test", "/v1/echo", {"X-Fixture-Decision": "unavailable"})
            require(status == 500 and (obs.snapshot() - before)["http /echo"] == 0,
                    f"{name}: authorization failure reached the application")
        report["cache_probe"] = "one origin request for two public GETs, plus one cookie bypass per edge"
        report["auth_failure_probe"] = "HTTP 500 and no application request on either edge"
        if pki:
            report["tls_checks"] = {"initial": check_tls(edges, pki)}

        initial_generation, _ = generation(args.gateaegis, cwd)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=8))
        phases = report["phases"] = {}
        phases["baseline"] = run_phase(pool, edges, 0.0, args.cycles)
        phases["canary_a"] = run_phase(pool, edges, 0.25, args.cycles)

        # Keep an already-open SSE response across a valid SIGHUP publication.
        connection, stream = ga_edge.request("api.test", "/events?hold=1")
        try:
            require(stream.status == 200 and stream.readline() == b"data: one\n",
                    "first SSE event was not streamed before release")
            require(stream.readline() == b"\n", "SSE framing mismatch")
            atomic_write(config, candidate)
            gate.send_signal(signal.SIGHUP)
            eventually(lambda: ga_edge.fetch("health.test", "/healthz")[2] == b"revision-b",
                       "candidate did not become active")
            require(not obs.release_stream.is_set(), "SSE released before reload")
            obs.release_stream.set()
            require(stream.read() == b"data: two\n\n", "in-flight SSE did not survive reload")
        finally:
            obs.release_stream.set()
            connection.close()
        candidate_generation, _ = generation(args.gateaegis, cwd)
        require(candidate_generation == initial_generation + 1, "candidate generation mismatch")
        if pki:
            report["tls_checks"]["candidate"] = check_tls(edges, pki)
        phases["candidate_b"] = run_phase(pool, edges, 1.0, args.cycles, "revision-b")

        startup_only = candidate.replace("max_connections = 128", "max_connections = 129")
        (cwd / "startup-only.toml").write_text(startup_only, encoding="utf-8")
        command([*check, "startup-only.toml"], cwd)
        atomic_write(config, startup_only)
        rejection = command([args.gateaegis, "reload", "--config", config.name], cwd,
                            expected_success=False)
        expected = ("reload FAILED: admin error: admin API returned HTTP 422 "
                    f"(reason=restart_required, active_generation={candidate_generation})")
        require(expected in rejection.splitlines(), "missing startup-only reload refusal")
        require(generation(args.gateaegis, cwd)[0] == candidate_generation and gate.poll() is None
                and ga_edge.fetch("health.test", "/healthz")[2] == b"revision-b",
                "startup-only reload changed the active revision")
        report["startup_only_reload"] = "rejected by Admin IPC"

        # Deliberately bypass check only inside this isolated run to exercise rejection.
        atomic_write(config, candidate + "\n[broken\n")
        gate.send_signal(signal.SIGHUP)
        eventually(lambda: has_diagnostic(read_log(gate_log), "SIGHUP reload did not complete successfully",
                                          reason="config_parse", generation=candidate_generation),
                   "missing SIGHUP parse rejection diagnostic")
        rejected_generation, _ = generation(args.gateaegis, cwd)
        require(rejected_generation == candidate_generation and gate.poll() is None
                and ga_edge.fetch("health.test", "/healthz")[2] == b"revision-b",
                "invalid reload changed active revision")
        phases["rejected"] = run_phase(pool, edges, 0.5, args.cycles, "revision-b")

        phases["traffic_rollback"] = run_phase(pool, edges, 0.0, args.cycles)
        atomic_write(config, original)
        command([args.gateaegis, "reload", "--config", config.name], cwd)
        rolled_back, metrics = generation(args.gateaegis, cwd)
        require(rolled_back == candidate_generation + 1
                and ga_edge.fetch("health.test", "/healthz")[2] == b"revision-a",
                "restored configuration was not applied")
        report["generations"] = [initial_generation, candidate_generation, rejected_generation, rolled_back]
        report["sse_in_flight"] = "completed across publication"
        if pki:
            report["tls_checks"]["restored"] = check_tls(edges, pki)
        phases["restored_a"] = run_phase(pool, edges, 0.5, args.cycles)

        # Full preflight was successful, but a second process cannot bind the live port.
        collision = original.replace('path = "./admin.sock"', 'path = "./collision.sock"')
        (cwd / "collision.toml").write_text(collision, encoding="utf-8")
        command([*check, "collision.toml"], cwd)
        collision_output = command(
            [args.gateaegis, "run", "--config", "collision.toml"], cwd, expected_success=False
        )
        require(has_diagnostic(collision_output, "failed to start GateAegis listeners", reason="address_in_use"),
                "missing bind-conflict diagnostic")
        report["bind_collision"] = "rejected"
        require(generation(args.gateaegis, cwd)[0] == rolled_back and gate.poll() is None
                and ga_edge.fetch("health.test", "/healthz")[2] == b"revision-a",
                "original listener did not survive bind collision")

        # Stop creating work before measuring client FD recovery.
        report["fd"] = {"gateaegis": fd_recovery(gate, ga_edge), "nginx": fd_recovery(ng, ng_edge)}
        tls_labels = {"gateaegis": "TLSv1_3", "nginx": "TLSv1.3"} if pki else {}
        report["access_log_distinct_tuples"] = {
            "gateaegis": check_log(gate_log, {
                ("api_private", "GET", "/v1/echo", "401"), ("api_private", "GET", "/v1/echo", "200"),
                ("php_index", "GET", "/index.php", "200"), ("spa", "GET", "/index.html", "200"),
            }, tls_labels.get("gateaegis")),
            "nginx": check_log(cwd / "nginx-access.log", {
                ("api.test", "GET", "/v1/echo", "401"), ("api.test", "GET", "/v1/echo", "200"),
                ("php.test", "GET", "/index.php", "200"), ("app.test", "GET", "/index.html", "200"),
            }, tls_labels.get("nginx")),
        }
        if pki:
            report["access_log_tls_protocol"] = tls_labels
        report["upstream"] = dict(counts := obs.snapshot())
        require(counts["auth allow"] == counts["http /echo"] and counts["auth deny"] > 0
                and not counts["auth spoof received"] and counts["fastcgi valid"] > 0
                and not counts["fastcgi mismatch"], "unexpected upstream observation")
        report["metrics_before_restore_load"] = {
            line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1])
            for line in metrics.splitlines()
            if line.startswith(("gateaegis_upstream_requests_total ", "gateaegis_cache_requests_total{",
                                "gateaegis_http_requests_total ", "gateaegis_fastcgi_requests_total "))
        }
        require(len(report["metrics_before_restore_load"]) == 7, "expected Prometheus series missing")
        require(not any(s["contract_failures"] for phase in phases.values() for s in phase.values()),
                "HTTP contract failures during rehearsal")
        # Deliberate orderly stops also exercise the configured signal paths.
        for process, stop in ((gate, signal.SIGTERM), (ng, signal.SIGQUIT)):
            process.send_signal(stop)
            require(process.wait(timeout=8) == 0, "graceful stop failed")
        report["graceful_stop"] = ["gateaegis SIGTERM", "nginx SIGQUIT"]
        if args.p1_examples:
            report["p1_examples"] = check_p1_examples(args, cwd, http_port, obs)
        if args.p0_gateaegis:
            report["upgrade_examples"] = check_upgrade(args, cwd, http_port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis", type=lambda path: str(Path(path).resolve()), required=True)
    parser.add_argument("--nginx", type=lambda path: str(Path(path).resolve()), required=True)
    parser.add_argument("--https", action="store_true", help="run over verified TLS 1.3 with a temporary CA")
    parser.add_argument("--p1-examples", action="store_true", help="also check and probe the P1 examples")
    parser.add_argument("--p0-gateaegis", type=lambda path: str(Path(path).resolve()),
                        help="generate a P0 configuration and compare it with the P1 migration on P1")
    parser.add_argument("--cycles", type=int, default=8, help="app mixes per phase, multiple of four")
    args = parser.parse_args()
    if args.cycles < 4 or args.cycles % 4:
        parser.error("--cycles must be a positive multiple of four")
    if not Path("/proc/self/fd").is_dir() or os.geteuid() == 0:
        parser.error("run as an unprivileged user on Linux with /proc")
    os.umask(0o077)
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(key, None)
    os.environ.update(RUST_LOG="info", NO_COLOR="1", LC_ALL="C")
    report = {"cycles": args.cycles, "transport": "https" if args.https else "http"}
    with tempfile.TemporaryDirectory(prefix="gateaegis-ops-", dir="/tmp") as scratch:
        root = Path(scratch)
        try:
            report["gateaegis"] = command([args.gateaegis, "--version"], root).strip()
            report["nginx"] = command([args.nginx, "-v"], root).strip()
            rehearse(args, root, report)
            report["result"] = "passed"
        except (RuntimeError, OSError, http.client.HTTPException, subprocess.TimeoutExpired) as err:
            report["result"] = "failed"
            report["error"] = str(err)
            for name in ("gateaegis.log", "nginx.log", "buffered-upload.log", "migrated.log",
                         "existing.log", "renewed.log"):
                path = root / "operations" / name
                if path.is_file():
                    report[name + "_tail"] = read_log(path).splitlines()[-12:]
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return report["result"] != "passed"


if __name__ == "__main__":
    raise SystemExit(main())
