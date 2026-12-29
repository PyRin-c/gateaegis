"""Independent loopback observations of P1 per-route HTTP buffering."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import re
import select
import socket
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import tomllib
from urllib.parse import parse_qs, urlsplit

from compare import IP, available_port, command, serve
from compare_p0 import files, nginx_args, running, wrapped
from compare_p1_transport import Origin, OriginServer, get, process_sample, upload


CAP = 16 * 1024
GLOBAL = 24 * 1024
FIRST = b"data: first\n\n"
SECOND = b"data: final\n\n"


class BufferOrigin(Origin):
    def do_POST(self):
        self.server.note(f"opened:{self.path}")
        super().do_POST()

    def do_GET(self):
        target = urlsplit(self.path)
        path = target.path.rsplit("/", 1)[-1]
        args = parse_qs(target.query)
        self.server.note("active", 1)
        try:
            if path in {"bytes", "chunks"}:
                payload = b"x" * int(args["n"][0])
                if path == "bytes":
                    self.reply(payload)
                else:
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n")
                return
            if path not in {"short", "slow", "gate", "events"}:
                self.reply(b"healthy")
                return
            first = FIRST if path == "events" else b"abc"
            final = SECOND if path == "events" else b"def"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream" if path == "events" else "application/octet-stream")
            self.send_header("Content-Length", str(len(first) + len(final)))
            self.end_headers()
            self.wfile.write(first)
            self.wfile.flush()
            if path == "short":
                self.close_connection = True
                return
            if path in {"gate", "events"}:
                self.server.first_sent.set()
                self.server.release.wait(2)
            else:
                sleep(1.0)
            self.wfile.write(final)
        finally:
            self.server.note("active", -1)


class Server(OriginServer):
    def __init__(self):
        super().__init__()
        self.RequestHandlerClass = BufferOrigin
        self.first_sent = Event()
        self.release = Event()


def buffered_config(text, mode):
    settings = f"""
[server.proxy_buffers.buffered.request]
max_bytes = {CAP}
timeout_ms = 500
[server.proxy_buffers.buffered.response]
max_bytes = {CAP}
timeout_ms = 500
"""
    if mode == "migrated":
        sections = text.split("[[routes]]")
        for index, section in enumerate(sections[1:], 1):
            if re.search(r'^path_prefix = "/buffered/"$', section, re.MULTILINE):
                section = re.sub(r'^id = .*\n', '', section, count=1, flags=re.MULTILINE)
                sections[index] = '\nid = "buffered"\n' + section.lstrip("\n")
                break
        else:
            raise RuntimeError("missing migrated buffered route")
        text = "[[routes]]".join(sections)
        text, substitutions = re.subn(r"^max_body_bytes = \d+$", f"max_body_bytes = {GLOBAL}", text, count=1, flags=re.MULTILINE)
        if substitutions != 1:
            raise RuntimeError("missing generated global body limit")
    result = text + settings
    parsed = tomllib.loads(result)
    assert any(route.get("id") == "buffered" and route.get("path_prefix") == "/buffered/"
               for route in parsed["routes"])
    return result


def prepare(ga, base, bind, peer, mode):
    files(base)
    if mode == "migrated":
        source = f"""events {{}} http {{ client_max_body_size 48k;
          server {{ listen {bind}; server_name app.test; root html;
            location /buffered/ {{ client_max_body_size 32k; proxy_pass http://{peer}; }}
            location /stream/ {{ proxy_pass http://{peer}; }}
            location /lower/ {{ client_max_body_size 8k;
              rewrite ^/lower/(.*)$ /stream/$1 last;
              proxy_pass http://{peer};
            }}
          }}
        }}"""
        (base / "source.conf").write_text(source)
        migrate_log = command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "migrated.toml"], base).stdout
        text = (base / "migrated.toml").read_text()
    else:
        source = None
        migrate_log = None
        text = f"""[limits]
max_body_bytes = {GLOBAL}
[[listeners]]
id = "local"
protocol = "http"
bind = "{bind}"
[[upstreams]]
id = "origin"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{addr = "{peer}"}}]
[[routes]]
id = "buffered"
listener = "local"
host = "app.test"
path_prefix = "/buffered/"
action = {{type = "proxy", upstream = "origin"}}
[[routes]]
id = "stream"
listener = "local"
host = "app.test"
path_prefix = "/stream/"
action = {{type = "proxy", upstream = "origin"}}
"""
    config = buffered_config(text, mode)
    (base / "site.toml").write_text(config)
    for args in ([], ["--syntax-only"]):
        command([ga, "check", "--config", "site.toml", *args], base)
    return {"source": source, "migration_diagnostics": migrate_log, "config": config}


def request_partial(port, path):
    conn = socket.create_connection((IP, port), timeout=3)
    conn.sendall(f"POST {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\nContent-Length: 4\r\n\r\na".encode())
    return conn


def gradual_upload(port, origin, path):
    counter = f"opened:{path}"
    before = origin.snapshot().get(counter, 0)
    with request_partial(port, path) as conn:
        deadline = monotonic() + 0.18
        while origin.snapshot().get(counter, 0) == before and monotonic() < deadline:
            sleep(0.005)
        reached_before_end = origin.snapshot().get(counter, 0) > before
        conn.sendall(b"bcd")
        with conn.makefile("rb") as stream:
            reply = stream.read().decode(errors="replace")
    return {"upstream_started_before_upload_complete": reached_before_end, "wire_response": reply}


def pause_download(port, origin, path, *, cancel=False):
    origin.first_sent.clear()
    origin.release.clear()
    conn = http.client.HTTPConnection(IP, port, timeout=3)
    try:
        conn.request("GET", path, headers={"Host": "app.test", "Connection": "close", "Accept-Encoding": "gzip"})
        if not origin.first_sent.wait(2):
            raise RuntimeError(f"upstream did not send headers for {path}")
        early = bool(select.select([conn.sock], [], [], 0.15)[0])
        if cancel:
            conn.close()
            return {"headers_before_finish": early, "client_cancelled": True}
        if early:
            reply = conn.getresponse()
            first = reply.read(len(FIRST) if path.endswith("/events") else 3).decode()
            origin.release.set()
            body = first + reply.read().decode()
        else:
            origin.release.set()
            reply = conn.getresponse()
            first = None
            body = reply.read().decode()
        return {"headers_before_finish": early, "status": reply.status,
                "first_bytes_before_finish": first, "body": body,
                "content_type": reply.getheader("Content-Type"), "encoding": reply.getheader("Content-Encoding")}
    finally:
        conn.close()
        origin.release.set()


def observe(ga, base, port, origin, mode):
    with serve([ga, "run", "--config", "site.toml"], base, port) as process:
        before = process_sample(process.pid)
        rows = {}
        for size in (CAP - 1, CAP, CAP + 1):
            for chunked in (False, True):
                label = "chunked" if chunked else "length"
                path = f"/buffered/upload?cap={size}&kind={label}"
                rows[f"request/{size}/{label}"] = upload(port, path, size, chunked=chunked)
                rows[f"request/{size}/{label}"]["upstream_starts"] = origin.snapshot().get(f"opened:{path}", 0)
            for framing in ("bytes", "chunks"):
                rows[f"response/{size}/{framing}"] = get(port, f"/buffered/{framing}?n={size}")
        for size in (GLOBAL, GLOBAL + 1):
            rows[f"global/{size}"] = upload(port, f"/stream/upload?n={size}", size)
        if mode == "migrated":
            for size in (8192, 8193):
                for chunked in (False, True):
                    rows[f"reroute/{size}/{'chunked' if chunked else 'length'}"] = upload(port, "/lower/upload", size, chunked=chunked)
        rows["paced-buffered-upload"] = gradual_upload(port, origin, "/buffered/paced")
        rows["paced-stream-upload"] = gradual_upload(port, origin, "/stream/paced")
        with request_partial(port, "/buffered/stalled") as conn:
            started = monotonic()
            with conn.makefile("rb") as stream:
                rows["request-timeout"] = {"wire_status_line": stream.readline(4096).decode().strip(),
                                           "elapsed_ms": round((monotonic() - started) * 1000)}
        rows["request-timeout"]["upstream_starts"] = origin.snapshot().get("opened:/buffered/stalled", 0)
        with request_partial(port, "/buffered/aborted"):
            pass
        rows["abort-request-upstream-starters"] = origin.snapshot().get("opened:/buffered/aborted", 0)
        rows["response-timeout"] = get(port, "/buffered/slow")
        rows["short-response"] = get(port, "/buffered/short")
        rows["buffered-response"] = pause_download(port, origin, "/buffered/gate")
        rows["stream-response"] = pause_download(port, origin, "/stream/gate")
        rows["sse"] = pause_download(port, origin, "/buffered/events")
        rows["abort-response"] = pause_download(port, origin, "/buffered/gate", cancel=True)
        rows["recover-post"] = upload(port, "/buffered/recover", 4096)
        rows["recover-get"] = get(port, "/buffered/health")
        deadline = monotonic() + 3
        while origin.snapshot().get("active", 0) and monotonic() < deadline:
            sleep(0.02)
        return {"rows": rows, "origin_active_after": origin.snapshot().get("active", 0),
                "process_before": before, "process_after": process_sample(process.pid)}


def checks(observed, mode):
    r = observed["rows"]
    out = {}
    for size in (CAP - 1, CAP, CAP + 1):
        allowed = size <= CAP
        for label in ("chunked", "length"):
            name = f"request/{size}/{label}"
            v = r[name]
            out[name] = ((v["status"], v.get("upstream_bytes"), v["upstream_starts"])
                         == ((200, size, 1) if allowed else (413, None, 0)))
        for label in ("bytes", "chunks"):
            name = f"response/{size}/{label}"
            v = r[name]
            out[name] = (v["status"] == (200 if allowed else 502)
                         and (not allowed or v["body_bytes"] == size and not v["incomplete"]))
    for size in (GLOBAL, GLOBAL + 1):
        name = f"global/{size}"
        out[name] = r[name]["status"] == (200 if size <= GLOBAL else 413)
    if mode == "migrated":
        for size in (8192, 8193):
            for label in ("chunked", "length"):
                name = f"reroute/{size}/{label}"
                out[name] = r[name]["status"] == (200 if size == 8192 else 413)
    out.update({
        "request-before-upstream": not r["paced-buffered-upload"]["upstream_started_before_upload_complete"]
        and "200 OK" in r["paced-buffered-upload"]["wire_response"],
        "unconfigured-request-streaming": r["paced-stream-upload"]["upstream_started_before_upload_complete"]
        and "200 OK" in r["paced-stream-upload"]["wire_response"],
        "request-timeout": " 408 " in r["request-timeout"]["wire_status_line"] and r["request-timeout"]["upstream_starts"] == 0,
        "abort-request": r["abort-request-upstream-starters"] == 0,
        "response-timeout": r["response-timeout"]["status"] == 504,
        "short-response": r["short-response"]["status"] == 502,
        "response-before-client-headers": not r["buffered-response"]["headers_before_finish"] and r["buffered-response"]["body"] == "abcdef",
        "unconfigured-response-streaming": r["stream-response"]["headers_before_finish"] and r["stream-response"]["body"] == "abcdef",
        "sse-immediate": r["sse"]["first_bytes_before_finish"] == FIRST.decode() and r["sse"]["encoding"] is None,
        "recover-and-drain": r["recover-post"]["upstream_bytes"] == 4096 and r["recover-get"]["status"] == 200
        and observed["origin_active_after"] == 0,
    })
    return out


def nginx_stream(nginx, base, port, origin):
    files(base)
    source = wrapped(f"""server {{ listen {IP}:{port}; server_name app.test; root html;
        location / {{ proxy_pass http://{IP}:{origin.server_port};
            proxy_http_version 1.1; proxy_buffering off; proxy_request_buffering off;
        }}
    }}""")
    argv = nginx_args(nginx, base, source)
    command([*argv, "-t"], base)
    with serve(argv, base, port):
        return {"streamed": pause_download(port, origin, "/stream/gate"),
                "sse": pause_download(port, origin, "/buffered/events")}


def audit_body_size(nginx, ga, base, port):
    with (Path(__file__).resolve().parent / "migration.csv").open(encoding="utf-8-sig", newline="") as file:
        source = next(row["input_or_path"] for row in csv.DictReader(file) if row["case"] == "body-size")
    source = wrapped(source.replace(f"{IP}:38080", f"{IP}:{port}"))
    files(base)
    (base / "source.conf").write_text(source)
    ng = nginx_args(nginx, base, source)
    command([*ng, "-t"], base)
    command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml"], base)
    command([ga, "check", "--config", "site.toml"], base)
    result = {"source": source.replace(f":{port}", ":PORT"), "nginx": {}, "gateaegis": {}}
    for name, argv in (("nginx", ng), ("gateaegis", [ga, "run", "--config", "site.toml"])):
        with serve(argv, base, port):
            for size in (2 * 1024 * 1024, 2 * 1024 * 1024 + 1):
                for chunked in (False, True):
                    label = f"{size}/{'chunked' if chunked else 'length'}"
                    result[name][label] = upload(port, "/", size, chunked=chunked)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateaegis", type=Path)
    parser.add_argument("--nginx", type=Path)
    args = parser.parse_args()
    ga = args.gateaegis.resolve()
    output = {}
    with TemporaryDirectory(prefix="gateaegis-p1-buffers-", dir="/tmp") as work:
        root = Path(work)
        port = available_port()
        for mode in ("native", "migrated"):
            with running(Server()) as origin:
                peer = f"{IP}:{origin.server_port}"
                base = root / mode
                config = prepare(ga, base, f"{IP}:{port}", peer, mode)
                measured = observe(ga, base, port, origin, mode)
                raw = {**config, **measured, "checks": checks(measured, mode)}
                output[mode] = json.loads(json.dumps(raw).replace(str(root), "<TEMP>")
                                          .replace(f":{port}", ":PORT").replace(peer, f"{IP}:ORIGIN"))
        if args.nginx:
            nginx = args.nginx.resolve()
            with running(Server()) as origin:
                output["nginx-streaming"] = nginx_stream(nginx, root / "nginx", port, origin)
            output["p0-body-size"] = audit_body_size(nginx, ga, root / "p0-body-size", port)
    print(json.dumps(output, ensure_ascii=False, indent=2))
    raise SystemExit(int(not all(ok for name in ("native", "migrated") for ok in output[name]["checks"].values())))


if __name__ == "__main__":
    main()
