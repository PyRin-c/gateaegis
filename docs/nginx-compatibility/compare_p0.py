"""Independent local P0 evidence (Python 3.11+, nginx 1.30.9, Linux GateAegis)."""

import argparse
from collections import Counter
from contextlib import contextmanager, ExitStack
import csv
from dataclasses import dataclass
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import tomllib

from compare import IP, available_port, fetch, serve


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        request = {"uri": self.path}
        for name in ("Host", "Connection", "X-Forwarded-For", "X-Forwarded-Host",
                     "X-Forwarded-Proto", "X-Real-IP", "X-Request", "X-Custom"):
            request[name.lower()] = self.headers.get_all(name)
        self.server.requests.append(request)

        uri = self.path.split("?", 1)[0]
        status = {"/jump": 302, "/busy": 503, "/absent": 404}.get(uri, 200)
        body = json.dumps({"origin_status": status}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if status == 302:
            self.send_header("Location", f"http://{IP}:{self.server.server_port}/next?from=origin")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class OriginServer(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__((IP, 0), Origin)
        self.requests = []


TCP_PAYLOAD = b"p0-stream-live"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with self.request.makefile("rb") as stream:
            if stream.read(len(TCP_PAYLOAD)) == TCP_PAYLOAD:
                self.request.sendall(TCP_PAYLOAD)


@contextmanager
def running(server):
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@dataclass(frozen=True)
class Request:
    name: str
    path: str
    host: str = "app.test"
    fields: str = "status body"
    forwarded_for: str | None = None


def focused_fixtures(port, upstream):
    bind = f"listen {IP}:{port}"
    proxy = f"proxy_pass http://{IP}:{upstream}"
    exact = f"server {{ {bind}; server_name api.wild.test; root html; location = /known {{ return 200 exact; }} }}"
    wild = (f"server {{ {bind}; server_name *.wild.test; root wild; "
            "location = /known { return 200 wild; } location = /wild-only { return 200 wildcard-only; } }")
    default = "server { LISTEN; server_name fallback.test; root fallback; location = /default { return 200 chosen; } }"
    early = f"server {{ {bind}; server_name first.test; return 200 first; }}"
    hosts = [Request("unknown-default-path", "/default", "unknown.test"),
             Request("unknown-default-root", "/page.html", "unknown.test"),
             Request("named-first", "/default", "first.test"),
             Request("exact-hit", "/known", "api.wild.test"),
             Request("exact-own-root", "/page.html", "api.wild.test"),
             Request("exact-own-miss", "/default", "api.wild.test", "status"),
             Request("exact-must-not-use-wildcard-path", "/wild-only", "api.wild.test", "status"),
             Request("wild-own-root", "/page.html", "web.wild.test"),
             Request("deep-wildcard", "/known", "a.b.wild.test"),
             Request("wild-own-miss", "/default", "a.b.wild.test", "status"),
             Request("bare-wildcard-suffix", "/page.html", "wild.test")]
    yield "implicit-default", "http {\n" + "\n".join([default.replace("LISTEN", bind), early, exact, wild]) + "\n}", hosts
    yield "explicit-default", "http {\n" + "\n".join([early, default.replace("LISTEN", bind + " default_server"), exact, wild]) + "\n}", hosts

    yield "static-and-redirect", f"""http {{
      server {{ {bind}; server_name app.test; root html; index index.html;
        location / {{ }}
        location = /dir/index.html {{ return 200 rerouted; }}
        location /api/ {{ {proxy}/; }}
      }}
      server {{ {bind}; server_name moved.test; return 301 https://new.test/;
        location = /specific {{ return 200 ignored; }}
      }}
    }}""", [Request("server-return-priority", "/specific", "moved.test", "status location"),
           Request("static-directory-slash", "/dir?q=one", fields="status location"),
           Request("index-internal-routing", "/dir/"),
           Request("proxy-prefix-slash", "/api?q=one", fields="status location upstream"),
           Request("proxy-prefix-uri", "/api/items?q=one", fields="status body upstream-uri")]

    yield "proxy-headers-location-errors", f"""http {{
      server {{ {bind}; server_name app.test; root html;
        error_page 404 503 /error.html;
        location /local/ {{ }}
        location /default/ {{ {proxy}/; }}
        location /explicit/ {{ {proxy}/;
          proxy_set_header Host $host;
          proxy_set_header X-Forwarded-Proto $scheme;
          proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
          proxy_set_header X-Request $request_uri;
          proxy_set_header X-Custom sent;
        }}
      }}
    }}""", [Request("default-headers", "/default/check?q=a%20b", fields="status body upstream"),
           Request("default-passed-xff", "/default/check?q=a%20b", fields="status body upstream", forwarded_for="192.0.2.50"),
           Request("explicit-headers", "/explicit/check?q=a%20b", fields="status body upstream", forwarded_for="192.0.2.50"),
           Request("default-location-302", "/default/jump", fields="status location"),
           Request("unintercepted-404", "/default/absent", fields="status content-type body"),
           Request("unintercepted-503", "/default/busy", fields="status content-type body"),
           Request("local-error-page", "/local/missing", fields="status content-type body"),
           Request("unmatched-local-error-page", "/missing", fields="status content-type body")]

    yield "explicit-proxy-redirect", f"""http {{
      server {{ {bind}; server_name app.test; root html;
        location /x/ {{ {proxy}/;
          proxy_redirect http://{IP}:{upstream}/ https://public.test/app/;
        }}
        location /off/ {{ {proxy}/; proxy_redirect off; }}
      }}
    }}""", [Request("explicit-location-302", "/x/jump", fields="status location"),
           Request("location-rewriting-off", "/off/jump", fields="status location")]

    yield "explicit-proxy-intercept", f"""http {{
      server {{ {bind}; server_name app.test; root html;
        error_page 404 503 /error.html;
        proxy_intercept_errors on;
        location /x/ {{ {proxy}/; }}
        location /off/ {{ {proxy}/; proxy_intercept_errors off; }}
      }}
    }}""", [Request("intercepted-404", "/x/absent", fields="status content-type body"),
           Request("intercepted-503", "/x/busy", fields="status content-type body"),
           Request("interception-off", "/off/busy", fields="status content-type body")]

    yield "unsupported-proxy-variable", f"""http {{
      server {{ {bind}; server_name app.test;
        location / {{ {proxy};
          proxy_set_header X-Request $server_protocol;
        }}
      }}
    }}""", [Request("origin-variable", "/check?q=one", fields="status upstream")]


MIGRATION_PROBES = {
    "named": [Request("named-fallback", "/missing")],
    "regexp-host": [Request("regexp-matching-host", "/probe", "api12.test")],
    "return-url": [Request("url-only-return", "/a", fields="status location")],
    "multi-index": [Request("second-index", "/")],
    "var-header": [Request("query-variable-header", "/?q=one", fields="status x-query body"),
                   Request("missing-query-variable", "/", fields="status x-query body")],
    "variables": [Request("query-variable-body", "/echo?q=one")],
    "rate": [Request(f"burst-{i:02}", "/", "demo.test", "status") for i in range(1, 14)]
            + [Request("alternate-host-key", "/", "other.test", "status upstream-uri")],
}

DIAGNOSTIC_TARGETS = {
    "named": (("@app", r"@app|named (?:location|target)"),),
    "regexp-host": (("server_name", r"regex|regexp|\^api"),),
    "return-url": (("return", r"\breturn\b"),),
    "multi-index": (("index", r"\bindex\b"),),
    "rate": (("limit_req", r"\blimit_req(?:_zone)?\b"), ("least_conn", r"\bleast_conn\b"),
             ("keepalive", r"\bkeepalive\b")),
    "var-header": (("add_header", r"\$arg_q|\badd_header\b"),),
    "variables": (("return", r"\$host|\$request_uri|\breturn\b"),),
    "unsupported-proxy-variable": (("proxy_set_header", r"\$server_protocol"),),
    "explicit-proxy-redirect": (("proxy_redirect", r"\bproxy_redirect\b"),),
    "explicit-proxy-intercept": (("proxy_intercept_errors", r"\bproxy_intercept_errors\b"),),
}


def wrapped(source):
    if source.lstrip().startswith("server"):
        source = "http {\n" + source + "\n}"
    if not source.lstrip().startswith("events"):
        source = "events {}\n" + source
    return source + "\n"


def nginx_args(nginx, base, source):
    paths = "".join(f"{name}_temp_path {base}/{name};\n" for name in
                    ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (base / "nginx.conf").write_text(
        f"pid {base}/test.pid;\nlock_file {base}/test.lock;\nerror_log stderr error;\n"
        + source.replace("http {", "http {\naccess_log off;\n" + paths, 1))
    return [nginx, "-p", str(base) + "/", "-e", "stderr", "-c", "nginx.conf", "-g", "daemon off;"]


def observe(command, base, port, probes, origins):
    try:
        with serve(command, base, port):
            if probes == "tcp":
                with socket.create_connection((IP, port), timeout=5) as conn:
                    conn.sendall(TCP_PAYLOAD)
                    with conn.makefile("rb") as stream:
                        return {"tcp-echo": {"payload": stream.read(len(TCP_PAYLOAD)).decode()}}
            out = {}
            for req in probes:
                for origin in origins:
                    origin.requests.clear()
                headers = {"X-Forwarded-For": req.forwarded_for} if req.forwarded_for else {}
                status, response, body = fetch(port, req.path, host=req.host, **headers)
                requests = [item for origin in origins for item in origin.requests]
                out[req.name] = {
                    "status": status, "body": body.decode("utf-8", errors="backslashreplace"),
                    "upstream": requests, "upstream-uri": [item["uri"] for item in requests],
                    **{key: response.get(key) for key in ("content-type", "location", "x-query")},
                }
            return out
    except (RuntimeError, OSError, http.client.HTTPException) as exc:
        return {"error": str(exc)}


def compare_probes(probes, expected, actual):
    if probes is None or "error" in expected or "error" in actual:
        return {}
    if probes == "tcp":
        return {"tcp-echo": {"payload": expected["tcp-echo"]["payload"] ==
                             actual["tcp-echo"]["payload"] == TCP_PAYLOAD.decode()}}
    return {req.name: {field: expected[req.name][field] == actual[req.name][field]
                       for field in req.fields.split()} for req in probes}


def run_case(name, base, source, probes, test_nginx, port, origins, tcp_port, nginx, ga):
    mapping = {str(base): "<CASE_DIR>", f":{port}": ":PORT"}
    mapping.update({f":{origin.server_port}": f":ORIGIN{i}" for i, origin in enumerate(origins, 1)})
    mapping[f":{tcp_port}"] = ":TCP_ORIGIN"
    mapping[f"http_{port}"] = "http_PORT"

    def normalize(item):
        if isinstance(item, str):
            for old, new in mapping.items():
                item = item.replace(old, new)
            return item
        if isinstance(item, dict):
            return {key: normalize(value) for key, value in item.items()}
        if isinstance(item, list):
            return [normalize(value) for value in item]
        return item

    def command(args):
        result = subprocess.run(args, cwd=base, capture_output=True, text=True, timeout=25)
        return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

    source_path = base / "source.conf"
    source_path.write_text(source)
    ng = nginx_args(nginx, base, source)
    out = {"source": source, "nginx_t": command([*ng, "-t"]) if test_nginx else None}
    cmd = [ga, "migrate", "nginx", "--strict", "source.conf", "-o"]
    out["strict"] = result = command([*cmd, "new.toml"])
    out["destination_created"] = (base / "new.toml").exists()
    out["nginx_live"] = (observe(ng, base, port, probes, origins)
                         if probes and out["nginx_t"]["exit"] == 0 else None)
    out["gateaegis_live"] = out["checks"] = out["rejection"] = out["compared"] = None
    if result["exit"]:
        retained = base / "existing.toml"
        original = b"# P0 destination retention probe\n"
        retained.write_bytes(original)
        retry = command([*cmd, retained.name])
        targets = DIAGNOSTIC_TARGETS.get(name, ())
        stderr = result["stderr"]
        lines = source.splitlines()
        diagnostic = []
        for line in stderr.splitlines():
            match = re.search(r"\bline\s+(\d+)\b", line, re.IGNORECASE)
            if match and re.search(r"manual|error|unsupported|cannot|reject", line, re.IGNORECASE):
                number = int(match.group(1))
                if 1 <= number <= len(lines) and any(
                        directive in lines[number - 1] and re.search(reason, line, re.IGNORECASE)
                        for directive, reason in targets):
                    diagnostic.append(line)
        out["rejection"] = {"second_exit": retry["exit"],
                            "destination_retained": retained.exists() and retained.read_bytes() == original,
                            "targeted_diagnostics": diagnostic}
        verdict = "rejected"
        if out["destination_created"] or not retry["exit"] or not out["rejection"]["destination_retained"]:
            verdict = "rejection-wrote-output"
        elif targets and diagnostic and out["nginx_t"] and out["nginx_t"]["exit"] == 0:
            verdict = "targeted-rejection"
        elif targets:
            verdict = "unverified-rejection"
    elif not out["destination_created"]:
        verdict = "missing-output"
    else:
        check = [ga, "check", "--config", "new.toml"]
        out["checks"] = {"syntax": command([*check, "--syntax-only"]), "normal": command(check)}
        config = (base / "new.toml").read_text()
        try:
            parsed = tomllib.loads(config)
        except tomllib.TOMLDecodeError:
            parsed = None
        out["generated_toml"] = config
        if parsed is None or any(item["exit"] for item in out["checks"].values()):
            verdict = "accepted-invalid-output"
        elif not probes:
            verdict = "accepted-config-only"
        else:
            actual = observe([ga, "run", "--config", "new.toml"], base, port, probes, origins)
            out["gateaegis_live"] = actual
            compared = compare_probes(probes, out["nginx_live"] or {"error": "nginx unavailable"}, actual)
            if name == "stream" and compared:
                compared["tcp-echo"]["no-http-routes-or-listeners"] = (
                    not parsed.get("routes") and not parsed.get("listeners"))
            out["compared"] = compared
            verdict = "live-unverified" if not compared else "live-different"
            if compared and all(all(fields.values()) for fields in compared.values()):
                verdict = "live-sampled-agreement" if name == "rate" else "live-agreement"
    out["verdict"] = verdict
    return normalize(out)


def files(base):
    for folder in ("html/dir", "fallback", "wild"):
        (base / folder).mkdir(parents=True)
    for name, body in {"html/page.html": "exact root", "fallback/page.html": "fallback root",
                       "wild/page.html": "wild root", "html/dir/index.html": "on disk",
                       "html/fallback.html": "second index", "html/error.html": "custom error"}.items():
        (base / name).write_text(body)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("nginx", type=Path)
    ap.add_argument("gateaegis", type=Path)
    ap.add_argument("--audit", type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument("--nginx-sample", type=Path, required=True)
    ap.add_argument("--inference", type=Path, required=True)
    args = ap.parse_args()
    nginx, ga = args.nginx.resolve(), args.gateaegis.resolve()
    os.environ.setdefault("RUST_LOG", "info")
    with (args.audit / "migration.csv").open(encoding="utf-8-sig", newline="") as source:
        catalogue = list(csv.DictReader(source))
    with TemporaryDirectory(prefix="gateaegis-p0-", dir="/tmp") as tmp, ExitStack() as stack:
        root = Path(tmp)
        origins = [stack.enter_context(running(OriginServer())) for _ in range(2)]
        tcp = stack.enter_context(running(socketserver.ThreadingTCPServer((IP, 0), Echo)))
        port = available_port()
        origin, second = (server.server_port for server in origins)
        fixtures = [(name, wrapped(source), probes, True, None)
                    for name, source, probes in focused_fixtures(port, origin)]
        for row in catalogue:
            name = row["case"]
            source = row["input_or_path"]
            if name in ("nginx-sample", "inference"):
                source = (args.nginx_sample if name == "nginx-sample" else args.inference).read_text()
            else:
                replacements = {38080: port, 38143: port, 39000: origin, 39001: origin, 39002: second}
                if name == "stream":
                    replacements[39000] = tcp.server_address[1]
                source = re.sub(r"127\.0\.0\.1:(38080|38143|39000|39001|39002)\b",
                                lambda m: f"{IP}:{replacements[int(m.group(1))]}", source)
                source = wrapped(source)
            fixtures.append((name, source, "tcp" if name == "stream" else MIGRATION_PROBES.get(name),
                             bool(row["nginx_t_with_wrapper_exit"]), row["strict_exit"]))
        output = {}
        for name, source, probes, test_nginx, audit_exit in fixtures:
            base = root / name
            files(base)
            output[name] = run_case(name, base, source, probes, test_nginx, port, origins,
                                    tcp.server_address[1], nginx, ga)
            if audit_exit is not None:
                output[name]["audit_strict_exit"] = int(audit_exit)
        report = {"verdicts": dict(Counter(item["verdict"] for item in output.values())), "cases": output}
        print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
