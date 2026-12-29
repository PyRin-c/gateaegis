"""Live supplements for the Phase 2 audit. Run with the same two Linux binaries."""

import argparse
import csv
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from compare_p0 import (IP, Origin, Request, available_port, files, run_case,
                        running, wrapped)


class CacheOrigin(Origin):
    def end_headers(self):
        if self.path == "/cached":
            self.send_header("Cache-Control", "public, max-age=120")
        super().end_headers()


def fixtures(port, origin_port):
    bind = f"listen {IP}:{port}"
    upstream = f"http://{IP}:{origin_port}"
    yield "implicit-root-installed-files", f"""server {{
        {bind}; server_name app.test;
        location = /health {{ return 200 healthy; }}
        location / {{ }}
    }}""", [Request("implicit-existing-file", "/page.html", fields="status content-type body"),
           Request("implicit-missing-file", "/missing.html", fields="status"),
           Request("configured-health", "/health")]

    yield "unsupported-connection-variable", f"""server {{
        {bind}; server_name app.test;
        location / {{ proxy_pass {upstream};
            proxy_set_header X-Request $connection_requests;
        }}
    }}""", [Request("origin-connection-variable", "/", fields="status upstream")]

    yield "request-variables-on-internal-routing", f"""server {{
        {bind}; server_name app.test alt.test; root html;
        location = /dir/index.html {{
            add_header X-Query $arg_q;
            return 200 "$server_name|$host|$uri|$request_uri|$args|$server_port";
        }}
    }}""", [Request("index-vars", "/dir/?Q=one%20two&Q=three", "alt.test"),
           Request("encoded-uri-vars", "/dir/%69ndex.html?q=a%2Fb", "alt.test")]

    yield "http-scope-and-empty-proxy-header", f"""http {{
        proxy_set_header X-Custom global;
        server {{ {bind}; server_name app.test; root html;
            proxy_set_header X-Custom server;
            location /inherited/ {{ proxy_pass {upstream}/; }}
            location /replaced/ {{
                proxy_set_header X-Forwarded-Proto $scheme;
                proxy_set_header X-Custom "";
                proxy_pass {upstream}/;
            }}
        }}
    }}""", [Request("server-inherited-header", "/inherited/check", fields="status upstream"),
           Request("location-header-removal", "/replaced/check", fields="status upstream")]

    yield "error-page-with-query", f"""server {{
        {bind}; server_name app.test; root html;
        error_page 404 /custom?from=error;
        location = /custom {{
            add_header X-Query $arg_from always;
            return 200 "$uri|$args|$request_uri";
        }}
    }}""", [Request("error-internal-query", "/gone?from=client", fields="status content-type x-query body")]

    yield "error-page-target-constant-header", f"""server {{
        {bind}; server_name app.test; root html;
        error_page 404 /custom;
        location = /custom {{
            add_header X-Query marker always;
            return 200 custom;
        }}
    }}""", [Request("error-target-direct", "/custom", fields="status content-type x-query body"),
           Request("error-target-indirect", "/gone", fields="status content-type x-query body")]

    yield "underscore-name-and-default", f"""http {{
        server {{ {bind}; server_name first.test; return 200 first; }}
        server {{ {bind}; server_name _; return 200 underscore; }}
    }}""", [Request("unknown-host-is-still-first", "/", "unknown.test"),
           Request("exact-underscore-name", "/", "_")]

    yield "validate-serialized-proxy-protocol", f"""server {{
        {bind} proxy_protocol; server_name app.test;
        return 200 ok;
    }}""", None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    args = parser.parse_args()
    nginx, ga = args.nginx.resolve(), args.gateaegis.resolve()
    with (Path(__file__).parent / "migration.csv").open(encoding="utf-8-sig", newline="") as handle:
        matrix = {row["case"]: row["input_or_path"] for row in csv.DictReader(handle)}
    with TemporaryDirectory(prefix="gateaegis-p0-followup-", dir="/tmp") as tmp, ExitStack() as stack:
        server = ThreadingHTTPServer((IP, 0), CacheOrigin)
        server.requests = []
        origin = stack.enter_context(running(server))
        port = available_port()
        setups = list(fixtures(port, origin.server_port))
        matrix_probes = {
            "proxy-root": [Request("proxy-root-uri", "/items?q=one", fields="status content-type body upstream")],
            "spa": [Request("spa-file", "/page.html"), Request("spa-fallback", "/dashboard")],
            "cache-path": [Request("cache-fill", "/cached", fields="status body upstream"),
                           Request("cache-hit", "/cached", fields="status body upstream")],
        }
        for name, probes in matrix_probes.items():
            source = matrix[name].replace(f"{IP}:38080", f"{IP}:{port}")
            source = source.replace(f"{IP}:39000", f"{IP}:{origin.server_port}")
            setups.append((name, source, probes))
        report = {}
        for name, source, probes in setups:
            base = Path(tmp) / name
            files(base)
            if name == "spa":
                (base / "html/index.html").write_text("SPA entry")
            report[name] = run_case(name, base, wrapped(source), probes, True, port, [origin], 0, nginx, ga)
        print(json.dumps({"cases": report}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
