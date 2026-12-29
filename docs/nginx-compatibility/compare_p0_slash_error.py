"""Compare the seven error_page slash-redirect requests and count origin connections."""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from compare import IP, available_port, command, fetch, serve
from compare_p0 import OriginServer, files, nginx_args, running, wrapped


class CountingOrigin(OriginServer):
    def __init__(self):
        super().__init__()
        self.connections = 0

    def get_request(self):
        request = super().get_request()
        self.connections += 1
        return request


def source_for(port, upstream):
    return wrapped(f"""server {{
        listen {IP}:{port}; root html; server_name app.test;
        location /public/ {{
            proxy_pass http://{upstream}/;
            add_header X-Vars "$uri|$args|$request_uri" always;
            add_header X-Status ordinary;
        }}
        location /relative/ {{ proxy_pass http://{upstream}/; absolute_redirect off; }}
        location = /missing {{ error_page 404 /public; }}
        location = /query {{ error_page 404 /public?picked=a%2Fb&x=two; }}
        location = /override {{ error_page 404 =200 /public?picked=chosen; }}
        location = /override-error {{ error_page 404 =418 /public?picked=chosen; }}
        location = /relative-error {{ error_page 404 /relative?picked=chosen; }}
        location = /empty {{ error_page 404 /public?; }}
    }}""")


def observe(argv, base, port, origin):
    rows = {}
    with serve(argv, base, port):
        for path in ("/missing", "/query", "/override", "/override-error", "/relative-error", "/empty", "/public"):
            uri = path + "?original=one"
            before = origin.connections
            origin.requests.clear()
            status, headers, _ = fetch(port, uri)
            location = headers.get("location")
            rows[uri] = {"status": status, "location": location.replace(f":{port}", ":PORT") if location else None,
                         "x-vars": headers.get("x-vars"), "x-status": headers.get("x-status"),
                         "origin_connections": origin.connections - before, "origin_requests": list(origin.requests)}
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    args = parser.parse_args()
    nginx, ga = args.nginx.resolve(), args.gateaegis.resolve()
    with TemporaryDirectory(prefix="gateaegis-p0-slash-error-", dir="/tmp") as work, running(CountingOrigin()) as origin:
        base = Path(work) / "site"
        files(base)
        port = available_port()
        peer = f"{IP}:{origin.server_port}"
        source = source_for(port, peer)
        (base / "source.conf").write_text(source)
        nginx_cli = nginx_args(nginx, base, source)
        command([*nginx_cli, "-t"], base)
        command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml"], base)
        command([ga, "check", "--config", "site.toml"], base)
        expected = observe(nginx_cli, base, port, origin)
        actual = observe([ga, "run", "--config", "site.toml"], base, port, origin)
        rows = {}
        for uri, response in expected.items():
            result = actual[uri]
            rows[uri] = {"nginx": response, "gateaegis": result,
                         "differences": [field for field, value in response.items() if value != result[field]]}
        matches = sum(not row["differences"] for row in rows.values())
        no_origin_calls = all(row["origin_connections"] == 0 and not row["origin_requests"]
                              for row in (*expected.values(), *actual.values()))
        report = {"source": source.replace(f":{port}", ":PORT").replace(peer, f"{IP}:ORIGIN"),
                  "matches": matches, "total": len(rows), "both_origins_untouched": no_origin_calls,
                  "cases": rows}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    raise SystemExit(int(matches != len(rows) or not no_origin_calls))


if __name__ == "__main__":
    main()
