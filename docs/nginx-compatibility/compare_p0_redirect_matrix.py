"""Run the implementation worker's error_page redirect matrix with supplied binaries."""

import argparse
import http.client
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from compare import IP, available_port, command, serve
from compare_p0 import files, nginx_args, wrapped


def cases():
    for n, (status, override) in enumerate(product((301, 302, 303, 307, 308, 200, 410),
                                                 ("", "=200", "=307", "=418"))):
        source, target = f"/from-{n}", f"/target-{n}"
        if status in (301, 303, 308):
            destination = '"/landing/$arg_from"'
        elif status in (302, 307):
            destination = '"https://other.test/landing/$arg_from"'
        else:
            destination = '"$uri|$arg_from|$request_uri"'
        yield source, target, "GET", f"""
        location = {source} {{
            error_page 404 {override} {target}?from=target;
            add_header X-Origin before always;
            return 404;
        }}
        location = {target} {{
            add_header X-Query $arg_from always;
            add_header X-Normal normal;
            return {status} {destination};
        }}"""

    for name, override, method, headers, action in (
        ("https", "=307", "GET", "$arg_from", "return 301 https://$host$request_uri;"),
        ("relative", "=418", "GET", "$arg_from", "absolute_redirect off; return 308 /landing;"),
        ("method", "", "POST", '"$request_method|$arg_from"', "return 302 /landing;"),
        ("path-relative", "=200", "GET", "$arg_from", "return 303 help?from=$arg_from;"),
        ("url-only", "=418", "GET", "$arg_from", "return https://external.test/help?from=$arg_from;"),
    ):
        source, target = f"/from-{name}", f"/target-{name}"
        yield source, target, method, f"""
        location = {source} {{ error_page 404 {override} {target}?from=target; return 404; }}
        location = {target} {{ add_header X-Query {headers} always; {action} }}"""


def observations(argv, base, port, probes):
    out = {}
    with serve(argv, base, port):
        for path, method in probes:
            conn = http.client.HTTPConnection(IP, port, timeout=5)
            try:
                conn.request(method, path + "?from=client", headers={"Host": "app.test"})
                response = conn.getresponse()
                out[path] = {"method": method, "status": response.status,
                             "body": response.read().decode()}
                for header in ("Location", "X-Query", "X-Normal", "X-Origin"):
                    out[path][header] = [value.replace(f":{port}", ":PORT")
                                         for value in response.headers.get_all(header, [])]
            finally:
                conn.close()
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    args = parser.parse_args()
    nginx, ga = args.nginx.resolve(), args.gateaegis.resolve()
    with TemporaryDirectory(prefix="ga-p0-redirect-matrix-", dir="/tmp") as work:
        base = Path(work)
        files(base)
        port = available_port()
        scenarios = list(cases())
        blocks = "\n".join(block for _, _, _, block in scenarios)
        source = wrapped(f"server {{ listen {IP}:{port}; server_name app.test; root html; {blocks} }}")
        (base / "source.conf").write_text(source)
        nginx_cli = nginx_args(nginx, base, source)
        config = "site.toml"
        command([*nginx_cli, "-t"], base)
        command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", config], base)
        command([ga, "check", "--config", config], base)
        probes = [probe for start, target, method, _ in scenarios
                  for probe in ((start, method), (target, "GET"))]
        ng = observations(nginx_cli, base, port, probes)
        got = observations([ga, "run", "--config", config], base, port, probes)
        results = {}
        for path, expected in ng.items():
            actual = got[path]
            fields = ["status", "Location", "X-Query", "X-Normal", "X-Origin"]
            if not expected["Location"]:
                fields.append("body")
            results[path] = {"nginx": expected, "gateaegis": actual, "compared": fields,
                             "differences": [field for field in fields if expected[field] != actual[field]]}
        matches = sum(not row["differences"] for row in results.values())
    print(json.dumps({"matches": matches, "total": len(results), "cases": results}, indent=2))
    raise SystemExit(int(matches != len(results)))


if __name__ == "__main__":
    main()
