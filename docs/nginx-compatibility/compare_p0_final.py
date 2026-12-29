"""Narrow live checks for the P0 error-page and implicit-root follow-up."""

import argparse
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from compare_p0 import IP, Request, available_port, files, run_case, wrapped


def cases(port):
    bind = f"listen {IP}:{port}"
    site = f"""server {{
        {bind}; server_name app.test;
        location = /health {{ return 200 healthy; }}
        location / {{ }}
    }}"""
    static = [Request("existing-file", "/page.html", fields="status content-type body"),
              Request("missing-file", "/missing.html", fields="status"),
              Request("explicit-health", "/health")]
    yield "implicit-root-location", site, static, "location"
    yield "implicit-root-server", site.replace("        location / { }\n", ""), static, "server"
    yield "explicit-root-same-site", site.replace("server_name app.test;", "server_name app.test; root html;"), static, None

    yield "error-page-constant-direct-and-internal", f"""server {{
        {bind}; server_name app.test; root html;
        error_page 404 /custom;
        location = /custom {{
            add_header X-Query marker always;
            return 200 custom;
        }}
    }}""", [Request("direct", "/custom", fields="status content-type x-query body"),
           Request("internal", "/gone", fields="status content-type x-query body")], None

    yield "error-page-query-direct-and-internal", f"""server {{
        {bind}; server_name app.test; root html;
        error_page 404 /custom?from=error;
        location = /custom {{
            add_header X-Query $arg_from always;
            return 200 "$uri|$args|$request_uri";
        }}
    }}""", [Request("direct", "/custom?from=direct", fields="status content-type x-query body"),
           Request("internal", "/gone?from=client", fields="status content-type x-query body")], None

    yield "error-page-target-return-302", f"""server {{
        {bind}; server_name app.test; root html;
        error_page 404 /help-redirect;
        location = /help-redirect {{
            add_header X-Query routed always;
            return 302 /help?from=404;
        }}
    }}""", [Request("direct", "/help-redirect", fields="status location x-query"),
           Request("internal", "/gone", fields="status location x-query")], None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    args = parser.parse_args()
    port = available_port()
    report = {}
    with TemporaryDirectory(prefix="gateaegis-p0-final-", dir="/tmp") as tmp:
        for name, source, requests, root_diagnostic in cases(port):
            base = Path(tmp) / name
            files(base)
            source = wrapped(source)
            result = run_case(name, base, source, requests, True, port, [], 0,
                              args.nginx.resolve(), args.gateaegis.resolve())
            if root_diagnostic:
                marker = "location / { }" if root_diagnostic == "location" else "server {"
                number = next(i for i, line in enumerate(source.splitlines(), 1) if line.strip() == marker)
                pattern = rf"\[MANUAL\] line {number}: `{root_diagnostic}`.*implicit document root"
                diagnosed = [line for line in result["strict"]["stderr"].splitlines() if re.search(pattern, line)]
                result["root_diagnostic"] = {"source_line": number, "matching_manual": diagnosed}
                rejection = result["rejection"]
                if (diagnosed and result["nginx_t"]["exit"] == 0 and rejection
                        and rejection["second_exit"] != 0 and not result["destination_created"]
                        and rejection["destination_retained"]):
                    result["verdict"] = "targeted-rejection"
            report[name] = result
    print(json.dumps({"cases": report}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
