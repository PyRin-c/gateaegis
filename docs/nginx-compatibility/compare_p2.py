#!/usr/bin/env python3
"""Check P2 migration diagnostics and output protection without starting a server."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import indent
import tomllib


@dataclass(frozen=True)
class Case:
    scope: str
    config: str
    manual: tuple[str, ...] = ()


HTTP_SERVER = "listen 127.0.0.1:18180;\nserver_name special.test;\nroot html;"
HTTP_CONTROL = """server {
    listen 127.0.0.1:18181;
    server_name control.test;
    root html;
    location = /control { return 200 control; }
}"""
STREAM = "server { listen 127.0.0.1:18182; proxy_pass 127.0.0.1:18183; }"
DESTINATION = b"# existing output\r\n# keep these exact bytes\n"
DIAGNOSTIC = re.compile(r"^\s*\[(INFO|WARN|MANUAL)\] line (\d+): `([^`]+)`", re.M)

CASES = {
    "http-control": Case("location", ""),
    "cidr-geo-control": Case("http", "geo $p2_zone { default unknown; 192.0.2.0/24 demo; }"),
    "stream-control": Case("main", "stream { " + STREAM + " }"),
    "sub-filter-literal-control": Case("location", "sub_filter 'before' 'after';\nsub_filter_once off;\nsub_filter_types text/plain;"),
    "mail": Case("main", """mail {
    auth_http 127.0.0.1:18190/auth;
    server { listen 127.0.0.1:18125; protocol smtp; smtp_auth plain login; }
    server { listen 127.0.0.1:18143; protocol imap; imap_capabilities IMAP4rev1; }
    server { listen 127.0.0.1:18110; protocol pop3; pop3_auth plain; }
}""", ("mail",)),
    "webdav": Case("location", "dav_methods PUT DELETE MKCOL COPY MOVE;\ncreate_full_put_path on;", ("dav_methods", "create_full_put_path")),
    "ssi": Case("location", "ssi on;\nssi_types text/plain;", ("ssi", "ssi_types")),
    "ssi-variable": Case("location", 'add_header X-P2-Date $date_local;', ("add_header",)),
    "ssi-map-variable": Case("http", "map $date_local $p2_date { default $date_local; }", ("map",)),
    "geoip-http": Case("http", "geoip_country assets/country.dat;\ngeoip_city assets/city.dat;", ("geoip_country", "geoip_city")),
    "geoip-header-variable": Case("location", 'add_header X-P2-Country $geoip_country_code;', ("add_header",)),
    "geoip-map-variable": Case("http", """map $geoip_country_code $p2_country {
    default unknown;
    JP asia;
}""", ("map",)),
    "geoip-stream-db": Case("main", "stream {\n    geoip_country assets/country.dat;\n    " + STREAM + "\n}", ("geoip_country",)),
    "geoip-stream-routing": Case("main", """stream {
    geoip_country assets/country.dat;
    map $geoip_country_code $p2_backend { default 127.0.0.1:18183; }
    server {
        listen 127.0.0.1:18182;
        proxy_pass $p2_backend;
    }
}""", ("geoip_country", "map", "proxy_pass")),
    "charset": Case("http", """charset windows-1252;
source_charset iso-8859-1;
charset_map iso-8859-1 windows-1252 {
    A3 A3;
}""", ("charset", "source_charset", "charset_map")),
    "gunzip": Case("location", "proxy_pass http://127.0.0.1:18183;\ngunzip on;\ngunzip_buffers 8 8k;", ("gunzip", "gunzip_buffers")),
    "flv": Case("location", "flv;", ("flv",)),
    "image": Case("location", "image_filter resize 80 80;\nimage_filter_buffer 256k;", ("image_filter", "image_filter_buffer")),
    "xslt": Case("location", "xml_entities assets/demo.dtd;\nxslt_stylesheet assets/demo.xsl;", ("xml_entities", "xslt_stylesheet")),
    "perl": Case("http-handler", """perl_modules scripts;
perl_require P2/Probe.pm;
perl_set $p2_perl P2::Probe::value;
---
perl P2::Probe::handler;""", ("perl_modules", "perl_require", "perl_set", "perl")),
    "dynamic-module": Case("main", "load_module modules/ngx_http_image_filter_module.so;", ("load_module",)),
    "njs": Case("http-handler", """js_import p2 from scripts/p2.js;
js_set $p2_js p2.value;
---
js_content p2.handler;""", ("js_import", "js_set", "js_content")),
    "lua": Case("location", "set_by_lua_file $p2_lua scripts/set.lua;\ncontent_by_lua_file scripts/p2.lua;", ("set_by_lua_file", "content_by_lua_file")),
    "addition": Case("location", "add_before_body /insert;\naddition_types text/plain;", ("add_before_body", "addition_types")),
    "mp4": Case("location", "mp4;\nmp4_buffer_size 512k;", ("mp4", "mp4_buffer_size")),
    "sub-filter-last-modified": Case("location", "sub_filter 'before' 'after';\nsub_filter_last_modified on;", ("sub_filter_last_modified",)),
    "sub-filter-dynamic-pattern": Case("location", "sub_filter '$host' 'replacement';", ("sub_filter",)),
    "sub-filter-unsupported-replacement": Case("location", "sub_filter 'before' '$date_gmt';", ("sub_filter",)),
}

INVALID_DRAFTS = {
    "mail/single": "at least one listener or stream_listener must be configured",
    "dynamic-module/single": "at least one listener or stream_listener must be configured",
    "geoip-stream-routing/single": "must specify `upstream` or enable `ssl_preread = true`",
    "geoip-stream-routing/mixed": "must specify `upstream` or enable `ssl_preread = true`",
}

NATIVE_MP4 = """[[listeners]]
id = "native"
bind = "127.0.0.1:18180"
protocol = "http"

[[routes]]
listener = "native"
host = "native.test"
path_prefix = "/"

[routes.action]
type = "static_files"
root = "html"

[routes.media]
mp4_pseudo_streaming = true
"""


def block(name, content):
    return f"{name} {{\n{indent(content, '    ')}\n}}"


def nginx_input(case, mixed):
    top, http, location = "", "", ""
    if case.scope == "main":
        top = case.config
    else:
        if case.scope == "http-handler":
            http, location = case.config.split("\n---\n")
        elif case.scope == "http":
            http = case.config
        else:
            location = case.config
        server = HTTP_SERVER + "\n" + block("location /", location)
        http = "\n".join(filter(None, (http, block("server", server))))
    if mixed:
        http = "\n".join(filter(None, (http, HTTP_CONTROL)))
    return "\n".join(filter(None, ("events {}", top, block("http", http) if http else ""))) + "\n"


def run(cli, directory, *args):
    result = subprocess.run(
        [cli, *args], cwd=directory, capture_output=True,
        encoding="utf-8", errors="replace", timeout=30, check=False,
    )
    return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def diagnostic_sites(result, level):
    return {(int(line), directive) for severity, line, directive in DIAGNOSTIC.findall(result["stderr"]) if severity == level}


def draft_details(raw):
    cfg = tomllib.load(BytesIO(raw))
    return {
        "listeners": [listener["bind"] for listener in cfg.get("listeners", [])],
        "stream_listeners": [
            {key: listener[key] for key in ("bind", "transport", "upstream") if key in listener}
            for listener in cfg.get("stream_listeners", [])
        ],
        "routes": [
            {key: route[key] for key in ("host", "path_exact", "path_prefix", "action", "add_headers", "sub_filter") if key in route}
            for route in cfg.get("routes", [])
        ],
        "maps": cfg.get("maps", {}),
        "geos": cfg.get("geos", {}),
    }


def control_preserved(key, draft):
    name = key.split("/")[0]
    host_routes = [route for route in draft["routes"] if route.get("host") == "special.test"]
    if name == "http-control":
        return any(route["action"]["type"] == "static_files" for route in host_routes)
    if name == "cidr-geo-control":
        zone = draft["geos"].get("p2_zone", {})
        return zone.get("entries") == [{"cidr": "192.0.2.0/24", "value": "demo"}]
    if name == "stream-control":
        return any(listener.get("upstream") for listener in draft["stream_listeners"])
    if name == "sub-filter-literal-control":
        rule = {"pattern": "before", "replacement": "after", "case_insensitive": True, "once": False}
        return any(route["sub_filter"]["rules"] == [rule] and route["sub_filter"]["types"] == ["text/plain"] for route in host_routes)
    return True


def observe(cli, directory, source, case, mixed, key):
    (directory / "nginx.conf").write_text(source, encoding="utf-8")
    (directory / "html").mkdir()
    (directory / "existing.toml").write_bytes(DESTINATION)
    migrate = ("migrate", "nginx", "nginx.conf", "--output")
    normal = run(cli, directory, *migrate, "normal.toml")
    strict = run(cli, directory, *migrate, "new.toml", "--strict")
    strict_existing = run(cli, directory, *migrate, "existing.toml", "--strict")
    normal_path, new_path, existing_path = (directory / name for name in ("normal.toml", "new.toml", "existing.toml"))
    raw = normal_path.read_bytes() if normal_path.is_file() else None
    created = new_path.is_file()
    retained = existing_path.is_file() and existing_path.read_bytes() == DESTINATION
    written_identically = created and existing_path.is_file() and new_path.read_bytes() == existing_path.read_bytes() == raw
    expected_sites = {
        (number, directive) for number, line in enumerate(source.splitlines(), 1)
        for directive in case.manual if re.match(rf"\s*{re.escape(directive)}(?:\s|;|$)", line)
    }
    if {name for _, name in expected_sites} != set(case.manual):
        raise ValueError("missing expected directive in fixture")
    draft = draft_details(raw) if raw is not None else None
    check = run(cli, directory, "check", "--config", "normal.toml") if draft is not None else None
    strict_pair = (strict, strict_existing)
    failures = []
    invalid_reason = INVALID_DRAFTS.get(key)
    if normal["exit"] != 0 or draft is None:
        failures.append("normal conversion did not produce a draft")
    elif invalid_reason:
        if check["exit"] != 1 or invalid_reason not in check["stderr"] or invalid_reason not in normal["stderr"]:
            failures.append("invalid draft was not reported by conversion and check as expected")
    elif check["exit"] != 0:
        failures.append("normal draft unexpectedly failed check")
    if draft is not None and not control_preserved(key, draft):
        failures.append("ordinary control lost its configuration")
    if mixed and (draft is None or not any(
        route.get("host") == "control.test" and route.get("path_exact") == "/control"
        and route["action"].get("status") == 200 and route["action"].get("body") == "control"
        for route in draft["routes"]
    )):
        failures.append("normal conversion lost the ordinary HTTP route")
    actual = {
        "normal": diagnostic_sites(normal, "MANUAL"),
        "strict_new": diagnostic_sites(strict, "MANUAL"),
        "strict_existing": diagnostic_sites(strict_existing, "MANUAL"),
    }
    if any(not expected_sites.issubset(sites) for sites in actual.values()):
        failures.append("missing MANUAL diagnostic on the source line")
    if expected_sites:
        if not all(item["exit"] == 1 and "migration aborted due to manual-action items" in item["stderr"] for item in strict_pair):
            failures.append("strict did not refuse the unsupported configuration with MANUAL diagnostics")
        if created or not retained:
            failures.append("strict did not protect new and existing destinations")
    elif any(actual.values()) or not all(item["exit"] == 0 for item in strict_pair) or not written_identically:
        failures.append("strict did not reproduce the supported control")
    if all(item["exit"] == 0 for item in strict_pair) and written_identically:
        observed = "accepted"
    elif all(item["exit"] == 1 for item in strict_pair) and not created and retained:
        observed = "refused_and_preserved"
    else:
        observed = "unexpected_output_or_exit"
    return {
        "nginx_input": source, "nginx_syntax_checked": False, "expected_manual_sites": sorted(expected_sites),
        "observed_manual_sites": {mode: sorted(sites) for mode, sites in actual.items()},
        "normal": normal, "normal_check": check, "expected_invalid_draft": invalid_reason, "draft": draft,
        "strict_new": strict, "strict_existing": strict_existing,
        "strict_created_new": created, "strict_retained_existing": retained,
        "strict_outputs_match_draft": written_identically, "strict_observed": observed, "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path, help="current GateAegis executable")
    parser.add_argument("--work-dir", type=Path, help="existing parent for isolated temporary files")
    parser.add_argument("--case", choices=CASES, action="append", help="select cases for reproduction")
    parser.add_argument("--output", type=Path, help="write UTF-8 JSON to this path")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    records = {}
    with tempfile.TemporaryDirectory(prefix="gateaegis-p2-", dir=args.work_dir) as temp:
        for name in args.case or CASES:
            case = CASES[name]
            for mixed in (False, True):
                key = f"{name}/{'mixed' if mixed else 'single'}"
                directory = Path(temp) / key
                directory.mkdir(parents=True)
                records[key] = observe(cli, directory, nginx_input(case, mixed), case, mixed, key)
        native = Path(temp) / "native"
        native.mkdir()
        (native / "html").mkdir()
        (native / "native.toml").write_text(NATIVE_MP4, encoding="utf-8")
        native_check = run(cli, native, "check", "--config", "native.toml")
    failing = [key for key, record in records.items() if record["failures"]]
    if native_check["exit"] != 0:
        failing.append("native-mp4/check")
    with cli.open("rb") as executable:
        cli_hash = hashlib.file_digest(executable, "sha256").hexdigest()
    result = {
        "os": os.name, "cli_sha256": cli_hash,
        "nginx_syntax_checks": 0, "counts": dict(Counter(record["strict_observed"] for record in records.values())),
        "native_mp4": {"toml": NATIVE_MP4, "check": native_check},
        "failing": failing, "cases": records,
    }
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        print(encoded, end="")
    return int(bool(failing))


if __name__ == "__main__":
    raise SystemExit(main())
