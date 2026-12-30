#!/usr/bin/env python3
"""Reproduce and verify CODE-01..CODE-08 findings against nginx 1.30.9 and GateAegis b16a876.

Constraints enforced by this harness:
- Loopback (127.0.0.1) sockets and caller-supplied isolated --work-dir only.
- Read-only execution of --nginx and --gateaegis binaries (never modifies them).
- Distinguishes INFO, WARN, and MANUAL diagnostics from `gateaegis migrate nginx`.
- Skips all-interface (0.0.0.0) socket binding/startup for CODE-06 by design.
- Uses an in-process loopback FastCGI parameter echo fixture for CODE-07 (no PHP-FPM required).
- Sanitizes all temporary/local paths in JSON output so no machine paths or usernames appear.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
import tomllib

LOOPBACK = "127.0.0.1"
DIAG_RE = re.compile(r"^\s*\[(INFO|WARN|MANUAL)\]\s+line\s+(\d+):\s+`([^`]+)`\s+—\s+(.*)$", re.M)

NGINX_TEMP_PATHS = "".join(
    f"    {kind}_temp_path temp/{kind};\n"
    for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def sha256_file(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def sanitize_text(text: str, replacements: list[tuple[str, str]]) -> str:
    out = text
    for raw, token in replacements:
        if raw:
            out = out.replace(raw, token)
    return out


def run_cmd(args: list[str], cwd: Path, replacements: list[tuple[str, str]], timeout: float = 15.0) -> dict:
    proc = subprocess.run(
        args,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return {
        "exit": proc.returncode,
        "stdout": sanitize_text(proc.stdout.strip(), replacements),
        "stderr": sanitize_text(proc.stderr.strip(), replacements),
    }


def parse_diagnostics(stderr: str) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {"INFO": [], "WARN": [], "MANUAL": []}
    for level, line_s, directive, message in DIAG_RE.findall(stderr):
        grouped[level].append({
            "line": int(line_s),
            "directive": directive,
            "message": message.strip(),
        })
    return grouped


@contextlib.contextmanager
def running_process(args: list[str], cwd: Path, port: int, replacements: list[tuple[str, str]]):
    log_path = cwd / "server.log"
    with log_path.open("wb") as log_fh:
        proc = subprocess.Popen(args, cwd=cwd, stdout=log_fh, stderr=log_fh)
        try:
            ready = False
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection((LOOPBACK, port), timeout=0.15):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.03)
            if not ready or proc.poll() is not None:
                raw_log = log_path.read_text(encoding="utf-8", errors="replace")
                raise RuntimeError(sanitize_text(raw_log[-1500:], replacements))
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def http_probe(port: int, path: str, host: str, extra_headers: dict[str, str] | None = None) -> dict:
    headers = {"Host": host}
    if extra_headers:
        headers.update(extra_headers)
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=5.0)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(4096).decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        x_hdrs = {k: v for k, v in hdrs.items() if k.startswith("x-")}
        out: dict = {
            "status": resp.status,
            "content_type": hdrs.get("content-type"),
            "body": body,
        }
        if x_hdrs:
            out["x_headers"] = x_hdrs
        if "location" in hdrs:
            out["location"] = hdrs["location"].replace(f":{port}", ":PORT")
        return out
    finally:
        conn.close()


def wrap_nginx_conf(http_inner: str) -> str:
    return (
        "pid nginx.pid;\n"
        "error_log error.log;\n"
        "events {}\n"
        "http {\n"
        "    access_log off;\n"
        f"{NGINX_TEMP_PATHS}"
        f"{http_inner}\n"
        "}\n"
    )


def prepare_case_dir(base: Path, name: str, files: dict[str, str] | None = None) -> Path:
    case_dir = base / name
    (case_dir / "html").mkdir(parents=True, exist_ok=True)
    (case_dir / "temp").mkdir(parents=True, exist_ok=True)
    for rel, content in (files or {}).items():
        target = case_dir / "html" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return case_dir


def evaluate_standard_case(
    nginx_bin: Path,
    ga_bin: Path,
    case_dir: Path,
    migratable_conf: str,
    nginx_runtime_http_inner: str,
    port: int,
    probes: list[tuple[str, str, dict[str, str] | None]],
    replacements: list[tuple[str, str]],
    run_draft_if_strict_refused: bool = False,
) -> dict:
    local_repl = [(str(case_dir), "<case>"), (f":{port}", ":PORT"), *replacements]

    # Write clean nginx source for GateAegis migration and wrapped runtime config for nginx -t / daemon.
    (case_dir / "source.nginx.conf").write_text(migratable_conf, encoding="utf-8")
    (case_dir / "runtime.nginx.conf").write_text(wrap_nginx_conf(nginx_runtime_http_inner), encoding="utf-8")

    nginx_cmd_base = [
        str(nginx_bin),
        "-p",
        str(case_dir),
        "-e",
        "error.log",
        "-c",
        "runtime.nginx.conf",
        "-g",
        "daemon off; master_process off;",
    ]
    nginx_t = run_cmd([*nginx_cmd_base, "-t"], case_dir, local_repl)

    nginx_responses = None
    if nginx_t["exit"] == 0:
        with running_process(nginx_cmd_base, case_dir, port, local_repl):
            nginx_responses = [
                {"path": p, "host": h, **(
                    {"request_headers": eh} if eh else {}
                ), **http_probe(port, p, h, eh)}
                for p, h, eh in probes
            ]

    strict_out = case_dir / "strict.toml"
    strict_res = run_cmd(
        [str(ga_bin), "migrate", "nginx", "source.nginx.conf", "-o", "strict.toml", "--strict"],
        case_dir,
        local_repl,
    )
    strict_diags = parse_diagnostics(strict_res["stderr"])
    strict_wrote = strict_out.is_file()

    check_syntax = None
    check_full = None
    ga_responses = None
    draft_evaluation = None

    if strict_res["exit"] == 0 and strict_wrote:
        check_syntax = run_cmd(
            [str(ga_bin), "check", "--syntax-only", "--config", "strict.toml"],
            case_dir,
            local_repl,
        )
        check_full = run_cmd(
            [str(ga_bin), "check", "--config", "strict.toml"],
            case_dir,
            local_repl,
        )
        if check_full["exit"] == 0:
            with running_process([str(ga_bin), "run", "--config", "strict.toml"], case_dir, port, local_repl):
                ga_responses = [
                    {"path": p, "host": h, **(
                        {"request_headers": eh} if eh else {}
                    ), **http_probe(port, p, h, eh)}
                    for p, h, eh in probes
                ]
    elif run_draft_if_strict_refused:
        normal_res = run_cmd(
            [str(ga_bin), "migrate", "nginx", "source.nginx.conf", "-o", "draft.toml"],
            case_dir,
            local_repl,
        )
        draft_check = run_cmd(
            [str(ga_bin), "check", "--config", "draft.toml"],
            case_dir,
            local_repl,
        )
        draft_responses = None
        if normal_res["exit"] == 0 and draft_check["exit"] == 0:
            with running_process([str(ga_bin), "run", "--config", "draft.toml"], case_dir, port, local_repl):
                draft_responses = [
                    {"path": p, "host": h, **(
                        {"request_headers": eh} if eh else {}
                    ), **http_probe(port, p, h, eh)}
                    for p, h, eh in probes
                ]
        draft_evaluation = {
            "normal_migrate_exit": normal_res["exit"],
            "draft_check_exit": draft_check["exit"],
            "draft_responses": draft_responses,
        }

    out = {
        "nginx_t_exit": nginx_t["exit"],
        "strict_migrate": {
            "exit": strict_res["exit"],
            "wrote_output": strict_wrote,
            "counts": {k: len(v) for k, v in strict_diags.items()},
            "diagnostics": strict_diags,
        },
        "gateaegis_check_syntax_only_exit": check_syntax["exit"] if check_syntax else None,
        "gateaegis_check_exit": check_full["exit"] if check_full else None,
        "nginx_responses": nginx_responses,
        "gateaegis_responses": ga_responses,
    }
    if draft_evaluation is not None:
        out["non_strict_draft"] = draft_evaluation
    return out


# --- FastCGI & HTTP loopback fixtures for CODE-07 and CODE-08 ---

def parse_fcgi_params(payload: bytes) -> dict[str, str]:
    params: dict[str, str] = {}
    pos = 0
    while pos < len(payload):
        sizes = []
        for _ in range(2):
            b0 = payload[pos]
            if b0 & 0x80:
                sz = int.from_bytes(payload[pos : pos + 4], "big") & 0x7FFFFFFF
                pos += 4
            else:
                sz = b0
                pos += 1
            sizes.append(sz)
        nlen, vlen = sizes
        name = payload[pos : pos + nlen].decode("utf-8", errors="replace")
        pos += nlen
        val = payload[pos : pos + vlen].decode("utf-8", errors="replace")
        pos += vlen
        params[name] = val
    return params


def make_fcgi_record(rec_type: int, request_id: int, content: bytes) -> bytes:
    return struct.pack("!BBHHBB", 1, rec_type, request_id, len(content), 0, 0) + content


class FastCgiEchoHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        raw_params = bytearray()
        while hdr := self.rfile.read(8):
            if len(hdr) < 8:
                return
            ver, rtype, req_id, clen, plen, _ = struct.unpack("!BBHHBB", hdr)
            if ver != 1:
                return
            data = self.rfile.read(clen)
            if plen:
                self.rfile.read(plen)
            if rtype == 4:  # FCGI_PARAMS
                raw_params.extend(data)
            elif rtype == 5 and not data:  # Empty FCGI_STDIN -> end of request
                parsed = parse_fcgi_params(bytes(raw_params))
                selected = {
                    "SCRIPT_FILENAME": sanitize_text(
                        parsed.get("SCRIPT_FILENAME", ""),
                        self.server.replacements,  # type: ignore[attr-defined]
                    ),
                    "SCRIPT_NAME": parsed.get("SCRIPT_NAME", ""),
                    "HTTPS": parsed.get("HTTPS", ""),
                }
                payload = json.dumps(selected, sort_keys=True).encode("utf-8")
                cgi_resp = (
                    b"Status: 200 OK\r\n"
                    b"Content-Type: application/json\r\n\r\n" + payload
                )
                self.wfile.write(make_fcgi_record(6, req_id, cgi_resp))
                self.wfile.write(make_fcgi_record(6, req_id, b""))
                self.wfile.write(make_fcgi_record(3, req_id, bytes(8)))
                return


class LoopbackFastCgiServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class HeaderEchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        body = json.dumps(
            {
                "host": self.headers.get("Host", ""),
                "path": self.path,
                "upgrade": self.headers.get("Upgrade", ""),
                "connection": self.headers.get("Connection", ""),
                "x_conn": self.headers.get("X-Conn", ""),
                "x_tier": self.headers.get("X-Tier", ""),
            },
            sort_keys=True,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


@contextlib.contextmanager
def background_server(srv):
    with srv:
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            yield srv.server_address[1]
        finally:
            srv.shutdown()
            thread.join(timeout=3.0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--gateaegis", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    nginx_bin = args.nginx.resolve(strict=True)
    ga_bin = args.gateaegis.resolve(strict=True)
    work_dir = args.work_dir.resolve(strict=True)

    base_repl = [
        (str(work_dir), "<work>"),
        (str(nginx_bin), "<nginx>"),
        (str(ga_bin), "<gateaegis>"),
    ]

    results: dict[str, dict] = {}

    # CODE-01a: server-level `rewrite ^/app/(.*)$ /app/v2/$1 last;` + `location /app/v2/`
    p = free_port()
    d = prepare_case_dir(work_dir, "code_01a")
    s_01a = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    rewrite ^/app/(.*)$ /app/v2/$1 last;\n"
        f"    location /app/v2/ {{\n"
        f"        return 200 v2-ok;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-01a_server_rewrite_last_loop"] = evaluate_standard_case(
        nginx_bin, ga_bin, d, f"http {{\n{s_01a}}}\n", s_01a, p, [("/app/items", "app.test", None)], base_repl
    )

    # CODE-01b: server-level `rewrite ^/old/(.*)$ /new/$1 break;` + `location /new/`
    p = free_port()
    d = prepare_case_dir(work_dir, "code_01b")
    s_01b = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    rewrite ^/old/(.*)$ /new/$1 break;\n"
        f"    location /new/ {{\n"
        f"        return 200 new-route;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-01b_server_rewrite_break_location"] = evaluate_standard_case(
        nginx_bin, ga_bin, d, f"http {{\n{s_01b}}}\n", s_01b, p, [("/old/page", "app.test", None)], base_repl
    )

    # CODE-01c: server-level `rewrite` before matching source location's `deny all`
    p = free_port()
    d = prepare_case_dir(work_dir, "code_01c")
    s_01c = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    rewrite ^/legacy/(.*)$ /v2/$1 last;\n"
        f"    location /legacy/ {{\n"
        f"        deny all;\n"
        f"        return 200 legacy;\n"
        f"    }}\n"
        f"    location /v2/ {{\n"
        f"        return 200 v2-ok;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-01c_server_rewrite_before_location_acl"] = evaluate_standard_case(
        nginx_bin, ga_bin, d, f"http {{\n{s_01c}}}\n", s_01c, p, [("/legacy/item", "app.test", None)], base_repl
    )

    # CODE-02: `map $uri` evaluated before `rewrite ... break` (no `volatile`)
    p = free_port()
    d = prepare_case_dir(work_dir, "code_02", {"actual.html": "MARKER\n"})
    s_02 = (
        "map $uri $page_tag {\n"
        "    /actual.html rewritten;\n"
        "    default original;\n"
        "}\n"
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    location /entry {{\n"
        f"        rewrite ^/entry$ /actual.html break;\n"
        f"        sub_filter 'MARKER' '$page_tag';\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-02_map_uri_with_rewrite_break"] = evaluate_standard_case(
        nginx_bin,
        ga_bin,
        d,
        f"http {{\n{s_02}}}\n",
        s_02,
        p,
        [("/entry", "app.test", None), ("/actual.html", "app.test", None)],
        base_repl,
    )

    # CODE-03a: `error_page 404 /err/;` with second `index` candidate (`fallback.html`)
    p = free_port()
    d = prepare_case_dir(work_dir, "code_03a", {"err/fallback.html": "ERR_HOST\n"})
    s_03a = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    index index.html fallback.html;\n"
        f"    error_page 404 /err/;\n"
        f"    location /err/ {{\n"
        f"        sub_filter 'ERR_HOST' '$host';\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-03a_error_page_index_fallbacks"] = evaluate_standard_case(
        nginx_bin,
        ga_bin,
        d,
        f"http {{\n{s_03a}}}\n",
        s_03a,
        p,
        [("/missing", "app.test", None), ("/err/", "app.test", None)],
        base_repl,
    )

    # CODE-03b: `error_page 404 /err.html;` direct file target `sub_filter` vs source route `sub_filter` leak
    p = free_port()
    d = prepare_case_dir(
        work_dir,
        "code_03b",
        {"err.html": "TARGET=ERR_HOST\n", "plain.html": "PLAIN=SRC_TOKEN\n"},
    )
    s_03b = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    location /from-plain/ {{\n"
        f"        error_page 404 /err.html;\n"
        f"    }}\n"
        f"    location = /err.html {{\n"
        f"        sub_filter 'ERR_HOST' '$host';\n"
        f"    }}\n"
        f"    location /from-filtered/ {{\n"
        f"        sub_filter 'SRC_TOKEN' 'LEAKED_FROM_SOURCE_ROUTE';\n"
        f"        error_page 404 /plain.html;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-03b_error_page_target_vs_source_sub_filter"] = evaluate_standard_case(
        nginx_bin,
        ga_bin,
        d,
        f"http {{\n{s_03b}}}\n",
        s_03b,
        p,
        [
            ("/from-plain/missing", "app.test", None),
            ("/from-filtered/missing", "app.test", None),
            ("/err.html", "app.test", None),
        ],
        base_repl,
    )

    # CODE-03c: `error_page 404 =200 /spa/missing;` where target location uses `try_files`
    p = free_port()
    d = prepare_case_dir(work_dir, "code_03c", {"spa/index.html": "SPA_FALLBACK_OK\n"})
    s_03c = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    error_page 404 =200 /spa/missing;\n"
        f"    location /spa/ {{\n"
        f"        try_files $uri /spa/index.html;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-03c_error_page_target_try_files"] = evaluate_standard_case(
        nginx_bin,
        ga_bin,
        d,
        f"http {{\n{s_03c}}}\n",
        s_03c,
        p,
        [("/unknown-route", "app.test", None), ("/spa/missing", "app.test", None)],
        base_repl,
    )

    # CODE-04: Multiple `sub_filter` rules in one location (single-pass vs chained re-substitution)
    p = free_port()
    d = prepare_case_dir(
        work_dir,
        "code_04",
        {"index.html": '<a href="http://app.test/home"> <a href="/v2/doc">\n'},
    )
    s_04 = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    location / {{\n"
        f"        sub_filter_once off;\n"
        f"        sub_filter 'http://app.test' 'https://app.test/v2';\n"
        f"        sub_filter '/v2' '/legacy';\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-04_multiple_sub_filter_chaining"] = evaluate_standard_case(
        nginx_bin, ga_bin, d, f"http {{\n{s_04}}}\n", s_04, p, [("/index.html", "app.test", None)], base_repl
    )

    # CODE-05: `location` with `rewrite ... break;` followed by `return 403;`
    p = free_port()
    d = prepare_case_dir(work_dir, "code_05", {"public/readme.txt": "public-doc\n"})
    s_05 = (
        f"server {{\n"
        f"    listen {LOOPBACK}:{p};\n"
        f"    server_name app.test;\n"
        f"    root html;\n"
        f"    location /files/ {{\n"
        f"        rewrite ^/files/allow/(.*)$ /public/$1 break;\n"
        f"        return 403;\n"
        f"    }}\n"
        f"}}\n"
    )
    results["CODE-05_location_rewrite_break_then_return"] = evaluate_standard_case(
        nginx_bin,
        ga_bin,
        d,
        f"http {{\n{s_05}}}\n",
        s_05,
        p,
        [("/files/allow/readme.txt", "app.test", None), ("/files/secret.txt", "app.test", None)],
        base_repl,
    )

    # CODE-06: Wildcard `listen PORT;` + specific `listen 127.0.0.1:PORT;`
    # SAFETY RULE: Never start or test-bind a 0.0.0.0 listener; run user-space migration and `gateaegis check` only.
    d = prepare_case_dir(work_dir, "code_06")
    s_06 = (
        "http {\n"
        "    server {\n"
        "        listen 38080;\n"
        "        server_name public.test;\n"
        "        return 200 public;\n"
        "    }\n"
        "    server {\n"
        f"        listen {LOOPBACK}:38080;\n"
        "        server_name local.test;\n"
        "        return 200 local;\n"
        "    }\n"
        "}\n"
    )
    (d / "source.nginx.conf").write_text(s_06, encoding="utf-8")
    repl_06 = [(str(d), "<case>"), *base_repl]
    strict_06 = run_cmd(
        [str(ga_bin), "migrate", "nginx", "source.nginx.conf", "-o", "strict.toml", "--strict"],
        d,
        repl_06,
    )
    diags_06 = parse_diagnostics(strict_06["stderr"])
    check_syn_06 = run_cmd([str(ga_bin), "check", "--syntax-only", "--config", "strict.toml"], d, repl_06)
    check_06 = run_cmd([str(ga_bin), "check", "--config", "strict.toml"], d, repl_06)
    parsed_toml_06 = tomllib.loads((d / "strict.toml").read_text(encoding="utf-8")) if (d / "strict.toml").is_file() else {}
    results["CODE-06_wildcard_and_loopback_same_port_syntax_only"] = {
        "nginx_t": "skipped_no_all_interface_bind",
        "runtime_execution": "skipped_no_all_interface_bind",
        "strict_migrate": {
            "exit": strict_06["exit"],
            "wrote_output": (d / "strict.toml").is_file(),
            "counts": {k: len(v) for k, v in diags_06.items()},
            "diagnostics": diags_06,
        },
        "gateaegis_check_syntax_only_exit": check_syn_06["exit"],
        "gateaegis_check_exit": check_06["exit"],
        "generated_listeners": [
            {"id": item.get("id"), "bind": item.get("bind")}
            for item in parsed_toml_06.get("listeners", [])
        ],
    }

    # CODE-07: Standard `fastcgi_param` explicit values (`SCRIPT_FILENAME` & `HTTPS on`) against loopback FastCGI echo
    p = free_port()
    d = prepare_case_dir(work_dir, "code_07", {"index.php": "<?php // placeholder\n"})
    fcgi_srv = LoopbackFastCgiServer((LOOPBACK, 0), FastCgiEchoHandler)
    fcgi_srv.replacements = [(str(d), "<case>"), *base_repl]  # type: ignore[attr-defined]
    with background_server(fcgi_srv) as fcgi_port:
        s_07 = (
            f"server {{\n"
            f"    listen {LOOPBACK}:{p};\n"
            f"    server_name php.test;\n"
            f"    root html;\n"
            f"    location /api/ {{\n"
            f'        fastcgi_param SCRIPT_FILENAME "{d}/html/index.php";\n'
            f"        fastcgi_param SCRIPT_NAME /index.php;\n"
            f"        fastcgi_param HTTPS on;\n"
            f"        fastcgi_pass {LOOPBACK}:{fcgi_port};\n"
            f"    }}\n"
            f"}}\n"
        )
        res_07 = evaluate_standard_case(
            nginx_bin,
            ga_bin,
            d,
            f"http {{\n{s_07}}}\n",
            s_07,
            p,
            [("/api/users", "php.test", None)],
            [(f":{fcgi_port}", ":FCGI_PORT"), *base_repl],
        )
        results["CODE-07_standard_fastcgi_param_override"] = res_07

    # CODE-08: `map` variable referenced in `proxy_set_header` (WebSocket pattern)
    p = free_port()
    d = prepare_case_dir(work_dir, "code_08")
    http_origin = http.server.ThreadingHTTPServer((LOOPBACK, 0), HeaderEchoHandler)
    with background_server(http_origin) as origin_port:
        s_08 = (
            "map $http_upgrade $connection_upgrade {\n"
            "    default upgrade;\n"
            "    '' close;\n"
            "}\n"
            "map $http_x_tier_in $tier_label {\n"
            "    pro enterprise;\n"
            "    default free;\n"
            "}\n"
            f"server {{\n"
            f"    listen {LOOPBACK}:{p};\n"
            f"    server_name ws.test;\n"
            f"    root html;\n"
            f"    location /ws/ {{\n"
            f"        proxy_set_header Upgrade $http_upgrade;\n"
            f"        proxy_set_header Connection $connection_upgrade;\n"
            f"        proxy_set_header X-Conn $connection_upgrade;\n"
            f"        proxy_set_header X-Tier $tier_label;\n"
            f"        proxy_pass http://{LOOPBACK}:{origin_port}/;\n"
            f"    }}\n"
            f"}}\n"
        )
        res_08 = evaluate_standard_case(
            nginx_bin,
            ga_bin,
            d,
            f"http {{\n{s_08}}}\n",
            s_08,
            p,
            [
                ("/ws/poll", "ws.test", {"X-Tier-In": "pro"}),
                ("/ws/chat", "ws.test", {"Upgrade": "websocket", "Connection": "Upgrade", "X-Tier-In": "pro"}),
            ],
            [(f":{origin_port}", ":ORIGIN"), *base_repl],
            run_draft_if_strict_refused=True,
        )
        results["CODE-08_map_variable_in_proxy_set_header"] = res_08

    ng_ver = run_cmd([str(nginx_bin), "-v"], work_dir, base_repl)
    ga_ver = run_cmd([str(ga_bin), "--version"], work_dir, base_repl)

    summary = {
        "target_commit": "b16a8766921dc6ee4eb9c5fdbe040150003728de",
        "binaries": {
            "nginx": {
                "sha256": sha256_file(nginx_bin),
                "version": ng_ver["stderr"] or ng_ver["stdout"],
            },
            "gateaegis": {
                "sha256": sha256_file(ga_bin),
                "version": ga_ver["stdout"] or ga_ver["stderr"],
            },
        },
        "cases": results,
    }
    args.output.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
