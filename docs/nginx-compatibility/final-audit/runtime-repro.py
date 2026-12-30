#!/usr/bin/env python3
"""最終監査（b16a876）の独立実機プローブ再現スクリプト（ループバック・一時領域限定）。

再現対象:
  - RT-01 (OP-01): stream server / upstream の未対応指令が WARN のみで --strict を通過し既存出力を上書きする挙動（stream 直下 MANUAL との対比）
  - RT-02 (OP-02): [[listeners]].unix_bind / unix_mode 変更・削除・追加時に reload が世代を進めるが実待受ソケットが更新されない挙動
  - RT-03 (OP-04): fleet watch --probe の固定 Host: localhost 送信、service.toml 構成でのロールバック、未一致 200 診断 JSON での誤合格
  - RT-04: Admin Unix ソケット /reload の HTTP 422 JSON 本文と gateaegis reload CLI 出力の乖離、および bind 競合時の reason="io" 出力
  - RT-05: split_clients 未対応変数 ($arg_uid) の --strict 無診断通過と単一バケット縮退、sub_filter 適用時の HEAD/GET ヘッダー不一致
  - B16A876: b16a876 追加変更（移行静的ディレクトリ index の Aegis Guard internal_route_transition 判定、正規化後重複 server_name、map hostnames 境界）
"""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time


LOCAL = "127.0.0.1"
SENTINEL = b"# existing destination sentinel\n"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((LOCAL, 0))
        return s.getsockname()[1]


def run_cmd(argv: list[str], cwd: Path, timeout: int = 20) -> dict[str, object]:
    res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    return {"exit": res.returncode, "stdout": res.stdout, "stderr": res.stderr}


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def tcp_http(port: int, method: str = "GET", path: str = "/healthz", host: str = "localhost", extra: dict[str, str] | None = None) -> dict[str, object]:
    with closing(http.client.HTTPConnection(LOCAL, port, timeout=3)) as conn:
        headers = {"Host": host, "Connection": "close"}
        if extra:
            headers.update(extra)
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return {
            "status": resp.status,
            "body": body,
            "content_length": resp.getheader("Content-Length"),
            "content_type": resp.getheader("Content-Type"),
            "etag": resp.getheader("ETag"),
            "last_modified": resp.getheader("Last-Modified"),
        }


def unix_http_get(sock_path: Path, path: str = "/healthz", host: str = "localhost") -> dict[str, object]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect(str(sock_path))
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
        raw = bytearray()
        while chunk := sock.recv(4096):
            raw.extend(chunk)
        head, _, body = bytes(raw).partition(b"\r\n\r\n")
        line = head.splitlines()[0].decode("utf-8", errors="replace") if head else ""
        return {"ok": True, "status_line": line, "body": body.decode("utf-8", errors="replace")}
    except OSError as err:
        return {"ok": False, "error": type(err).__name__}
    finally:
        sock.close()


def serve_and_request(argv: list[str], cwd: Path, port: int, probes: list[tuple[str, str, str, dict[str, str]]]) -> list[dict[str, object]]:
    with (cwd / "server.log").open("wb") as log:
        proc = subprocess.Popen(argv, cwd=cwd, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    with socket.create_connection((LOCAL, port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                raise RuntimeError("loopback server did not become ready")
            return [tcp_http(port, method, path, host, hdrs) for method, path, host, hdrs in probes]
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def probe_rt01_stream(ga: str, ng: str, work: Path) -> dict[str, object]:
    ng_v = str(run_cmd([ng, "-V"], work)["stderr"])
    stream_flags = [tok for tok in ng_v.split() if "stream" in tok]
    out: dict[str, object] = {"nginx_stream_flags": stream_flags, "cases": {}}
    with tempfile.TemporaryDirectory(prefix="rt01-", dir=work) as td:
        base = Path(td)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-noenc", "-subj", "/CN=stream.test", "-days", "1", "-keyout", "cert.key", "-out", "cert.pem"],
            cwd=base, check=True, capture_output=True,
        )
        shutil.copyfile(base / "cert.pem", base / "ca.pem")
        p1, p2, p3, p4 = free_port(), free_port(), free_port(), free_port()
        fixtures = {
            "server_mtls_proxy_ssl_udp_responses": (
                f"events {{}}\nstream {{\n"
                f"    server {{\n        listen {LOCAL}:{p1} ssl;\n        ssl_certificate cert.pem;\n"
                f"        ssl_certificate_key cert.key;\n        ssl_verify_client on;\n"
                f"        ssl_client_certificate ca.pem;\n        proxy_ssl on;\n        proxy_pass {LOCAL}:{p2};\n    }}\n"
                f"    server {{\n        listen {LOCAL}:{p3} udp;\n        proxy_responses 1;\n        proxy_pass {LOCAL}:{p4};\n    }}\n}}\n"
            ),
            "upstream_hash_and_zone": (
                f"events {{}}\nstream {{\n"
                f"    upstream backend {{\n        zone stream_backend 64k;\n        hash $ssl_preread_server_name consistent;\n"
                f"        server {LOCAL}:{p2};\n    }}\n"
                f"    server {{\n        listen {LOCAL}:{p1};\n        ssl_preread on;\n        proxy_pass backend;\n    }}\n}}\n"
            ),
            "stream_top_level_unsupported": (
                f"events {{}}\nstream {{\n    proxy_timeout 5s;\n"
                f"    server {{\n        listen {LOCAL}:{p1};\n        proxy_pass {LOCAL}:{p2};\n    }}\n}}\n"
            ),
        }
        cases: dict[str, object] = {}
        for name, src in fixtures.items():
            cd = base / name
            cd.mkdir()
            for fn in ("cert.pem", "cert.key", "ca.pem"):
                shutil.copyfile(base / fn, cd / fn)
            (cd / "source.conf").write_text(src, encoding="utf-8")
            (cd / "nginx.conf").write_text("pid nginx.pid;\nlock_file nginx.lock;\nerror_log stderr;\n" + src, encoding="utf-8")
            ng_t = run_cmd([ng, "-p", str(cd) + "/", "-e", "stderr", "-c", "nginx.conf", "-t"], cd)
            (cd / "existing.toml").write_bytes(SENTINEL)
            st_new = run_cmd([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "new.toml"], cd)
            st_ex = run_cmd([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "existing.toml"], cd)
            created = (cd / "new.toml").is_file()
            retained = (cd / "existing.toml").read_bytes() == SENTINEL
            chk = run_cmd([ga, "check", "--config", "new.toml"], cd) if created else None
            cases[name] = {
                "nginx_t_exit": ng_t["exit"],
                "strict_new_exit": st_new["exit"],
                "strict_existing_exit": st_ex["exit"],
                "new_created": created,
                "existing_retained": retained,
                "check_exit": chk["exit"] if chk else None,
                "has_manual_diag": "[MANUAL]" in str(st_new["stderr"]),
                "has_warn_diag": "[WARN]" in str(st_new["stderr"]),
            }
        out["cases"] = cases
    return out


def probe_rt02_unix_bind(ga: str, work: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="rt02-", dir=work) as td:
        d = Path(td)
        port = free_port()

        def render(ubind: str | None, umode: int | None, body: str) -> str:
            ub = f'unix_bind = "{ubind}"\n' if ubind else ""
            um = f"unix_mode = {umode}\n" if umode is not None else ""
            return (
                '[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n\n'
                f'[[listeners]]\nid = "http"\nbind = "{LOCAL}:{port}"\nprotocol = "http"\n{ub}{um}\n'
                '[[routes]]\nlistener = "http"\nhost = "*"\npath_exact = "/healthz"\n'
                f'action = {{ type = "fixed_response", status = 200, body = "{body}", content_type = "text/plain" }}\n'
            )

        cfg = d / "site.toml"
        cfg.write_text(render("./sock-a.sock", 0o660, "rev-1"), encoding="utf-8")
        with (d / "gate.log").open("wb") as log:
            proc = subprocess.Popen([ga, "run", "--config", "site.toml"], cwd=d, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline and not (d / "sock-a.sock").exists():
                    time.sleep(0.03)
                time.sleep(0.1)
                before_mode = oct(stat.S_IMODE((d / "sock-a.sock").stat().st_mode))
                before_a = unix_http_get(d / "sock-a.sock")
                cfg.write_text(render("./sock-b.sock", 0o600, "rev-2"), encoding="utf-8")
                rel = run_cmd([ga, "reload", "--config", "site.toml"], d)
                status2 = str(run_cmd([ga, "status", "--config", "site.toml"], d)["stdout"]).splitlines()[0]
                after_mode = oct(stat.S_IMODE((d / "sock-a.sock").stat().st_mode))
                after_a = unix_http_get(d / "sock-a.sock")
                after_b = unix_http_get(d / "sock-b.sock")
                cfg.write_text(render(None, None, "rev-3"), encoding="utf-8")
                proc.send_signal(1)
                time.sleep(0.3)
                status3 = str(run_cmd([ga, "status", "--config", "site.toml"], d)["stdout"]).splitlines()[0]
                removed_a = unix_http_get(d / "sock-a.sock")
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        return {
            "before_mode": before_mode,
            "before_sock_a": before_a,
            "reload_exit": rel["exit"],
            "status_after_change": status2,
            "sock_a_mode_after_change": after_mode,
            "sock_a_after_change": after_a,
            "sock_b_exists": (d / "sock-b.sock").exists(),
            "sock_b_after_change": after_b,
            "status_after_sighup_remove": status3,
            "sock_a_after_remove": removed_a,
        }


def probe_rt03_fleet_probe(ga: str, work: Path) -> dict[str, object]:
    def run_case(routes_v1: str, routes_v2: str, spy: bool = False) -> dict[str, object]:
        with tempfile.TemporaryDirectory(prefix="rt03-", dir=work) as td:
            d = Path(td)
            store = d / "store"
            store.mkdir()
            captured: list[str] = []
            spy_sock = None
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind((LOCAL, 0))
                port = reservation.getsockname()[1]
                probe_port = port
                if spy:
                    spy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    spy_sock.bind((LOCAL, 0))
                    spy_sock.listen(8)
                    probe_port = spy_sock.getsockname()[1]

            if spy_sock is not None:
                def accept_loop() -> None:
                    while True:
                        try:
                            conn, _ = spy_sock.accept()
                        except OSError:
                            break
                        with conn:
                            conn.settimeout(1)
                            captured.append(conn.recv(4096).decode("utf-8", errors="replace"))
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")

                threading.Thread(target=accept_loop, daemon=True).start()
            hdr = f'[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n\n[[listeners]]\nid = "http"\nbind = "{LOCAL}:{port}"\nprotocol = "http"\n\n'
            active = d / "active.toml"
            cand = d / "candidate.toml"
            active.write_text(hdr + routes_v1, encoding="utf-8")
            cand.write_text(hdr + routes_v2, encoding="utf-8")
            (d / "plan.toml").write_text(
                'revision = 1\ncanaries = 1\nbatch = 1\ntimeout_seconds = 6\n[[nodes]]\nid = "node1"\ncandidate = "candidate.toml"\n',
                encoding="utf-8",
            )
            with (d / "srv.log").open("wb") as slog, (d / "watch.log").open("wb") as wlog:
                srv = subprocess.Popen([ga, "run", "--config", "active.toml"], cwd=d, stdout=slog, stderr=slog)
                watch = None
                try:
                    deadline = time.monotonic() + 6.0
                    while time.monotonic() < deadline and srv.poll() is None:
                        if (d / "admin.sock").exists():
                            try:
                                with socket.create_connection((LOCAL, port), timeout=0.2):
                                    break
                            except OSError:
                                pass
                        time.sleep(0.03)
                    else:
                        raise RuntimeError("fleet test server failed to start: " + (d / "srv.log").read_text(errors="replace"))
                    watch = subprocess.Popen(
                        [ga, "fleet", "watch", "--store", "store", "--node", "node1",
                         "--config", "active.toml", "--probe", f"{LOCAL}:{probe_port}", "--healthy-seconds", "1"],
                        cwd=d, stdout=wlog, stderr=wlog,
                    )
                    dep = run_cmd([ga, "fleet", "deploy", "--store", "store", "--plan", "plan.toml"], d, timeout=15)
                    ack = json.loads((store / "ack-node1.json").read_text(encoding="utf-8"))
                    localhost_resp = tcp_http(port, "GET", "/healthz", "localhost")
                finally:
                    if watch and watch.poll() is None:
                        watch.terminate()
                        watch.wait(timeout=5)
                    if srv.poll() is None:
                        srv.terminate()
                        srv.wait(timeout=5)
                    if spy_sock:
                        spy_sock.close()
            return {
                "deploy_exit": dep["exit"],
                "ack_ok": ack["ok"],
                "localhost_status": localhost_resp["status"],
                "localhost_is_diagnostic_json": localhost_resp["body"].startswith('{"server":"GateAegis"'),
                "wire_request": captured[0] if captured else None,
            }

    svc_v1 = (
        '[[routes]]\nlistener = "http"\nhost = "health.test"\npath_exact = "/healthz"\n'
        'action = { type = "fixed_response", status = 200, body = "ready\\n", content_type = "text/plain" }\n'
        '[[routes]]\nlistener = "http"\nhost = "*"\npath_prefix = "/"\n'
        'action = { type = "fixed_response", status = 404, body = "not found", content_type = "text/plain" }\n'
    )
    svc_v2 = svc_v1.replace("ready\\n", "ready-v2\\n")
    no_fb_v1 = (
        '[[routes]]\nlistener = "http"\nhost = "api.example.com"\npath_prefix = "/v1/"\n'
        'action = { type = "fixed_response", status = 200, body = "v1", content_type = "text/plain" }\n'
    )
    no_fb_v2 = no_fb_v1.replace('"v1"', '"v2"')
    loc_v1 = (
        '[[routes]]\nlistener = "http"\nhost = "localhost"\npath_exact = "/healthz"\n'
        'action = { type = "fixed_response", status = 200, body = "ready\\n", content_type = "text/plain" }\n' + svc_v1
    )
    loc_v2 = loc_v1.replace("ready\\n", "ready-v2\\n")
    return {
        "wire_capture": run_case(svc_v1, svc_v2, spy=True),
        "service_toml_health_test_layout": run_case(svc_v1, svc_v2, spy=False),
        "missing_wildcard_404_fallthrough": run_case(no_fb_v1, no_fb_v2, spy=False),
        "explicit_localhost_plus_404_fallback": run_case(loc_v1, loc_v2, spy=False),
    }


def probe_rt04_admin_and_collision(ga: str, work: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="rt04-", dir=work) as td:
        d = Path(td)
        port = free_port()
        base_cfg = (
            '[limits]\nmax_connections = 128\n\n[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n\n'
            f'[[listeners]]\nid = "http"\nbind = "{LOCAL}:{port}"\nprotocol = "http"\n\n'
            '[[routes]]\nlistener = "http"\nhost = "*"\npath_exact = "/healthz"\n'
            'action = { type = "fixed_response", status = 200, body = "ok", content_type = "text/plain" }\n'
        )
        (d / "site.toml").write_text(base_cfg, encoding="utf-8")
        with (d / "srv.log").open("wb") as log:
            proc = subprocess.Popen([ga, "run", "--config", "site.toml"], cwd=d, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not (d / "admin.sock").exists():
                    time.sleep(0.03)
                time.sleep(0.1)
                (d / "site.toml").write_text(base_cfg.replace("max_connections = 128", "max_connections = 129"), encoding="utf-8")
                cli_rel = run_cmd([ga, "reload", "--config", "site.toml"], d)
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(str(d / "admin.sock"))
                payload = b'{"force_ticket_rotation":false}'
                sock.sendall(
                    b"POST /reload HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + payload
                )
                raw = bytearray()
                while chunk := sock.recv(4096):
                    raw.extend(chunk)
                sock.close()
                _, _, raw_json = bytes(raw).partition(b"\r\n\r\n")
                (d / "collision.toml").write_text(base_cfg.replace("./admin.sock", "./collision.sock"), encoding="utf-8")
                col = run_cmd([ga, "run", "--config", "collision.toml"], d)
                gen_after = str(run_cmd([ga, "status", "--config", "site.toml"], d)["stdout"]).splitlines()[0]
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        return {
            "cli_reload_exit": cli_rel["exit"],
            "cli_reload_stderr": str(cli_rel["stderr"]).strip(),
            "raw_admin_422_json": json.loads(raw_json.decode("utf-8")),
            "active_status_preserved": gen_after,
            "collision_exit": col["exit"],
            "collision_has_reason_io": 'reason="io"' in (str(col["stdout"]) + str(col["stderr"])),
            "collision_has_address_in_use": "Address already in use" in (str(col["stdout"]) + str(col["stderr"])),
        }


def probe_rt05_and_b16a876(ga: str, ng: str, work: Path) -> dict[str, object]:
    def compare_http(conf_body: str, probes: list[tuple[str, str, str, dict[str, str]]]) -> dict[str, object]:
        with tempfile.TemporaryDirectory(prefix="rt05-", dir=work) as td:
            d = Path(td)
            (d / "html").mkdir()
            (d / "temp").mkdir()
            (d / "html/probe.txt").write_text("before and before\n", encoding="utf-8")
            port = free_port()
            src = "events {}\nhttp {\n" + conf_body.replace("@PORT@", str(port)) + "\n}\n"
            (d / "source.conf").write_text(src, encoding="utf-8")
            temps = "".join(f"    {k}_temp_path temp/{k};\n" for k in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
            ng_src = "pid nginx.pid;\nlock_file nginx.lock;\nerror_log stderr;\n" + src.replace("http {\n", "http {\n    access_log off;\n" + temps, 1)
            (d / "nginx.conf").write_text(ng_src, encoding="utf-8")
            ng_cmd = [ng, "-p", str(d) + "/", "-e", "stderr", "-c", "nginx.conf", "-g", "daemon off; master_process off;"]
            ng_t = run_cmd([*ng_cmd, "-t"], d)
            strict = run_cmd([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml"], d)
            chk = run_cmd([ga, "check", "--config", "site.toml"], d)
            ng_res = serve_and_request(ng_cmd, d, port, probes)
            ga_res = serve_and_request([ga, "run", "--config", "site.toml"], d, port, probes)
            return {
                "nginx_t_exit": ng_t["exit"],
                "strict_exit": strict["exit"],
                "has_manual_or_warn": any(tag in str(strict["stderr"]) for tag in ("[MANUAL]", "[WARN]")),
                "check_exit": chk["exit"],
                "nginx": ng_res,
                "gateaegis": ga_res,
            }

    split_res = compare_http(
        '    split_clients "${arg_uid}" $variant { 50% canary; * stable; }\n'
        f'    server {{ listen {LOCAL}:@PORT@; server_name special.test; root html;\n'
        '        location / { sub_filter "before" "$variant"; sub_filter_once off; sub_filter_types text/plain; }\n    }',
        [("GET", f"/probe.txt?uid=user{i}", "special.test", {}) for i in range(1, 13)],
    )
    head_res = compare_http(
        f'    server {{ listen {LOCAL}:@PORT@; server_name special.test; root html;\n'
        '        location / { sub_filter "before" "much-longer-replacement"; sub_filter_once off; sub_filter_types text/plain; }\n    }',
        [("GET", "/probe.txt", "special.test", {}), ("HEAD", "/probe.txt", "special.test", {})],
    )
    with tempfile.TemporaryDirectory(prefix="b16a876-guard-", dir=work) as td:
        d = Path(td)
        (d / "html/protected").mkdir(parents=True)
        (d / "html/protected/index.html").write_text("secret", encoding="utf-8")
        (d / "users").write_text("u:plain:p\n", encoding="utf-8")
        port = free_port()
        (d / "source.conf").write_text(
            f"events {{}}\nhttp {{\n  server {{\n    listen {LOCAL}:{port}; server_name app.test.; root html;\n"
            '    location /protected/ { auth_basic "area"; auth_basic_user_file users; }\n  }\n}\n',
            encoding="utf-8",
        )
        run_cmd([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml"], d)
        for mode in ("enforce", "strict"):
            (d / f"policy-{mode}.toml").write_text(
                f'version = 1\nmode = "{mode}"\n[[scopes]]\nhost = "app.test"\npath_prefix = "/protected/"\nrequired_auth = "basic"\n',
                encoding="utf-8",
            )
        enf = run_cmd([ga, "check", "--json", "--config", "site.toml", "--aegis-policy", "policy-enforce.toml"], d)
        stc = run_cmd([ga, "check", "--json", "--config", "site.toml", "--aegis-policy", "policy-strict.toml"], d)
    return {
        "rt05a_split_clients_arg_uid": {
            "nginx_t_exit": split_res["nginx_t_exit"],
            "strict_exit": split_res["strict_exit"],
            "has_manual_or_warn": split_res["has_manual_or_warn"],
            "nginx_buckets": {b: sum(1 for r in split_res["nginx"] if b in r["body"]) for b in ("canary", "stable")},
            "gateaegis_buckets": {b: sum(1 for r in split_res["gateaegis"] if b in r["body"]) for b in ("canary", "stable")},
        },
        "rt05b_sub_filter_head_vs_get": {
            "nginx_get": head_res["nginx"][0],
            "nginx_head": head_res["nginx"][1],
            "gateaegis_get": head_res["gateaegis"][0],
            "gateaegis_head": head_res["gateaegis"][1],
        },
        "b16a876_aegis_guard_directory_index": {
            "enforce_exit": enf["exit"],
            "enforce_report": json.loads(str(enf["stdout"])),
            "strict_exit": stc["exit"],
            "strict_report": json.loads(str(stc["stdout"])),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis", type=Path, required=True, help="Linux GateAegis executable")
    parser.add_argument("--nginx", type=Path, required=True, help="Linux nginx 1.30.9 executable")
    parser.add_argument("--work-dir", type=Path, help="Temporary working directory parent")
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    ga = str(args.gateaegis.resolve(strict=True))
    ng = str(args.nginx.resolve(strict=True))
    os.environ.setdefault("NO_COLOR", "1")

    with tempfile.TemporaryDirectory(prefix="ga-runtime-repro-", dir=args.work_dir) as root_str:
        work = Path(root_str)
        summary = {
            "binaries": {
                "gateaegis_version": str(run_cmd([ga, "--version"], work)["stdout"]).splitlines()[0],
                "gateaegis_sha256": sha256_file(Path(ga)),
                "nginx_version": str(run_cmd([ng, "-v"], work)["stderr"]).strip(),
                "nginx_sha256": sha256_file(Path(ng)),
            },
            "rt01_op01_stream": probe_rt01_stream(ga, ng, work),
            "rt02_op02_unix_bind": probe_rt02_unix_bind(ga, work),
            "rt03_op04_fleet_probe": probe_rt03_fleet_probe(ga, work),
            "rt04_admin_reload_and_collision": probe_rt04_admin_and_collision(ga, work),
            "rt05_and_b16a876": probe_rt05_and_b16a876(ga, ng, work),
        }

    encoded = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
