#!/usr/bin/env python3
"""Supplement the unchanged Carbon probes with positive and refusal controls."""

import argparse
import base64
import gzip
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import time
import tomllib


SENTINEL = b"# prior destination\n\x00\xff"
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cmd(cwd, *argv):
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=15)


def strict(cwd, ga, file, code):
    previous = cwd / "acceptance-existing.toml"
    previous.write_bytes(SENTINEL)
    outputs = ("acceptance-new.toml", previous.name)
    results = [cmd(cwd, ga, "migrate", "nginx", "--strict", file, "-o", output) for output in outputs]
    diagnostics = [code.parse_diagnostics(result.stderr.replace(str(cwd), "<case>")) for result in results]
    source_lines = (cwd / file).read_text().splitlines()
    manual = diagnostics[0]["MANUAL"]
    return {"exit": [result.returncode for result in results], "new_created": (cwd / outputs[0]).exists(),
            "existing_preserved": previous.is_file() and previous.read_bytes() == SENTINEL,
            "manual_same": manual == diagnostics[1]["MANUAL"], "manual": manual,
            "manual_lines_present": all(0 < item["line"] <= len(source_lines) for item in manual)}


def replace_once(source, original, replacement):
    if source.count(original) != 1:
        raise ValueError(f"Carbon fixture or harness changed at {original.splitlines()[0]}")
    return source.replace(original, replacement, 1)


def runtime_probes(audit, work, ga, ng, code, *, rt03_only=False):
    source = (audit / "final-audit/runtime-repro.py").read_text()
    source = replace_once(source, '            chk = run_cmd([ga, "check", "--config", "site.toml"], d)\n'
                          '            ng_res = serve_and_request(ng_cmd, d, port, probes)\n'
                          '            ga_res = serve_and_request([ga, "run", "--config", "site.toml"], d, port, probes)',
                          '            ng_res = serve_and_request(ng_cmd, d, port, probes)\n'
                          '            if strict["exit"] != 0:\n'
                          '                return {"nginx_t_exit": ng_t["exit"], "nginx": ng_res,\n'
                          '                        "refusal": confirm(d, ga, "source.conf"),\n'
                          '                        "original_created": (d / "site.toml").exists()}\n'
                          '            chk = run_cmd([ga, "check", "--config", "site.toml"], d)\n'
                          '            ga_res = serve_and_request([ga, "run", "--config", "site.toml"], d, port, probes)')
    source = replace_once(source, '        "rt05a_split_clients_arg_uid": {',
                          '        "rt05a_split_clients_arg_uid": split_res if "refusal" in split_res else {')
    source = replace_once(source, '"rt05b_sub_filter_head_vs_get": {',
                          '"rt05b_sub_filter_head_vs_get": head_res if "refusal" in head_res else {')
    source = replace_once(source, '"has_manual_diag": "[MANUAL]" in str(st_new["stderr"]),',
                          '"has_manual_diag": "[MANUAL]" in str(st_new["stderr"]),\n'
                          '                "refusal": confirm(cd, ga, "source.conf") if st_new["exit"] else None,')
    source = replace_once(source, 'routes_v2: str, spy: bool = False)',
                          'routes_v2: str, spy: bool = False, flags: tuple = ())')
    source = replace_once(source, '"--healthy-seconds", "1"],', '"--healthy-seconds", "1", *flags],')
    source = replace_once(source, '        "wire_capture": run_case(svc_v1, svc_v2, spy=True),',
                          '        "wire_capture": run_case(svc_v1, svc_v2, spy=True),\n'
                          '        "configured_host_and_body": run_case(svc_v1, svc_v2, flags=(\n'
                          '            "--probe-host", "health.test", "--probe-body", "ready-v2\\n")),\n'
                          '        "wrong_configured_body": run_case(svc_v1, svc_v2, flags=(\n'
                          '            "--probe-host", "health.test", "--probe-body", "wrong")),')
    source = replace_once(source, '        "collision_has_reason_io":',
                          '        "collision_has_address_reason": \'reason="address_in_use"\' in (str(col["stdout"]) + str(col["stderr"])),\n'
                          '        "collision_has_reason_io":')
    source = replace_once(source, '                before_a = unix_http_get(d / "sock-a.sock")',
                          '                before_a = unix_http_get(d / "sock-a.sock")\n'
                          '                cfg.write_text(render("./sock-a.sock", 0o600, "rev-mode"), encoding="utf-8")\n'
                          '                mode_only = run_cmd([ga, "reload", "--config", "site.toml"], d)\n'
                          '                mode_after = oct(stat.S_IMODE((d / "sock-a.sock").stat().st_mode))')
    source = replace_once(source, '            "before_mode": before_mode,',
                          '            "before_mode": before_mode,\n'
                          '            "mode_only_exit": mode_only["exit"],\n'
                          '            "mode_only_unchanged": before_mode == mode_after,')
    copy = work / "adapted-runtime.py"
    copy.write_text(source, encoding="utf-8")
    rt = load("adapted_runtime", copy)
    rt.confirm = lambda cwd, ga, file: strict(cwd, ga, file, code)
    if rt03_only:
        return rt.probe_rt03_fleet_probe(ga, work)
    data = {"RT-01": rt.probe_rt01_stream(ga, ng, work),
            "RT-02": rt.probe_rt02_unix_bind(ga, work),
            "RT-03": rt.probe_rt03_fleet_probe(ga, work),
            "RT-04": rt.probe_rt04_admin_and_collision(ga, work),
            "RT-05": rt.probe_rt05_and_b16a876(ga, ng, work)}
    port = code.free_port()
    cfg = work / "add.toml"
    initial = ('[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n'
               f'[[listeners]]\nid = "http"\nbind = "127.0.0.1:{port}"\nprotocol = "http"\n')
    cfg.write_text(initial)
    with code.running_process([ga, "run", "--config", cfg.name], work, port, []):
        cfg.write_text(initial + 'unix_bind = "./sock-added.sock"\nunix_mode = 384\n')
        reload = cmd(work, ga, "reload", "--config", cfg.name)
        data["RT-02"]["addition"] = {"exit": reload.returncode, "socket_exists": (work / "sock-added.sock").exists(),
                                     "status": cmd(work, ga, "status", "--config", cfg.name).stdout.splitlines()[0],
                                     "restart_required": "reason=restart_required" in reload.stderr}
    return data


def nginx_args(ng, cwd, code, http):
    (cwd / "nginx.conf").write_text(code.wrap_nginx_conf(http))
    return [ng, "-p", str(cwd) + "/", "-e", "stderr", "-c", "nginx.conf",
            "-g", "daemon off; master_process off;"]


def code06(cwd, ga, fixture):
    (cwd / "source.conf").write_bytes(fixture.read_bytes())
    normal = cmd(cwd, ga, "migrate", "nginx", "source.conf", "-o", "draft.toml")
    result = {"draft_migrate_exit": normal.returncode, "draft_created": (cwd / "draft.toml").is_file()}

    def check(name):
        result = cmd(cwd, ga, "check", "--config", name)
        diagnostic = result.stderr + result.stdout
        return {"exit": result.returncode, "overlap_diagnostic": "overlapping TCP listener binds" in diagnostic,
                "duplicate_diagnostic": "duplicate listener bind address" in diagnostic}

    if result["draft_created"]:
        draft = tomllib.loads((cwd / "draft.toml").read_text())
        result["draft_binds"] = [row["bind"] for row in draft["listeners"]]
        result["draft_check"] = check("draft.toml")

    native = ''.join(f'[[listeners]]\nid = "{name}"\nbind = "127.0.0.1:38080"\nprotocol = "http"\n\n'
                     for name in ("first", "second"))
    (cwd / "native.toml").write_text(native)
    result["native_check"] = check("native.toml")
    (cwd / "control.toml").write_text(native.replace('id = "second"\nbind = "127.0.0.1:38080"',
                                                     'id = "second"\nbind = "127.0.0.1:38081"'))
    result["native_distinct_ports_check"] = check("control.toml")
    return result


def tls_probe(cwd, ga, ng, code):
    for label, key in (("ecdsa", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]), ("rsa", ["rsa:2048"])):
        subprocess.run(["openssl", "req", "-x509", "-newkey", *key, "-noenc", "-days", "1",
                        "-subj", "/CN=dual.example.test", "-addext", "subjectAltName=DNS:dual.example.test",
                        "-keyout", f"{label}.key", "-out", f"{label}.pem"], cwd=cwd, check=True, capture_output=True)
    data = {}
    for order in (("ecdsa", "rsa"), ("rsa", "ecdsa")):
        certs = "".join(f"  ssl_certificate {name}.pem;\n  ssl_certificate_key {name}.key;\n" for name in order)
        inner = f"server {{\n  listen 127.0.0.1:{code.free_port()} ssl;\n  server_name dual.example.test;\n{certs}  root html;\n}}\n"
        (cwd / "source.conf").write_text("http {\n" + inner + "}\n")
        row = {"nginx_test": cmd(cwd, *nginx_args(ng, cwd, code, inner), "-t").returncode,
               "strict": strict(cwd, ga, "source.conf", code)}
        (cwd / "acceptance-new.toml").unlink(missing_ok=True)
        normal = cmd(cwd, ga, "migrate", "nginx", "source.conf", "-o", "draft.toml")
        row["normal_exit"] = normal.returncode
        if (cwd / "draft.toml").is_file():
            row["draft_check"] = cmd(cwd, ga, "check", "--config", "draft.toml").returncode
            certificates = tomllib.loads((cwd / "draft.toml").read_text()).get("certificates", [])
            row["draft_certificates"] = [Path(file).name for cert in certificates
                                         for file in re.findall(r'[\w./-]+\.pem', json.dumps(cert))]
            (cwd / "draft.toml").unlink()
        data["_then_".join(order)] = row
    return data


def runtime_guard(cwd, ga, ng, code):
    (cwd / "html/private").mkdir()
    for file in ("index.html", "private/index.html", "private/doc.txt"):
        (cwd / "html" / file).write_text("fixture\n")
    port = code.free_port()
    inner = (f"server {{ listen 127.0.0.1:{port}; server_name app.example.test; root html;\n"
             "location /private/ { allow 192.0.2.0/24; deny all; }\n"
             "location / { allow 192.0.2.0/24; deny all; }\n}\n")
    (cwd / "static.conf").write_text("http {\n" + inner + "}\n")
    result = {"nginx_test": cmd(cwd, *nginx_args(ng, cwd, code, inner), "-t").returncode,
              "migrate": cmd(cwd, ga, "migrate", "nginx", "--strict", "static.conf", "-o", "migration.toml").returncode,
              "check": cmd(cwd, ga, "check", "--config", "migration.toml").returncode}
    admin = '[admin]\ntype = "unix_socket"\npath = "./admin.sock"\n'
    native = (f'{admin}\n[[listeners]]\nid = "http"\nbind = "127.0.0.1:{port}"\nprotocol = "http"\n'
              '\n[[routes]]\nlistener = "http"\nhost = "app.example.test"\npath_prefix = "/private/"\n'
              'access_rules = [{ action = "allow", cidr = "192.0.2.0/24" }, { action = "deny", cidr = "all" }]\n')
    action = '\n[routes.action]\ntype = "static_files"\nroot = "html/private"\nindex = "index.html"\n'
    (cwd / "native.toml").write_text(native + action)
    (cwd / "try.toml").write_text(native + 'try_files = ["$uri", "/index.html"]\n' + action)
    for name, mode, path in (("observe", "observe", '/private/'), ("enforce", "enforce", '/private/'),
                             ("strict", "strict", '/private/'), ("file", "strict", '/private/doc.txt')):
        field = "path_exact" if name == "file" else "path_prefix"
        (cwd / f"{name}.policy").write_text(f'version = 1\nmode = "{mode}"\n[[scopes]]\nhost = "app.example.test"\n'
                                                f'{field} = "{path}"\nallowed_client_cidrs = ["192.0.2.0/24"]\ntrusted_proxy_cidrs = []\n')

    result["policies"] = {}
    for file, mode in [("migration", m) for m in ("observe", "enforce", "strict", "file")] + [("native", "strict"), ("try", "strict")]:
        p = cmd(cwd, ga, "check", "--json", "--config", f"{file}.toml", "--aegis-policy", f"{mode}.policy")
        report = json.loads(p.stdout)["aegis_guard"]
        result["policies"][f"{file}/{mode}"] = [p.returncode, report["allowed"], [f["code"] for f in report["findings"]]]
    diff = cmd(cwd, ga, "config", "diff", "native.toml", "migration.toml", "--json", "--aegis-policy", "strict.policy")
    result["diff"] = [diff.returncode, [f["code"] for f in json.loads(diff.stdout)["aegis_guard"]["introduced"]]]
    result["run_rejected"] = cmd(cwd, ga, "run", "--config", "migration.toml", "--aegis-policy", "strict.policy").returncode
    (cwd / "active.toml").write_text(native + action)
    with code.running_process([ga, "run", "--config", "active.toml", "--aegis-policy", "strict.policy"], cwd, port, []) as process:
        def status():
            return cmd(cwd, ga, "status", "--config", "active.toml").stdout.splitlines()[0]

        before = status()
        (cwd / "active.toml").write_text((cwd / "migration.toml").read_text() + "\n" + admin)
        reject = cmd(cwd, ga, "reload", "--config", "active.toml")
        after = status()
        process.send_signal(signal.SIGHUP)
        time.sleep(0.4)
        after_sighup = status()
        (cwd / "active.toml").write_text(native + action)
        restore = cmd(cwd, ga, "reload", "--config", "active.toml")
        result["reload"] = [before, reject.returncode, after, after_sighup, restore.returncode, status()]
    return result


def websocket(cwd, ga, ng, code, fixture):
    from http.server import ThreadingHTTPServer

    def accept(key):
        return base64.b64encode(hashlib.sha1(key + WS_GUID).digest()).decode()

    class Origin(code.HeaderEchoHandler):
        def do_GET(self):
            self.server.headers = {key: self.headers.get(key) for key in ("Host", "Connection", "Upgrade", "X-Conn", "X-Tier")}
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", accept(self.headers["Sec-WebSocket-Key"].encode()))
            self.end_headers()
            self.wfile.write(b"\x81\x02ok")
            self.close_connection = True

    bind = code.free_port()
    fixture_text = fixture.read_text()
    previous = re.findall(r"127\.0\.0\.1:(\d+)", fixture_text)
    key = base64.b64encode(os.urandom(16)).decode()
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    with code.background_server(upstream) as origin:
        conf = re.sub(r"127\.0\.0\.1:(\d+)", lambda m: f"127.0.0.1:{dict(zip(previous, (bind, origin)))[m[1]]}", fixture_text)
        (cwd / "source.conf").write_text(conf)
        inner = conf.removeprefix("http {\n").removesuffix("}\n")
        strict_result = cmd(cwd, ga, "migrate", "nginx", "--strict", "source.conf", "-o", "strict.toml")
        normal_result = cmd(cwd, ga, "migrate", "nginx", "source.conf", "-o", "draft.toml")
        result = {"strict_exit": strict_result.returncode, "draft_exit": normal_result.returncode,
                  "draft_check": cmd(cwd, ga, "check", "--config", "draft.toml").returncode}
        for side, argv in (("nginx", nginx_args(ng, cwd, code, inner)), ("gateaegis", [ga, "run", "--config", "draft.toml"])):
            with code.running_process(argv, cwd, bind, []):
                connection = http.client.HTTPConnection("127.0.0.1", bind, timeout=5)
                try:
                    connection.request("GET", "/ws/chat", headers={"Host": "ws.test", "Upgrade": "websocket", "Connection": "Upgrade",
                                       "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13", "X-Tier-In": "pro"})
                    response = connection.getresponse()
                    result[side] = {"status": response.status,
                                    "accept_matches": response.getheader("Sec-WebSocket-Accept") == accept(key.encode()),
                                    "frame_matches": response.fp.read(4) == b"\x81\x02ok" if response.status == 101 else False,
                                    "upstream": {k: v.replace(f":{origin}", ":ORIGIN") if v else v
                                                 for k, v in upstream.headers.items()}}
                finally:
                    connection.close()
    return result


def stream_proxy(cwd, ga, ng, code):
    marker = b"ga-acceptance-echo"

    class Origin(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            data = bytearray()
            while not data.endswith(marker) and len(data) < 256:
                chunk = self.request.recv(256)
                if not chunk:
                    return
                data.extend(chunk)
            header = bytes(data[:-len(marker)])
            v1 = re.fullmatch(rb"PROXY TCP4 127\.0\.0\.1 127\.0\.0\.1 (\d+) (\d+)\r\n", header)
            self.server.observed = {"format": "v1" if v1 else "v2" if header.startswith(b"\r\n\r\n\x00\r\nQUIT\n") else "other",
                                    "destination_matches": bool(v1 and int(v1[2]) == bind)}
            self.request.sendall(marker)

    bind = code.free_port()
    upstream = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin)
    upstream.daemon_threads = True
    with code.background_server(upstream) as port:
        conf = (f"events {{}}\nstream {{\n  server {{\n    listen 127.0.0.1:{bind};\n"
                f"    proxy_protocol on;\n    proxy_pass 127.0.0.1:{port};\n  }}\n}}\n")
        (cwd / "source.conf").write_text(conf)
        (cwd / "nginx.conf").write_text("pid nginx.pid;\nerror_log stderr;\n" + conf)
        nginx = [ng, "-p", str(cwd) + "/", "-e", "stderr", "-c", "nginx.conf", "-g", "daemon off; master_process off;"]
        result = {"nginx_test": cmd(cwd, *nginx, "-t").returncode,
                  "strict_exit": cmd(cwd, ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml").returncode,
                  "check_exit": cmd(cwd, ga, "check", "--config", "site.toml").returncode}
        for side, argv in (("nginx", nginx), ("gateaegis", [ga, "run", "--config", "site.toml"])):
            upstream.observed = None
            with code.running_process(argv, cwd, bind, []), socket.create_connection(("127.0.0.1", bind), timeout=3) as conn:
                conn.sendall(marker)
                with conn.makefile("rb") as received:
                    result[side] = {"echo": received.read(len(marker)) == marker, "header": upstream.observed}
    return result


def legacy(audit, work, ga):
    sys.path.insert(0, str(audit))
    check = load("old_toml", audit / "compare_p1_old_toml.py")
    reference = json.loads((audit / "p1-old-toml-final.json").read_text())
    with check.running(check.OriginServer()) as origin:
        work.rmdir()
        check.fixture_files(work)
        (work / "html/note.txt").write_text("plain note")
        (work / "html/note.txt.gz").write_bytes(gzip.compress(b"plain note", mtime=0))
        port = check.available_port()
        original = reference["generated_p0_toml"].replace(":PORT", f":{port}").replace(":ORIGIN", f":{origin.server_port}").encode()
        cfg = work / "p0.toml"
        cfg.write_bytes(original)
        checks = [cmd(work, ga, "check", "--config", cfg.name, *options).returncode for options in ([], ["--syntax-only"])]
        observed = check.observe([ga, "run", "--config", cfg.name], work, port)
        differences = check.differences(reference["p1_using_p0_toml"], observed)
    case = "10485761/chunked"
    native = load("p2_preservation", audit / "p2-migration-preservation.py")
    native_dir = work.parent / "p2-native"
    native.prepare(native_dir)
    port = native.live.fresh_port()
    file = native_dir / "native.toml"
    native_config = native.NATIVE.format(port=port).encode()
    file.write_bytes(native_config)
    native_check = cmd(native_dir, ga, "check", "--config", file.name).returncode
    native_rows = native.live.responses([ga, "run", "--config", file.name], native_dir, port, native.PROBES)
    return {"checks": checks, "retained": cfg.read_bytes() == original, "differences": differences,
            "p2_native": {"check": native_check, "retained": file.read_bytes() == native_config,
                          "checks": [row["matches_expected"] for row in native_rows]},
            "10mib_plus_1_chunked_status": {"p0": reference["p0_using_p0_toml"]["request_body"][case]["status"],
                                           "p1": reference["p1_using_p0_toml"]["request_body"][case]["status"],
                                           "current": observed["request_body"][case]["status"]}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("audit", "work", "code_output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("gateaegis")
    parser.add_argument("nginx")
    parser.add_argument("probe", choices=("code", "code06", "runtime", "rt03", "guard", "tls", "ws", "stream", "legacy"))
    args = parser.parse_args()
    ga, ng = args.gateaegis, args.nginx
    code = load("carbon_code", args.audit / "final-audit/code-verify.py")
    if args.probe == "code":
        recorded = json.loads((args.code_output / "code-original.json").read_text())["cases"]
        dirs = sorted((args.code_output / "work").glob("code_*"))
        if len(dirs) != len(recorded):
            raise ValueError("Carbon CODE cases did not complete")
        result = {name: strict(case_dir, ga, "source.nginx.conf", code)
                  for (name, row), case_dir in zip(recorded.items(), dirs) if row["strict_migrate"]["exit"]}
    else:
        with tempfile.TemporaryDirectory(prefix=f"ga-{args.probe}-", dir=args.work) as tmp:
            cwd = Path(tmp)
            (cwd / "html").mkdir()
            (cwd / "temp").mkdir()
            if args.probe == "code06":
                result = code06(cwd, ga, args.code_output / "work/code_06/source.nginx.conf")
            elif args.probe in ("runtime", "rt03"):
                result = runtime_probes(args.audit, cwd, ga, ng, code, rt03_only=args.probe == "rt03")
            elif args.probe == "guard":
                result = runtime_guard(cwd, ga, ng, code)
            elif args.probe == "tls":
                result = tls_probe(cwd, ga, ng, code)
            elif args.probe == "ws":
                result = websocket(cwd, ga, ng, code, args.code_output / "work/code_08/source.nginx.conf")
            elif args.probe == "stream":
                result = stream_proxy(cwd, ga, ng, code)
            else:
                replay = cwd / "old-toml"
                replay.mkdir()
                result = legacy(args.audit, replay, ga)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
