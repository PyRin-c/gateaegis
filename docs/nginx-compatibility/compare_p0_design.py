"""Local checks of server contracts after the P0 migration design review."""

import argparse
import base64
import http.client
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
import tomllib

from compare import IP, available_port, command, fetch, serve
from compare_p0 import OriginServer, Request, files, nginx_args, run_case, running, wrapped


def prepare(nginx, ga, base, source, fixtures=()):
    files(base)
    for name, contents in fixtures:
        (base / name).write_text(contents)
    source = wrapped(source)
    (base / "source.conf").write_text(source)
    nginx_cli = nginx_args(nginx, base, source)
    command([*nginx_cli, "-t"], base)
    command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "site.toml"], base)
    command([ga, "check", "--config", "site.toml"], base)
    return nginx_cli


def forwarding(nginx, ga, base, port, origin):
    peer = f"{IP}:{origin.server_port}"
    source = f"""server {{
        listen {IP}:{port}; server_name app.test; root html;
        location / {{ proxy_pass http://{peer}; }}
        location /explicit {{ proxy_pass http://{peer};
            proxy_set_header X-Request $http_x_forwarded_for;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }}
    }}"""
    nginx_cli = prepare(nginx, ga, base, source)
    migrated = (base / "site.toml").read_text()
    native = f"""[[listeners]]
id = "http"
bind = "{IP}:{port}"
protocol = "http"

[[upstreams]]
id = "origin"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{addr = "{peer}"}}]

[[routes]]
listener = "http"
host = "app.test"
path_prefix = "/"
action = {{type = "proxy", upstream = "origin"}}
"""
    request_headers = {"X-Forwarded-For": "192.0.2.50", "X-Forwarded-Host": "edge.test",
                       "X-Forwarded-Proto": "https", "X-Real-IP": "192.0.2.50"}

    def observe(argv):
        requests = {}
        with serve(argv, base, port):
            for path in ("/check?q=one", "/explicit?q=one"):
                origin.requests.clear()
                status, _, body = fetch(port, path, **request_headers)
                requests[path] = {"status": status, "body": body.decode(), "upstream": list(origin.requests)}
        return requests

    out = {"nginx": observe(nginx_cli)}
    trusted_source = source.replace("root html;", "root html;\n"
                                    "set_real_ip_from 127.0.0.1/32;\n"
                                    "real_ip_header X-Forwarded-For;", 1)
    trusted_cli = nginx_args(nginx, base, wrapped(trusted_source))
    command([*trusted_cli, "-t"], base)
    out["nginx-trusted-real-ip"] = observe(trusted_cli)
    for mode, trust in (("migrated", False), ("migrated", True), ("native", False), ("native", True)):
        config = migrated if mode == "migrated" else native
        if trust and mode == "migrated":
            config = config.replace("trusted_proxies = []", 'trusted_proxies = ["127.0.0.1/32"]', 1)
        elif trust:
            config = '[server]\ntrusted_proxies = ["127.0.0.1/32"]\n\n' + config
        assert tomllib.loads(config).get("server", {}).get("trusted_proxies", []) == (
            ["127.0.0.1/32"] if trust else [])
        (base / "test.toml").write_text(config)
        command([ga, "check", "--config", "test.toml"], base)
        out[f"{mode}-{'trusted' if trust else 'untrusted'}"] = observe([ga, "run", "--config", "test.toml"])
    return json.loads(json.dumps(out).replace(peer, f"{IP}:ORIGIN"))


def certificate(nginx, ga, root, port):
    tls_port = available_port()
    while tls_port == port:
        tls_port = available_port()
    command(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-keyout", "cert.key", "-out", "cert.pem", "-days", "1",
             "-subj", "/CN=cert.test", "-addext", "subjectAltName=DNS:cert.test"], root)
    pem = (root / "cert.pem").read_bytes()
    key = (root / "cert.key").read_bytes()

    def config(names):
        return f"""server {{
            listen {IP}:{tls_port} ssl;
            {names}
            ssl_certificate cert.pem;
            ssl_certificate_key cert.key;
            return 200 named;
        }}"""

    def folder(name):
        base = root / name
        files(base)
        (base / "cert.pem").write_bytes(pem)
        (base / "cert.key").write_bytes(key)
        return base

    result = {}
    for name, names in (("underscore-only", "server_name _;"),
                        ("invalid-dns-label-only", "server_name bad_label.test;"), ("omitted", "")):
        result[name] = run_case(name, folder(name), wrapped(config(names)), None, True,
                                tls_port, [], 0, nginx, ga)

    name = "mixed-http-and-tls-names"
    base = folder(name)
    site = config("server_name _ bad_label.test cert.test;").replace(
        f"listen {IP}:{tls_port} ssl;", f"listen {IP}:{tls_port} ssl; listen {IP}:{port};")
    source = f"http {{ server {{ listen {IP}:{port} default_server; server_name default.test; return 200 default; }} {site} }}"
    probes = [Request("literal", "/", "_"), Request("underscore-label", "/", "bad_label.test"),
              Request("dns", "/", "cert.test"), Request("default", "/", "unknown.test")]
    result[name] = run_case(name, base, wrapped(source), probes, True, port, [], 0, nginx, ga)
    if result[name]["verdict"] != "live-agreement":
        return result
    result[name]["generated_certificate_names"] = [
        entry["server_names"] for entry in tomllib.loads((base / "new.toml").read_text())["certificates"]]
    ctx = ssl.create_default_context(cafile=str(base / "cert.pem"))
    result[name]["tls"] = {}
    for label, argv in (("nginx", nginx_args(nginx, base, wrapped(source))),
                        ("gateaegis", [ga, "run", "--config", "new.toml"])):
        with serve(argv, base, port):
            conn = http.client.HTTPConnection(IP, tls_port, timeout=5)
            try:
                with socket.create_connection((IP, tls_port), timeout=5) as raw:
                    with ctx.wrap_socket(raw, server_hostname="cert.test") as tls:
                        conn.sock = tls
                        conn.request("GET", "/", headers={"Host": "cert.test"})
                        response = conn.getresponse()
                        result[name]["tls"][label] = {"verified_sni": "cert.test", "status": response.status,
                                                        "body": response.read().decode()}
            finally:
                conn.close()
    return json.loads(json.dumps(result).replace(f":{tls_port}", ":TLS_PORT"))


def slash(nginx, ga, base, port, origin):
    upstream = f"http://{IP}:{origin.server_port}/"
    nginx_cli = prepare(nginx, ga, base, f"""server {{
        listen {IP}:{port}; server_name app.test; root html;
        location /blocked/ {{ deny all; proxy_pass {upstream}; }}
        location /protected/ {{ auth_basic local; auth_basic_user_file users; proxy_pass {upstream}; }}
        location /public/ {{ proxy_pass {upstream}; }}
        location /dir {{ deny all; }}
        location /missing {{ error_page 404 /public; }}
    }}""", [("users", "example:plain:fixture\n")])
    basic = base64.b64encode(b"example:fixture").decode()
    out = {}
    for label, argv in (("nginx", nginx_cli), ("gateaegis", [ga, "run", "--config", "site.toml"])):
        data = {}
        with serve(argv, base, port):
            for name, path, headers in (("blocked", "/blocked?q=one", {}),
                                        ("without-credentials", "/protected?q=one", {}),
                                        ("with-credentials", "/protected?q=one", {"Authorization": f"Basic {basic}"}),
                                        ("public", "/public?q=one", {}), ("static-blocked", "/dir?q=one", {}),
                                        ("error-page-target-slash", "/missing?q=one", {})):
                origin.requests.clear()
                status, response, _ = fetch(port, path, **headers)
                location = response.get("location")
                data[name] = {"status": status, "location": location.replace(f":{port}", ":PORT") if location else None,
                              "www-authenticate": response.get("www-authenticate"), "upstream": list(origin.requests)}
        out[label] = data
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    args = parser.parse_args()
    ng, ga = args.nginx.resolve(), args.gateaegis.resolve()
    with TemporaryDirectory(prefix="gateaegis-p0-design-", dir="/tmp") as work, running(OriginServer()) as origin:
        base = Path(work)
        port = available_port()
        out = {"forwarding": forwarding(ng, ga, base / "forwarding", port, origin),
               "certificate": certificate(ng, ga, base, port),
               "slash": slash(ng, ga, base / "slash", port, origin)}
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
