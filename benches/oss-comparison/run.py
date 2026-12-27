#!/usr/bin/env python3
"""Run the shared proxy workload in a private Linux Docker network."""

import argparse
import json
from pathlib import Path
import random
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
BUILD = REPO / "target" / "oss-comparison"
ORIGIN = "gateaegis-oss-origin:local"
LOAD = "grafana/k6:2.4.0"
CORE = "debian:trixie-slim"
DISTRO = "gateaegis-oss-additional:local"

PROXIES = {
    "Apache-httpd": ("httpd:2.4", "httpd", ["-f", "/bench/apache.conf", "-DFOREGROUND"]),
    "Caddy": ("caddy:2.11.9", "caddy", ["run", "--config", "/bench/Caddyfile", "--adapter", "caddyfile"]),
    "Envoy": ("envoyproxy/envoy:v1.40.2", "envoy", ["-c", "/bench/envoy.yaml", "--concurrency", "1", "--disable-hot-restart", "-l", "error"]),
    "GateAegis": (CORE, "/bench/gateaegis", ["run", "--config", "/bench/gateaegis.toml"]),
    "Go-net-http": (ORIGIN, "/usr/local/bin/origin", ["proxy"]),
    "H2O": (DISTRO, "h2o", ["-c", "/bench/h2o.yaml"]),
    "HAProxy": ("haproxy:3.4", "haproxy", ["-f", "/bench/haproxy.cfg", "-db"]),
    "Lighttpd": (DISTRO, "lighttpd", ["-D", "-f", "/bench/lighttpd.conf"]),
    "Nginx": ("nginx:1.31.11", "nginx", ["-c", "/bench/nginx.conf", "-g", "daemon off;"]),
    "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/usr/local/openresty/nginx/sbin/nginx", ["-c", "/bench/nginx.conf", "-g", "daemon off;"]),
    "Pingora": (CORE, "/bench/pingora", []),
    "TrafficServer": (DISTRO, "traffic_server", ["-n", "1", "-p", "8080"]),
    "Traefik": ("traefik:v3.8.3", "traefik", ["--providers.file.filename=/bench/traefik.yaml", "--entrypoints.web.address=:8080", "--global.checknewversion=false", "--global.sendanonymoususage=false", "--log.level=ERROR"]),
    "Varnish": ("varnish:stable", "varnishd", ["-F", "-a", ":8080", "-f", "/bench/varnish.vcl", "-s", "malloc,64m", "-p", "thread_pools=1"]),
}

CONFIGS = {
    "nginx.conf": """worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr error;
events { worker_connections 1024; }
http {
    access_log off;
    upstream backend {
        server ORIGIN:8080;
        keepalive 128;
    }
    server {
        listen 8080;
        location / {
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_next_upstream off;
        }
    }
}
""",
    "haproxy.cfg": """global
    nbthread 1
    maxconn 1024
defaults
    mode http
    timeout connect 2s
    timeout client 60s
    timeout server 60s
    retries 0
frontend frontend_http
    bind :8080
    default_backend backend_http
backend backend_http
    http-reuse always
    server upstream ORIGIN:8080
""",
    "Caddyfile": """{
    admin off
    auto_https off
}
http://:8080 {
    reverse_proxy http://ORIGIN:8080 {
        transport http {
            versions 1.1
            compression off
            keepalive_idle_conns_per_host 128
        }
    }
}
""",
    "envoy.yaml": """static_resources:
  listeners:
  - name: ingress
    address:
      socket_address: { address: 0.0.0.0, port_value: 8080 }
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: http
          codec_type: HTTP1
          route_config:
            name: routes
            virtual_hosts:
            - name: site
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                route: { cluster: backend }
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: backend
    connect_timeout: 2s
    type: STATIC
    load_assignment:
      cluster_name: backend
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address: { address: ORIGIN, port_value: 8080 }
""",
    "traefik.yaml": """http:
  routers:
    site:
      entryPoints: [web]
      rule: "PathPrefix(`/`)"
      service: backend
  services:
    backend:
      loadBalancer:
        servers:
        - url: http://ORIGIN:8080
""",
    "apache.conf": """ServerRoot "/usr/local/apache2"
ServerName proxy.test
Listen 8080
PidFile "/tmp/apache.pid"
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule unixd_module modules/mod_unixd.so
User daemon
Group daemon
ErrorLog /dev/stderr
LogLevel error
ServerLimit 1
ThreadLimit 128
ThreadsPerChild 128
MaxRequestWorkers 128
KeepAlive On
MaxKeepAliveRequests 0
KeepAliveTimeout 60
ProxyPass "/" "http://ORIGIN:8080/" retry=0 max=128 connectiontimeout=2 timeout=60
""",
    "gateaegis.toml": """[server]
graceful_shutdown_timeout_ms = 500

[[listeners]]
id = "benchmark"
bind = "0.0.0.0:8080"
protocol = "http"

[[upstreams]]
id = "origin"
scheme = "http"
lb_policy = "weighted_rr"
http_version = "h1"
allowed_cidrs = ["ORIGIN/32"]
max_connections_per_endpoint = 128
max_pending_requests = 256
connect_timeout_ms = 2000

[upstreams.retry]
max_retries = 0

[[upstreams.endpoints]]
addr = "ORIGIN:8080"
weight = 1

[[routes]]
listener = "benchmark"
host = "*"
path_prefix = "/"
[routes.action]
type = "proxy"
upstream = "origin"
""",
    "varnish.vcl": """vcl 4.1;
backend upstream {
    .host = "ORIGIN";
    .port = "8080";
}
sub vcl_recv {
    set req.backend_hint = upstream;
    return (pass);
}
""",
    "h2o.yaml": """listen: 8080
num-threads: 1
proxy.timeout.keepalive: 60000
hosts:
  "proxy.test":
    paths:
      "/":
        proxy.reverse.url: http://ORIGIN:8080/
""",
    "lighttpd.conf": """server.modules = ("mod_proxy")
server.bind = "0.0.0.0"
server.port = 8080
server.document-root = "/tmp"
server.pid-file = "/tmp/lighttpd.pid"
server.max-keep-alive-requests = 65535
server.max-keep-alive-idle = 60
proxy.server = ("" => (("host" => "ORIGIN", "port" => 8080)))
""",
    "remap.config": """map http://proxy:8080/ http://ORIGIN:8080/
""",
}


def docker(*arguments, check=True, timeout=45):
    return subprocess.run(
        ["docker", *map(str, arguments)],
        capture_output=True, encoding="utf-8", errors="replace",
        check=check, timeout=timeout,
    )


def ip_address(name):
    result = docker("inspect", "--format",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
    return result.stdout.strip()


def image_info(image):
    fields = json.loads(docker("image", "inspect", image).stdout)[0]
    return {"id": fields["Id"], "digests": fields["RepoDigests"], "tags": fields["RepoTags"]}


def bind(path, destination):
    return f"type=bind,source={path.resolve()},target={destination},readonly"


def start_origin(name, network, image):
    docker("run", "-d", "--name", name, "--network", network, "--network-alias", "origin",
           "--cpuset-cpus", "0", "-e", "GOMAXPROCS=1", image)


def start_proxy(engine, name, network, settings, origin_ip, info):
    _, exe, arguments = PROXIES[engine]
    command = [
        "run", "-d", "--name", name, "--network", network, "--network-alias", "proxy",
        "--cpuset-cpus", "1", "-e", "GOMAXPROCS=1", "-e", "TOKIO_WORKER_THREADS=1",
        "-e", "RUST_LOG=error", "-e", f"BENCH_ORIGIN={origin_ip}:8080",
        "--mount", bind(settings, "/bench"), "--entrypoint", exe,
    ]
    if engine == "TrafficServer":
        command += ["--mount", bind(settings / "remap.config", "/etc/trafficserver/remap.config")]
    docker(*command, info["id"], *arguments)


def resources(container):
    values = {}
    for key, file in {
        "cpu": "cpu.stat", "memory_current": "memory.current", "memory_peak": "memory.peak",
    }.items():
        result = docker("exec", container, "cat", f"/sys/fs/cgroup/{file}", check=False)
        if result.returncode:
            continue
        if key == "cpu":
            values["cpu_us"] = int(dict(line.split() for line in result.stdout.splitlines())["usage_usec"])
        else:
            values[key] = int(result.stdout.strip())
    return values


def run_load(network, hostname, load_image, stdout, stderr, preflight_only):
    process = docker(
        "run", "--rm", "--network", network, "--cpuset-cpus", "2,3", "--hostname", "load-generator",
        "--mount", bind(ROOT / "load.js", "/load.js"), "-e", "GOMAXPROCS=2",
        "-e", f"BENCH_URL=http://{hostname}:8080", "-e", "K6_NO_USAGE_REPORT=true",
        "-e", f"BENCH_PREFLIGHT_ONLY={int(preflight_only)}", load_image,
        "run", "--quiet", "--no-color", "/load.js", check=False, timeout=55,
    )
    stdout.write_text(process.stdout, encoding="utf-8")
    stderr.write_text(process.stderr, encoding="utf-8")
    if process.returncode:
        raise RuntimeError(f"k6 exited {process.returncode}: {process.stderr.strip()[-2000:]}")
    data = json.loads(process.stdout.strip())
    if not preflight_only and set(data) != {"small_2000", "small_6000", "small_12000", "large_1000"}:
        raise ValueError("k6 did not return the expected scenarios")
    return data


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis", type=Path, required=True)
    parser.add_argument("--pingora", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--engines", nargs="+", choices=["Direct", *PROXIES])
    opts = parser.parse_args()
    chosen = opts.engines or ["Direct", *PROXIES]

    destination = opts.results.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    settings = destination / "configs"
    settings.mkdir()
    for engine, binary in [("GateAegis", opts.gateaegis), ("Pingora", opts.pingora)]:
        if engine in chosen and not binary.exists():
            raise SystemExit(f"Missing {engine} executable: {binary}")

    network = f"ga-oss-{uuid.uuid4().hex[:8]}"
    origin = f"{network}-origin"
    proxy = f"{network}-proxy"
    recorded = {}
    failures = {}
    for name in chosen:
        try:
            recorded[name] = image_info(PROXIES[name][0] if name != "Direct" else ORIGIN)
        except subprocess.CalledProcessError as exc:
            failures[name] = exc.stderr.strip()

    meta = {
        "docker": docker("info", "--format", "{{.OSType}} {{.Architecture}} {{.NCPU}} {{.MemTotal}} {{.KernelVersion}}").stdout.strip(),
        "load_image": image_info(LOAD),
        "origin_image": image_info(ORIGIN),
        "engine_images": recorded,
        "skipped": failures,
        "settings": {"seed": 261226, "rounds": opts.rounds, "engines": chosen},
    }
    write_json(destination / "metadata.json", meta)
    docker("network", "create", "--internal", network)
    try:
        start_origin(origin, network, meta["origin_image"]["id"])
        origin_ip = ip_address(origin)
        for file, template in CONFIGS.items():
            (settings / file).write_text(template.replace("ORIGIN", origin_ip), encoding="utf-8", newline="\n")
        for engine, filename, path in [
            ("GateAegis", "gateaegis", opts.gateaegis), ("Pingora", "pingora", opts.pingora),
        ]:
            if engine in chosen:
                (settings / filename).write_bytes(path.read_bytes())
                (settings / filename).chmod(0o755)

        rng = random.Random(261226)
        unsupported = set()
        for iteration in range(1, opts.rounds + 1):
            tests = sorted(recorded)
            rng.shuffle(tests)
            for name in tests:
                if name in unsupported:
                    continue
                stem = f"{iteration:02d}-{name}"
                print(f"[{iteration}/{opts.rounds}] {name}", flush=True)
                target = origin if name == "Direct" else proxy
                record = {"engine": name, "round": iteration}
                try:
                    if name != "Direct":
                        start_proxy(name, proxy, network, settings, origin_ip, recorded[name])
                    time.sleep(0.9)
                    record["resources_before"] = resources(target)
                    record["scenarios"] = run_load(
                        network, "origin" if name == "Direct" else "proxy", meta["load_image"]["id"],
                        destination / (stem + ".stdout"), destination / (stem + ".stderr"), opts.preflight_only,
                    )
                    record["resources_after"] = resources(target)
                    print("  " + " ".join(
                        f"{stage}: {row['good']}/{row['target_rps'] * row['duration_s']}"
                        for stage, row in record["scenarios"].items()
                    ), flush=True)
                except (subprocess.SubprocessError, OSError, RuntimeError, ValueError) as exc:
                    record["error"] = getattr(exc, "stderr", None) or str(exc)
                    print(f"  {record['error'][-900:]}", flush=True)
                    if "Preflight" in record["error"]:
                        unsupported.add(name)
                finally:
                    if name != "Direct":
                        logs = docker("logs", "--tail", "30", proxy, check=False)
                        (destination / (stem + ".proxy.log")).write_text(
                            logs.stdout + logs.stderr, encoding="utf-8")
                        docker("rm", "-f", proxy, check=False)
                    write_json(destination / (stem + ".json"), record)
    finally:
        docker("rm", "-f", proxy, origin, check=False)
        docker("network", "rm", network, check=False)


if __name__ == "__main__":
    main()
