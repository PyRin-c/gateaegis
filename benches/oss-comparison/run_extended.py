#!/usr/bin/env python3
"""Multi-dimensional OSS comparison suite (HTTPS/H2, Cache Hit, Static Files, Sustained+Memory)."""

import argparse
import json
from pathlib import Path
import random
import subprocess
import threading
import time
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent
ORIGIN_EXT = "gateaegis-oss-origin-extended:local"
LOAD = "grafana/k6:2.4.0"
CORE = "debian:trixie-slim"
DISTRO = "gateaegis-oss-additional:local"


def docker(*arguments, check=True, timeout=120):
    return subprocess.run(
        ["docker", *map(str, arguments)],
        capture_output=True, encoding="utf-8", errors="replace",
        check=check, timeout=timeout,
    )


def ip_address(name):
    return docker(
        "inspect", "--format",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name,
    ).stdout.strip()


def image_info(image):
    fields = json.loads(docker("image", "inspect", image).stdout)[0]
    return {"id": fields["Id"], "digests": fields["RepoDigests"], "tags": fields["RepoTags"]}


def bind(path, destination):
    return f"type=bind,source={path.resolve()},target={destination},readonly"


def read_cgroup_stats(container):
    script = (
        "cat /sys/fs/cgroup/cpu.stat 2>/dev/null | awk '/^usage_usec/{print \"cpu_us=\"$2}';"
        "echo memory_current=$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0);"
        "echo memory_peak=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0);"
        "awk '/^(anon|file|kernel|slab) /{print \"stat_\"$1\"=\"$2}' /sys/fs/cgroup/memory.stat 2>/dev/null || true"
    )
    res = docker("exec", container, "sh", "-c", script, check=False, timeout=10)
    out = {}
    if res.returncode == 0:
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                try:
                    out[k] = int(v.strip())
                except ValueError:
                    pass
    return out


def fetch_origin_stats(network, path="/_stats"):
    # Use a tiny curl/wget or python? k6 or origin? Actually we can exec into origin or use docker run?
    # Wait: origin container is debian:trixie-slim without curl, so read via a tiny one-shot python?
    # Even simpler: run a 1-second python3 snippet? No, origin is on internal network.
    # Let's use `k6` or `openresty`? No, we have `python:3.13-slim` cached! Or simpler: bash `/dev/tcp` inside debian:trixie-slim!
    res = docker(
        "exec", network + "-origin", "bash", "-c",
        f"exec 3<>/dev/tcp/127.0.0.1/8080; printf 'GET {path} HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3; cat <&3",
        check=False, timeout=10,
    )
    if res.returncode != 0:
        return None
    text = res.stdout.replace("\r\n", "\n")
    parts = text.split("\n\n", 1)
    if len(parts) == 2 and parts[1].strip().startswith("{"):
        return json.loads(parts[1].strip())
    return parts[0].splitlines()[0] if parts else None


def generate_tls_cert(cert_dir: Path):
    """Generate an ECDSA P-256 self-signed cert with SAN=DNS:proxy,DNS:localhost via OpenSSL in container."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert = cert_dir / "cert.pem"
    key = cert_dir / "key.pem"
    combined = cert_dir / "combined.pem"
    if cert.exists() and key.exists() and combined.exists():
        return
    # Use nginx:1.31.11 which ships openssl
    cmd = (
        "openssl ecparam -name prime256v1 -genkey -noout -out /out/key.pem && "
        "openssl req -new -x509 -key /out/key.pem -out /out/cert.pem -days 7 "
        "-subj '/CN=proxy' -addext 'subjectAltName=DNS:proxy,DNS:localhost,IP:127.0.0.1' && "
        "cat /out/cert.pem /out/key.pem > /out/combined.pem && "
        "chmod 644 /out/cert.pem /out/key.pem /out/combined.pem"
    )
    docker(
        "run", "--rm",
        "--mount", f"type=bind,source={cert_dir.resolve()},target=/out",
        "--entrypoint", "sh", "nginx:1.31.11", "-c", cmd,
    )


def generate_static_files(static_dir: Path):
    static_dir.mkdir(parents=True, exist_ok=True)
    pattern = "6761746561656769732d6f73732d7631"
    (static_dir / "4k.bin").write_text(pattern * 128, encoding="ascii")
    (static_dir / "64k.bin").write_text(pattern * 2048, encoding="ascii")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Suite definitions: proxies & config templates
# ---------------------------------------------------------------------------

def make_configs(origin_ip: str):
    return {
        # --- Suite 2: HTTPS TLS 1.3 + HTTP/2 ---
        "gateaegis_https.toml": f"""[server]
graceful_shutdown_timeout_ms = 500

[limits]
handshake_pool_threads = 0

[tls_profiles.edge]
policy = "compatible"
min_version = "1.3"
allow_rsa_signing = false

[[listeners]]
id = "https_bench"
bind = "0.0.0.0:8443"
protocol = "https"
tls_profile = "edge"
strict_sni = false
certificates = ["bench_cert"]

[[certificates]]
id = "bench_cert"
server_names = ["proxy", "localhost"]
[certificates.source]
type = "files"
certificate = "/bench/certs/cert.pem"
private_key = "/bench/certs/key.pem"

[[upstreams]]
id = "origin"
scheme = "http"
lb_policy = "weighted_rr"
http_version = "h1"
allowed_cidrs = ["{origin_ip}/32"]
max_connections_per_endpoint = 128
max_pending_requests = 256
connect_timeout_ms = 2000

[upstreams.retry]
max_retries = 0

[[upstreams.endpoints]]
addr = "{origin_ip}:8080"
weight = 1

[[routes]]
listener = "https_bench"
host = "*"
path_prefix = "/"
[routes.action]
type = "proxy"
upstream = "origin"
""",
        "nginx_https.conf": f"""worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr error;
events {{ worker_connections 1024; }}
http {{
    access_log off;
    upstream backend {{
        server {origin_ip}:8080;
        keepalive 128;
    }}
    server {{
        listen 8443 ssl;
        http2 on;
        ssl_certificate /bench/certs/cert.pem;
        ssl_certificate_key /bench/certs/key.pem;
        ssl_protocols TLSv1.3;
        location / {{
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_next_upstream off;
        }}
    }}
}}
""",
        "haproxy_https.cfg": f"""global
    nbthread 1
    maxconn 1024
defaults
    mode http
    timeout connect 2s
    timeout client 60s
    timeout server 60s
    retries 0
frontend frontend_https
    bind :8443 ssl crt /bench/certs/combined.pem alpn h2,http/1.1 ssl-min-ver TLSv1.3
    default_backend backend_http
backend backend_http
    http-reuse always
    server upstream {origin_ip}:8080
""",
        "envoy_https.yaml": f"""static_resources:
  listeners:
  - name: ingress
    address:
      socket_address: {{ address: 0.0.0.0, port_value: 8443 }}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_3
              tls_maximum_protocol_version: TLSv1_3
            alpn_protocols: ["h2", "http/1.1"]
            tls_certificates:
            - certificate_chain: {{ filename: "/bench/certs/cert.pem" }}
              private_key: {{ filename: "/bench/certs/key.pem" }}
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: https
          codec_type: AUTO
          route_config:
            name: routes
            virtual_hosts:
            - name: site
              domains: ["*"]
              routes:
              - match: {{ prefix: "/" }}
                route: {{ cluster: backend }}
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
              socket_address: {{ address: {origin_ip}, port_value: 8080 }}
""",
        "Caddyfile_https": f"""{{
    admin off
    auto_https off
}}
https://:8443 {{
    tls /bench/certs/cert.pem /bench/certs/key.pem {{
        protocols tls1.3
    }}
    reverse_proxy http://{origin_ip}:8080 {{
        transport http {{
            versions 1.1
            compression off
            keepalive_idle_conns_per_host 128
        }}
    }}
}}
""",
        # --- Suite 3: L1 In-Memory HTTP Cache Hit ---
        "gateaegis_cache.toml": f"""[server]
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
allowed_cidrs = ["{origin_ip}/32"]
max_connections_per_endpoint = 128
max_pending_requests = 256
connect_timeout_ms = 2000

[upstreams.retry]
max_retries = 0

[[upstreams.endpoints]]
addr = "{origin_ip}:8080"
weight = 1

[caches.bench_cache]
memory_max_bytes = 67108864
max_object_bytes = 1048576
collapsed_forwarding = true

[[routes]]
listener = "benchmark"
host = "*"
path_prefix = "/"
[routes.action]
type = "proxy"
upstream = "origin"
cache = "bench_cache"
""",
        "nginx_cache.conf": f"""worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr error;
events {{ worker_connections 1024; }}
http {{
    access_log off;
    proxy_cache_path /tmp/cache levels=1:2 keys_zone=bench:16m max_size=64m inactive=10m use_temp_path=off;
    upstream backend {{
        server {origin_ip}:8080;
        keepalive 128;
    }}
    server {{
        listen 8080;
        location / {{
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_cache bench;
            proxy_cache_lock on;
            proxy_cache_valid 200 5m;
            proxy_next_upstream off;
        }}
    }}
}}
""",
        "haproxy_cache.cfg": f"""global
    nbthread 1
    maxconn 1024
defaults
    mode http
    timeout connect 2s
    timeout client 60s
    timeout server 60s
    retries 0
cache bench_cache
    total-max-size 64
    max-object-size 1048576
    max-age 300
frontend frontend_http
    bind :8080
    http-request cache-use bench_cache
    http-response cache-store bench_cache
    default_backend backend_http
backend backend_http
    http-reuse always
    server upstream {origin_ip}:8080
""",
        "varnish_cache.vcl": f"""vcl 4.1;
backend upstream {{
    .host = "{origin_ip}";
    .port = "8080";
}}
sub vcl_recv {{
    set req.backend_hint = upstream;
    return (hash);
}}
""",
        # --- Suite 4: Static File Serving (native Linux tmpfs /srv/static) ---
        "gateaegis_static.toml": """[server]
graceful_shutdown_timeout_ms = 500

[[listeners]]
id = "benchmark"
bind = "0.0.0.0:8080"
protocol = "http"

[[routes]]
listener = "benchmark"
host = "*"
path_prefix = "/"
[routes.action]
type = "static_files"
root = "/srv/static"
precompressed = false
dynamic_compression = false
default_type = "application/octet-stream"
""",
        "nginx_static.conf": """worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr error;
events { worker_connections 1024; }
http {
    access_log off;
    sendfile on;
    default_type application/octet-stream;
    server {
        listen 8080;
        location / {
            root /srv/static;
        }
    }
}
""",
        "Caddyfile_static": """{
    admin off
    auto_https off
}
http://:8080 {
    root * /srv/static
    file_server
}
""",
        "h2o_static.yaml": """listen: 8080
num-threads: 1
hosts:
  "proxy:8080":
    paths:
      "/":
        file.dir: /srv/static
""",
        # --- Suite 5: Sustained HTTP/1.1 Reverse Proxy ---
        "gateaegis_h1.toml": f"""[server]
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
allowed_cidrs = ["{origin_ip}/32"]
max_connections_per_endpoint = 128
max_pending_requests = 256
connect_timeout_ms = 2000

[upstreams.retry]
max_retries = 0

[[upstreams.endpoints]]
addr = "{origin_ip}:8080"
weight = 1

[[routes]]
listener = "benchmark"
host = "*"
path_prefix = "/"
[routes.action]
type = "proxy"
upstream = "origin"
""",
        "nginx_h1.conf": f"""worker_processes 1;
pid /tmp/nginx.pid;
error_log stderr error;
events {{ worker_connections 1024; }}
http {{
    access_log off;
    upstream backend {{
        server {origin_ip}:8080;
        keepalive 128;
    }}
    server {{
        listen 8080;
        location / {{
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_next_upstream off;
        }}
    }}
}}
""",
        "haproxy_h1.cfg": f"""global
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
    server upstream {origin_ip}:8080
""",
    }


SUITE_SPECS = {
    "https_h2": {
        "engines": {
            "GateAegis": (CORE, "/bench/gateaegis", ["run", "--config", "/bench/gateaegis_https.toml"], []),
            "Nginx": ("nginx:1.31.11", "nginx", ["-c", "/bench/nginx_https.conf", "-g", "daemon off;"], []),
            "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/usr/local/openresty/nginx/sbin/nginx", ["-c", "/bench/nginx_https.conf", "-g", "daemon off;"], []),
            "HAProxy": ("haproxy:3.4", "haproxy", ["-f", "/bench/haproxy_https.cfg", "-db"], []),
            "Envoy": ("envoyproxy/envoy:v1.40.2", "envoy", ["-c", "/bench/envoy_https.yaml", "--concurrency", "1", "--disable-hot-restart", "-l", "error"], []),
            "Caddy": ("caddy:2.11.9", "caddy", ["run", "--config", "/bench/Caddyfile_https", "--adapter", "caddyfile"], []),
        },
        "needs_origin": True,
        "load_script": "load_https.js",
        "url": "https://proxy:8443",
    },
    "cache_hit": {
        "engines": {
            "GateAegis": (CORE, "/bench/gateaegis", ["run", "--config", "/bench/gateaegis_cache.toml"], []),
            "Nginx": ("nginx:1.31.11", "nginx", ["-c", "/bench/nginx_cache.conf", "-g", "daemon off;"], ["--tmpfs", "/tmp/cache:rw,size=128m"]),
            "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/usr/local/openresty/nginx/sbin/nginx", ["-c", "/bench/nginx_cache.conf", "-g", "daemon off;"], ["--tmpfs", "/tmp/cache:rw,size=128m"]),
            "HAProxy": ("haproxy:3.4", "haproxy", ["-f", "/bench/haproxy_cache.cfg", "-db"], []),
            "Varnish": ("varnish:stable", "varnishd", ["-F", "-a", ":8080", "-f", "/bench/varnish_cache.vcl", "-s", "malloc,64m", "-p", "thread_pools=1"], []),
        },
        "needs_origin": True,
        "load_script": "load_cache.js",
        "url": "http://proxy:8080",
    },
    "static_files": {
        "engines": {
            "GateAegis": (CORE, "/bin/sh", ["-c", "cp /bench/static/* /srv/static/ && exec /bench/gateaegis run --config /bench/gateaegis_static.toml"], ["--tmpfs", "/srv/static:rw,size=16m"]),
            "Nginx": ("nginx:1.31.11", "/bin/sh", ["-c", "cp /bench/static/* /srv/static/ && exec nginx -c /bench/nginx_static.conf -g 'daemon off;'"], ["--tmpfs", "/srv/static:rw,size=16m"]),
            "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/bin/sh", ["-c", "cp /bench/static/* /srv/static/ && exec /usr/local/openresty/nginx/sbin/nginx -c /bench/nginx_static.conf -g 'daemon off;'"], ["--tmpfs", "/srv/static:rw,size=16m"]),
            "Caddy": ("caddy:2.11.9", "/bin/sh", ["-c", "cp /bench/static/* /srv/static/ && exec caddy run --config /bench/Caddyfile_static --adapter caddyfile"], ["--tmpfs", "/srv/static:rw,size=16m"]),
            "H2O": (DISTRO, "/bin/sh", ["-c", "cp /bench/static/* /srv/static/ && exec h2o -c /bench/h2o_static.yaml"], ["--tmpfs", "/srv/static:rw,size=16m"]),
        },
        "needs_origin": False,
        "load_script": "load_static.js",
        "url": "http://proxy:8080",
    },
    "sustained_memory": {
        "engines": {
            "GateAegis": (CORE, "/bench/gateaegis", ["run", "--config", "/bench/gateaegis_h1.toml"], []),
            "Nginx": ("nginx:1.31.11", "nginx", ["-c", "/bench/nginx_h1.conf", "-g", "daemon off;"], []),
            "Pingora": (CORE, "/bench/pingora", [], []),
            "HAProxy": ("haproxy:3.4", "haproxy", ["-f", "/bench/haproxy_h1.cfg", "-db"], []),
            "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/usr/local/openresty/nginx/sbin/nginx", ["-c", "/bench/nginx_h1.conf", "-g", "daemon off;"], []),
        },
        "needs_origin": True,
        "load_script": "load_sustained.js",
        "url": "http://proxy:8080",
    },
}


def start_proxy(engine_spec, name, network, settings, origin_ip, info):
    _, exe, arguments, extra_flags = engine_spec
    command = [
        "run", "-d", "--name", name, "--network", network, "--network-alias", "proxy",
        "--cpuset-cpus", "1", "-e", "GOMAXPROCS=1", "-e", "TOKIO_WORKER_THREADS=1",
        "-e", "RUST_LOG=error", "-e", f"BENCH_ORIGIN={origin_ip}:8080",
        "--mount", bind(settings, "/bench"),
        *extra_flags,
        "--entrypoint", exe,
    ]
    docker(*command, info["id"], *arguments)


def run_k6(network, load_script, url, load_image, stdout_path, stderr_path, extra_env=None, timeout=90):
    env_flags = [
        "-e", "GOMAXPROCS=2",
        "-e", f"BENCH_URL={url}",
        "-e", "K6_NO_USAGE_REPORT=true",
    ]
    for k, v in (extra_env or {}).items():
        env_flags += ["-e", f"{k}={v}"]
    process = docker(
        "run", "--rm", "--network", network, "--cpuset-cpus", "2,3", "--hostname", "load-generator",
        "--mount", bind(ROOT / load_script, "/load.js"),
        *env_flags,
        load_image, "run", "--quiet", "--no-color", "/load.js",
        check=False, timeout=timeout,
    )
    stdout_path.write_text(process.stdout, encoding="utf-8")
    stderr_path.write_text(process.stderr, encoding="utf-8")
    if process.returncode:
        raise RuntimeError(f"k6 exited {process.returncode}: {process.stderr.strip()[-2000:]}")
    return json.loads(process.stdout.strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True, choices=list(SUITE_SPECS))
    parser.add_argument("--gateaegis", type=Path, required=True)
    parser.add_argument("--pingora", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--engines", nargs="+")
    parser.add_argument("--idle-seconds", type=int, default=15)
    opts = parser.parse_args()

    spec = SUITE_SPECS[opts.suite]
    chosen = opts.engines or list(spec["engines"].keys())
    destination = opts.results.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    settings = destination / "configs"
    settings.mkdir()

    if opts.suite == "https_h2":
        generate_tls_cert(settings / "certs")
    if opts.suite == "static_files":
        generate_static_files(settings / "static")

    network = f"ga-ext-{uuid.uuid4().hex[:8]}"
    origin = f"{network}-origin"
    proxy = f"{network}-proxy"

    recorded = {name: image_info(spec["engines"][name][0]) for name in chosen}
    load_img = image_info(LOAD)
    origin_img = image_info(ORIGIN_EXT) if spec["needs_origin"] else None

    meta = {
        "suite": opts.suite,
        "docker": docker("info", "--format", "{{.OSType}} {{.Architecture}} {{.NCPU}} {{.MemTotal}} {{.KernelVersion}}").stdout.strip(),
        "load_image": load_img,
        "origin_image": origin_img,
        "engine_images": recorded,
        "settings": {"seed": 261227, "rounds": opts.rounds, "engines": chosen},
    }
    write_json(destination / "metadata.json", meta)

    docker("network", "create", "--internal", network)
    try:
        origin_ip = "127.0.0.1"
        if spec["needs_origin"]:
            docker("run", "-d", "--name", origin, "--network", network, "--network-alias", "origin",
                   "--cpuset-cpus", "0", "-e", "GOMAXPROCS=1", origin_img["id"])
            origin_ip = ip_address(origin)

        for fname, content in make_configs(origin_ip).items():
            (settings / fname).write_text(content, encoding="utf-8", newline="\n")

        if "GateAegis" in chosen:
            (settings / "gateaegis").write_bytes(opts.gateaegis.read_bytes())
            (settings / "gateaegis").chmod(0o755)
        if "Pingora" in chosen:
            (settings / "pingora").write_bytes(opts.pingora.read_bytes())
            (settings / "pingora").chmod(0o755)

        rng = random.Random(261227)
        for iteration in range(1, opts.rounds + 1):
            order = sorted(chosen)
            rng.shuffle(order)
            for name in order:
                stem = f"{iteration:02d}-{name}"
                print(f"[{opts.suite} {iteration}/{opts.rounds}] {name}", flush=True)
                record = {"suite": opts.suite, "engine": name, "round": iteration}
                try:
                    if spec["needs_origin"]:
                        fetch_origin_stats(network, "/_reset")
                    start_proxy(spec["engines"][name], proxy, network, settings, origin_ip, recorded[name])
                    time.sleep(1.0)
                    record["resources_before"] = read_cgroup_stats(proxy)

                    if opts.suite == "https_h2":
                        extra = {"BENCH_MODE": "h2", "BENCH_PREFLIGHT_ONLY": str(int(opts.preflight_only))}
                        record["scenarios_h2"] = run_k6(
                            network, spec["load_script"], spec["url"], load_img["id"],
                            destination / f"{stem}-h2.stdout", destination / f"{stem}-h2.stderr", extra, timeout=60,
                        )
                        record["resources_after_h2"] = read_cgroup_stats(proxy)
                        if not opts.preflight_only:
                            extra_cold = {"BENCH_MODE": "cold", "BENCH_PREFLIGHT_ONLY": "0"}
                            record["scenarios_cold"] = run_k6(
                                network, spec["load_script"], spec["url"], load_img["id"],
                                destination / f"{stem}-cold.stdout", destination / f"{stem}-cold.stderr", extra_cold, timeout=60,
                            )
                        record["resources_after"] = read_cgroup_stats(proxy)
                        if not opts.preflight_only:
                            s1 = record["scenarios_h2"]
                            s2 = record["scenarios_cold"]
                            print(
                                f"  h2_4k: {s1['h2_4k_2000']['good']}/10000 p99={s1['h2_4k_2000']['latency_ms'].get('p(99)',0):.2f}ms | "
                                f"h2_64k: {s1['h2_64k_1000']['good']}/5000 p99={s1['h2_64k_1000']['latency_ms'].get('p(99)',0):.2f}ms | "
                                f"cold_400: {s2['tls_cold_400']['good']}/2000 p99={s2['tls_cold_400']['latency_ms'].get('p(99)',0):.2f}ms",
                                flush=True,
                            )
                    elif opts.suite == "sustained_memory":
                        samples = []
                        stop_flag = threading.Event()
                        t0 = time.monotonic()

                        def poll_mem():
                            while not stop_flag.is_set():
                                st = read_cgroup_stats(proxy)
                                st["t_s"] = round(time.monotonic() - t0, 2)
                                samples.append(st)
                                stop_flag.wait(2.0)

                        poller = threading.Thread(target=poll_mem, daemon=True)
                        poller.start()
                        try:
                            record["scenarios"] = run_k6(
                                network, spec["load_script"], spec["url"], load_img["id"],
                                destination / f"{stem}.stdout", destination / f"{stem}.stderr", timeout=90,
                            )
                            record["resources_after_load"] = read_cgroup_stats(proxy)
                            time.sleep(opts.idle_seconds)
                            record["resources_after_idle"] = read_cgroup_stats(proxy)
                        finally:
                            stop_flag.set()
                            poller.join(timeout=5)
                        record["memory_timeline"] = samples
                        record["resources_after"] = record["resources_after_load"]
                        sc = record["scenarios"]
                        print(
                            f"  30s_4k: {sc['sustained_4k_2000_30s']['good']}/60000 p99={sc['sustained_4k_2000_30s']['latency_ms'].get('p(99)',0):.2f}ms | "
                            f"10s_64k: {sc['burst_64k_1000_10s']['good']}/10000 p99={sc['burst_64k_1000_10s']['latency_ms'].get('p(99)',0):.2f}ms | "
                            f"peak={record['resources_after_idle'].get('memory_peak',0)/1048576:.1f}MiB idle_anon={record['resources_after_idle'].get('stat_anon',0)/1048576:.1f}MiB",
                            flush=True,
                        )
                    else:
                        extra = {"BENCH_PREFLIGHT_ONLY": str(int(opts.preflight_only))}
                        record["scenarios"] = run_k6(
                            network, spec["load_script"], spec["url"], load_img["id"],
                            destination / f"{stem}.stdout", destination / f"{stem}.stderr", extra, timeout=60,
                        )
                        record["resources_after"] = read_cgroup_stats(proxy)
                        if spec["needs_origin"]:
                            record["origin_stats"] = fetch_origin_stats(network, "/_stats")
                        if not opts.preflight_only:
                            parts = []
                            for stg, row in record["scenarios"].items():
                                parts.append(f"{stg}: {row['good']}/{row['target_rps']*row['duration_s']} p99={row['latency_ms'].get('p(99)',0):.2f}ms")
                            if "origin_stats" in record:
                                parts.append(f"origin={record['origin_stats']}")
                            print("  " + " | ".join(parts), flush=True)
                except Exception as exc:
                    record["error"] = getattr(exc, "stderr", None) or str(exc)
                    print(f"  ERROR: {record['error'][-800:]}", flush=True)
                finally:
                    logs = docker("logs", "--tail", "30", proxy, check=False)
                    (destination / f"{stem}.proxy.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
                    docker("rm", "-f", proxy, check=False)
                    write_json(destination / f"{stem}.json", record)
    finally:
        docker("rm", "-f", proxy, origin, check=False)
        docker("network", "rm", network, check=False)


if __name__ == "__main__":
    main()
