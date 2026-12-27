#!/usr/bin/env python3
"""Verify negotiated TLS 1.3 protocol, ALPN, cipher, and key exchange group (X25519MLKEM768) across proxies."""

import argparse
import json
from pathlib import Path
import subprocess
import time
import uuid


ENGINES = {
    "GateAegis": ("debian:trixie-slim", "/bench/gateaegis", ["run", "--config", "/bench/gateaegis_https.toml"]),
    "Nginx": ("nginx:1.31.11", "nginx", ["-c", "/bench/nginx_https.conf", "-g", "daemon off;"]),
    "OpenResty": ("openresty/openresty:1.31.9.1-alpine", "/usr/local/openresty/nginx/sbin/nginx", ["-c", "/bench/nginx_https.conf", "-g", "daemon off;"]),
    "HAProxy": ("haproxy:3.4", "haproxy", ["-f", "/bench/haproxy_https.cfg", "-db"]),
    "Envoy": ("envoyproxy/envoy:v1.40.2", "envoy", ["-c", "/bench/envoy_https.yaml", "--concurrency", "1", "--disable-hot-restart", "-l", "error"]),
    "Caddy": ("caddy:2.11.9", "caddy", ["run", "--config", "/bench/Caddyfile_https", "--adapter", "caddyfile"]),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configs", type=Path, required=True, help="Path to suite2-https-h2/configs directory")
    parser.add_argument("--groups", default="X25519MLKEM768:X25519")
    parser.add_argument("--json-out", type=Path)
    opts = parser.parse_args()

    cfg_dir = opts.configs.resolve()
    net = f"ga-tlschk-{uuid.uuid4().hex[:6]}"
    subprocess.run(["docker", "network", "create", "--internal", net], check=True, capture_output=True)
    results = {}
    try:
        for name, (img, exe, args) in ENGINES.items():
            cname = f"{net}-p"
            subprocess.run(
                [
                    "docker", "run", "-d", "--name", cname, "--network", net, "--network-alias", "proxy",
                    "--mount", f"type=bind,source={cfg_dir},target=/bench,readonly",
                    "--entrypoint", exe, img, *args,
                ],
                check=True, capture_output=True,
            )
            time.sleep(0.8)
            cmd = f"echo | openssl s_client -connect proxy:8443 -servername proxy -tls1_3 -alpn h2 -groups {opts.groups} 2>&1"
            out = subprocess.run(
                ["docker", "run", "--rm", "--network", net, "--entrypoint", "sh", "nginx:1.31.11", "-c", cmd],
                capture_output=True, text=True,
            ).stdout
            picked = [
                ln.strip() for ln in out.splitlines()
                if any(k in ln for k in ("Protocol", "Cipher", "Peer signature", "ALPN protocol", "Negotiated TLS1.3 group"))
            ]
            results[name] = picked
            print(f"=== {name} ===")
            for ln in picked:
                print(" ", ln)
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
    finally:
        subprocess.run(["docker", "network", "rm", net], capture_output=True)

    if opts.json_out:
        opts.json_out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
