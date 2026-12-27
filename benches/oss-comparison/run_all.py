#!/usr/bin/env python3
"""Unified reusable orchestrator for all 5 GateAegis vs OSS benchmark suites."""

import argparse
from datetime import datetime
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
REQUIRED_LOCAL_IMAGES = {
    "gateaegis-oss-origin:local": ROOT / "Dockerfile.origin",
    "gateaegis-oss-origin-extended:local": ROOT / "Dockerfile.origin_extended",
    "gateaegis-oss-additional:local": ROOT / "Dockerfile.additional",
}
REQUIRED_PULL_IMAGES = [
    "debian:trixie-slim",
    "grafana/k6:2.4.0",
    "nginx:1.31.11",
    "haproxy:3.4",
    "openresty/openresty:1.31.9.1-alpine",
    "envoyproxy/envoy:v1.40.2",
    "caddy:2.11.9",
    "varnish:stable",
]


def run(cmd, **kwargs):
    print("+", " ".join(map(str, cmd)), flush=True)
    return subprocess.run(cmd, check=True, **kwargs)


def ensure_docker_images():
    existing = set(
        subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True, text=True, check=True,
        ).stdout.splitlines()
    )
    for tag, dockerfile in REQUIRED_LOCAL_IMAGES.items():
        if tag not in existing:
            run(["docker", "build", "-t", tag, "-f", str(dockerfile), str(ROOT)])
    for img in REQUIRED_PULL_IMAGES:
        if img not in existing:
            run(["docker", "pull", img])


def build_binaries_in_wsl(out_dir: Path, gateaegis_features: str = ""):
    """Build current GateAegis worktree + reuse/build Pingora in WSL Ubuntu outside target/."""
    out_dir.mkdir(parents=True, exist_ok=True)
    wsl_out = f"/mnt/{out_dir.drive[0].lower()}{out_dir.as_posix()[2:]}"
    wsl_repo = f"/mnt/{REPO.drive[0].lower()}{REPO.as_posix()[2:]}"
    feat_flag = f"--features {gateaegis_features}" if gateaegis_features else ""
    script = f"""set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cache="$HOME/.cache/gateaegis-comparison"
src="$cache/current-src"
mkdir -p "$cache"
rm -rf "$src"
mkdir -p "$src"
cp "{wsl_repo}/Cargo.toml" "{wsl_repo}/Cargo.lock" "$src/"
cp -R "{wsl_repo}/crates" "$src/"
export CARGO_TARGET_DIR="$cache/gateaegis-target"
cd "$src"
cargo build --locked --offline --release -p gateaegis {feat_flag}
cp "$CARGO_TARGET_DIR/release/gateaegis" "{wsl_out}/gateaegis"
if [ ! -x "$cache/pingora/target/release/gateaegis-benchmark-pingora" ]; then
  rm -rf "$cache/pingora"
  cp -R "{wsl_repo}/benches/oss-comparison/pingora" "$cache/pingora"
  cargo build --locked --release --manifest-path "$cache/pingora/Cargo.toml"
fi
cp "$cache/pingora/target/release/gateaegis-benchmark-pingora" "{wsl_out}/pingora"
chmod 755 "{wsl_out}/gateaegis" "{wsl_out}/pingora"
sha256sum "{wsl_out}/gateaegis" "{wsl_out}/pingora" > "{wsl_out}/SHA256SUMS"
"""
    subprocess.run(
        ["wsl", "-d", "Ubuntu", "--", "bash", "-s"],
        input=script.replace("\r\n", "\n").encode("utf-8"),
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default=datetime.now().strftime("run-%Y-%m-%d-%H%M%S"))
    parser.add_argument("--suites", nargs="+",
                        default=["suite1", "suite2", "suite3", "suite4", "suite5"],
                        choices=["suite1", "suite2", "suite3", "suite4", "suite5"])
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--idle-seconds", type=int, default=15)
    parser.add_argument("--gateaegis", type=Path, help="Prebuilt Linux gateaegis binary (otherwise builds in WSL)")
    parser.add_argument("--pingora", type=Path, help="Prebuilt Linux pingora binary (otherwise uses WSL cache)")
    parser.add_argument("--features", default="", help="Optional Cargo features for GateAegis (e.g. idle-trim)")
    parser.add_argument("--work-dir", type=Path, default=REPO / "target" / "oss-comparison")
    parser.add_argument("--archive-dir", type=Path, default=REPO / "target" / "oss-comparison" / "archive")
    parser.add_argument("--compare-baseline", type=Path, default=None)
    parser.add_argument("--no-archive", action="store_true")
    opts = parser.parse_args()

    ensure_docker_images()
    run_dir = (opts.work_dir / opts.name).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    if opts.gateaegis and opts.pingora:
        ga_bin, pg_bin = opts.gateaegis.resolve(), opts.pingora.resolve()
    else:
        build_binaries_in_wsl(run_dir, opts.features)
        ga_bin = run_dir / "gateaegis"
        pg_bin = run_dir / "pingora"

    py = sys.executable
    if "suite1" in opts.suites:
        run([
            py, str(ROOT / "run.py"),
            "--gateaegis", str(ga_bin), "--pingora", str(pg_bin),
            "--results", str(run_dir / "suite1-http1"),
            "--rounds", str(opts.rounds),
            "--engines", "Direct", "GateAegis", "Nginx", "Pingora", "HAProxy", "OpenResty", "Envoy", "Caddy",
        ])
    if "suite2" in opts.suites:
        run([
            py, str(ROOT / "run_extended.py"), "--suite", "https_h2",
            "--gateaegis", str(ga_bin), "--pingora", str(pg_bin),
            "--results", str(run_dir / "suite2-https-h2"),
            "--rounds", str(opts.rounds),
        ])
    if "suite3" in opts.suites:
        run([
            py, str(ROOT / "run_extended.py"), "--suite", "cache_hit",
            "--gateaegis", str(ga_bin), "--pingora", str(pg_bin),
            "--results", str(run_dir / "suite3-cache-hit"),
            "--rounds", str(opts.rounds),
        ])
    if "suite4" in opts.suites:
        run([
            py, str(ROOT / "run_extended.py"), "--suite", "static_files",
            "--gateaegis", str(ga_bin), "--pingora", str(pg_bin),
            "--results", str(run_dir / "suite4-static-linuxfs"),
            "--rounds", str(opts.rounds),
        ])
    if "suite5" in opts.suites:
        run([
            py, str(ROOT / "run_extended.py"), "--suite", "sustained_memory",
            "--gateaegis", str(ga_bin), "--pingora", str(pg_bin),
            "--results", str(run_dir / "suite5-sustained-memory"),
            "--rounds", "1", "--idle-seconds", str(opts.idle_seconds),
        ])

    if not opts.no_archive and set(opts.suites) == {"suite1", "suite2", "suite3", "suite4", "suite5"}:
        arch = (opts.archive_dir / opts.name).resolve()
        run([py, str(ROOT / "export_archive.py"), "--source", str(run_dir), "--dest", str(arch)])
        run([py, str(ROOT / "build_html_report.py"), "--archive", str(arch)])
        if opts.compare_baseline and opts.compare_baseline.exists() and (arch / "summary.json").exists():
            run([py, str(ROOT / "compare_runs.py"), str(opts.compare_baseline), str(arch / "summary.json")])


if __name__ == "__main__":
    main()
