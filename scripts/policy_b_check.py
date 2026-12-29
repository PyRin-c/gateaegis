#!/usr/bin/env python3
"""Check resolved native packages and features against GateAegis Policy B (Python 3.11+)."""

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check_tree(tree: str, banned: set[str]) -> tuple[int, list[str]]:
    """Inspect each package instance, including different versions and build contexts."""
    packages = set()
    violations = set()
    for line in tree.splitlines():
        if not line:  # Cargo separates workspace roots with a blank line.
            continue
        # {p} includes versions, local paths and optional proc-macro labels. Cargo
        # appends " (*)" to repeated subtrees even with --prefix none.
        package, sep, features = line.removesuffix(" (*)").rpartition("|")
        name, _, version = package.partition(" ")
        if not sep or not name or not version.startswith("v"):
            raise ValueError(f"unexpected cargo tree row: {line!r}")
        packages.add(package)
        if name in banned:
            violations.add(f"banned crate: {package}")
        if (name == "rsa" or name.startswith("quantaegis-")) and "hazmat" in features.split(","):
            violations.add(f"forbidden feature: {package} / hazmat")
    if not packages:
        raise ValueError("empty cargo tree")
    return len(packages), sorted(violations)


def check_target(target: str | None, banned: set[str], *, release: bool) -> bool:
    # Disable cargo colors explicitly, including under CARGO_TERM_COLOR=always.
    cmd = [
        "cargo", "tree", "--locked", "--color", "never",
        "--prefix", "none", "--format", "{p}|{f}",
    ]
    if target:
        cmd += ["--target", target]
    manifests = ["Cargo.toml"]
    if release:
        cmd += ["-p", "gateaegis", "--edges", "normal,build"]
    else:
        cmd += ["--workspace", "--all-features"]
        # The extension resolves its own lockfile outside the CLI workspace.
        manifests.append("python/Cargo.toml")
    label = target or "host"
    counts = []
    passed = True
    for manifest in manifests:
        tree = subprocess.check_output(
            [*cmd, "--manifest-path", manifest], cwd=ROOT, encoding="utf-8"
        )
        count, violations = check_tree(tree, banned)
        counts.append(f"{manifest}: {count} packages")
        for violation in violations:
            print(f"{label} ({manifest}): {violation}", file=sys.stderr)
            passed = False
    if passed:
        print(f"Policy B passed for {label} ({', '.join(counts)})")
    return passed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--all-targets", action="store_true", help="check all native targets in deny.toml")
    mode.add_argument("--release-target", help="check the release binary's default features for one target")
    args = parser.parse_args()

    with (ROOT / "deny.toml").open("rb") as file:
        policy = tomllib.load(file)
    targets = policy["graph"]["targets"]
    banned = {entry["crate"] for entry in policy["bans"]["deny"]}
    if not targets or not banned or any(not re.fullmatch(r"[\w-]+", name) for name in banned):
        raise ValueError("expected native targets and unversioned crate bans in deny.toml")
    if args.release_target is not None and args.release_target not in targets:
        parser.error("release target is missing from [graph].targets in deny.toml")

    selected = targets if args.all_targets else [args.release_target]
    passed = True
    for target in selected:
        if not check_target(target, banned, release=args.release_target is not None):
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Policy B check failed: {error}")
