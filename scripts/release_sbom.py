#!/usr/bin/env python3
"""Generate a target-specific CycloneDX 1.6 inventory of the locked release graph."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
TARGETS = json.loads((ROOT / ".github/release-targets.json").read_text(encoding="utf-8"))["include"]
ARCHIVES = {row["target"]: row["archive"] for row in TARGETS}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PACKAGE = re.compile(r"(\d+)\|([\w-]+) v(\S+?)(?: \(.*\))?\|([^|]*)")
Package = tuple[str, str]


def purl(key: Package) -> str:
    return f"pkg:cargo/{key[0]}@{quote(key[1], safe='')}"


def parse_tree(output: str) -> tuple[Package, dict[Package, set[Package]], dict[Package, str]]:
    """Keep repeated edges but merge repeated subtrees and different build contexts."""
    graph: dict[Package, set[Package]] = {}
    licenses = {}
    stack = []
    for line in output.splitlines():
        if not line:
            continue
        match = PACKAGE.fullmatch(line.removesuffix(" (*)"))
        if not match:
            raise ValueError(f"unexpected cargo tree row: {line!r}")
        depth = int(match[1])
        if depth > len(stack) or (stack and depth == 0):
            raise ValueError(f"invalid cargo tree depth: {line!r}")
        key = (match[2], match[3])
        licenses[key] = match[4]
        graph.setdefault(key, set())
        del stack[depth:]
        if stack:
            graph[stack[-1]].add(key)
        stack.append(key)
    if not stack or stack[0][0] != "gateaegis":
        raise ValueError("expected one gateaegis root package")
    return stack[0], graph, licenses


def component(key: Package, package: dict, license_text: str) -> dict:
    name, version = key
    item = {"type": "library", "bom-ref": purl(key), "purl": purl(key), "name": name, "version": version}
    if license_text:
        # Older Cargo manifests use "/" for a choice of licenses.
        item["licenses"] = [{"expression": re.sub(r"\s*/\s*", " OR ", license_text)}]
    if "source" in package:
        if package["source"] != REGISTRY or not re.fullmatch(r"[0-9a-f]{64}", package.get("checksum", "")):
            raise ValueError(f"expected a checksummed crates.io dependency for {key}")
        item["hashes"] = [{"alg": "SHA-256", "content": package["checksum"]}]
    return item


def build_bom(*, target: str, archive: Path, lock_path: Path, tree_output: str) -> dict:
    root, graph, licenses = parse_tree(tree_output)
    if target not in ARCHIVES or archive.name != f"gateaegis-v{root[1]}-{target}.{ARCHIVES[target]}":
        raise ValueError(f"archive does not match package version and target: {archive.name}")
    if archive.is_symlink() or not archive.is_file() or not archive.stat().st_size:
        raise ValueError(f"expected a nonempty archive: {archive.name}")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with lock_path.open("rb") as file:
        packages = tomllib.load(file)["package"]
    lock = {(pkg["name"], pkg["version"]): pkg for pkg in packages}
    if len(lock) != len(packages) or graph.keys() - lock.keys():
        raise ValueError("Cargo.lock does not uniquely identify each resolved package")

    app = component(root, lock[root], licenses[root])
    app["type"] = "application"
    app["hashes"] = [{"alg": "SHA-256", "content": digest}]
    app["properties"] = [
        {"name": "gateaegis:target", "value": target},
        {"name": "gateaegis:distribution-archive", "value": archive.name},
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": app,
            "properties": [{"name": "gateaegis:cargo-graph", "value": "default features, normal and build edges"}],
        },
        "components": [component(key, lock[key], licenses[key]) for key in sorted(graph) if key != root],
        "dependencies": [
            {"ref": purl(key), "dependsOn": sorted(map(purl, graph[key]))} for key in sorted(graph)
        ],
    }


def cargo_tree(target: str, repo_root: Path) -> str:
    return subprocess.check_output([
        "cargo", "tree", "--locked", "--color", "never", "-p", "gateaegis",
        "--target", target, "--edges", "normal,build", "--prefix", "depth", "--format", "|{p}|{l}",
    ], cwd=repo_root, encoding="utf-8")


def generate(*, target: str, archive: Path, output: Path, repo_root: Path) -> None:
    if output.resolve() == archive.resolve():
        raise ValueError("SBOM output must not overwrite the release archive")
    bom = build_bom(
        target=target, archive=archive, lock_path=repo_root / "Cargo.lock",
        tree_output=cargo_tree(target, repo_root),
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=ARCHIVES)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        generate(target=args.target, archive=args.archive, output=args.output, repo_root=ROOT)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"release SBOM generation failed: {error}")
