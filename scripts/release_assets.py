#!/usr/bin/env python3
"""Validate the release archive/SBOM pairs and write a deterministic checksum manifest."""

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"expected a nonempty regular file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(directory: Path, version: str, targets: list[dict]) -> str:
    archives = {
        f"gateaegis-v{version}-{row['target']}.{row['archive']}": row["target"]
        for row in targets
    }
    if not targets or len(set(archives.values())) != len(targets):
        raise ValueError("expected distinct release targets")
    expected = set(archives) | {name + ".cdx.json" for name in archives}
    actual = {path.name for path in directory.iterdir()}
    if expected != actual:
        raise ValueError(f"release file set mismatch: {sorted(expected ^ actual)}")

    lines = []
    for name, target in archives.items():
        archive_hash = digest(directory / name)
        path = directory / (name + ".cdx.json")
        sbom_hash = digest(path)
        bom = json.loads(path.read_text(encoding="utf-8"))
        component = bom["metadata"]["component"]
        props = {item["name"]: item["value"] for item in component["properties"]}
        if not (
            bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
            and bom["serialNumber"] and bom["components"] and bom["dependencies"]
            and component["name"] == "gateaegis" and component["version"] == version
            and props["gateaegis:target"] == target
            and props["gateaegis:distribution-archive"] == name
            and component["hashes"] == [{"alg": "SHA-256", "content": archive_hash}]
        ):
            raise ValueError(f"SBOM does not match release archive: {name}")
        lines.extend([f"{archive_hash}  {name}\n", f"{sbom_hash}  {path.name}\n"])
    return "".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    targets = json.loads((ROOT / ".github/release-targets.json").read_text(encoding="utf-8"))
    with (ROOT / "Cargo.toml").open("rb") as file:
        version = tomllib.load(file)["workspace"]["package"]["version"]
    checksums = manifest(args.directory, version, targets["include"])
    (args.directory / "SHA256SUMS.txt").write_bytes(checksums.encode("utf-8"))
    print(checksums, end="")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, TypeError, OSError, ValueError) as error:
        sys.exit(f"release verification failed: {error}")
