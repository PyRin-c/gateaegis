"""Check the crates.io release set and Cargo's normalized archives. Never upload."""

import argparse
import json
import subprocess
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATES = {
    "gateaegis",
    "gateaegis-core",
    "gateaegis-platform",
    "gateaegis-tls",
    "gateaegis-wasm-sdk",
}


def check_plan(packages, version, tag=None):
    if tag is not None and tag != f"crates-v{version}":
        raise ValueError(f"expected tag crates-v{version}")
    if {p["name"] for p in packages} != CRATES or len(packages) != len(CRATES):
        raise ValueError("workspace members differ from the reviewed crates.io release set")
    for package in packages:
        name = package["name"]
        if package["version"] != version or package["publish"] != ["crates-io"]:
            raise ValueError(f"expected {name} {version} for crates.io")
        for dep in package["dependencies"]:
            if dep.get("path") or dep["name"] in CRATES:
                if dep["name"] not in CRATES or dep["req"] != f"^{version}":
                    raise ValueError(f"{name} requires a matching version of {dep['name']}")


def check_archive(directory, name, version):
    prefix = f"{name}-{version}"
    source = ROOT / "crates" / name
    with tarfile.open(directory / f"{prefix}.crate", "r:gz") as archive:
        def read(path):
            entry = archive.getmember(f"{prefix}/{path}")
            if not entry.isfile():
                raise ValueError(f"expected file {entry.name}")
            return archive.extractfile(entry).read()

        manifest = tomllib.loads(read("Cargo.toml").decode())
        package = manifest["package"]
        if (package["name"], package["version"]) != (name, version):
            raise ValueError(f"incorrect package identity in {prefix}")
        if package.get("license") != "Apache-2.0" or package.get("readme") != "README.md":
            raise ValueError(f"missing license or README metadata for {name}")
        for field in ("description", "repository", "keywords", "categories"):
            if not package.get(field):
                raise ValueError(f"missing {field} for {name}")
        for dep, spec in manifest.get("dependencies", {}).items():
            if dep in CRATES and (spec.get("version") != version or "path" in spec):
                raise ValueError(f"invalid registry dependency {name} -> {dep}")
        files = {"README.md": source / "README.md", "LICENSE": ROOT / "LICENSE"}
        if name == "gateaegis":
            files["LICENSE-webpki-roots"] = source / "LICENSE-webpki-roots"
        if name == "gateaegis-core":
            example = "examples/programmable_proxy.rs"
            files[example] = source / example
        for fixture in (source / "fixtures").glob("*.toml"):
            files[f"fixtures/{fixture.name}"] = ROOT / "examples" / fixture.name
        for path, original in files.items():
            if read(path) != original.read_bytes():
                raise ValueError(f"{prefix}/{path} differs from {original}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="require crates-v<workspace version>")
    parser.add_argument("--archives", type=Path, help="directory of built .crate files")
    args = parser.parse_args()
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text("utf-8"))["workspace"]
    version = workspace["package"]["version"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--locked", "--format-version=1"], cwd=ROOT
    ))
    check_plan(metadata["packages"], version, args.tag)
    if args.archives:
        for name in sorted(CRATES):
            check_archive(args.archives, name, version)
            print(f"verified {name}-{version}.crate")
    print(f"version={version}")


if __name__ == "__main__":
    main()
