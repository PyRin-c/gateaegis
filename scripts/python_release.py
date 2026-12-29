"""Prepare the PyPI build matrix and validate the exact set of distributions."""

import argparse
import hashlib
import json
import re
import shutil
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Build the limited API once per native target. The suffix is a cibuildwheel ID.
RUNNERS = {
    "manylinux_x86_64": "ubuntu-latest",
    "manylinux_aarch64": "ubuntu-24.04-arm",
    "musllinux_x86_64": "ubuntu-latest",
    "musllinux_aarch64": "ubuntu-24.04-arm",
    "macosx_arm64": "macos-latest",
    "macosx_x86_64": "macos-15-intel",
    "win_amd64": "windows-latest",
}


def version(root: Path, tag: str | None) -> str:
    def read(name):
        return tomllib.loads((root / name).read_text(encoding="utf-8"))

    project = read("pyproject.toml")["project"]
    rust = read("Cargo.toml")["workspace"]["package"]["version"]
    extension = read("python/Cargo.toml")["package"]["version"]
    # Cargo uses e.g. 0.1.0-alpha.1 where PyPI uses 0.1.0a1.
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-(alpha|beta|rc)\.(\d+))?", rust)
    if not match or rust != extension:
        raise ValueError(
            f"unsupported or inconsistent Cargo versions: {rust}, {extension}"
        )
    base, phase, number = match.groups()
    expected = base + (
        {"alpha": "a", "beta": "b", "rc": "rc"}[phase] + number if phase else ""
    )
    if project["name"] != "gateaegis" or project["version"] != expected:
        raise ValueError(f"expected gateaegis {expected} in pyproject.toml")
    if tag is not None and tag != f"pypi-v{expected}":
        raise ValueError(f"expected tag pypi-v{expected}")
    return expected


def matches(platform: str, tag: str) -> bool:
    family, arch = platform.split("_", 1)
    if family == "win":
        return tag == platform
    if family == "macosx":
        return bool(re.fullmatch(rf"macosx_\d+_\d+_{arch}", tag))
    prefix = "musllinux" if family == "musllinux" else "manylinux"
    return bool(re.fullmatch(rf"{prefix}_\d+_\d+_{arch}", tag))


def check_distribution(file: Path, target: str, ver: str) -> None:
    if (
        file.is_symlink()
        or not file.is_file()
        or not 0 < file.stat().st_size <= 100 * 1024 * 1024
    ):
        raise ValueError(f"missing, empty or oversized distribution: {file}")
    base = f"gateaegis-{ver}"
    if target == "sdist":
        if file.name != f"{base}.tar.gz":
            raise ValueError(f"unexpected sdist: {file.name}")
        with tarfile.open(file, "r:gz") as archive:
            for path in (
                "Cargo.lock",
                "python/Cargo.lock",
                "pyproject.toml",
                "python/gateaegis/__init__.py",
                "LICENSE",
                "crates/gateaegis/LICENSE-webpki-roots",
            ):
                if not archive.getmember(f"{base}/{path}").isfile():
                    raise ValueError(f"missing source file: {path}")
            metadata = archive.extractfile(f"{base}/PKG-INFO").read()
    else:
        prefix = f"{base}-cp311-abi3-"
        tags = file.stem.removeprefix(prefix).split(".")
        if not (
            file.name.startswith(prefix)
            and file.suffix == ".whl"
            and all(matches(target, t) for t in tags)
        ):
            raise ValueError(f"wrong wheel for {target}: {file.name}")
        with zipfile.ZipFile(file) as archive:
            metadata = archive.read(f"{base}.dist-info/METADATA")
            wheel = BytesParser().parsebytes(archive.read(f"{base}.dist-info/WHEEL"))
            if set(wheel.get_all("Tag", [])) != {f"cp311-abi3-{t}" for t in tags}:
                raise ValueError(f"wheel tags disagree with {file.name}")
            windows = target == "win_amd64"
            cli = "gateaegis.exe" if windows else "gateaegis"
            native = "_native.pyd" if windows else "_native.abi3.so"
            for path in (f"{base}.data/scripts/{cli}", f"gateaegis/{native}"):
                if (
                    path not in archive.namelist()
                    or not archive.getinfo(path).file_size
                ):
                    raise ValueError(f"missing or empty {path} in {file.name}")
    headers = BytesParser().parsebytes(metadata, headersonly=True)
    if headers["Name"] != "gateaegis" or headers["Version"] != ver:
        raise ValueError(f"distribution metadata mismatch: {file.name}")


def assemble(inbox: Path, output: Path, ver: str) -> str:
    expected = {f"python-dist-{key}": key for key in ["sdist", *RUNNERS]}
    if {p.name for p in inbox.iterdir()} != expected.keys():
        raise ValueError("expected one artifact per platform plus the sdist")
    output.mkdir()
    sums = []
    for name, target in expected.items():
        (file,) = (inbox / name).iterdir()
        check_distribution(file, target, ver)
        dest = output / file.name
        shutil.copyfile(file, dest)
        with dest.open("rb") as stream:
            sums.append(
                f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {dest.name}\n"
            )
    manifest = "".join(sorted(sums)).encode()
    (output / "SHA256SUMS").write_bytes(manifest)
    return hashlib.sha256(manifest).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--assemble", type=Path, metavar="INBOX")
    args = parser.parse_args()
    ver = version(ROOT, args.tag)
    if args.assemble:
        print("manifest=" + assemble(args.assemble, Path("verified"), ver))
    else:
        matrix = [{"platform": p, "os": runner} for p, runner in RUNNERS.items()]
        print(f"version={ver}")
        print("matrix=" + json.dumps({"include": matrix}))


if __name__ == "__main__":
    main()
