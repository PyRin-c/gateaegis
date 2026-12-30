#!/usr/bin/env python3
"""Capture or compare the exact Windows checkout bytes from WSL."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess


AUDIT = PurePosixPath("docs/nginx-compatibility/final-audit")


def git_executable(source):
    for name in ("git", "git.exe"):
        executable = shutil.which(name)
        if executable and subprocess.run([executable, "rev-parse", "--show-toplevel"], cwd=source,
                                         capture_output=True).returncode == 0:
            return executable
    raise RuntimeError("Git cannot open this checkout from the current environment")


def snapshot(source, destination=None):
    executable = git_executable(source)

    def git(*args):
        return subprocess.check_output([executable, *args], cwd=source)

    head = git("rev-parse", "HEAD").decode().strip()
    paths = git("ls-files", "-z", "-c", "-o", "--exclude-standard")
    index = git("ls-files", "--stage", "-z")
    modes = {}
    for record in index.split(b"\0")[:-1]:
        metadata, name = record.split(b"\t", 1)
        mode, _, stage = metadata.split()
        if stage != b"0" or mode not in {b"100644", b"100755"}:
            raise ValueError(f"Unsupported index entry: {name!r}, {mode!r}, {stage!r}")
        modes[name.decode()] = mode.decode()
    entries = {}
    for name in sorted(set(paths.decode().split("\0")) - {""}):
        relative = PurePosixPath(name)
        if relative.parent == AUDIT and (relative.name == "acceptance_ja.md" or relative.name.startswith("acceptance-")):
            continue
        original = source / relative
        if not original.exists() and name in modes:
            continue  # A tracked file deleted in the working tree stays deleted.
        if original.is_symlink() or not original.is_file():
            raise ValueError(f"Unexpected checkout entry: {name}")
        content = original.read_bytes()
        mode = modes.get(name, "100644")
        entries[name] = [hashlib.sha256(content).hexdigest(), len(content), mode]
        if destination is not None:
            copied = destination / relative
            copied.parent.mkdir(parents=True, exist_ok=True)
            copied.write_bytes(content)
            copied.chmod(int(mode[-3:], 8))
    if head != git("rev-parse", "HEAD").decode().strip():
        raise RuntimeError("HEAD changed during capture")
    return {"head": head, "files": entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("manifest", type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--copy", type=Path, metavar="NEW_DIRECTORY")
    group.add_argument("--check", action="store_true")
    parser.add_argument("--verify-copy", type=Path, metavar="EXISTING_DIRECTORY")
    args = parser.parse_args()

    if args.copy is not None:
        args.copy.mkdir()
        current = snapshot(args.source, args.copy)
        args.manifest.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        expected = current
    else:
        expected = json.loads(args.manifest.read_text(encoding="utf-8"))
    current = snapshot(args.source)
    differences = [name for name in sorted(expected["files"].keys() | current["files"].keys())
                   if expected["files"].get(name) != current["files"].get(name)]
    copied_changes = []
    verify = args.copy or args.verify_copy
    if verify is not None:
        for name, (sha256, size, mode) in expected["files"].items():
            copied = verify / name
            if (not copied.is_file() or copied.stat().st_size != size
                    or copied.stat().st_mode & 0o777 != int(mode[-3:], 8)
                    or hashlib.sha256(copied.read_bytes()).hexdigest() != sha256):
                copied_changes.append(name)
    print(json.dumps({"head": current["head"], "files": len(current["files"]),
                      "head_matches": expected["head"] == current["head"], "changed": differences,
                      "copy_changed": copied_changes if verify is not None else None},
                     ensure_ascii=False))
    return int(bool(differences or copied_changes) or expected["head"] != current["head"])


if __name__ == "__main__":
    raise SystemExit(main())
