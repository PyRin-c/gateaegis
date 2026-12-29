#!/usr/bin/env python3
"""Create and verify digest-pinned inventories of deployed inference artifacts."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys


VERSION = 1
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ARTIFACTS = 256
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
MAX_TOTAL_BYTES = 4 * MAX_ARTIFACT_BYTES
ROLES = {"tokenizer", "template", "model_mapping", "pricing", "policy", "plugin"}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
REVISION = re.compile(r"(?:git:(?:[0-9a-f]{40}|[0-9a-f]{64})|sha256:[0-9a-f]{64})\Z")
SOURCE_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*\Z")
PATH_PART = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
WINDOWS_DEVICES = {"aux", "con", "nul", "prn"} | {
    f"{device}{number}" for device in ("com", "lpt") for number in range(10)
}
DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)


class ManifestError(ValueError):
    """Invalid inventory, manifest, or artifact deployment."""


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("duplicate JSON field")
        result[key] = value
    return result


def _read_metadata(path):
    try:
        info = path.lstat()
        if _is_link(info) or not stat.S_ISREG(info.st_mode):
            raise ManifestError("manifest or inventory must be a regular file")
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | FILE_FLAGS)) as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                raise ManifestError("manifest or inventory changed while opening it")
            data = stream.read(MAX_MANIFEST_BYTES + 1)
    except OSError:
        raise ManifestError("could not read the manifest or inventory") from None
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest or inventory exceeds the size limit")
    return data


def _path_parts(path):
    if not isinstance(path, str) or len(path) > 512:
        raise ManifestError("invalid relative artifact path")
    parts = path.split("/")
    if any(
        not PATH_PART.fullmatch(part)
        or part.endswith(".")
        or part.split(".", 1)[0].casefold() in WINDOWS_DEVICES
        for part in parts
    ):
        raise ManifestError("invalid relative artifact path")
    return parts


def _artifact_entries(raw, *, include_digest):
    try:
        inventory = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except ManifestError:
        raise
    except (ValueError, RecursionError):
        raise ManifestError("manifest or inventory must contain UTF-8 JSON") from None
    if (
        not isinstance(inventory, dict)
        or set(inventory) != {"version", "artifacts"}
        or type(inventory["version"]) is not int
        or inventory["version"] != VERSION
    ):
        raise ManifestError("unsupported manifest schema or version")
    artifacts = inventory["artifacts"]
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        raise ManifestError("invalid number of artifacts")
    fields = {"role", "path", "source", "revision"}
    if include_digest:
        fields.add("sha256")
    seen = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != fields:
            raise ManifestError("unexpected or missing artifact fields")
        role = artifact["role"]
        if not isinstance(role, str) or role not in ROLES:
            raise ManifestError("invalid artifact role")
        path = artifact["path"]
        _path_parts(path)
        normalized = path.casefold()
        if normalized in seen:
            raise ManifestError("duplicate artifact path")
        seen.add(normalized)
        source = artifact["source"]
        if not isinstance(source, str) or len(source) > 256 or not SOURCE_ID.fullmatch(source):
            raise ManifestError("source must be a logical identifier of the originating project")
        revision = artifact["revision"]
        if not isinstance(revision, str) or not REVISION.fullmatch(revision):
            raise ManifestError("revision must pin a Git commit or SHA-256 source digest")
        if include_digest and not _is_digest(artifact["sha256"]):
            raise ManifestError("invalid artifact SHA-256 digest")
    return artifacts


def _is_digest(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


@contextmanager
def _deployment_root(root):
    with ExitStack() as resources:
        try:
            info = root.lstat()
            if _is_link(info) or not stat.S_ISDIR(info.st_mode):
                raise ManifestError("deployment root must be a real directory")
            resolved = root.resolve(strict=True)
            directory = None
            if os.open in os.supports_dir_fd:
                directory = os.open(resolved, DIR_FLAGS)
                resources.callback(os.close, directory)
                if not os.path.samestat(info, os.fstat(directory)):
                    raise ManifestError("deployment root changed while opening it")
        except OSError:
            raise ManifestError("could not open deployment root") from None
        yield resolved, directory


def _windows_opened_path(stream):
    import ctypes
    from ctypes import wintypes
    import msvcrt

    final_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    final_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final_path.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = final_path(msvcrt.get_osfhandle(stream.fileno()), buffer, len(buffer), 0)
    if not 0 < length < len(buffer):
        raise ManifestError("could not verify the opened artifact path")
    path = buffer.value
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    return path.removeprefix("\\\\?\\")


@contextmanager
def _open_artifact(root, directory, relative):
    parts = _path_parts(relative)
    with ExitStack() as resources:
        if directory is not None:
            for part in parts[:-1]:
                directory = os.open(part, DIR_FLAGS, dir_fd=directory)
                resources.callback(os.close, directory)
            stream = resources.enter_context(open(
                parts[-1],
                "rb",
                opener=lambda path, flags: os.open(path, flags | FILE_FLAGS, dir_fd=directory),
            ))
        else:
            path = root
            info = root.lstat()
            if _is_link(info) or not stat.S_ISDIR(info.st_mode):
                raise ManifestError("deployment root changed while reading artifacts")
            for part in parts:
                path = path / part
                info = path.lstat()
                if _is_link(info):
                    raise ManifestError("linked artifact paths are forbidden")
            if not stat.S_ISREG(info.st_mode):
                raise ManifestError("artifact must be a regular file")
            stream = resources.enter_context(path.open("rb"))
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise ManifestError("artifact changed while opening it")
            if sys.platform == "win32" and (
                os.path.normcase(_windows_opened_path(stream)) != os.path.normcase(path)
            ):
                raise ManifestError("opened artifact is outside its declared location")
        yield stream


def _hash_artifact(root, directory, path, budget, seen):
    try:
        with _open_artifact(root, directory, path) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ManifestError("artifact must be a regular file")
            identity = before.st_dev, before.st_ino
            if before.st_ino:
                if identity in seen:
                    raise ManifestError("duplicate physical artifact")
                seen.add(identity)
            if before.st_size > budget:
                raise ManifestError("deployed artifacts exceed the size limit")
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > budget:
                    raise ManifestError("deployed artifacts exceed the size limit")
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            if (
                size != before.st_size
                or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns)
            ):
                raise ManifestError("artifact changed while hashing it")
            return digest.hexdigest(), size
    except OSError:
        raise ManifestError("could not open or read the declared artifact without following links") from None


def _inspect_artifacts(root, artifacts, *, verify):
    seen = set()
    budget = MAX_TOTAL_BYTES
    with _deployment_root(root) as (resolved, directory):
        for number, artifact in enumerate(artifacts, start=1):
            try:
                digest, size = _hash_artifact(
                    resolved, directory, artifact["path"], min(budget, MAX_ARTIFACT_BYTES), seen
                )
                if verify and not hmac.compare_digest(digest, artifact["sha256"]):
                    raise ManifestError("SHA-256 does not match the verified manifest")
                artifact["sha256"] = digest
                budget -= size
            except ManifestError as error:
                raise ManifestError(f"artifact {number} ({artifact['role']}): {error}") from None


def create_manifest(root, inventory_path, output):
    """Hash the deployment files, create a new manifest, and return its anchor digest."""
    artifacts = _artifact_entries(_read_metadata(inventory_path), include_digest=False)
    _inspect_artifacts(root, artifacts, verify=False)
    document = {"version": VERSION, "artifacts": artifacts}
    data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("generated manifest exceeds the size limit")
    try:
        with output.open("xb") as stream:
            stream.write(data)
    except OSError:
        raise ManifestError("could not create a new manifest at the output location") from None
    return hashlib.sha256(data).hexdigest()


def verify_manifest(root, manifest_path, expected_sha256):
    """Verify the externally anchored manifest and each deployment file."""
    if not _is_digest(expected_sha256):
        raise ManifestError("expected manifest digest must be a lowercase SHA-256 hex string")
    data = _read_metadata(manifest_path)
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha256):
        raise ManifestError("manifest SHA-256 does not match the trusted digest")
    artifacts = _artifact_entries(data, include_digest=True)
    _inspect_artifacts(root, artifacts, verify=True)
    return len(artifacts)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    create = subcommands.add_parser("create", help="hash the files in a deployment inventory")
    create.add_argument("--root", type=Path, required=True)
    create.add_argument("--inventory", type=Path, required=True)
    create.add_argument("--output", type=Path, required=True)
    verify = subcommands.add_parser("verify", help="verify an independently pinned deployment manifest")
    verify.add_argument("--root", type=Path, required=True)
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--expected-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            print(create_manifest(args.root, args.inventory, args.output))
        else:
            count = verify_manifest(args.root, args.manifest, args.expected_sha256)
            print(f"Verified {count} deployment artifact(s).")
    except ManifestError as error:
        parser.exit(1, f"inference manifest: {error}\n")


if __name__ == "__main__":
    main()
