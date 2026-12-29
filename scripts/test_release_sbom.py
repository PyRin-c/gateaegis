"""Focused tests for the standard-library release SBOM generator."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from release_sbom import INFERENCE_FILES, build_bom, generate, parse_tree


TREE = """\
0|gateaegis v0.1.0-alpha.1 (C:\\work\\crates\\gateaegis)|Apache-2.0
1|gateaegis-core v0.1.0-alpha.1 (C:\\work\\crates\\gateaegis-core)|Apache-2.0
2|bytes v1.12.2|MIT/Apache-2.0
2|bytes v1.12.2|MIT/Apache-2.0 (*)
1|gateaegis-core v0.1.0-alpha.1|Apache-2.0 (*)
"""

LOCK = """\
version = 4

[[package]]
name = "gateaegis"
version = "0.1.0-alpha.1"

[[package]]
name = "gateaegis-core"
version = "0.1.0-alpha.1"

[[package]]
name = "bytes"
version = "1.12.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"""

WINDOWS = "x86_64-pc-windows-msvc"
UNIX = "x86_64-unknown-linux-gnu"
DISTRIBUTIONS = ((WINDOWS, "zip"), (UNIX, "tar.gz"))
MANIFEST = "scripts/inference_manifest.py"


def write_archive(archive, files=None):
    if files is None:
        files = {path: f"fixture file {path}\n".encode() for path in sorted(INFERENCE_FILES)}
        files["README.md"] = b"distribution readme\n"
    extension = "zip" if archive.suffix == ".zip" else "tar.gz"
    root = archive.name.removesuffix(f".{extension}")
    if extension == "zip":
        with zipfile.ZipFile(archive, "w") as package:
            for name, content in files.items():
                package.writestr(f"{root}/{name}", content)
    else:
        with tarfile.open(archive, "w:gz") as package:
            for name, content in files.items():
                entry = tarfile.TarInfo(f"{root}/{name}")
                entry.size = len(content)
                package.addfile(entry, io.BytesIO(content))
    return files


class ReleaseSbomTests(unittest.TestCase):
    def test_parse_tree_deduplicates_nodes_and_keeps_edges(self):
        root, graph, licenses = parse_tree(TREE)
        self.assertEqual(licenses[root], "Apache-2.0")
        self.assertEqual(root, ("gateaegis", "0.1.0-alpha.1"))
        self.assertEqual(len(graph), 3)
        self.assertEqual(graph[root], {("gateaegis-core", "0.1.0-alpha.1")})
        self.assertEqual(graph[("gateaegis-core", "0.1.0-alpha.1")], {("bytes", "1.12.2")})

    def test_parse_tree_rejects_a_skipped_depth(self):
        with self.assertRaises(ValueError):
            parse_tree("0|gateaegis v0.1.0-alpha.1|MIT\n2|bytes v1.12.2|MIT\n")

    def test_build_bom_contains_hashes_metadata_and_no_path(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            archive = directory / "gateaegis-v0.1.0-alpha.1-x86_64-pc-windows-msvc.zip"
            write_archive(archive)
            lock = directory / "Cargo.lock"
            lock.write_text(LOCK, encoding="utf-8")
            bom = build_bom(
                target="x86_64-pc-windows-msvc",
                archive=archive,
                lock_path=lock,
                tree_output=TREE,
            )
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["specVersion"], "1.6")
            self.assertEqual(sum(item["type"] == "library" for item in bom["components"]), 2)
            self.assertEqual(bom["components"][0]["hashes"][0]["alg"], "SHA-256")
            props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
            self.assertEqual(props["gateaegis:target"], "x86_64-pc-windows-msvc")
            self.assertEqual(len(bom["dependencies"]), 3)
            self.assertEqual(bom["components"][0]["licenses"], [{"expression": "MIT OR Apache-2.0"}])
            self.assertEqual(
                bom["metadata"]["component"]["hashes"][0]["content"],
                hashlib.sha256(archive.read_bytes()).hexdigest(),
            )
            encoded = json.dumps(bom)
            self.assertNotIn("C:\\\\", encoded)
            self.assertNotIn("C:/", encoded)

    def test_invalid_target_archive_and_unlocked_package_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            archive = directory / "gateaegis-v0.1.0-alpha.1-x86_64-unknown-linux-gnu.tar.gz"
            archive.write_bytes(b"x")
            lock = directory / "Cargo.lock"
            lock.write_text(LOCK, encoding="utf-8")
            for target in ("wasm32-unknown-unknown", "x86_64-unknown-linux-gnu"):
                if target == "x86_64-unknown-linux-gnu":
                    tree = TREE.replace("bytes v1.12.2", "missing v9.0.0")
                    with self.assertRaises(ValueError):
                        build_bom(target=target, archive=archive, lock_path=lock, tree_output=tree)
                else:
                    with self.assertRaises(ValueError):
                        build_bom(target=target, archive=archive, lock_path=lock, tree_output=TREE)

    @patch("release_sbom.cargo_tree", return_value=TREE)
    def test_generate_hashes_distributed_bytes_in_each_archive_format(self, cargo):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "Cargo.lock").write_text(LOCK, encoding="utf-8")
            for target, extension in DISTRIBUTIONS:
                with self.subTest(extension=extension):
                    archive = directory / f"gateaegis-v0.1.0-alpha.1-{target}.{extension}"
                    files = write_archive(archive)
                    original = archive.read_bytes()
                    output = directory / f"{target}.json"
                    generate(target=target, archive=archive, output=output, repo_root=directory)
                    bom = json.loads(output.read_text(encoding="utf-8"))
                    self.assertEqual(bom["specVersion"], "1.6")
                    self.assertEqual(archive.read_bytes(), original)
                    components = {
                        item["name"]: item for item in bom["components"] if item["type"] == "file"
                    }
                    self.assertEqual(components.keys(), files.keys())
                    for name, data in files.items():
                        self.assertEqual(components[name]["bom-ref"], f"file:{name}")
                        self.assertEqual(components[name]["hashes"], [
                            {"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}
                        ])
            self.assertEqual(cargo.call_count, len(DISTRIBUTIONS))

    @patch("release_sbom.cargo_tree", return_value=TREE)
    def test_generate_requires_every_inference_file_in_each_archive_format(self, _cargo):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / "Cargo.lock").write_text(LOCK, encoding="utf-8")
            for target, extension in DISTRIBUTIONS:
                with self.subTest(extension=extension):
                    archive = directory / f"gateaegis-v0.1.0-alpha.1-{target}.{extension}"
                    files = {name: b"content" for name in INFERENCE_FILES if name != MANIFEST}
                    write_archive(archive, files)
                    output = directory / f"{target}.json"
                    with self.assertRaisesRegex(ValueError, MANIFEST):
                        generate(target=target, archive=archive, output=output, repo_root=directory)
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
