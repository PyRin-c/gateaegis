"""Focused tests for the standard-library release SBOM generator."""

from __future__ import annotations

import json
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from release_sbom import build_bom, generate, parse_tree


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
            archive.write_bytes(b"fixture")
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
            self.assertEqual(len(bom["components"]), 2)
            self.assertEqual(bom["components"][0]["hashes"][0]["alg"], "SHA-256")
            props = {item["name"]: item["value"] for item in bom["metadata"]["component"]["properties"]}
            self.assertEqual(props["gateaegis:target"], "x86_64-pc-windows-msvc")
            self.assertEqual(len(bom["dependencies"]), 3)
            self.assertEqual(bom["components"][0]["licenses"], [{"expression": "MIT OR Apache-2.0"}])
            self.assertEqual(
                bom["metadata"]["component"]["hashes"][0]["content"],
                hashlib.sha256(b"fixture").hexdigest(),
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
    def test_generate_writes_json_without_overwriting_archive(self, cargo):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            archive = directory / "gateaegis-v0.1.0-alpha.1-x86_64-pc-windows-msvc.zip"
            archive.write_bytes(b"x")
            output = directory / "out.json"
            (directory / "Cargo.lock").write_text(LOCK, encoding="utf-8")
            generate(
                target="x86_64-pc-windows-msvc",
                archive=archive,
                output=output,
                repo_root=directory,
            )
            self.assertEqual(json.loads(output.read_text())["specVersion"], "1.6")
            self.assertEqual(cargo.call_count, 1)


if __name__ == "__main__":
    unittest.main()
