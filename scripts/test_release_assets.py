"""Check archive/sidecar binding and exact membership of the publication set."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from release_assets import manifest
from release_sbom import build_bom
from test_release_sbom import LOCK, TREE, write_archive


class ReleaseAssetsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        lock = root / "Cargo.lock"
        lock.write_text(LOCK, encoding="utf-8")
        self.directory = root / "dist"
        self.directory.mkdir()
        self.version = "0.1.0-alpha.1"
        self.targets = [
            {"target": "x86_64-pc-windows-msvc", "archive": "zip"},
            {"target": "aarch64-apple-darwin", "archive": "tar.gz"},
        ]
        for row in self.targets:
            name = f"gateaegis-v{self.version}-{row['target']}.{row['archive']}"
            archive = self.directory / name
            write_archive(archive)
            bom = build_bom(target=row["target"], archive=archive, lock_path=lock, tree_output=TREE)
            (self.directory / (name + ".cdx.json")).write_text(json.dumps(bom), encoding="utf-8")
        self.archive = archive
        self.sidecar = self.directory / (name + ".cdx.json")

    def test_all_and_only_the_expected_files_are_hashed(self):
        output = manifest(self.directory, self.version, self.targets)
        expected = {f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in self.directory.iterdir()}
        self.assertEqual(set(output.splitlines()), expected)
        self.assertEqual(len(output.splitlines()), 4)

    def test_missing_or_unexpected_files_fail(self):
        additional = self.directory / ".extra"
        additional.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            manifest(self.directory, self.version, self.targets)
        additional.unlink()
        self.sidecar.unlink()
        with self.assertRaises(ValueError):
            manifest(self.directory, self.version, self.targets)

    def test_changed_archive_or_wrong_target_fails(self):
        original = self.archive.read_bytes()
        for data in (b"", b"changed"):
            self.archive.write_bytes(data)
            with self.assertRaises(ValueError):
                manifest(self.directory, self.version, self.targets)
        self.archive.write_bytes(original)
        bom = json.loads(self.sidecar.read_bytes())
        bom["metadata"]["component"]["properties"][0]["value"] = "wrong-target"
        self.sidecar.write_text(json.dumps(bom), encoding="utf-8")
        with self.assertRaises(ValueError):
            manifest(self.directory, self.version, self.targets)


if __name__ == "__main__":
    unittest.main()
