import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import inference_manifest as manifest


class InferenceManifestTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.base = Path(workspace.name)
        self.root = self.base / "runtime"
        self.root.mkdir()
        self.tokenizer = self.root / "tokenizer.json"
        self.tokenizer.write_bytes(b"deployment tokenizer")
        (self.root / "nested").mkdir()
        self.template = self.root / "nested" / "template.jinja"
        self.template.write_bytes(b"deployment template")
        self.inventory = self.base / "inventory.json"
        self.output = self.base / "manifest.json"
        self.entries = [
            {
                "role": "tokenizer",
                "path": "tokenizer.json",
                "source": "huggingface/example/model",
                "revision": "git:" + "a" * 40,
            },
            {
                "role": "template",
                "path": "nested/template.jinja",
                "source": "registry/example/template",
                "revision": "sha256:" + "b" * 64,
            },
        ]
        self.write_inventory()

    def write_inventory(self):
        self.inventory.write_text(json.dumps({"version": 1, "artifacts": self.entries}), encoding="utf-8")

    def create(self):
        return manifest.create_manifest(self.root, self.inventory, self.output)

    def verify(self, anchor):
        return manifest.verify_manifest(self.root, self.output, anchor)

    def test_exact_files_and_manifest_bytes_are_verified(self):
        anchor = self.create()
        document = self.output.read_bytes()
        self.assertEqual(hashlib.sha256(document).hexdigest(), anchor)
        self.assertEqual(self.verify(anchor), 2)
        self.assertNotIn(str(self.base).encode(), document)
        self.assertNotIn(b"deployment tokenizer", document)
        self.assertNotIn(b"deployment template", document)
        self.assertEqual(
            json.loads(document)["artifacts"][0]["sha256"],
            hashlib.sha256(self.tokenizer.read_bytes()).hexdigest(),
        )
        with self.assertRaisesRegex(manifest.ManifestError, "create a new manifest"):
            self.create()
        self.template.write_bytes(b"modified template")
        with self.assertRaisesRegex(manifest.ManifestError, "artifact 2.*does not match"):
            self.verify(anchor)

    def test_metadata_tampering_fails_even_when_artifacts_unchanged(self):
        anchor = self.create()
        document = self.output.read_bytes().replace(b"huggingface", b"new-registry")
        self.output.write_bytes(document)
        with self.assertRaisesRegex(manifest.ManifestError, "manifest SHA-256.*trusted digest"):
            self.verify(anchor)
        with self.assertRaisesRegex(manifest.ManifestError, "lowercase SHA-256"):
            self.verify("not-an-external-digest")

    def test_rejects_duplicates_unsafe_paths_and_unpinned_sources(self):
        original = self.entries[1].copy()
        invalid_fields = [
            ("path", "TOKENIZER.JSON"),
            ("path", "../outside.json"),
            ("path", "nested/./template.jinja"),
            ("path", "nested\\template.jinja"),
            ("path", "C:/outside.json"),
            ("path", "//system/share/file"),
            ("path", "nested/con.json"),
            ("path", "nested/template.jinja:stream"),
            ("source", "https://user:password@example.org/project"),
            ("revision", "latest"),
            ("role", "secret"),
        ]
        for field, value in invalid_fields:
            with self.subTest(field=field, value=value):
                self.entries[1] = {**original, field: value}
                self.write_inventory()
                with self.assertRaises(manifest.ManifestError):
                    self.create()
                self.assertFalse(self.output.exists())
        self.inventory.write_bytes(b'{"version":1,"version":1,"artifacts":[]}')
        with self.assertRaisesRegex(manifest.ManifestError, "duplicate JSON field"):
            self.create()

    def test_rejects_symbolic_links_to_files_directories_and_root(self):
        outside = self.base / "outside"
        outside.mkdir()
        external_artifact = outside / "external.json"
        external_artifact.write_bytes(b"outside deployment")
        leaf = self.root / "leaf.json"
        alias = self.root / "alias"
        root_alias = self.base / "root-alias"
        try:
            leaf.symlink_to(external_artifact)
            alias.symlink_to(outside, target_is_directory=True)
            root_alias.symlink_to(self.root, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symbolic links unavailable ({error.winerror if sys.platform == 'win32' else error.errno})")
        for relative in ("leaf.json", "alias/external.json"):
            with self.subTest(relative=relative):
                self.entries[0]["path"] = relative
                self.write_inventory()
                with self.assertRaises(manifest.ManifestError):
                    self.create()
        self.entries[0]["path"] = "tokenizer.json"
        self.write_inventory()
        with self.assertRaisesRegex(manifest.ManifestError, "real directory"):
            manifest.create_manifest(root_alias, self.inventory, self.output)

    def test_rejects_repeated_physical_artifact(self):
        alias = self.root / "alias.json"
        try:
            os.link(self.tokenizer, alias)
        except OSError:
            self.skipTest("hard links unavailable")
        self.entries[1]["path"] = "alias.json"
        self.write_inventory()
        with self.assertRaisesRegex(manifest.ManifestError, "duplicate physical artifact"):
            self.create()

    def test_bounds_inventory_file_artifact_file_and_total_size(self):
        with patch.object(manifest, "MAX_MANIFEST_BYTES", 64):
            with self.assertRaisesRegex(manifest.ManifestError, "inventory exceeds"):
                self.create()
        with patch.object(manifest, "MAX_ARTIFACT_BYTES", 5):
            with self.assertRaisesRegex(manifest.ManifestError, "artifact 1.*size limit"):
                self.create()
        with patch.object(manifest, "MAX_TOTAL_BYTES", self.tokenizer.stat().st_size + 1):
            with self.assertRaisesRegex(manifest.ManifestError, "artifact 2.*size limit"):
                self.create()

    def test_cli_creates_and_requires_a_trusted_anchor(self):
        script = Path(manifest.__file__)
        create = subprocess.run(
            [sys.executable, script, "create", "--root", self.root, "--inventory", self.inventory, "--output", self.output],
            capture_output=True,
            check=True,
            text=True,
        )
        self.assertRegex(create.stdout.strip(), r"^[0-9a-f]{64}$")
        command = [sys.executable, script, "verify", "--root", self.root, "--manifest", self.output, "--expected-sha256"]
        verified = subprocess.run([*command, create.stdout.strip()], capture_output=True, check=True, text=True)
        self.assertEqual(verified.stdout.strip(), "Verified 2 deployment artifact(s).")
        rejected = subprocess.run([*command, "0" * 64], capture_output=True, check=False, text=True)
        self.assertEqual(rejected.returncode, 1)
        self.assertNotIn(str(self.base), rejected.stderr)


if __name__ == "__main__":
    unittest.main()
