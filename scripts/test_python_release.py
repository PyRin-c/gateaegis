"""Check release gating and reject missing or substituted Python artifacts."""

import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from python_release import RUNNERS, assemble, check_distribution, version

VER = "0.1.0a1"
BASE = "gateaegis-" + VER
META = f"Name: gateaegis\nVersion: {VER}\n".encode()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.inbox = self.root / "inbox"
        self.out = self.root / "verified"

    def versions(self, rust, py):
        (self.root / "python").mkdir(exist_ok=True)
        (self.root / "Cargo.toml").write_text(f'workspace.package.version = "{rust}"')
        (self.root / "python/Cargo.toml").write_text(f'package.version = "{rust}"')
        (self.root / "pyproject.toml").write_text(
            f'project.name = "gateaegis"\nproject.version = "{py}"'
        )

    def test_tag_and_metadata(self):
        for cargo, py in (
            ("0.1.0-alpha.1", VER),
            ("1.2.3-beta.4", "1.2.3b4"),
            ("1.2.3-rc.2", "1.2.3rc2"),
            ("1.2.3", "1.2.3"),
        ):
            with self.subTest(py=py):
                self.versions(cargo, py)
                self.assertEqual(version(self.root, "pypi-v" + py), py)
                for bad in ("v" + py, "pypi-v0.0.0", "pypi-v" + py + "-extra"):
                    with self.assertRaises(ValueError):
                        version(self.root, bad)
        self.versions("1.2.3", "1.2.4")
        with self.assertRaises(ValueError):
            version(self.root, None)
        self.versions("1.2.3", "1.2.3")
        (self.root / "python/Cargo.toml").write_text('package.version="1.2.4"')
        with self.assertRaises(ValueError):
            version(self.root, None)

    def wheel(self, platform, metadata=META, internal=None, extension=True):
        tag = (
            platform.replace("manylinux_", "manylinux_2_28_")
            .replace("musllinux_", "musllinux_1_2_")
            .replace("macosx_", "macosx_11_0_")
        )
        folder = self.inbox / f"python-dist-{platform}"
        folder.mkdir(parents=True, exist_ok=True)
        file = folder / f"{BASE}-cp311-abi3-{tag}.whl"
        with zipfile.ZipFile(file, "w") as z:
            z.writestr(f"{BASE}.dist-info/METADATA", metadata)
            z.writestr(
                f"{BASE}.dist-info/WHEEL", f"Tag: cp311-abi3-{internal or tag}\n"
            )
            cli = "gateaegis.exe" if platform == "win_amd64" else "gateaegis"
            z.writestr(f"{BASE}.data/scripts/{cli}", b"cli")
            if extension:
                native = "_native.pyd" if platform == "win_amd64" else "_native.abi3.so"
                z.writestr(f"gateaegis/{native}", b"extension")
        return file

    def packages(self):
        source = self.inbox / "python-dist-sdist"
        source.mkdir(parents=True)
        with tarfile.open(source / f"{BASE}.tar.gz", "w:gz") as archive:
            for name in (
                "PKG-INFO",
                "pyproject.toml",
                "Cargo.lock",
                "python/Cargo.lock",
                "python/gateaegis/__init__.py",
                "LICENSE",
                "crates/gateaegis/LICENSE-webpki-roots",
            ):
                info = tarfile.TarInfo(f"{BASE}/{name}")
                info.size = len(META)
                archive.addfile(info, io.BytesIO(META))
        for platform in RUNNERS:
            self.wheel(platform)

    def test_exact_package_set(self):
        self.packages()
        digest = assemble(self.inbox, self.out, VER)
        self.assertEqual(len(digest), 64)
        self.assertEqual(len(list(self.out.glob("*.whl"))), 7)
        self.assertEqual(len((self.out / "SHA256SUMS").read_text().splitlines()), 8)

    def test_missing_or_extra(self):
        self.packages()
        file = self.wheel("win_amd64")
        (file.parent / "extra").touch()
        with self.assertRaises(ValueError):
            assemble(self.inbox, self.out, VER)
        file.parent.rename(self.inbox / "unexpected")
        with self.assertRaises(ValueError):
            assemble(self.inbox, self.root / "other", VER)

    def test_wrong_architecture_version_or_internal_tag(self):
        with self.assertRaises(ValueError):
            check_distribution(self.wheel("manylinux_x86_64"), "manylinux_aarch64", VER)
        with self.assertRaises(ValueError):
            check_distribution(
                self.wheel("win_amd64", b"Version: 2.0.0\n"), "win_amd64", VER
            )
        with self.assertRaises(ValueError):
            check_distribution(
                self.wheel("win_amd64", internal="linux_x86_64"), "win_amd64", VER
            )

    def test_cli_only_wheel_is_not_a_python_release(self):
        with self.assertRaisesRegex(ValueError, "_native"):
            check_distribution(
                self.wheel("win_amd64", extension=False), "win_amd64", VER
            )


if __name__ == "__main__":
    unittest.main()
