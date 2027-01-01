"""Exercise the release checks without credentials or a registry connection."""

import unittest

from crates_release import CRATES, check_plan


class CratesReleaseTests(unittest.TestCase):
    def setUp(self):
        self.version = "0.2.0-rc.1"
        self.packages = [
            dict(name=name, version=self.version, publish=["crates-io"], dependencies=[])
            for name in sorted(CRATES)
        ]
        self.dep = dict(name="gateaegis-core", path="../gateaegis-core", req="^" + self.version)
        self.packages[0]["dependencies"].append(self.dep)

    def test_only_exact_release_tags(self):
        check_plan(self.packages, self.version)
        check_plan(self.packages, self.version, "crates-v" + self.version)
        for tag in ("v0.2.0-rc.1", "pypi-v0.2.0rc1", "crates-v0.2.0", ""):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                check_plan(self.packages, self.version, tag)

    def test_workspace_set_and_publication_target(self):
        for packages in (self.packages[1:], self.packages + [dict(name="local")]):
            with self.assertRaises(ValueError):
                check_plan(packages, self.version)
        self.packages[0]["publish"] = []
        with self.assertRaises(ValueError):
            check_plan(self.packages, self.version)

    def test_mismatched_versions_and_private_path(self):
        for req in ("*", "^0.1.0"):
            self.dep["req"] = req
            with self.assertRaises(ValueError):
                check_plan(self.packages, self.version)
        self.dep.update(name="private", req="^" + self.version)
        with self.assertRaises(ValueError):
            check_plan(self.packages, self.version)
        self.dep.update(name="gateaegis-core")
        self.packages[1]["version"] = "0.1.9"
        with self.assertRaises(ValueError):
            check_plan(self.packages, self.version)
