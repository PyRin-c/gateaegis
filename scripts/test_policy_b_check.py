"""Policy B fixtures use cargo tree --prefix none --format '{p}|{f}'."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from policy_b_check import check_target, check_tree, main


class PolicyBCheckTests(unittest.TestCase):
    def test_package_paths_and_unrelated_features_are_ignored(self):
        tree = (
            "gateaegis v1.0.0 (/tmp/ring)|default\n"
            "string v1.0.0|ring,hazmat\n\n"
            "rsa v0.10.0|encoding,pkcs1v15\n"
            "rsa v0.10.0|encoding,pkcs1v15 (*)\n"
            "macro v1.0.0 (proc-macro)|\n"
        )
        self.assertEqual(check_tree(tree, {"ring"}), (4, []))

    def test_checks_all_versions_and_resolved_feature_sets(self):
        tree = (
            "ring v0.17.0|\n"
            "ring v0.17.0| (*)\n"
            "rsa v0.10.0|encoding\n"
            "rsa v0.10.0|encoding,hazmat (*)\n"
            "quantaegis-ml-kem v0.3.0|std\n"
            "quantaegis-ml-kem v0.3.1|hazmat,std\n"
        )
        self.assertEqual(check_tree(tree, {"ring"}), (4, [
            "banned crate: ring v0.17.0",
            "forbidden feature: quantaegis-ml-kem v0.3.1 / hazmat",
            "forbidden feature: rsa v0.10.0 / hazmat",
        ]))

    def test_empty_or_unrecognizable_output_fails(self):
        for tree in ("", "\n", "garbage", "rsa v0.10.0|encoding\nmalformed", "|hazmat"):
            with self.subTest(tree=tree), self.assertRaises(ValueError):
                check_tree(tree, {"ring"})

    @patch("policy_b_check.subprocess.check_output", return_value="gateaegis v1.0.0|")
    def test_release_uses_normal_and_build_edges_with_default_features(self, cargo):
        target = "x86_64-unknown-linux-musl"
        with redirect_stdout(io.StringIO()):
            self.assertTrue(check_target(target, {"ring"}, release=True))
        cmd = cargo.call_args.args[0]
        self.assertIn("--locked", cmd)
        self.assertIn(target, cmd)
        self.assertIn("normal,build", cmd)
        self.assertNotIn("--all-features", cmd)
        cargo.assert_called_once()
        self.assertNotIn("python/Cargo.toml", cmd)

    @patch("policy_b_check.subprocess.check_output")
    def test_python_lockfile_is_checked_for_each_target(self, cargo):
        target = "x86_64-unknown-linux-gnu"
        cargo.side_effect = ["gateaegis v1.0.0|", "ring v0.17.0|"]
        with (
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            self.assertFalse(check_target(target, {"ring"}, release=False))
        self.assertNotIn("Policy B passed", output.getvalue())
        self.assertIn("python/Cargo.toml", errors.getvalue())
        self.assertIn("banned crate: ring", errors.getvalue())
        cmd = cargo.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--manifest-path") + 1], "python/Cargo.toml")
        self.assertIn("--locked", cmd)
        self.assertIn("--all-features", cmd)
        self.assertIn(target, cmd)

    @patch("sys.argv", ["policy_b_check.py", "--release-target", "unsupported"])
    def test_missing_release_policy_fails(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main()
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
