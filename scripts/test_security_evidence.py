"""Exercise evidence matching without invoking Cargo again."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from security_evidence import REQUIREMENTS, assess, load_requirements


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.records = load_requirements()
        self.names = sorted({
            ref.partition("::")[2] for item in self.records if item["verification"] == "cargo-tests"
            for ref in item["tests"]
        })
        self.log = "\n".join(f"test {name} ... ok" for name in self.names)
        self.summary = (
            f"\ntest result: ok. {len(self.names)} passed; 0 failed; 0 ignored; "
            "0 measured; 0 filtered out; finished in 0.02s\n"
        )

    def test_only_executed_requirements_pass(self):
        log = self.log.replace("... ok", "... \x1b[32mok\x1b[0m") + self.summary
        result = assess(self.records, log, 0, 0)
        self.assertTrue(result["ci_checks_passed"])
        by_id = {r["id"]: r["result"] for r in result["requirements"]}
        self.assertEqual(by_id["SEC-007"], "requires-tag-verification")
        self.assertEqual(by_id["SEC-009"], "passed")
        self.assertEqual(by_id["SEC-010"], "passed")
        self.assertEqual(by_id["SEC-011"], "passed")
        self.assertEqual(by_id["SEC-012"], "passed")
        self.assertEqual(by_id["SEC-013"], "passed")
        self.assertEqual(by_id["SEC-014"], "passed")
        self.assertEqual(by_id["SEC-015"], "passed")
        self.assertEqual(by_id["SEC-016"], "passed")
        self.assertEqual(sum(s == "passed" for s in by_id.values()), len(self.records) - 1)

    def test_integrated_controls_are_required_in_the_register(self):
        source = REQUIREMENTS.read_text(encoding="utf-8")
        prefix, *sections = source.split("[[requirements]]")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "requirements.toml"
            for control in ("SEC-014", "SEC-015", "SEC-016"):
                with self.subTest(control=control):
                    retained = [section for section in sections if f'id = "{control}"' not in section]
                    path.write_text("[[requirements]]".join([prefix, *retained]), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "missing required security control"):
                        load_requirements(path)

    def test_nginx_migration_requires_both_cli_and_runtime_evidence(self):
        migration = next(item for item in self.records if item["id"] == "SEC-013")
        for suite in ("nginx_security_cli.rs", "nginx_policy_migration.rs"):
            with self.subTest(suite=suite):
                reference = next(ref for ref in migration["tests"] if suite in ref)
                name = reference.partition("::")[2]
                log = self.log.replace(f"test {name} ... ok", f"test {name} ... FAILED")
                result = assess(self.records, log + self.summary, 0, 0)
                observed = next(item for item in result["requirements"] if item["id"] == "SEC-013")
                self.assertEqual(observed["result"], "failed")
                self.assertFalse(result["ci_checks_passed"])

    def test_fleet_integrity_requires_each_runtime_and_controller_check(self):
        control = next(item for item in self.records if item["id"] == "SEC-014")
        self.assertLessEqual({
            "local_reload_audit_distinguishes_rejection_from_failed_completion",
            "local_rejected_reload_with_failed_completion_reports_unpublished_generation",
            "local_reload_audit_links_generations_and_tls_refresh_keeps_toml_identity",
            "audited_memory_reload_cancelled_during_intent_does_not_publish",
            "unsigned_settled_restart_rebinds_current_and_legacy_journals",
            "interrupted_rollback_resumes_staging_and_lost_reply_but_refuses_disk_drift",
            "mixed_fleet_cli_requires_legacy_opt_ins_and_keeps_unverified_status",
            "fleet_status_expires_stopped_watchers_and_recovers_after_reobservation",
            "late_canary_probe_failure_rolls_back_issued_nodes_before_next_wave",
            "expired_canary_holds_later_waves_and_requires_a_new_observation",
            "lost_observation_takes_priority_over_readiness_rollback",
        }, {ref.rsplit("::", 1)[-1] for ref in control["tests"]})
        for reference in control["tests"]:
            name = reference.partition("::")[2]
            with self.subTest(test=name):
                log = self.log.replace(f"test {name} ... ok", "")
                result = assess(self.records, log + self.summary, 0, 0)
                observed = next(item for item in result["requirements"] if item["id"] == "SEC-014")
                self.assertEqual(observed["result"], "failed")
                self.assertFalse(result["ci_checks_passed"])

    def test_signed_policy_evidence_requires_the_fleet_refusal_case(self):
        control = next(row for row in self.records if row["id"] == "SEC-010")
        full_name = next(ref.partition("::")[2] for ref in control["tests"]
                         if ref.endswith("signed_fleet_refusal_restores_disk_and_reports_active_policy"))
        log = self.log.replace(f"test {full_name} ... ok", "")
        result = assess(self.records, log + self.summary, 0, 0)
        self.assertFalse(result["ci_checks_passed"])
        verified = next(row for row in result["requirements"] if row["id"] == "SEC-010")
        self.assertEqual(verified["result"], "failed")

    def test_preset_requirement_needs_every_mapped_test(self):
        preset = next(item for item in self.records if item["id"] == "SEC-011")
        for ref in preset["tests"]:
            with self.subTest(test=ref):
                name = ref.partition("::")[2]
                log = self.log.replace(f"test {name} ... ok", "") + self.summary
                result = assess(self.records, log, 0, 0)
                self.assertFalse(result["ci_checks_passed"])
                self.assertEqual(next(r for r in result["requirements"] if r["id"] == "SEC-011")["result"], "failed")

    def test_audit_lifecycle_requires_cli_and_storage_evidence(self):
        audit = next(record for record in self.records if record["id"] == "SEC-012")
        for reference in audit["tests"]:
            name = reference.partition("::")[2]
            with self.subTest(test=name):
                log = self.log.replace(f"test {name} ... ok", "") + self.summary
                result = assess(self.records, log, 0, 0)
                self.assertFalse(result["ci_checks_passed"])
                check = next(row for row in result["requirements"] if row["id"] == "SEC-012")
                self.assertEqual(check["result"], "failed")

    def test_missing_duplicate_ignored_or_different_module_fails(self):
        name = self.names[0]
        for change in ("", f"test other::{name} ... ok", f"test {name} ... ignored",
                       f"test {name} ... FAILED", f"test {name} ... ok\ntest {name} ... ok"):
            with self.subTest(replacement=change):
                log = self.log.replace(f"test {name} ... ok", change) + self.summary
                self.assertFalse(assess(self.records, log, 0, 0)["ci_checks_passed"])

    def test_audit_delivery_requires_live_storage_and_https_evidence(self):
        delivery = next(record for record in self.records if record["id"] == "SEC-016")
        names = {reference.rsplit("::", 1)[-1] for reference in delivery["tests"]}
        self.assertTrue({
            "delivery_checkpoint_retry_is_bounded_and_preserves_faults",
            "delivery_checks_live_checkpoints_without_rotation",
            "delivery_clears_spool_full_when_cleanup_makes_room",
            "delivery_backoff_resets_with_deferred_notifications",
            "audit_delivery_migrates_oversized_legacy_startup_history",
            "audit_delivery_reuses_credentials_within_poll_and_reloads_them_between_polls",
        }.issubset(names))
        for reference in delivery["tests"]:
            name = reference.partition("::")[2]
            with self.subTest(test=name):
                log = self.log.replace(f"test {name} ... ok", f"test {name} ... ignored")
                result = assess(self.records, log + self.summary, 0, 0)
                self.assertFalse(result["ci_checks_passed"])
                check = next(row for row in result["requirements"] if row["id"] == "SEC-016")
                self.assertEqual(check["result"], "failed")

    def test_command_failure_is_preserved(self):
        for cargo, policy in [(101, 0), (0, 1)]:
            result = assess(self.records, self.log + self.summary, cargo, policy)
            self.assertFalse(result["ci_checks_passed"])
            if policy:
                policy_result = next(row for row in result["requirements"] if row["id"] == "SEC-006")
                self.assertEqual(policy_result["result"], "failed")

    def test_empty_or_incomplete_suite_fails(self):
        for summary in ["", self.summary.replace("0 ignored", "1 ignored"),
                        self.summary.replace("0 filtered", "1 filtered"), self.summary.replace("ok.", "FAILED.")]:
            with self.subTest(summary=summary):
                self.assertFalse(assess(self.records, self.log + summary, 0, 0)["ci_checks_passed"])

    def test_nginx_parity_requires_every_live_comparison_result(self):
        parity = next(item for item in self.records if item["id"] == "SEC-015")
        self.assertLessEqual({
            "nginx_parity_compares_complete_bodies_across_transfer_framing",
            "nginx_parity_preserves_representation_length_for_head_and_not_modified",
            "nginx_parity_distinguishes_unused_allowances_and_empty_header_values",
            "nginx_parity_compares_cipher_suite_and_key_exchange_independently",
        }, {ref.rsplit("::", 1)[-1] for ref in parity["tests"]})
        complete = assess(self.records, self.log + self.summary, 0, 0)
        self.assertEqual(next(row for row in complete["requirements"] if row["id"] == "SEC-015")["result"], "passed")
        for reference in parity["tests"]:
            name = reference.partition("::")[2]
            entry = f"test {name} ... ok"
            for replacement in ("", f"test {name} ... ignored"):
                with self.subTest(name=name, replacement=replacement):
                    log = self.log.replace(entry, replacement)
                    result = assess(self.records, log + self.summary, 0, 0)
                    self.assertFalse(result["ci_checks_passed"])
                    observed = next(row for row in result["requirements"] if row["id"] == "SEC-015")
                    self.assertEqual(observed["result"], "failed")


if __name__ == "__main__":
    unittest.main()
