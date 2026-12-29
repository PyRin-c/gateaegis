import doctest
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


module_path = Path(__file__).resolve().parents[1] / "examples" / "inference_kv_adapter.py"
spec = importlib.util.spec_from_file_location("gateaegis_example_inference_kv_adapter", module_path)
adapter = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = adapter
spec.loader.exec_module(adapter)


class InferenceKvAdapterTests(unittest.TestCase):
    def setUp(self):
        self.scope = {"tenant": "team-1", "model": "example/chat", "revision": "r1"}
        self.input = tuple(range(1, 11))
        self.now = 1_000_000_000
        self.first = self.snapshot("127.0.0.1:8000")
        self.second = self.snapshot("[::1]:8000")

    def snapshot(self, endpoint):
        return adapter.ResidentPrefix(
            **self.scope,
            endpoint=endpoint,
            process_start_time_seconds=123.125,
            token_ids=self.input,
            confirmed_at_ns=self.now - 1_000_001,
        )

    def response(self, *snapshots, **overrides):
        options = {
            **self.scope,
            "request_id": "request-123",
            "block_tokens": 2,
            "max_age_ms": 20,
            "resident_prefixes": snapshots,
            "now_ns": self.now,
        }
        return adapter.tokenizer_response(self.input, **{**options, **overrides})

    def test_uses_longest_exact_attested_prefix_and_excludes_final_input_token(self):
        older = replace(self.first, confirmed_at_ns=self.now - 5_000_000)
        shorter = replace(self.first, token_ids=self.input[:6], confirmed_at_ns=self.now)
        false_suffix = replace(self.second, token_ids=self.input[4:])
        aligned = replace(self.second, token_ids=(1, 2, 3, 4, 5, 600, *self.input[6:]))
        response = self.response(older, false_suffix, aligned, shorter, self.first)
        workers = response["kv"]["workers"]
        self.assertEqual(response["input_tokens"], 10)
        self.assertEqual(response["kv"]["tenant"], "team-1")
        self.assertEqual(response["kv"]["revision"], "r1")
        self.assertEqual(response["kv"]["request_id"], "request-123")
        self.assertEqual(workers, [
            {"endpoint": "127.0.0.1:8000", "process_start_time_seconds": 123.125, "cached_tokens": 8, "age_ms": 2},
            {"endpoint": "[::1]:8000", "process_start_time_seconds": 123.125, "cached_tokens": 4, "age_ms": 2},
        ])
        self.assertNotIn("token_ids", json.dumps(response))

    def test_fresh_evidence_is_scoped_to_verified_tenant_model_and_revision(self):
        self.assertEqual(self.response(
            replace(self.first, tenant="team-2"),
            replace(self.first, model="example/another-model"),
            replace(self.first, revision="r2"),
            replace(self.first, token_ids=(99, *self.input)),
            replace(self.first, token_ids=(True, *self.input[1:])),
        ), {"input_tokens": 10})

    def test_withholds_stale_future_unknown_and_ambiguous_worker_evidence(self):
        expired = replace(self.first, confirmed_at_ns=self.now - 20_000_000)
        forward_clock = replace(self.second, confirmed_at_ns=self.now + 1)
        self.assertEqual(self.response(expired, forward_clock), {"input_tokens": 10})

        new_epoch = replace(self.first, process_start_time_seconds=123.25)
        unknown_epoch = replace(self.first, process_start_time_seconds=float("nan"))
        alias = replace(self.second, endpoint="[0:0:0:0:0:0:0:1]:8000")
        for conflicting in (new_epoch, unknown_epoch):
            response = self.response(self.first, conflicting, self.second)
            endpoints = [worker["endpoint"] for worker in response["kv"]["workers"]]
            self.assertEqual(endpoints, ["[::1]:8000"])
        self.assertEqual(self.response(self.second, alias), {"input_tokens": 10})

    def test_bounded_evidence_and_invalid_socket(self):
        response = self.response(
            replace(self.first, endpoint="anything.local:8000"),
            replace(self.first, endpoint="127.0.0.1:0"),
            replace(self.first, endpoint="[fe80::1%1]:8000"),
            replace(self.first, endpoint="[127.0.0.1]:8000"),
        )
        self.assertEqual(response, {"input_tokens": 10})
        for field, value, snapshots in (
            ("MAX_SNAPSHOTS", 1, (self.first, self.first)),
            ("MAX_WORKERS", 1, (self.first, self.second)),
            ("MAX_TOTAL_PREFIX_TOKENS", 9, (self.first,)),
            ("MAX_PREFIX_TOKENS", 9, (self.first,)),
        ):
            with self.subTest(field=field), patch.object(adapter, field, value):
                self.assertEqual(self.response(*snapshots), {"input_tokens": 10})

    def test_module_usage_example(self):
        result = doctest.testmod(adapter, verbose=False)
        self.assertEqual(result.failed, 0)
        self.assertGreater(result.attempted, 0)


if __name__ == "__main__":
    unittest.main()
