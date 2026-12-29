"""Synthetic service and prefix scheduling fixtures used by the comparison CLI."""

from contextlib import redirect_stderr
from http.client import HTTPConnection
import io
import json
from pathlib import Path
import tomllib
import unittest

import inference_compare as compare
import inference_scheduling_mock as fixture


def arguments(*extra):
    return compare.parse_args(["--gateaegis-bin", str(Path(__file__).resolve()), *extra])


class SchedulingFixtures(unittest.TestCase):
    def test_measured_work_removes_warmup_and_distinguishes_routing_from_worker_hits(self):
        def snapshot(estimated, hints, hits, reused):
            key = 'gateaegis_inference_routing_estimates_total{mode="enforce",stage="dispatch",kind='
            return {
                "gateway_metrics": {key + '"estimated_time"}': estimated, key + '"kv_reuse"}': hints},
                "mock_workers": {"worker-1": {"cache_hits": hits, "computed_input_tokens": 64 * estimated,
                                               "reused_input_tokens": reused}},
            }
        before = snapshot(4, 2, 3, 96)
        after = snapshot(10, 7, 7, 224)
        self.assertEqual(fixture.measured_work(before, after, "kv"), {
            "estimated_time_dispatches": 6, "kv_reuse_dispatches": 5, "cache_hits": 4,
            "computed_input_tokens": 384, "reused_input_tokens": 128,
        })
        self.assertIsNone(fixture.measured_work(after, before, "kv"))
        self.assertIsNone(fixture.measured_work(before, after, "estimated"))
        after["gateway_metrics"].clear()
        self.assertIsNone(fixture.measured_work(before, after, "kv"))

    def test_comparison_reuses_engine_and_counter_config(self):
        args = arguments("--scenario", "locality")
        self.assertEqual(compare.loopback_labels(args), ("pressure", "estimated", "kv"))
        configs = {}
        for label in compare.loopback_labels(args):
            data = tomllib.loads(fixture.configuration(args, 9001, 9002, [8000, 8001], label))
            route = data["server"]["inference"]["routes"]["chat"]
            self.assertEqual(route["tokenizer"]["upstream"], "counter")
            est = route["routing"].pop("estimated_time", None)
            self.assertEqual(bool(est), label != "pressure")
            if est:
                self.assertEqual("kv_revision" in est, label == "kv")
            configs[label] = data
        self.assertEqual(configs["pressure"], configs["estimated"])
        self.assertEqual(configs["estimated"], configs["kv"])
        self.assertEqual(args.baseline, "pressure")

    def test_incompatible_mock_options_are_rejected(self):
        for extra in [["--workers", "3"], ["--mock-token-ms", "1"],
                      ["--reference-gateaegis-bin", str(Path(__file__).resolve())],
                      ["--workload", "small:16:4"], ["--workload", "oversized:8193:4"]]:
            with self.subTest(extra=extra), self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                arguments("--scenario", "locality", *extra)

    def test_tokenizer_checks_the_current_resident_prefix_and_forgets_evictions(self):
        args = arguments("--scenario", "locality", "--workload", "a:256:8", "--workload", "b:256:8")
        one, two = (work.body(args.model) for work in args.workload)
        first = fixture.prefix(["a"] * 256)
        second = fixture.prefix(["b"] * 256)
        self.assertNotEqual(first, second)
        self.assertEqual(len(first), 224)
        self.assertEqual(len(fixture.prefix(["a"] * 32)), 16)
        worker = fixture.PhaseWorker(1, args)
        with fixture.serving(pool=[(8000, worker)]) as port:
            def count(payload, tenant="benchmark"):
                connection = HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    connection.request("POST", "/count", payload, {
                        "x-gateaegis-kv-tenant": tenant, "x-gateaegis-kv-revision": fixture.REVISION,
                        "x-request-id": "trial-7",
                    })
                    response = connection.getresponse()
                    self.assertEqual(response.status, 200)
                    return json.loads(response.read())
                finally:
                    connection.close()

            self.assertEqual(count(one)["kv"]["workers"], [])
            worker.complete(first, 8, 256, 0)
            self.assertEqual(count(one, "different"), {"input_tokens": 256})
            hints = count(one)["kv"]
            self.assertEqual(hints["request_id"], "trial-7")
            self.assertEqual(hints["workers"][0]["cached_tokens"], 224)
            self.assertEqual(count(two)["kv"]["workers"], [])
            worker.complete(second, 8, 256, 0)
            self.assertEqual(count(one)["kv"]["workers"], [])
            self.assertEqual(count(two)["kv"]["workers"][0]["cached_tokens"], 224)

    def test_phase_samples_report_calibrated_rates_without_manufacturing_cache_hits(self):
        args = arguments("--scenario", "heterogeneous")
        worker = fixture.PhaseWorker(0, args)
        def scrape():
            return {line.split("{")[0]: float(line.split()[-1])
                    for line in worker.prometheus().decode().splitlines() if "{" in line}
        before = scrape()
        worker.complete(("input",), 5, 32, 0)
        after = scrape()
        delta = {k: value - before[k] for k, value in after.items()}
        self.assertAlmostEqual(delta["vllm:request_prefill_time_seconds_sum"] /
                               delta["vllm:request_prefill_kv_computed_tokens_sum"], 0.00015)
        self.assertAlmostEqual(delta["vllm:inter_token_latency_seconds_sum"] /
                               delta["vllm:inter_token_latency_seconds_count"], 0.007)
        self.assertEqual(worker.record()["cache_hits"], 0)
        self.assertEqual(worker.match(("input",)), 0)
