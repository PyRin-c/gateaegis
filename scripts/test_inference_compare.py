from contextlib import contextmanager, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import inference_bench as bench
import inference_compare as compare
import inference_mock_cluster as mock


class FixedReply(bench.MockOrigin):
    def send_stream(self, tokens, words, worker=None):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.send_header("X-Benchmark-Worker", "untrusted-worker")
        self.end_headers()
        for part in self.reply:
            self.data({"choices": [{"delta": {"content": part}}]})
        self.data({"choices": [{"finish_reason": "stop"}], "usage": {"completion_tokens": 3}})
        self.emit(b"data: [DONE]\n\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


class ExactReply(FixedReply):
    reply = ("Test", " complete.\n")


class WrongReply(FixedReply):
    reply = ("private response value",)


def url(endpoint, label):
    return f"{label}=http://127.0.0.1:{endpoint.port}{endpoint.path}"


class ComparisonTests(unittest.TestCase):
    def compare_pair(self, first, second, options):
        raw, windows = io.StringIO(), io.StringIO()
        with bench.mock_origin(0.002, 0.002, first) as a, bench.mock_origin(0.002, 0.002, second) as b:
            args = compare.parse_args([
                "--endpoint", url(a, "p2c"), "--endpoint", url(b, "candidate"),
                "--workload", "short:2:12", "--warmup", "1", "--repetitions", "1", *options,
            ])
            report = compare.benchmark(args, raw, windows)
        serialized_raw = raw.getvalue()
        requests = [json.loads(line) for line in serialized_raw.splitlines()]
        summaries = [json.loads(line) for line in windows.getvalue().splitlines()]
        return report, requests, summaries, serialized_raw

    def test_exact_reply_is_a_gate_and_raw_artifact_is_sanitized(self):
        report, requests, _, serialized = self.compare_pair(ExactReply, WrongReply, [
            "--mode", "closed", "--requests", "3", "--prompt-style", "exact_reply",
        ])
        baseline, candidate = report["targets"]
        self.assertEqual(baseline["aggregate"]["slo_attained_requests"], 3)
        self.assertEqual(candidate["aggregate"]["slo_attained_requests"], 0)
        self.assertEqual(candidate["aggregate"]["completed"], 3)
        self.assertEqual(report["comparisons"][0]["verdict"], "quality_gate_failed")
        self.assertEqual(len(requests), 6)
        self.assertEqual([row["exact_reply_match"] for row in requests], [True] * 3 + [False] * 3)
        self.assertTrue(all(row["mock_worker"] is None for row in requests))
        for private in (bench.EXPECTED_REPLY, WrongReply.reply[0], "127.0.0.1", "/v1/chat/completions"):
            self.assertNotIn(private, serialized)
            self.assertNotIn(private, json.dumps(report))
        template = json.loads(bench.Workload("short", 2, 12, 1).body("benchmark", "exact_reply"))
        self.assertEqual(template["temperature"], 0)
        self.assertTrue(template["messages"][0]["content"].endswith(bench.EXPECTED_REPLY))

    def test_open_loop_goodput_reserves_last_arrival_slot(self):
        report, requests, _, _ = self.compare_pair(ExactReply, ExactReply, [
            "--requests", "3", "--rate", "10", "--prompt-style", "exact_reply",
        ])
        for target in report["targets"]:
            aggregate = target["aggregate"]
            self.assertEqual(aggregate["offered"], 3)
            self.assertEqual(aggregate["goodput_requests_per_second"], 10)
            self.assertEqual(aggregate["elapsed_seconds"], 0.3)
            offsets = sorted(row["offered_at_ms"] for row in requests if row["target"] == target["label"])
            self.assertAlmostEqual(offsets[-1], 200, places=5)
        self.assertEqual(report["comparisons"][0]["paired_mean_goodput_delta"], 0)

    def test_duration_replays_identical_arrivals_and_exports_rolling_windows(self):
        report, requests, windows, _ = self.compare_pair(ExactReply, ExactReply, [
            "--duration", "0.26", "--rate", "20", "--window-seconds", "0.1",
            "--cancel-fraction", "0.5", "--workload", "long:16:24",
        ])
        schedule = {}
        for target in report["targets"]:
            label = target["label"]
            rows = sorted((row for row in requests if row["target"] == label), key=lambda row: row["index"])
            schedule[label] = [(row["index"], round(row["offered_at_ms"], 3), row["workload"],
                                row["planned_cancel"]) for row in rows]
            summaries = [row for row in windows if row["target"] == label]
            self.assertGreaterEqual(len(summaries), 3)
            self.assertEqual(sum(row["aggregate"]["offered"] for row in summaries), 6)
        self.assertEqual(schedule["p2c"], schedule["candidate"])

    def test_bootstrap_requires_enough_pairs(self):
        self.assertIsNone(compare.paired_interval([1, 2, 3, 4], seed=1))
        self.assertEqual(compare.paired_interval([2] * 5, seed=1), [2, 2])

    def test_latency_distribution_approximates_quantiles_without_retaining_samples(self):
        histogram = compare.Distribution()
        for ms in range(1, 101):
            histogram.add(ms / 1000)
        report = histogram.report()
        self.assertEqual(report["count"], 100)
        self.assertEqual(report["max"], 100)
        self.assertLessEqual(95, report["p95"])
        self.assertLessEqual(report["p95"], 95 * 1.02)

    def test_loopback_configuration_only_changes_routing_mode(self):
        args = compare.parse_args(["--gateaegis-bin", str(Path(__file__).resolve())])
        configs = []
        for label in compare.MOCK_TARGETS:
            config = tomllib.loads(mock.config_text(8000, [8001, 8002], args, label))
            routing = config["server"]["inference"]["routes"]["chat"].pop("routing", None)
            if label != "p2c":
                self.assertEqual(routing["mode"], label)
                self.assertEqual(routing["model"], args.model)
                self.assertEqual(routing["metrics_path"], "/metrics")
            else:
                self.assertIsNone(routing)
            self.assertEqual(config["upstreams"][1]["lb_policy"], "p2c_least_requests")
            configs.append(config)
        self.assertEqual(configs[0], configs[1])
        self.assertEqual(configs[0], configs[2])

    def test_reference_executable_requires_loopback_and_a_local_file(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory) / "missing.exe")
            options = [
                (["--endpoint", "p2c=http://127.0.0.1/chat", "--endpoint", "enforce=http://127.0.0.2/chat"],
                 "requires --gateaegis-bin"),
                (["--gateaegis-bin", __file__], "must name a local executable file"),
            ]
            for targets, message in options:
                errors = io.StringIO()
                with self.subTest(targets=targets), redirect_stderr(errors), self.assertRaises(SystemExit) as error:
                    compare.parse_args([*targets, "--reference-gateaegis-bin", missing])
                self.assertEqual(error.exception.code, 2)
                self.assertIn(message, errors.getvalue())

    def test_release_comparison_rotates_matched_executables_and_hashes_once(self):
        launches = []

        @contextmanager
        def gateway_process(configuration, args):
            config = tomllib.loads(configuration)
            routing = config["server"]["inference"]["routes"]["chat"].pop("routing", None)
            launches.append((args.gateaegis_bin, routing["mode"] if routing else "p2c", config))
            yield SimpleNamespace(pid=123), None, None

        def run_load(endpoint, args, repetition, measurement=None, control=None):
            if measurement:
                result = bench.Result("short", False, "completed", duration=0.02, first_visible=0.01, output_tokens=4)
                measurement.record(0, 0.0, result)
                return measurement.finish(0.02, 0.02)
            return None

        with tempfile.TemporaryDirectory() as directory:
            current = Path(directory) / "current-special-path.exe"
            reference = Path(directory) / "reference-special-path.exe"
            current.write_bytes(b"current fixture")
            reference.write_bytes(b"reference fixture")
            args = compare.parse_args([
                "--gateaegis-bin", str(current), "--reference-gateaegis-bin", str(reference),
                "--baseline", "reference", "--repetitions", "3", "--workload", "short:8:4",
            ])
            with (
                patch.object(bench, "gateway_process", gateway_process),
                patch.object(bench, "gateway_port", return_value=12345),
                patch.object(mock, "Admin"),
                patch.object(mock.Control, "report", return_value={"control_succeeded": True}),
                patch.object(compare, "run_load", run_load),
                patch.object(mock.time, "sleep"),
                patch.object(mock.hashlib, "file_digest", wraps=hashlib.file_digest) as digest,
            ):
                report = compare.benchmark(args, raw=None, windows=None)
            self.assertEqual(digest.call_count, 2)
        p2c = (current.resolve(), "p2c")
        old_enforce = (reference.resolve(), "enforce")
        new_enforce = (current.resolve(), "enforce")
        self.assertEqual([entry[:2] for entry in launches], [p2c, old_enforce, new_enforce,
                                                             old_enforce, new_enforce, p2c,
                                                             new_enforce, p2c, old_enforce])
        self.assertTrue(all(config == launches[0][2] for _, _, config in launches))
        self.assertEqual([target["label"] for target in report["targets"]], ["p2c", "reference", "enforce"])
        self.assertTrue(all(pair["baseline"] == "reference" for pair in report["comparisons"]))
        provenance = report["settings"]["mock"]["release_comparison"]
        self.assertEqual(provenance["executable_sha256"], {
            "current": hashlib.sha256(b"current fixture").hexdigest(),
            "reference": hashlib.sha256(b"reference fixture").hexdigest(),
        })
        self.assertEqual(provenance["targets"]["reference"], {"executable": "reference", "routing_mode": "enforce"})
        self.assertNotIn("special-path.exe", json.dumps(report))

    def test_routing_outstanding_tokens_are_sampled_when_supported(self):
        admin = mock.Admin.__new__(mock.Admin)
        series = mock.OUTSTANDING_TOKENS + '{mode="enforce"}'
        with patch.object(admin, "request", return_value=f"{series} 12\nignored_metric 37\n".encode()):
            metrics = admin.metrics()
        self.assertEqual(metrics, {series: 12})
        self.assertIs(mock.outstanding_tokens_drained(metrics), False)
        self.assertIs(mock.outstanding_tokens_drained({series: 0}), True)
        self.assertIsNone(mock.outstanding_tokens_drained({}))

    def test_vllm_gauges_reflect_worker_queue_capacity_and_metrics_loss(self):
        args = compare.parse_args(["--gateaegis-bin", str(Path(__file__).resolve())])
        state = mock.WorkerState("instance", args)
        state.external_load(1)
        self.assertIn(b'vllm:num_requests_running{model_name="benchmark",engine="0"} 1', state.prometheus())
        with state.generation():
            self.assertIn(b'vllm:kv_cache_usage_perc{model_name="benchmark",engine="0"} 1.0', state.prometheus())
        state.expose_metrics(False)
        self.assertIsNone(state.prometheus())
        self.assertEqual(state.record()["finished"], 1)


if __name__ == "__main__":
    unittest.main()
