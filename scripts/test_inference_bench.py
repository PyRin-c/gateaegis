import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tomllib
import unittest
from unittest.mock import patch

import inference_bench as bench


class MissingDone(bench.MockOrigin):
    def emit(self, data):
        if data != b"data: [DONE]\n\n":
            super().emit(data)


class Rejected(bench.MockOrigin):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(429)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


class BenchmarkTests(unittest.TestCase):
    def test_sse_events_handle_split_utf8_multiline_crlf_and_mean_tpot(self):
        events = bench.Events()
        stream = bench.ChatStream()
        fragments = [
            (b"\xef\xbb", 0.0),
            (b"\xbf: ping\r", 0.0),
            (b"\n\r\ndata: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\r\n\r\n", 1.0),
            (b"data: {\"choices\":\r\ndata: [{\"delta\":{\"content\":\"", 2.0),
            ("雪".encode()[:1], 2.0),
            ("雪".encode()[1:] + b"\"}}]}\n\n", 2.0),
            (b'data: {"choices":[{"delta":{"content":" second"}}]}\n\n', 2.5),
            (b'data: {"usage":{"completion_tokens":3}}\n\ndata: [DONE]\r\n\r\n', 3.0),
        ]
        for chunk, tick in fragments:
            for name, data in events.feed(chunk):
                stream.event(name, data, tick)
        self.assertEqual(stream.first, 2.0)
        self.assertEqual(stream.event_gaps, [0.5])
        self.assertEqual(stream.outcome(), "completed")
        self.assertEqual(stream.tpot(), 0.25)

    def test_eof_requires_complete_terminal_event(self):
        for marker in (b"", b"data: [DONE]\n"):
            with self.subTest(marker=marker):
                events = bench.Events()
                stream = bench.ChatStream()
                for name, data in events.feed(
                    b'data: {"choices":[{"delta":{"content":"text"}}]}\n\n' + marker
                ):
                    stream.event(name, data, 0.1)
                self.assertEqual(stream.outcome(), "incomplete")

    def test_parser_bound_and_empty_terminal(self):
        events = bench.Events()
        with self.assertRaises(bench.ProtocolError):
            list(events.feed(b"data: " + b"x" * bench.MAX_EVENT_BYTES))
        stream = bench.ChatStream()
        stream.event(b"", b"[DONE]", 0.0)
        self.assertEqual(stream.outcome(), "incomplete")

    def test_default_mock_reports_success_and_gpu_goodput(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(bench.main([
                "--mode", "closed", "--requests", "4", "--concurrency", "2",
                "--repetitions", "2", "--gpus", "mock=2", "--workload", "tiny:4:3",
                "--mock-first-ms", "10", "--mock-token-ms", "10",
            ]), 0)
        report = json.loads(output.getvalue())
        target = report["targets"][0]
        aggregate = target["aggregate"]
        self.assertEqual(aggregate["outcomes"], {"completed": 8})
        self.assertEqual(aggregate["timing_ms"]["ttft"]["count"], 8)
        self.assertEqual(aggregate["timing_ms"]["estimated_tpot"]["count"], 8)
        self.assertEqual(aggregate["timing_ms"]["useful_event_gap"]["count"], 16)
        self.assertGreaterEqual(aggregate["timing_ms"]["ttft"]["p50"], 8)
        self.assertEqual(aggregate["slo_attainment"], 1)
        self.assertEqual(aggregate["goodput_requests_per_second_per_gpu"],
                         aggregate["goodput_requests_per_second"] / 2)
        self.assertEqual(len(target["repetitions"]), 2)
        self.assertNotIn("127.0.0.1", output.getvalue())

    def test_open_loop_reports_shed_arrivals_and_planned_cancellation(self):
        args = bench.parse_args([
            "--rate", "500", "--requests", "4", "--concurrency", "1",
            "--cancel-fraction", "1", "--cancel-after", "0.15", "--workload", "tiny:2:3",
        ])
        with bench.mock_origin(0.3, 0.02) as endpoint:
            report = bench.benchmark([endpoint], args)
        total = report["targets"][0]["aggregate"]
        self.assertEqual(total["outcomes"], {"cancelled": 1, "client_shed": 3})
        self.assertEqual(total["planned_cancellations"]["offered"], 4)
        self.assertEqual(total["slo_eligible_requests"], 0)
        self.assertEqual(total["goodput_requests_per_second"], 0)

    def test_direct_vs_proxy_with_missing_terminal_and_rejection(self):
        args = bench.parse_args(["--mode", "closed", "--requests", "2", "--workload", "tiny:2:3"])
        with (
            bench.mock_origin(0.01, 0.005, MissingDone) as direct,
            bench.mock_origin(0.01, 0.005, Rejected) as proxy,
        ):
            endpoints = [
                bench.Endpoint(label, value.scheme, value.host, value.port, value.path)
                for label, value in [("direct", direct), ("proxy", proxy)]
            ]
            report = bench.benchmark(endpoints, args)
        self.assertEqual(report["targets"][0]["aggregate"]["outcomes"], {"incomplete": 2})
        self.assertEqual(report["targets"][1]["aggregate"]["outcomes"], {"rejected": 2})
        self.assertEqual(report["comparisons"][0]["baseline"], "direct")
        self.assertEqual(report["comparisons"][0]["candidate"], "proxy")
        self.assertIsNone(report["comparisons"][0]["goodput_ratio"])

    def test_secret_requires_opt_in_and_is_hidden(self):
        with patch.dict(os.environ, {"BENCH_TEST_SECRET": "example-test-value"}):
            args = bench.parse_args([
                "--endpoint", "direct=https://example.com/v1/chat/completions",
                "--endpoint-key-env", "direct=BENCH_TEST_SECRET",
            ])
            endpoint = bench.configured_endpoints(args)[0]
            self.assertEqual(endpoint.key, "example-test-value")
            self.assertNotIn("example-test-value", repr(endpoint))
        with self.assertRaises(bench.argparse.ArgumentTypeError):
            bench.endpoint_arg("direct=https://name:password@example.com/v1/chat/completions")

    def test_local_gateway_rejects_external_and_credential_options(self):
        for options, reason in [
            (["--endpoint", "direct=https://example.com/v1/chat/completions"], "not allowed"),
            (["--api-key-env", "OPENAI_API_KEY"], "accepts no API keys"),
            (["--endpoint-key-env", "direct=OPENAI_API_KEY"], "accepts no API keys"),
        ]:
            with self.subTest(options=options):
                errors = io.StringIO()
                with redirect_stderr(errors), self.assertRaises(SystemExit) as stopped:
                    bench.parse_args(["--gateaegis-bin", __file__, *options])
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn(reason, errors.getvalue())

    def test_local_gateway_is_loopback_only_and_cleans_up_after_failure(self):
        args = bench.parse_args([
            "--gateaegis-bin", __file__, "--concurrency", "3",
            "--workload", "short:16:3", "--gpus", "gateway=1",
        ])
        origin = bench.Endpoint("mock", "http", "127.0.0.1", 12345, bench.MOCK_ROUTE)
        with patch.object(bench.subprocess, "Popen") as spawn:
            child = spawn.return_value
            child.poll.return_value = None
            temporary = None

            def launch(command, *, cwd, env, stdout, stderr):
                nonlocal temporary
                temporary = cwd
                self.assertNotIn("OPENAI_API_KEY", env)
                config = tomllib.loads((cwd / command[-1]).read_text(encoding="utf-8"))
                self.assertNotIn("admin", config)
                self.assertEqual(config["listeners"][0]["bind"], "127.0.0.1:0")
                for upstream in config["upstreams"]:
                    self.assertEqual(upstream["allowed_cidrs"], ["127.0.0.1/32"])
                    self.assertEqual(upstream["endpoints"][0]["addr"], "127.0.0.1:12345")
                inference = config["server"]["inference"]
                self.assertEqual(inference["tenants"]["benchmark"]["models"], ["benchmark"])
                self.assertEqual(inference["max_in_flight"], 3)
                stdout.write(b"INFO GateAegis listener active listener_id=benchmark addr=127.0.0.1:34567 tls=false\n")
                stdout.flush()
                return child

            spawn.side_effect = launch
            with patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-test-value"}):
                with self.assertRaisesRegex(RuntimeError, "benchmark failed"):
                    with bench.local_gateway(origin, args) as gateway:
                        self.assertEqual((gateway.label, gateway.port, gateway.gpu_count),
                                         ("gateway", 34567, 1))
                        raise RuntimeError("benchmark failed")
            child.terminate.assert_called_once_with()
            child.wait.assert_called_once_with(timeout=3)
            self.assertIsInstance(temporary, Path)
            self.assertFalse(temporary.exists())


if __name__ == "__main__":
    unittest.main()
