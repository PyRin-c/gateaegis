"""Benchmark OpenAI-compatible Chat Completions SSE with synthetic prompts.

Python 3.11+. With no --endpoint, start a synthetic loopback origin. Use
--gateaegis-bin PATH to measure that origin directly and through a temporary
local GateAegis instance. To compare existing services, supply
--endpoint direct=URL --endpoint proxy=URL. URLs must be full Chat Completions
URLs. Keys come from environment variables.

Run `inference_bench.py compare --help` for matched routing comparisons and soaks.
"""

import argparse
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


READ_BYTES = 16 * 1024
MAX_EVENT_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
LINE_END = re.compile(rb"[\r\n]")
LABEL = re.compile(r"[a-zA-Z0-9_.-]{1,40}\Z")
MODEL = re.compile(r"[a-zA-Z0-9_.:/@-]{1,256}\Z")
MOCK_ROUTE = "/v1/chat/completions"
GATEAEGIS_LISTENER = re.compile(r"GateAegis listener active[^\r\n]*\baddr=127\.0\.0\.1:(\d+)\b")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
EXPECTED_REPLY = "Test complete."


class ProtocolError(Exception):
    pass


class DeadlineExceeded(Exception):
    pass


@dataclass(frozen=True)
class Workload:
    name: str
    words: int
    max_tokens: int
    weight: float

    def body(self, model, prompt_style="repeated"):
        prompt = "benchmark " * self.words
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": self.max_tokens,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if prompt_style == "exact_reply":
            payload["messages"][0]["content"] += f"\nAnswer with exactly these two words: {EXPECTED_REPLY}"
            payload["temperature"] = 0
        return json.dumps(payload).encode()


@dataclass(frozen=True)
class Endpoint:
    label: str
    scheme: str
    host: str
    port: int | None
    path: str
    gpu_count: int | None = None
    key: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Arrival:
    workload: Workload
    planned_cancel: bool


@dataclass
class Result:
    workload: str
    planned_cancel: bool
    outcome: str
    duration: float | None = None
    schedule_lag: float | None = None
    ttft: float | None = None
    event_gaps: list[float] = field(default_factory=list)
    estimated_tpot: float | None = None
    output_tokens: int | None = None
    http_status: int | None = None
    max_event_gap: float | None = None
    worker: str | None = None
    first_visible: float | None = None
    exact_reply_match: bool | None = None


class Events:
    """Incremental parser for the SSE fields used by Chat Completions."""

    def __init__(self):
        self.line = bytearray()
        self.data = bytearray()
        self.has_data = False
        self.name = b""
        self.skip_lf = False
        self.first_line = True

    def feed(self, chunk):
        cursor = 0
        while cursor < len(chunk):
            if self.skip_lf:
                self.skip_lf = False
                if chunk[cursor] == 10:
                    cursor += 1
                    continue
            end = LINE_END.search(chunk, cursor)
            stop = end.start() if end else len(chunk)
            if len(self.line) + stop - cursor > MAX_EVENT_BYTES:
                raise ProtocolError()
            self.line.extend(chunk[cursor:stop])
            if not end:
                break
            line = bytes(self.line)
            self.line.clear()
            if self.first_line:
                line = line.removeprefix(b"\xef\xbb\xbf")
                self.first_line = False
            if not line:
                if self.has_data:
                    yield self.name, bytes(self.data)
                self.name = b""
                self.data.clear()
                self.has_data = False
            else:
                key, _, value = line.partition(b":")
                value = value.removeprefix(b" ")
                if key == b"event":
                    self.name = value
                elif key == b"data":
                    if len(self.data) + self.has_data + len(value) > MAX_EVENT_BYTES:
                        raise ProtocolError()
                    if self.has_data:
                        self.data.append(10)
                    self.data.extend(value)
                    self.has_data = True
            self.skip_lf = chunk[stop] == 13
            cursor = end.end()


class ChatStream:
    def __init__(self, retain_event_gaps=True, validate_reply=False):
        self.first = None
        self.first_visible = None
        self.last = None
        self.retain_event_gaps = retain_event_gaps
        self.event_gaps = []
        self.max_event_gap = None
        self.output_tokens = None
        self.done = False
        self.finished_choice = False
        self.incomplete = False
        self.upstream_error = False
        self.reply = "" if validate_reply else None
        self.reply_too_long = False

    def event(self, name, raw, received):
        if name == b"error":
            self.upstream_error = True
            return
        if name in (b"ping", b"heartbeat", b"keepalive"):
            return
        data = raw.strip()
        if data == b"[DONE]":
            self.done = True
            return
        if not data:
            return
        try:
            value = json.loads(data)
        except (UnicodeError, ValueError, RecursionError):
            raise ProtocolError() from None
        if not isinstance(value, dict):
            raise ProtocolError()
        if value.get("error") is not None or value.get("type") == "error":
            self.upstream_error = True
            return
        usage = value.get("usage")
        if isinstance(usage, dict):
            count = usage.get("completion_tokens")
            if (type(count) is int and 0 <= count <= 2**64 - 1
                    and (self.output_tokens is None or count >= self.output_tokens)):
                self.output_tokens = count
        if self.done:
            return
        useful = False
        choices = value.get("choices")
        if isinstance(choices, list):
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                reason = choice.get("finish_reason")
                self.finished_choice |= isinstance(reason, str) and bool(reason)
                self.incomplete |= reason in ("length", "content_filter")
                useful |= substantive_output(choice)
                delta = choice.get("delta")
                pieces = (choice.get("text"), delta.get("content") if isinstance(delta, dict) else None)
                for piece in pieces:
                    if isinstance(piece, str) and piece:
                        if self.first_visible is None:
                            self.first_visible = received
                        if self.reply is not None and not self.reply_too_long:
                            if len(self.reply) + len(piece) <= 256:
                                self.reply += piece
                            else:
                                self.reply_too_long = True
        if useful:
            if self.first is None:
                self.first = received
            else:
                gap = received - self.last
                if self.retain_event_gaps:
                    self.event_gaps.append(gap)
                self.max_event_gap = max(self.max_event_gap or 0, gap)
            self.last = received

    def outcome(self):
        if self.upstream_error:
            return "upstream_error"
        if not self.done or self.incomplete or (self.first is None and not self.finished_choice):
            return "incomplete"
        return "completed"

    def tpot(self):
        if (self.outcome() == "completed" and self.output_tokens is not None
                and self.output_tokens > 1 and self.first is not None and self.last > self.first):
            return (self.last - self.first) / (self.output_tokens - 1)
        return None

    def matches_reply(self):
        return (self.reply is not None and not self.reply_too_long
                and " ".join(self.reply.split()) == EXPECTED_REPLY)


def substantive_output(choice):
    delta = choice.get("delta")
    if not isinstance(delta, dict):
        delta = {}
    if any(isinstance(value, str) and value for value in
           (choice.get("text"), delta.get("content"), delta.get("refusal"))):
        return True
    functions = [delta.get("function_call")]
    calls = delta.get("tool_calls")
    if isinstance(calls, list):
        functions.extend(call.get("function") for call in calls if isinstance(call, dict))
    return any(
        isinstance(function, dict)
        and any(isinstance(function.get(key), str) and function[key] for key in ("name", "arguments"))
        for function in functions
    )


def remaining(deadline):
    budget = deadline - time.perf_counter()
    if budget <= 0:
        raise DeadlineExceeded()
    return budget


def request(endpoint, arrival, body, scheduled, timeout, cancel_after, *,
            retain_event_gaps=True, known_workers=(), validate_reply=False):
    began = time.perf_counter()
    cancel_at = began + cancel_after if arrival.planned_cancel else math.inf
    timeout_at = began + timeout
    deadline = min(timeout_at, cancel_at)
    result = Result(arrival.workload.name, arrival.planned_cancel, "transport_error")
    result.schedule_lag = began - scheduled
    client = HTTPSConnection if endpoint.scheme == "https" else HTTPConnection
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if endpoint.key is not None:
        headers["Authorization"] = "Bearer " + endpoint.key
    stream = ChatStream(retain_event_gaps, validate_reply)
    try:
        conn = client(endpoint.host, endpoint.port, timeout=remaining(deadline))
        try:
            conn.request("POST", endpoint.path, body, headers)
            sock = conn.sock
            sock.settimeout(remaining(deadline))
            with conn.getresponse() as response:
                result.http_status = response.status
                if known_workers:
                    worker = response.getheader("X-Benchmark-Worker")
                    if worker in known_workers:
                        result.worker = worker
                if response.status == 429:
                    result.outcome = "rejected"
                elif not 200 <= response.status < 300:
                    result.outcome = "http_error"
                elif (response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
                      != "text/event-stream"):
                    result.outcome = "protocol_error"
                else:
                    total_bytes = 0
                    events = Events()
                    while True:
                        sock.settimeout(remaining(deadline))
                        chunk = response.read1(READ_BYTES)
                        received = time.perf_counter()
                        if received >= deadline:
                            raise DeadlineExceeded()
                        if not chunk:
                            result.outcome = "transport_error" if response.length else stream.outcome()
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_RESPONSE_BYTES:
                            result.outcome = "response_too_large"
                            break
                        for name, data in events.feed(chunk):
                            stream.event(name, data, received)
                        if stream.upstream_error:
                            result.outcome = "upstream_error"
                            break
        finally:
            conn.close()
    except (DeadlineExceeded, TimeoutError):
        result.outcome = "cancelled" if cancel_at < timeout_at else "timeout"
    except ProtocolError:
        result.outcome = "protocol_error"
    except (HTTPException, OSError, ValueError):
        result.outcome = "transport_error"
    result.duration = time.perf_counter() - scheduled
    if stream.first is not None:
        result.ttft = stream.first - scheduled
    if stream.first_visible is not None:
        result.first_visible = stream.first_visible - scheduled
    if validate_reply:
        result.exact_reply_match = result.outcome == "completed" and stream.matches_reply()
    result.event_gaps = stream.event_gaps
    result.max_event_gap = stream.max_event_gap
    if result.outcome == "completed":
        result.estimated_tpot = stream.tpot()
        result.output_tokens = stream.output_tokens
    return result


def arrival_plan(args, repetition):
    rng = random.Random(args.seed + repetition)
    choices = rng.choices(args.workload, [workload.weight for workload in args.workload],
                          k=args.requests)
    cancel = set(rng.sample(range(args.requests), round(args.requests * args.cancel_fraction)))
    return [Arrival(workload, index in cancel) for index, workload in enumerate(choices)]


def run(endpoint, plan, args):
    results = []
    active = set()
    bodies = {workload.name: workload.body(args.model) for workload in args.workload}
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        for index, arrival in enumerate(plan):
            if args.mode == "open":
                scheduled = start + index / args.rate
                delay = scheduled - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                done = {future for future in active if future.done()}
            else:
                done = set()
                if len(active) >= args.concurrency:
                    done, _ = wait(active, return_when=FIRST_COMPLETED)
                scheduled = time.perf_counter()
            results.extend(future.result() for future in done)
            active.difference_update(done)
            if len(active) >= args.concurrency:
                results.append(Result(arrival.workload.name, arrival.planned_cancel, "client_shed"))
            else:
                future = pool.submit(
                    request, endpoint, arrival, bodies[arrival.workload.name], scheduled,
                    args.timeout, args.cancel_after,
                )
                active.add(future)
        results.extend(future.result() for future in active)
    return results, time.perf_counter() - start


def distribution(values):
    ordered = sorted(value * 1000 for value in values if value is not None)
    if not ordered:
        return {"count": 0, "p50": None, "p95": None, "p99": None}
    return {
        "count": len(ordered),
        **{f"p{percent}": ordered[math.ceil(len(ordered) * percent / 100) - 1]
           for percent in (50, 95, 99)},
    }


def within_slo(result, args, *, visible_only=False):
    ttft = result.first_visible if visible_only else result.ttft
    if (result.outcome != "completed" or ttft is None
            or ttft * 1000 > args.slo_ttft_ms
            or result.duration * 1000 > args.slo_completion_ms):
        return False
    if args.slo_tpot_ms is None:
        return True
    if result.output_tokens is not None and result.output_tokens <= 1:
        return True
    return result.estimated_tpot is not None and result.estimated_tpot * 1000 <= args.slo_tpot_ms


def summarize(results, elapsed, args, gpus):
    eligible = [result for result in results if not result.planned_cancel]
    completed = [result for result in eligible if result.outcome == "completed"]
    cancelled = [result for result in results if result.planned_cancel]
    attained = sum(within_slo(result, args) for result in eligible)
    goodput = attained / elapsed
    return {
        "offered": len(results),
        "elapsed_seconds": elapsed,
        "observed_offered_requests_per_second": len(results) / elapsed,
        "outcomes": dict(sorted(Counter(result.outcome for result in results).items())),
        "http_statuses": dict(sorted(Counter(
            result.http_status for result in results if result.http_status is not None
        ).items())),
        "planned_cancellations": {
            "offered": len(cancelled),
            "outcomes": dict(sorted(Counter(result.outcome for result in cancelled).items())),
        },
        "timing_ms": {
            "schedule_lag": distribution(result.schedule_lag for result in results),
            "ttft": distribution(result.ttft for result in completed),
            "completion": distribution(result.duration for result in completed),
            "useful_event_gap": distribution(gap for result in completed for gap in result.event_gaps),
            "estimated_tpot": distribution(result.estimated_tpot for result in completed),
        },
        "slo_eligible_requests": len(eligible),
        "slo_attained_requests": attained,
        "slo_attainment": attained / len(eligible) if eligible else None,
        "goodput_requests_per_second": goodput,
        "goodput_requests_per_second_per_gpu": goodput / gpus if gpus else None,
    }


def comparison(targets):
    if len(targets) < 2:
        return []
    baseline = next((target for target in targets if target["label"] == "direct"), targets[0])
    pairs = []
    for other in targets:
        if other is baseline:
            continue
        base = baseline["aggregate"]
        candidate = other["aggregate"]
        ratio = base["goodput_requests_per_second"]
        deltas = {}
        for metric in ("ttft", "completion", "useful_event_gap", "estimated_tpot"):
            a = base["timing_ms"][metric]["p95"]
            b = candidate["timing_ms"][metric]["p95"]
            deltas[metric] = b - a if a is not None and b is not None else None
        pairs.append({
            "baseline": baseline["label"],
            "candidate": other["label"],
            "goodput_ratio": candidate["goodput_requests_per_second"] / ratio if ratio else None,
            "candidate_minus_baseline_p95_ms": deltas,
        })
    return pairs


class MockOrigin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path != "/verify":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("X-Verified-Tenant", "benchmark")
        self.end_headers()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if self.path != MOCK_ROUTE or not 0 < length <= MAX_RESPONSE_BYTES:
                self.send_error(400)
                return
            request = json.loads(self.rfile.read(length))
            tokens = min(int(request["max_tokens"]), 100_000)
            words = len(request["messages"][0]["content"].split())
            self.send_stream(tokens, words)
        except (OSError, KeyError, TypeError, ValueError):
            self.close_connection = True

    def send_stream(self, tokens, words, worker=None, *, delays=None):
        first_delay, token_delay = delays if delays is not None else (self.server.first_delay, self.server.token_delay)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        if worker is not None:
            self.send_header("X-Benchmark-Worker", worker)
        self.end_headers()
        self.emit(b": keepalive\r\n\r\n")
        self.data({"choices": [{"delta": {"role": "assistant"}}]})
        time.sleep(first_delay)
        for index in range(tokens):
            if index:
                time.sleep(token_delay)
            self.data({"choices": [{"delta": {"content": " word"}}]})
        self.data({"choices": [{"delta": {}, "finish_reason": "stop"}]})
        self.data({"choices": [], "usage": {"prompt_tokens": words, "completion_tokens": tokens}})
        self.emit(b"data: [DONE]\n\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def emit(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def data(self, value):
        self.emit(b"data: " + json.dumps(value).encode() + b"\n\n")


@contextmanager
def mock_origin(first_delay, token_delay, handler=MockOrigin):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as origin:
        origin.first_delay = first_delay
        origin.token_delay = token_delay
        thread = threading.Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.01},
                                  daemon=True)
        thread.start()
        try:
            yield Endpoint("mock", "http", "127.0.0.1", origin.server_port, MOCK_ROUTE)
        finally:
            origin.shutdown()
            thread.join()


def gateway_config(origin_port, args, *, engine_ports=None, routing=""):
    body_limit = max(len(item.body(args.model)) for item in args.workload) + 1024
    output_limit = max(item.max_tokens for item in args.workload)
    deadline_ms = math.ceil(args.timeout * 1000)
    ports = [origin_port] if engine_ports is None else engine_ports
    engine_endpoints = ", ".join(f'{{ addr = "127.0.0.1:{port}" }}' for port in ports)
    lb_policy = '\nlb_policy = "p2c_least_requests"' if engine_ports is not None else ""
    return f"""
[limits]
max_body_bytes = {body_limit}

[server.inference]
max_in_flight = {args.concurrency}
max_pending = 0

[server.inference.routes.chat]
api = "chat"
tenant_header = "x-verified-tenant"
max_body_bytes = {body_limit}
max_input_tokens = {body_limit * 2}
max_output_tokens = {output_limit}
queue_timeout_ms = 0
first_output_timeout_ms = {deadline_ms}
progress_timeout_ms = {deadline_ms}
total_timeout_ms = {deadline_ms}
{routing}

[server.inference.tenants.benchmark]
models = [{json.dumps(args.model)}]
[server.inference.tenants.benchmark.budget]
max_concurrent = {args.concurrency}

[[listeners]]
id = "benchmark"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "identity"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "127.0.0.1:{origin_port}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{engine_endpoints}]{lb_policy}
retry = {{ max_retries = 0 }}

[[routes]]
id = "chat"
listener = "benchmark"
host = "*"
path_exact = "{MOCK_ROUTE}"
allowed_methods = ["POST"]
auth_request = {{ upstream = "identity", uri = "/verify", copy_headers = ["x-verified-tenant"] }}
action = {{ type = "proxy", upstream = "engine" }}
"""


def gateway_port(process, log):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = process.poll()
        if status is not None:
            raise SystemExit(f"temporary GateAegis exited at startup (status {status})")
        with log.open(encoding="utf-8", errors="replace") as source:
            listening = GATEAEGIS_LISTENER.search(ANSI.sub("", source.read(64 * 1024)))
        if listening:
            return int(listening[1])
        time.sleep(0.02)
    raise SystemExit("temporary GateAegis did not report its loopback listener")


@contextmanager
def gateway_process(config_text, args):
    # The fresh process gets no external credential environment or ambient config file.
    env = {name: os.environ[name] for name in
           ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR") if name in os.environ}
    env.update({"RUST_LOG": "info", "NO_COLOR": "1"})
    with tempfile.TemporaryDirectory(prefix="gateaegis-inference-") as temp:
        workdir = Path(temp)
        config = workdir / "gateaegis.toml"
        log = workdir / "startup.log"
        config.write_text(config_text, encoding="utf-8")
        with log.open("wb") as output:
            try:
                process = subprocess.Popen(
                    [args.gateaegis_bin, "run", "--config", config.name],
                    cwd=workdir, env=env, stdout=output, stderr=subprocess.STDOUT,
                )
            except OSError:
                raise SystemExit("could not launch the temporary GateAegis executable") from None
            try:
                yield process, config, log
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


@contextmanager
def local_gateway(origin, args):
    with gateway_process(gateway_config(origin.port, args), args) as (process, _, log):
        yield Endpoint("gateway", "http", "127.0.0.1", gateway_port(process, log),
                       MOCK_ROUTE, args.gpus.get("gateway"))


def positive_float(text):
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive number")
    return value


def positive_int(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def fraction(text):
    value = float(text)
    if not 0 <= value <= 1:
        raise argparse.ArgumentTypeError("expected a fraction between zero and one")
    return value


def workload_arg(text):
    parts = text.split(":")
    if len(parts) not in (3, 4) or not LABEL.fullmatch(parts[0]):
        raise argparse.ArgumentTypeError("expected LABEL:INPUT_WORDS:MAX_TOKENS[:WEIGHT]")
    words, tokens = map(positive_int, parts[1:3])
    if words > 100_000 or tokens > 100_000:
        raise argparse.ArgumentTypeError("workload word and token limits are 100000")
    return Workload(parts[0], words, tokens, positive_float(parts[3]) if len(parts) == 4 else 1.0)


def assignment(text):
    label, _, value = text.partition("=")
    if not LABEL.fullmatch(label) or not value:
        raise argparse.ArgumentTypeError("expected LABEL=VALUE")
    return label, value


def endpoint_arg(text):
    label, raw = assignment(text)
    try:
        url = urlsplit(raw)
        if (url.scheme not in ("http", "https") or not url.hostname or not url.path
                or url.username is not None or url.password is not None or url.query or url.fragment):
            raise ValueError()
        return Endpoint(label, url.scheme, url.hostname, url.port, url.path)
    except ValueError:
        raise argparse.ArgumentTypeError("expected LABEL=HTTP(S) URL with a path and no credentials, query, or fragment") from None


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    targets = parser.add_mutually_exclusive_group()
    targets.add_argument("--endpoint", action="append", type=endpoint_arg, default=[],
                         metavar="LABEL=URL", help="repeat for multiple comparison targets")
    targets.add_argument("--gateaegis-bin", type=Path, metavar="PATH",
                         help="compare direct and gateway against a synthetic origin on loopback")
    parser.add_argument("--api-key-env", metavar="NAME",
                        help="opt in to using this environment variable for endpoint Bearer tokens")
    parser.add_argument("--endpoint-key-env", action="append", type=assignment, default=[],
                        metavar="LABEL=NAME", help="override the key environment variable")
    parser.add_argument("--gpus", action="append", type=assignment, default=[], metavar="LABEL=N")
    parser.add_argument("--model", default="benchmark")
    parser.add_argument("--workload", action="append", type=workload_arg,
                        metavar="LABEL:INPUT_WORDS:MAX_TOKENS[:WEIGHT]")
    parser.add_argument("--mode", choices=("open", "closed"), default="open")
    parser.add_argument("--rate", type=positive_float, default=20.0, help="open-loop arrivals per second")
    parser.add_argument("--concurrency", type=positive_int, default=8)
    parser.add_argument("--requests", type=positive_int, default=24, help="arrivals per endpoint per repetition")
    parser.add_argument("--repetitions", type=positive_int, default=1)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--timeout", type=positive_float, default=30.0, help="request timeout in seconds")
    parser.add_argument("--cancel-fraction", type=fraction, default=0.0)
    parser.add_argument("--cancel-after", type=positive_float, default=0.10, help="seconds after starting selected requests")
    parser.add_argument("--slo-ttft-ms", type=positive_float, default=1000.0)
    parser.add_argument("--slo-completion-ms", type=positive_float, default=5000.0)
    parser.add_argument("--slo-tpot-ms", type=positive_float)
    parser.add_argument("--mock-first-ms", type=positive_float, default=25.0)
    parser.add_argument("--mock-token-ms", type=positive_float, default=8.0)
    parser.add_argument("--output", type=Path, help="report file; default is stdout")
    args = parser.parse_args(argv)
    if args.workload is None:
        args.workload = [Workload("short", 32, 8, 3.0), Workload("long", 256, 24, 1.0)]
    if len({item.name for item in args.workload}) != len(args.workload):
        parser.error("workload labels must be unique")
    if not math.isfinite(sum(item.weight for item in args.workload)):
        parser.error("total workload weight must be finite")
    if args.gateaegis_bin:
        if args.api_key_env or args.endpoint_key_env:
            parser.error("--gateaegis-bin uses synthetic local authentication and accepts no API keys")
        args.gateaegis_bin = args.gateaegis_bin.resolve()
        if not args.gateaegis_bin.is_file():
            parser.error("--gateaegis-bin must name a local executable file")
        if not MODEL.fullmatch(args.model):
            parser.error("--model must be a valid GateAegis model identifier")
        if args.concurrency > 4096 or args.timeout > 86400:
            parser.error("local GateAegis supports at most 4096 concurrent requests and a one-day timeout")
        known = {"direct", "gateway"}
    else:
        known = {endpoint.label for endpoint in args.endpoint} if args.endpoint else {"mock"}
    if args.endpoint and len(known) != len(args.endpoint):
        parser.error("endpoint labels must be unique")
    if any(label not in known for label, _ in args.endpoint_key_env + args.gpus):
        parser.error("GPU and key overrides must use a known endpoint label")
    try:
        args.gpus = {label: positive_int(count) for label, count in args.gpus}
    except (ValueError, argparse.ArgumentTypeError):
        parser.error("GPU count must be a positive integer")
    if args.cancel_fraction and args.cancel_after >= args.timeout:
        parser.error("planned cancellation must be scheduled before the request timeout")
    return args


def configured_endpoints(args):
    key_overrides = dict(args.endpoint_key_env)
    endpoints = []
    for endpoint in args.endpoint:
        key_name = key_overrides.get(endpoint.label, args.api_key_env)
        key = os.getenv(key_name) if key_name else None
        if key_name and not key:
            raise SystemExit("a configured API key environment variable is empty or missing")
        if key and endpoint.scheme == "http":
            try:
                loopback = ip_address(endpoint.host).is_loopback
            except ValueError:
                loopback = endpoint.host == "localhost"
            if not loopback:
                raise SystemExit("Bearer credentials require HTTPS or a loopback endpoint")
        endpoints.append(Endpoint(endpoint.label, endpoint.scheme, endpoint.host, endpoint.port,
                                  endpoint.path, args.gpus.get(endpoint.label), key))
    return endpoints


def benchmark(endpoints, args):
    targets = []
    results_by_label = {endpoint.label: [] for endpoint in endpoints}
    for index in range(args.repetitions):
        plan = arrival_plan(args, index)
        offset = index % len(endpoints)
        # Rotate target order across repetitions to reduce warm/cold ordering bias.
        for endpoint in endpoints[offset:] + endpoints[:offset]:
            results_by_label[endpoint.label].append(run(endpoint, plan, args))
    for endpoint in endpoints:
        all_results = []
        elapsed = 0.0
        runs = []
        for results, duration in results_by_label[endpoint.label]:
            all_results.extend(results)
            elapsed += duration
            runs.append(summarize(results, duration, args, endpoint.gpu_count))
        targets.append({
            "label": endpoint.label,
            "gpu_count": endpoint.gpu_count,
            "repetitions": runs,
            "aggregate": summarize(all_results, elapsed, args, endpoint.gpu_count),
            "workloads": {
                workload.name: summarize(
                    [result for result in all_results if result.workload == workload.name],
                    elapsed, args, endpoint.gpu_count,
                )
                for workload in args.workload
            },
        })
    return {
        "schema_version": 1,
        "settings": {
            "mode": args.mode,
            "scheduled_rate": args.rate if args.mode == "open" else None,
            "concurrency": args.concurrency,
            "requests_per_repetition": args.requests,
            "repetitions": args.repetitions,
            "seed": args.seed,
            "timeout_seconds": args.timeout,
            "planned_cancel_fraction": args.cancel_fraction,
            "planned_cancel_after_seconds": args.cancel_after,
            "slo_ms": {"ttft": args.slo_ttft_ms, "completion": args.slo_completion_ms,
                       "estimated_tpot": args.slo_tpot_ms},
            "workloads": [
                {"label": item.name, "input_words": item.words,
                 "max_tokens": item.max_tokens, "weight": item.weight}
                for item in args.workload
            ],
        },
        "definitions": {
            "ttft": "Scheduled arrival to first nonempty text or tool output event.",
            "completion": "Scheduled arrival to response EOF after a valid terminal event.",
            "useful_event_gap": "Time between successive useful events; events can carry multiple tokens.",
            "estimated_tpot": "First-to-last useful event duration divided by reported output tokens minus one.",
            "latency_population": "Completed non-planned-cancellation requests, except schedule lag.",
            "slo_attainment": "SLO-compliant requests divided by offered requests excluding planned cancellations.",
            "goodput": "SLO-compliant requests per elapsed run second; per-GPU reporting uses the supplied GPU count.",
            "client_shed": "Arrival discarded by the benchmark when all concurrency slots were occupied.",
        },
        "targets": targets,
        "comparisons": comparison(targets),
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["compare"]:
        from inference_compare import main as compare

        return compare(argv[1:])
    args = parse_args(argv)
    if args.endpoint:
        report = benchmark(configured_endpoints(args), args)
    else:
        with mock_origin(args.mock_first_ms / 1000, args.mock_token_ms / 1000) as endpoint:
            if args.gateaegis_bin:
                with local_gateway(endpoint, args) as gateway:
                    direct = replace(endpoint, label="direct", gpu_count=args.gpus.get("direct"))
                    report = benchmark([direct, gateway], args)
            else:
                report = benchmark([replace(endpoint, gpu_count=args.gpus.get("mock"))], args)
    payload = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
