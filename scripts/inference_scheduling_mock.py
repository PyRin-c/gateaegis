"""Loopback fixtures for measured service times and per-request prefix residency."""

from contextlib import ExitStack, contextmanager
import hashlib
from http.server import ThreadingHTTPServer
import json
import threading
import time

import inference_bench as bench
import inference_mock_cluster as mock


REVISION = "synthetic-v1"
BLOCK = 16
RATES_US = {
    "heterogeneous": ((150, 7000), (750, 2000)),
    "locality": ((500, 3000), (500, 3000)),
}


class SyntheticWorkload(bench.Workload):
    def body(self, model, prompt_style="repeated"):
        data = json.loads(super().body(model, prompt_style))
        data["messages"][0]["content"] = (self.name + " ") * self.words
        return json.dumps(data).encode()


def prefix(tokens):
    # The fixture retains one aligned prefix per worker, excluding the final block.
    length = min(224, (len(tokens) - 1) // BLOCK * BLOCK)
    return tuple(tokens[:length])


class PhaseWorker(mock.WorkerState):
    def __init__(self, index, args):
        super().__init__(f"worker-{index}", args)
        self.prefill_us, self.decode_us = RATES_US[args.scenario][index]
        self.caching = args.scenario == "locality"
        self.resident = ()
        self.prefilled = self.decoded = self.reused = self.hits = 0
        self.probes = 0

    def record(self):
        with self.lock:
            return dict(super().record(), computed_input_tokens=self.prefilled, output_tokens=self.decoded,
                        reused_input_tokens=self.reused, cache_hits=self.hits)

    def match(self, key):
        with self.lock:
            return len(key) if key == self.resident else 0

    def complete(self, key, tokens, words, cached):
        with self.lock:
            if self.caching:
                self.resident = key
            self.prefilled += words - cached
            self.reused += cached
            self.hits += int(cached > 0)
            self.decoded += tokens - 1

    def prometheus(self):
        with self.lock:
            core = super().prometheus()
            if core is None:
                return None
            # A fixed synthetic calibration sample per interval exposes the same
            # underlying rates to every policy, including before its first dispatch.
            self.probes += 1
            prefill = self.prefilled + self.probes * 64
            decode = self.decoded + self.probes * 8
        labels = f'{{model_name={json.dumps(self.args.model)},engine="0"}}'
        data = {
            "request_prefill_time_seconds_sum": prefill * self.prefill_us / 1e6,
            "request_prefill_kv_computed_tokens_sum": prefill,
            "inter_token_latency_seconds_sum": decode * self.decode_us / 1e6,
            "inter_token_latency_seconds_count": decode,
        }
        return core + "".join(f"vllm:{key}{labels} {value}\n" for key, value in data.items()).encode()


class SchedulingHandler(mock.WorkerHandler):
    def do_GET(self):
        if hasattr(self.server, "worker") and self.path == "/metrics":
            super().do_GET()
        else:
            self.respond(404)

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024 * 1024:
                self.respond(400)
                return
            data = json.loads(self.rfile.read(size))
            tokens = data["messages"][0]["content"].split()
            key = prefix(tokens)
            if self.path == "/count" and hasattr(self.server, "pool"):
                self.count(key, len(tokens))
                return
            if self.path != bench.MOCK_ROUTE or not hasattr(self.server, "worker"):
                self.respond(404)
                return
            count = int(data["max_tokens"])
            if not 0 < count <= 100_000:
                self.respond(400)
                return
            state = self.server.worker
            with state.generation():
                cached = state.match(key)
                prefill = (len(tokens) - cached) * state.prefill_us / 1e6
                delays = (prefill + state.decode_us / 1e6, state.decode_us / 1e6)
                bench.MockOrigin.send_stream(self, count, len(tokens), state.label, delays=delays)
                state.complete(key, count, len(tokens), cached)
        except mock.WorkerOverloaded:
            self.respond(503)
        except (OSError, KeyError, ValueError, TypeError, IndexError, AttributeError):
            self.close_connection = True

    def count(self, key, words):
        result = {"input_tokens": words}
        if (self.headers.get("x-gateaegis-kv-tenant") == "benchmark"
                and self.headers.get("x-gateaegis-kv-revision") == REVISION):
            result["kv"] = {
                "tenant": "benchmark", "revision": REVISION, "request_id": self.headers["x-request-id"],
                "workers": [
                    {"endpoint": f"127.0.0.1:{port}", "process_start_time_seconds": worker.started_at,
                     "cached_tokens": hit, "age_ms": 0}
                    for port, worker in self.server.pool if (hit := worker.match(key))
                ],
            }
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def serving(**attributes):
    with ThreadingHTTPServer(("127.0.0.1", 0), SchedulingHandler) as server:
        for name, value in attributes.items():
            setattr(server, name, value)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def configuration(args, identity, tokenizer, ports, label):
    text = mock.config_text(identity, ports, args, "enforce")
    control = 'tokenizer = { upstream = "counter", path = "/count", timeout_ms = 1000 }\n'
    text = text.replace("[server.inference.routes.chat]\n", "[server.inference.routes.chat]\n" + control)
    text += f"""
[[upstreams]]
id = "counter"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "127.0.0.1:{tokenizer}" }}]
retry = {{ max_retries = 0 }}
"""
    if label in ("estimated", "kv"):
        text += f"""
[server.inference.routes.chat.routing.estimated_time]
prefill_us_per_token = 500
decode_us_per_token = 4000
parallelism = {args.worker_slots}
"""
    if label == "kv":
        text += f'kv_revision = "{REVISION}"\nkv_block_tokens = {BLOCK}\nkv_max_age_ms = 500\n'
    return text


def measured_work(before, after, label):
    """Subtract warm-up counters and keep predicted dispatches separate from worker hits."""
    previous = before["gateway_metrics"]
    current = after["gateway_metrics"]
    result = {}
    for kind in ("estimated_time", "kv_reuse"):
        key = f'gateaegis_inference_routing_estimates_total{{mode="enforce",stage="dispatch",kind="{kind}"}}'
        if label != "pressure" and (key not in current or key not in previous):
            return None
        result[kind + "_dispatches"] = current.get(key, 0) - previous.get(key, 0)
    for field in ("computed_input_tokens", "reused_input_tokens", "cache_hits"):
        result[field] = sum(worker[field] - before["mock_workers"][worker_id][field]
                            for worker_id, worker in after["mock_workers"].items())
    if (min(result.values()) < 0 or result["kv_reuse_dispatches"] > result["estimated_time_dispatches"]
            or (label == "pressure" and result["estimated_time_dispatches"])
            or (label != "kv" and result["kv_reuse_dispatches"])):
        return None
    return result


class SchedulingControl(mock.Control):
    def report(self):
        data = super().report()
        data["measured_work"] = measured_work(self.before, self.after, self.label)
        if data["measured_work"] is None:
            data["control_succeeded"] = False
        return data


class SchedulingCluster(ExitStack):
    def __init__(self, args):
        super().__init__()
        self.args = args
        with args.gateaegis_bin.open("rb") as binary:
            self.digest = hashlib.file_digest(binary, "sha256").hexdigest()

    @contextmanager
    def target(self, label, repetition, windows):
        # Recreate all state per run. No cache entry, counter or process identity
        # is inherited from a previous policy.
        with ExitStack() as stack:
            self.workers = []
            for index in range(2):
                worker = PhaseWorker(index, self.args)
                port = stack.enter_context(serving(worker=worker))
                self.workers.append((port, worker))
            identity = stack.enter_context(bench.mock_origin(0, 0))
            counter = stack.enter_context(serving(pool=self.workers))
            ports = [port for port, _ in self.workers]
            config = configuration(self.args, identity.port, counter, ports, label)
            with bench.gateway_process(config, self.args) as (process, path, log):
                port = bench.gateway_port(process, log)
                admin = mock.Admin(path, log)
                control = SchedulingControl(self, label, "enforce", process, admin, repetition, windows)
                deadline = time.monotonic() + 5
                while min(worker.probes for _, worker in self.workers) < 3:
                    if time.monotonic() > deadline:
                        raise mock.ControlError("phase calibration did not complete")
                    time.sleep(0.01)
                yield bench.Endpoint(label, "http", "127.0.0.1", port, bench.MOCK_ROUTE), control

    def settings(self):
        return {"scenario": self.args.scenario, "workers": 2, "slots_per_worker": self.args.worker_slots,
                "executable_sha256": self.digest, "prefill_decode_us_per_token": RATES_US[self.args.scenario],
                "initial_prefill_decode_us_per_token": [500, 4000], "poll_interval_ms": mock.POLL_MS,
                "calibration": "Each scrape adds 64 prefill and 8 decode tokens at the worker's synthetic rates.",
                "cache": ("One last completed prefix per worker, aligned to 16 tokens and capped at 224."
                          if self.args.scenario == "locality" else "Disabled"),
                "targets": {"pressure": "live counts", "estimated": "service times", "kv": "service times + hints"},
                "gpu_model": "Loopback CPU simulation. Each synthetic word is one input token."}
