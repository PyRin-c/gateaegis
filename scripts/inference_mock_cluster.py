"""Local vLLM-shaped workers and authenticated GateAegis operations for the benchmark."""

from collections import deque
from contextlib import ExitStack, contextmanager
from copy import copy
import hashlib
from http.client import HTTPConnection, HTTPException
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import threading
import time

import inference_bench as bench


POLL_MS = 100
STALE_MS = 500
SCRAPE_TIMEOUT_MS = 50
MAX_ADMIN_BYTES = 2 * 1024 * 1024
ADMIN_RE = re.compile(r"GateAegis isolated admin control plane active[^\r\n]*\bendpoint=loopback_token://127\.0\.0\.1:(\d+)\b")
OUTSTANDING_TOKENS = "gateaegis_inference_routing_outstanding_tokens"
PROMETHEUS_NAMES = frozenset(f"gateaegis_inference_{name}" for name in (
    "active_admissions", "pending_admissions", "request_buffer_reserved_bytes", "quota_active",
    "requests_total", "cancellation_total", "routing_decisions_total", "routing_workers", "routing_scrapes_total",
    "routing_estimates_total",
)) | {OUTSTANDING_TOKENS}


class WorkerOverloaded(Exception):
    pass


class ControlError(Exception):
    pass


def binary_digests(current, reference):
    digests = {}
    try:
        for path in dict.fromkeys((current, reference)):
            with path.open("rb") as executable:
                digests[path] = hashlib.file_digest(executable, "sha256").hexdigest()
    except OSError:
        raise ControlError("could not read a GateAegis executable for SHA-256") from None
    return {"current": digests[current], "reference": digests[reference]}


def outstanding_tokens_drained(metrics):
    values = [value for series, value in metrics.items() if series.partition("{")[0] == OUTSTANDING_TOKENS]
    return all(value == 0 for value in values) if values else None


class WorkerState:
    def __init__(self, label, args):
        self.label = label
        self.args = args
        self.slots = args.worker_slots
        self.max_waiting = args.concurrency
        self.lock = threading.Condition()
        self.waiters = deque()
        self.active = 0
        self.background = 0
        self.started = 0
        self.finished = 0
        self.disconnected = 0
        self.rejected = 0
        self.max_active = 0
        self.max_waited = 0
        self.gauges_available = True
        self.started_at = time.time()

    def reset(self):
        with self.lock:
            self.background = 0
            self.gauges_available = True
            self.lock.notify_all()
            if not self.lock.wait_for(lambda: not (self.active or self.waiters), timeout=10):
                raise ControlError("previous run left mock work active for over ten seconds")
            self.started = 0
            self.finished = 0
            self.disconnected = 0
            self.rejected = 0
            self.max_active = 0
            self.max_waited = 0

    def external_load(self, slots):
        with self.lock:
            self.background = slots
            self.lock.notify_all()

    def expose_metrics(self, available):
        with self.lock:
            self.gauges_available = available

    @contextmanager
    def generation(self):
        ticket = object()
        with self.lock:
            if len(self.waiters) >= self.max_waiting:
                self.rejected += 1
                raise WorkerOverloaded()
            self.waiters.append(ticket)
            if self.active + self.background >= self.slots or self.waiters[0] is not ticket:
                self.max_waited = max(self.max_waited, len(self.waiters))
            def ready():
                return self.waiters[0] is ticket and self.active + self.background < self.slots

            if not self.lock.wait_for(ready, self.args.timeout):
                self.waiters.remove(ticket)
                self.rejected += 1
                self.lock.notify_all()
                raise WorkerOverloaded()
            self.waiters.popleft()
            self.active += 1
            self.started += 1
            self.max_active = max(self.max_active, self.active)
            self.lock.notify_all()
        finished = False
        try:
            yield
            finished = True
        finally:
            with self.lock:
                self.active -= 1
                self.finished += finished
                self.disconnected += not finished
                self.lock.notify_all()

    def record(self):
        with self.lock:
            return {
                "active": self.active, "waiting": len(self.waiters), "background_slots": self.background,
                "started": self.started, "finished": self.finished, "disconnected": self.disconnected,
                "rejected": self.rejected, "max_active": self.max_active, "max_waiting": self.max_waited,
                "metrics_available": self.gauges_available,
            }

    def prometheus(self):
        sample = self.record()
        if not sample["metrics_available"]:
            return None
        occupied = sample["active"] + sample["background_slots"]
        running = min(self.slots, occupied)
        waiting = sample["waiting"] + max(0, occupied - self.slots)
        labels = f'{{model_name={json.dumps(self.args.model)},engine="0"}}'
        return (f"process_start_time_seconds {self.started_at}\n"
                f"vllm:num_requests_running{labels} {running}\n"
                f"vllm:num_requests_waiting{labels} {waiting}\n"
                f"vllm:kv_cache_usage_perc{labels} {running / self.slots}\n").encode()


class WorkerHandler(bench.MockOrigin):
    def do_GET(self):
        if self.path != "/metrics":
            super().do_GET()
            return
        payload = self.server.worker.prometheus()
        self.respond(200 if payload is not None else 503, payload or b"")

    def respond(self, status, payload=b""):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def send_stream(self, tokens, words, worker=None):
        state = self.server.worker
        try:
            with state.generation():
                super().send_stream(tokens, words, worker=state.label)
        except WorkerOverloaded:
            self.respond(503)


@contextmanager
def worker_server(label, args):
    with ThreadingHTTPServer(("127.0.0.1", 0), WorkerHandler) as server:
        server.worker = WorkerState(label, args)
        server.first_delay = args.mock_first_ms / 1000
        server.token_delay = args.mock_token_ms / 1000
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield server.server_port, server.worker
        finally:
            server.shutdown()
            thread.join()


def config_text(identity_port, worker_ports, args, mode):
    routing = ""
    if mode != "p2c":
        routing = f"""
[server.inference.routes.chat.routing]
mode = "{mode}"
model = {json.dumps(args.model)}
poll_interval_ms = {POLL_MS}
stale_after_ms = {STALE_MS}
scrape_timeout_ms = {SCRAPE_TIMEOUT_MS}
metrics_path = "/metrics"
"""
    config = bench.gateway_config(identity_port, args, engine_ports=worker_ports, routing=routing)
    return """[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = "admin.token"
""" + config


class Admin:
    def __init__(self, config, log):
        with log.open(encoding="utf-8", errors="replace") as source:
            match = ADMIN_RE.search(bench.ANSI.sub("", source.read(64 * 1024)))
        if not match:
            raise ControlError("temporary GateAegis did not report its isolated admin listener")
        self.port = int(match[1])
        self.config = config
        try:
            self.token = config.with_name("admin.token").read_text(encoding="utf-8").strip()
        except OSError:
            raise ControlError("temporary GateAegis did not issue an admin token") from None

    def request(self, path, payload=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5 if payload is not None else 1)
        try:
            headers = {"Authorization": "Bearer " + self.token}
            if payload is None:
                connection.request("GET", path, headers=headers)
            else:
                headers["Content-Type"] = "application/json"
                connection.request("POST", path, body=json.dumps(payload).encode(), headers=headers)
            with connection.getresponse() as response:
                if response.status != 200:
                    raise ControlError(f"local admin {path} returned HTTP {response.status}")
                body = response.read(MAX_ADMIN_BYTES + 1)
                if len(body) > MAX_ADMIN_BYTES:
                    raise ControlError("local admin response exceeded byte limit")
                return body
        except (OSError, HTTPException):
            raise ControlError(f"local admin {path} request failed") from None
        finally:
            connection.close()

    def generation(self):
        return self.parse_generation(self.request("/healthz"))

    @staticmethod
    def parse_generation(payload):
        try:
            generation = json.loads(payload)["generation"]
            if type(generation) is int and generation >= 0:
                return generation
        except (ValueError, KeyError, TypeError):
            pass
        raise ControlError("local admin returned an invalid generation")

    def reload(self, new_config, before):
        config = new_config.encode()
        next_path = self.config.with_suffix(".next")
        try:
            next_path.write_bytes(config)
            next_path.replace(self.config)
        except OSError:
            raise ControlError("could not replace temporary GateAegis config") from None
        response = self.request("/reload", {
            "expected_generation": before, "expected_config_sha256": hashlib.sha256(config).hexdigest(),
        })
        after = self.parse_generation(response)
        if after != before + 1 or self.generation() != after:
            raise ControlError("local admin did not activate the replacement generation")
        return after

    def metrics(self):
        metrics = {}
        for line in self.request("/metrics").decode("utf-8", errors="replace").splitlines():
            series, _, raw_value = line.partition(" ")
            if series.split("{", 1)[0] in PROMETHEUS_NAMES:
                try:
                    metrics[series] = int(raw_value)
                except ValueError:
                    continue
        return metrics


def process_sample(pid):
    if os.name != "posix":
        return None
    directory = Path("/proc") / str(pid)
    try:
        stat = (directory / "stat").read_text().rsplit(")", 1)[1].split()
        return {
            "cpu_seconds": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
            "rss_bytes": int(stat[21]) * os.sysconf("SC_PAGE_SIZE"),
            "open_fds": sum(1 for _ in (directory / "fd").iterdir()),
        }
    except (OSError, IndexError, ValueError):
        return None


class Control:
    def __init__(self, cluster, label, mode, process, admin, repetition, windows):
        self.cluster = cluster
        self.args = cluster.args
        self.label = label
        self.mode = mode
        self.pid = process.pid
        self.admin = admin
        self.repetition = repetition
        self.windows = windows
        self.worker_labels = tuple(state.label for _, state in cluster.workers)
        self.stopped = threading.Event()
        self.before = None
        self.after = None
        self.events = []
        self.samples = 0
        self.sample_errors = 0
        self.process_peaks = {}
        self.start_time = None
        self.thread = None
        self.cutover = None
        self.retired_in_flight_completions = 0
        self.retired_post_reload_requests = 0
        self.replacement_post_reload_requests = 0

    def workers(self):
        return {state.label: state.record() for _, state in self.cluster.workers}

    def sample(self, phase):
        from inference_compare import append_jsonl

        try:
            generation = self.admin.generation()
            metrics = self.admin.metrics()
        except ControlError:
            self.sample_errors += 1
            generation, metrics = None, {}
        resources = process_sample(self.pid)
        if resources is not None:
            for key, value in resources.items():
                self.process_peaks[key] = max(value, self.process_peaks.get(key, 0))
        data = {"generation": generation, "gateway_metrics": metrics,
                "mock_workers": self.workers(), "process": resources}
        self.samples += 1
        append_jsonl(self.windows, {"type": "snapshot", "phase": phase, "target": self.label,
                                    "repetition": self.repetition, "elapsed_seconds": self.elapsed(), **data})
        if self.windows is not None:
            self.windows.flush()
        return data

    def elapsed(self):
        return time.perf_counter() - self.start_time if self.start_time is not None else 0.0

    def prepare(self):
        self.before = self.sample("before_load")

    def start(self, start):
        self.start_time = start
        self.thread = threading.Thread(target=self.schedule, daemon=True)
        self.thread.start()

    def stop(self):
        self.stopped.set()
        self.thread.join()
        self.after = self.sample("after_drain")
        if self.drained(self.after) is False:
            deadline = time.perf_counter() + 2
            while time.perf_counter() < deadline:
                if not any(worker["active"] or worker["waiting"] for worker in self.workers().values()):
                    break
                time.sleep(0.02)
            self.after = self.sample("after_settle")

    @staticmethod
    def drained(snapshot):
        metrics = snapshot["gateway_metrics"]
        gates = (metrics.get("gateaegis_inference_active_admissions"),
                 metrics.get("gateaegis_inference_pending_admissions"))
        sampled_workers = snapshot["mock_workers"].values()
        return gates == (0, 0) and all(not (worker["active"] or worker["waiting"]) for worker in sampled_workers)

    def observe_result(self, scheduled, result):
        cutover = self.cutover
        if cutover is None or result.worker is None:
            return
        acknowledged, retired, replacement = cutover
        started = scheduled + result.schedule_lag
        if started >= acknowledged:
            self.retired_post_reload_requests += result.worker == retired
            self.replacement_post_reload_requests += result.worker == replacement
        elif result.worker == retired and result.outcome == "completed" and scheduled + result.duration > acknowledged:
            self.retired_in_flight_completions += 1

    def schedule(self):
        phases = deque()
        if self.args.scenario == "recovery":
            phases.extend((self.start_time + self.args.duration * offset, name) for offset, name in (
                (0.15, "skew"), (0.35, "metrics_dropout"), (0.55, "metrics_restore_and_shift"),
                (0.75, "replace_and_reload"),
            ))
        next_sample = self.start_time + self.args.window_seconds
        while not self.stopped.is_set():
            if phases and phases[0][0] <= next_sample:
                scheduled, phase = phases.popleft()
                if self.stopped.wait(max(0.0, scheduled - time.perf_counter())):
                    return
                self.transition(phase, scheduled - self.start_time)
            else:
                if self.stopped.wait(max(0.0, next_sample - time.perf_counter())):
                    return
                self.sample("periodic")
                next_sample = time.perf_counter() + self.args.window_seconds

    def transition(self, phase, scheduled):
        workers = self.cluster.workers[:self.args.workers]
        event = {"phase": phase, "scheduled_seconds": scheduled, "started_seconds": self.elapsed(), "ok": True}
        if phase == "skew":
            workers[0][1].external_load(1)
        elif phase == "metrics_dropout":
            for _, state in workers:
                state.expose_metrics(False)
        elif phase == "metrics_restore_and_shift":
            event["before"] = self.sample("end_of_dropout")
            workers[0][1].external_load(0)
            workers[1][1].external_load(1)
            for _, state in workers:
                state.expose_metrics(True)
        elif phase == "replace_and_reload":
            event["before"] = self.sample("before_reload")
            generation = event["before"]["generation"]
            try:
                if generation is None:
                    raise ControlError("could not read generation before replacement")
                new_ports = [port for port, _ in workers]
                new_ports[1] = self.cluster.workers[-1][0]
                new_config = config_text(self.cluster.identity.port, new_ports, self.args, self.mode)
                event["published_generation"] = self.admin.reload(new_config, generation)
                event["retired_worker"] = workers[1][1].label
                event["replacement_worker"] = self.cluster.workers[-1][1].label
                self.cutover = (time.perf_counter(), event["retired_worker"], event["replacement_worker"])
                event["reload_acknowledged_seconds"] = self.cutover[0] - self.start_time
                workers[1][1].external_load(0)
            except ControlError as error:
                event["ok"] = False
                event["error"] = str(error)
        event["completed_seconds"] = self.elapsed()
        event["after"] = self.sample(phase)
        self.events.append(event)

    def report(self):
        expected = 4 if self.args.scenario == "recovery" else 0
        metrics = self.before["gateway_metrics"]
        should_observe = self.mode != "p2c"
        routing_drained = outstanding_tokens_drained(self.after["gateway_metrics"])
        fresh = 'gateaegis_inference_routing_workers{state="fresh"}'
        telemetry_exercised = None
        validated = metrics.get(fresh) == self.args.workers
        if should_observe and expected and len(self.events) == expected:
            loss, replacement = self.events[-2:]
            telemetry_exercised = {
                "fresh_workers_before_restore": loss["before"]["gateway_metrics"].get(fresh),
                "fresh_workers_before_reload": replacement["before"]["gateway_metrics"].get(fresh),
                "fresh_workers_after_drain": self.after["gateway_metrics"].get(fresh),
            }
            validated = validated and tuple(telemetry_exercised.values()) == (0, self.args.workers, self.args.workers)
        resources = None
        if self.before["process"] is not None and self.after["process"] is not None:
            resources = {
                "cpu_seconds_during_measured_run": self.after["process"]["cpu_seconds"] - self.before["process"]["cpu_seconds"],
                "sampled_peak_rss_bytes": self.process_peaks["rss_bytes"],
                "sampled_peak_fds": self.process_peaks["open_fds"],
            }
        return {
            "control_succeeded": (self.sample_errors == 0 and len(self.events) == expected
                                  and self.retired_post_reload_requests == 0 and self.drained(self.after)
                                  and routing_drained is not False
                                  and (validated or not should_observe) and all(event["ok"] for event in self.events)),
            "snapshot_count": self.samples, "snapshot_errors": self.sample_errors,
            "before": self.before, "after": self.after, "transitions": self.events,
            "drained": self.drained(self.after), "recovery_telemetry": telemetry_exercised,
            "routing_outstanding_tokens_drained": routing_drained,
            "recovery_streams": {"retired_worker_completed_across_reload_ack": self.retired_in_flight_completions,
                                 "retired_worker_started_after_reload_ack": self.retired_post_reload_requests,
                                 "replacement_worker_started_after_reload_ack": self.replacement_post_reload_requests} if expected else None,
            "process_resource_summary": resources,
        }


class MockCluster(ExitStack):
    def __init__(self, args):
        super().__init__()
        self.args = args
        self.release_comparison = None
        if args.reference_gateaegis_bin:
            self.release_comparison = {
                "executable_sha256": binary_digests(args.gateaegis_bin, args.reference_gateaegis_bin),
                "targets": {
                    "p2c": {"executable": "current", "routing_mode": "p2c"},
                    "reference": {"executable": "reference", "routing_mode": "enforce"},
                    "enforce": {"executable": "current", "routing_mode": "enforce"},
                },
            }

    def __enter__(self):
        super().__enter__()
        try:
            self.identity = self.enter_context(bench.mock_origin(0, 0))
            self.workers = [self.enter_context(worker_server(f"worker-{index}", self.args))
                            for index in range(self.args.workers)]
            if self.args.scenario == "recovery":
                self.workers.append(self.enter_context(worker_server("replacement", self.args)))
            return self
        except BaseException:
            self.close()
            raise

    @contextmanager
    def target(self, label, repetition, windows):
        for _, worker in self.workers:
            worker.reset()
        if self.args.scenario == "skew":
            self.workers[0][1].external_load(1)
        ports = [port for port, _ in self.workers[:self.args.workers]]
        gateway_args = self.args
        mode = label
        if self.release_comparison:
            variant = self.release_comparison["targets"][label]
            mode = variant["routing_mode"]
            if variant["executable"] == "reference":
                gateway_args = copy(self.args)
                gateway_args.gateaegis_bin = self.args.reference_gateaegis_bin
        config = config_text(self.identity.port, ports, self.args, mode)
        with bench.gateway_process(config, gateway_args) as (process, path, log):
            port = bench.gateway_port(process, log)
            admin = Admin(path, log)
            control = Control(self, label, mode, process, admin, repetition, windows)
            time.sleep(2 * POLL_MS / 1000)
            yield bench.Endpoint(label, "http", "127.0.0.1", port, bench.MOCK_ROUTE), control

    def settings(self):
        settings = {"scenario": self.args.scenario, "workers": self.args.workers, "slots_per_worker": self.args.worker_slots,
                "first_output_delay_ms": self.args.mock_first_ms, "output_event_delay_ms": self.args.mock_token_ms,
                "poll_interval_ms": POLL_MS, "stale_after_ms": STALE_MS, "scrape_timeout_ms": SCRAPE_TIMEOUT_MS,
                "skew": "Reserve one generation slot on one worker to simulate external load. All workers use identical service times.",
                "recovery": "During load: reserve a slot on the first worker, disable all worker metrics, restore metrics and shift the reservation to the second worker, then replace the second endpoint via admin reload and leave the old endpoint serving its existing streams.",
                "gpu_model": "Synthetic worker queues; no GPU allocation or KV/prefix-cache simulation."}
        if self.release_comparison:
            settings["release_comparison"] = self.release_comparison
        return settings
