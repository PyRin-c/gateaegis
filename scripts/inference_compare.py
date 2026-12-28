"""Reproducible comparison and duration-based soak for Chat Completions SSE."""

import argparse
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
import json
import math
from pathlib import Path
import random
import statistics
import threading
import time

import inference_bench as bench


MIN_PAIRED_REPETITIONS = 5
BOOTSTRAP_SAMPLES = 4000
METRICS = ("schedule_lag", "first_visible", "first_useful", "completion",
           "max_useful_event_gap", "estimated_tpot")
MOCK_TARGETS = ("p2c", "observe", "enforce")
SCHEDULING_SCENARIOS = ("heterogeneous", "locality")
SCHEDULING_TARGETS = ("pressure", "estimated", "kv")
REFERENCE_TARGETS = ("p2c", "reference", "enforce")


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="inference_bench.py compare", description=__doc__)
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("--endpoint", action="append", type=bench.endpoint_arg, default=[],
                         metavar="LABEL=URL", help="repeat for two or more explicit service URLs")
    targets.add_argument("--gateaegis-bin", type=Path,
                         help="compare three modes with the same loopback mock worker pool")
    parser.add_argument("--reference-gateaegis-bin", type=Path, metavar="PATH",
                        help="with --gateaegis-bin, compare current P2C, reference enforce, and current enforce")
    parser.add_argument("--baseline", help="reference label (default: p2c, direct, or first label)")
    parser.add_argument("--api-key-env", metavar="NAME")
    parser.add_argument("--endpoint-key-env", type=bench.assignment, action="append", default=[],
                        metavar="LABEL=NAME")
    parser.add_argument("--gpus", action="append", type=bench.assignment, default=[], metavar="LABEL=N")
    parser.add_argument("--model", default="benchmark")
    parser.add_argument("--prompt-style", choices=("repeated", "exact_reply"), default="repeated",
                        help="exact_reply requests a fixed answer with temperature zero and validates it locally")
    parser.add_argument("--workload", action="append", type=bench.workload_arg,
                        metavar="LABEL:INPUT_WORDS:MAX_TOKENS[:WEIGHT]")
    parser.add_argument("--mode", choices=("open", "closed"), default="open")
    parser.add_argument("--rate", type=bench.positive_float, default=20.0,
                        help="open-loop arrivals per second")
    parser.add_argument("--concurrency", type=bench.positive_int, default=8)
    length = parser.add_mutually_exclusive_group()
    length.add_argument("--requests", type=bench.positive_int, default=100,
                        help="arrival count per target per measured run (default: 100)")
    length.add_argument("--duration", type=bench.positive_float, metavar="SECONDS",
                        help="offer load for this duration per target per measured run")
    parser.add_argument("--warmup", type=bench.positive_int, default=10,
                        help="unmeasured requests per target per repetition (default: 10)")
    parser.add_argument("--repetitions", type=bench.positive_int, default=5)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--timeout", type=bench.positive_float, default=30.0)
    parser.add_argument("--cancel-fraction", type=bench.fraction, default=0.0)
    parser.add_argument("--cancel-after", type=bench.positive_float, default=0.10)
    parser.add_argument("--slo-ttft-ms", type=bench.positive_float, default=1000.0)
    parser.add_argument("--slo-completion-ms", type=bench.positive_float, default=5000.0)
    parser.add_argument("--slo-tpot-ms", type=bench.positive_float)
    parser.add_argument("--min-slo-attainment", type=bench.fraction, default=0.99,
                        help="required SLO fraction for each workload (default: 0.99)")
    parser.add_argument("--min-output-token-ratio", type=bench.fraction, default=0.95,
                        help="minimum candidate/baseline mean output length for each workload (default: 0.95)")
    parser.add_argument("--scenario", choices=("steady", "skew", "recovery", *SCHEDULING_SCENARIOS),
                        help="loopback scenario; heterogeneous and locality compare pressure, estimated time and KV")
    parser.add_argument("--workers", type=bench.positive_int, help="loopback worker count (default: 2)")
    parser.add_argument("--worker-slots", type=bench.positive_int,
                        help="concurrent generations per loopback worker (default: 2)")
    parser.add_argument("--mock-first-ms", type=bench.positive_float, help="mock first output latency (default: 25)")
    parser.add_argument("--mock-token-ms", type=bench.positive_float, help="mock output event interval (default: 8)")
    parser.add_argument("--window-seconds", type=bench.positive_float, default=30.0,
                        help="interval for rolling summaries and loopback snapshots")
    parser.add_argument("--raw", type=Path, help="write sanitized per-request JSON Lines to a new file")
    parser.add_argument("--windows", type=Path, help="write rolling summaries and snapshots to a new JSON Lines file")
    parser.add_argument("--output", type=Path, help="write the report to this file instead of stdout")
    args = parser.parse_args(argv)
    if args.workload is None:
        args.workload = [bench.Workload("short", 32, 8, 3.0), bench.Workload("long", 256, 24, 1.0)]
    if len({item.name for item in args.workload}) != len(args.workload):
        parser.error("workload labels must be unique")
    if not math.isfinite(sum(item.weight for item in args.workload)):
        parser.error("total workload weight must be finite")
    if args.cancel_fraction and args.cancel_after >= args.timeout:
        parser.error("planned cancellation must precede the request timeout")
    if args.repetitions > 100:
        parser.error("at most 100 repetitions are supported")
    if args.window_seconds < 0.1:
        parser.error("--window-seconds must be at least 0.1 seconds")
    paths = [item.resolve() for item in (args.raw, args.windows, args.output) if item is not None]
    if len(paths) != len(set(paths)):
        parser.error("raw, windows, and output must name different files")
    if args.reference_gateaegis_bin:
        if not args.gateaegis_bin:
            parser.error("--reference-gateaegis-bin requires --gateaegis-bin")
        args.reference_gateaegis_bin = args.reference_gateaegis_bin.resolve()
        if not args.reference_gateaegis_bin.is_file():
            parser.error("--reference-gateaegis-bin must name a local executable file")
    mock_options = (args.scenario, args.workers, args.worker_slots, args.mock_first_ms, args.mock_token_ms)
    if args.gateaegis_bin:
        args.gateaegis_bin = args.gateaegis_bin.resolve()
        if not args.gateaegis_bin.is_file():
            parser.error("--gateaegis-bin must name a local executable file")
        if args.api_key_env or args.endpoint_key_env or args.gpus:
            parser.error("loopback mocks use synthetic authentication and have no GPU count")
        if args.prompt_style != "repeated":
            parser.error("--prompt-style exact_reply requires explicit endpoints")
        if not bench.MODEL.fullmatch(args.model):
            parser.error("--model must be a valid GateAegis model identifier")
        if args.concurrency > 4096 or args.timeout > 86400:
            parser.error("local GateAegis supports at most 4096 concurrent requests and a one-day timeout")
        args.scenario = args.scenario or "steady"
        if args.scenario in SCHEDULING_SCENARIOS:
            if args.reference_gateaegis_bin or args.workers not in (None, 2) or args.mock_first_ms or args.mock_token_ms:
                parser.error("scheduling scenarios use two workers, one binary and scenario-specific phase times")
            if any(item.words > 8192 for item in args.workload):
                parser.error("scheduling scenarios accept up to 8192 synthetic words per workload")
            if args.scenario == "locality" and any(item.words < 32 for item in args.workload):
                parser.error("locality requires at least 32 input words per workload")
            from inference_scheduling_mock import SyntheticWorkload
            args.workload = [SyntheticWorkload(w.name, w.words, w.max_tokens, w.weight) for w in args.workload]
        args.workers = args.workers or 2
        args.worker_slots = args.worker_slots or 2
        args.mock_first_ms = args.mock_first_ms or 25.0
        args.mock_token_ms = args.mock_token_ms or 8.0
        if not 2 <= args.workers <= 32 or args.worker_slots > 128:
            parser.error("mock pool requires 2–32 workers and at most 128 slots per worker")
        if args.scenario in ("skew", "recovery") and args.worker_slots < 2:
            parser.error("skew and recovery require at least two slots per worker")
        if args.scenario == "recovery" and (args.duration is None or args.duration < 4):
            parser.error("recovery requires --duration of at least 4 seconds")
        labels = loopback_labels(args)
    else:
        if any(option is not None for option in mock_options):
            parser.error("mock options require --gateaegis-bin")
        labels = tuple(endpoint.label for endpoint in args.endpoint)
        if len(labels) < 2 or len(set(labels)) != len(labels):
            parser.error("supply at least two distinct endpoint labels")
    args.baseline = args.baseline or next((label for label in ("p2c", "direct") if label in labels), labels[0])
    if args.baseline not in labels:
        parser.error("--baseline must name a target label")
    for overrides in (args.gpus, args.endpoint_key_env):
        names = [label for label, _ in overrides]
        if any(label not in labels for label in names) or len(names) != len(set(names)):
            parser.error("GPU and credential overrides must use distinct known endpoint labels")
    try:
        args.gpus = {label: bench.positive_int(value) for label, value in args.gpus}
    except (ValueError, argparse.ArgumentTypeError):
        parser.error("GPU count must be a positive integer")
    return args


def loopback_labels(args):
    if args.scenario in SCHEDULING_SCENARIOS:
        return SCHEDULING_TARGETS
    return REFERENCE_TARGETS if args.reference_gateaegis_bin else MOCK_TARGETS


class Distribution:
    """Bounded-memory histogram with 2%-wide buckets and an exact maximum."""

    FLOOR_MS = 0.001
    LOG_STEP = math.log(1.02)

    def __init__(self):
        self.buckets = Counter()
        self.count = 0
        self.maximum = None

    def add(self, seconds):
        if seconds is None:
            return
        milliseconds = max(0.0, seconds * 1000)
        bucket = math.ceil(math.log(max(milliseconds, self.FLOOR_MS) / self.FLOOR_MS) / self.LOG_STEP)
        self.buckets[bucket] += 1
        self.count += 1
        self.maximum = max(milliseconds, self.maximum or 0)

    def report(self):
        report = dict.fromkeys(("p50", "p95", "p99"))
        if self.count:
            ranks = [math.ceil(self.count * percentile / 100) for percentile in (50, 95, 99)]
            seen, index = 0, 0
            ordered = sorted(self.buckets.items())
            for key, rank in zip(report, ranks):
                while seen < rank:
                    bucket, count = ordered[index]
                    seen += count
                    index += 1
                report[key] = min(self.maximum, self.FLOOR_MS * math.exp(bucket * self.LOG_STEP))
        return {"count": self.count, **report, "max": self.maximum}


class Summary:
    def __init__(self):
        self.outcomes = Counter()
        self.http_statuses = Counter()
        self.planned = Counter()
        self.eligible = 0
        self.completed = 0
        self.attained = 0
        self.reply_matches = 0
        self.usage_count = 0
        self.output_tokens = 0
        self.timing = {metric: Distribution() for metric in METRICS}

    def add(self, result, attained):
        self.outcomes[result.outcome] += 1
        if result.http_status is not None:
            self.http_statuses[result.http_status] += 1
        self.timing["schedule_lag"].add(result.schedule_lag)
        if result.planned_cancel:
            self.planned[result.outcome] += 1
            return
        self.eligible += 1
        self.attained += attained
        if result.outcome != "completed":
            return
        self.completed += 1
        self.reply_matches += result.exact_reply_match is True
        if result.output_tokens is not None:
            self.usage_count += 1
            self.output_tokens += result.output_tokens
        for name, seconds in (
            ("first_visible", result.first_visible), ("first_useful", result.ttft),
            ("completion", result.duration), ("max_useful_event_gap", result.max_event_gap),
            ("estimated_tpot", result.estimated_tpot),
        ):
            self.timing[name].add(seconds)

    def report(self, elapsed, gpus, verify_reply):
        goodput = self.attained / elapsed
        return {
            "offered": self.outcomes.total(),
            "elapsed_seconds": elapsed,
            "observed_offered_requests_per_second": self.outcomes.total() / elapsed,
            "completed_requests_per_second": self.completed / elapsed,
            "reported_output_tokens_per_second": self.output_tokens / elapsed,
            "outcomes": dict(sorted(self.outcomes.items())),
            "http_statuses": dict(sorted(self.http_statuses.items())),
            "planned_cancellations": {"offered": self.planned.total(), "outcomes": dict(sorted(self.planned.items()))},
            "slo_eligible_requests": self.eligible,
            "slo_attained_requests": self.attained,
            "slo_attainment": self.attained / self.eligible if self.eligible else None,
            "goodput_requests_per_second": goodput,
            "goodput_requests_per_second_per_gpu": goodput / gpus if gpus else None,
            "completed": self.completed,
            "completions_with_usage": self.usage_count,
            "mean_reported_output_tokens": self.output_tokens / self.usage_count if self.usage_count else None,
            "completed_exact_replies": self.reply_matches if verify_reply else None,
            "timing_ms": {metric: values.report() for metric, values in self.timing.items()},
        }


class Totals:
    def __init__(self, args, gpus):
        self.args = args
        self.gpus = gpus
        self.elapsed = 0.0
        self.verify_reply = args.prompt_style == "exact_reply"
        self.overall = Summary()
        self.workloads = {load.name: Summary() for load in args.workload}

    def add(self, result, attained):
        self.overall.add(result, attained)
        self.workloads[result.workload].add(result, attained)

    def report(self, elapsed=None):
        duration = elapsed if elapsed is not None else self.elapsed
        return {
            "aggregate": self.overall.report(duration, self.gpus, self.verify_reply),
            "workloads": {name: summary.report(duration, self.gpus, self.verify_reply)
                          for name, summary in self.workloads.items()},
        }


class JsonLines:
    def __init__(self, sink):
        self.sink = sink
        self.lock = threading.Lock()

    def write(self, value):
        with self.lock:
            self.sink.write(value)

    def flush(self):
        with self.lock:
            self.sink.flush()


def append_jsonl(sink, record):
    if sink is not None:
        sink.write(json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n")


def milliseconds(seconds):
    return None if seconds is None else seconds * 1000


def save_result(sink, label, repetition, index, offered, result, attained):
    append_jsonl(sink, {
        "type": "request", "target": label, "repetition": repetition, "index": index,
        "offered_at_ms": milliseconds(offered), "workload": result.workload,
        "planned_cancel": result.planned_cancel, "outcome": result.outcome,
        "http_status": result.http_status, "slo_attained": attained,
        "schedule_lag_ms": milliseconds(result.schedule_lag),
        "first_visible_ms": milliseconds(result.first_visible), "first_useful_ms": milliseconds(result.ttft),
        "completion_ms": milliseconds(result.duration), "estimated_tpot_ms": milliseconds(result.estimated_tpot),
        "max_useful_event_gap_ms": milliseconds(result.max_event_gap), "output_tokens": result.output_tokens,
        "exact_reply_match": result.exact_reply_match, "mock_worker": result.worker,
    })


class Measurement:
    def __init__(self, endpoint, args, repetition, overall, raw, windows):
        self.endpoint = endpoint
        self.repetition = repetition
        self.raw = raw
        self.windows = windows
        self.overall = overall
        self.run = Totals(args, endpoint.gpu_count)
        self.window = Totals(args, endpoint.gpu_count) if windows is not None else None
        self.window_start = 0.0

    def record(self, index, offered, result):
        attained = (not result.planned_cancel and bench.within_slo(result, self.run.args, visible_only=True)
                    and result.exact_reply_match is not False)
        self.run.add(result, attained)
        self.overall.add(result, attained)
        if self.window is not None:
            self.window.add(result, attained)
        save_result(self.raw, self.endpoint.label, self.repetition, index, offered, result, attained)

    def rotate(self, elapsed):
        if self.window is None or elapsed <= self.window_start:
            return
        append_jsonl(self.windows, {
            "type": "window", "target": self.endpoint.label, "repetition": self.repetition,
            "from_seconds": self.window_start, "to_seconds": elapsed,
            **self.window.report(elapsed - self.window_start),
        })
        self.windows.flush()
        if self.raw is not None:
            self.raw.flush()
        self.window = Totals(self.run.args, self.endpoint.gpu_count)
        self.window_start = elapsed

    def finish(self, elapsed, observed_elapsed):
        self.rotate(observed_elapsed)
        self.overall.elapsed += elapsed
        return self.run.report(elapsed)


def run_load(endpoint, args, repetition, measurement=None, control=None):
    rng = random.Random(f"{args.seed}:{repetition}:{'measure' if measurement else 'warmup'}")
    weights = [item.weight for item in args.workload]
    bodies = {item.name: item.body(args.model, args.prompt_style) for item in args.workload}
    duration = args.duration if measurement else None
    limit = args.requests if measurement else args.warmup
    active = {}
    offered = 0
    if control:
        control.prepare()
    start = time.perf_counter()
    horizon = duration
    if horizon is None and measurement and args.mode == "open":
        horizon = limit / args.rate
    end = start + horizon if horizon is not None else None
    last_outcome_offset = 0.0
    next_window = start + args.window_seconds if measurement and measurement.window is not None else math.inf
    known_workers = control.worker_labels if control else ()
    if control:
        control.start(start)

    try:
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            while True:
                now = time.perf_counter()
                if now >= next_window:
                    measurement.rotate(now - start)
                    next_window = now + args.window_seconds
                for future in tuple(active):
                    if future.done():
                        index, scheduled, offset = active.pop(future)
                        result = future.result()
                        last_outcome_offset = max(last_outcome_offset, offset + result.duration)
                        if control:
                            control.observe_result(scheduled, result)
                        if measurement:
                            measurement.record(index, offset, result)

                if args.mode == "open":
                    offset = offered / args.rate
                    scheduled = start + offset
                    may_offer = offset < duration if duration is not None else offered < limit
                else:
                    scheduled = now if len(active) < args.concurrency else math.inf
                    offset = scheduled - start
                    may_offer = now < end if end is not None else offered < limit
                if may_offer and scheduled <= now:
                    load = rng.choices(args.workload, weights, k=1)[0]
                    cancel = rng.random() < args.cancel_fraction and measurement is not None
                    arrival = bench.Arrival(load, cancel)
                    if len(active) >= args.concurrency:
                        last_outcome_offset = max(last_outcome_offset, now - start)
                        if measurement:
                            result = bench.Result(load.name, cancel, "client_shed", schedule_lag=now - scheduled)
                            measurement.record(offered, offset, result)
                    else:
                        future = executor.submit(
                            bench.request, endpoint, arrival, bodies[load.name], scheduled,
                            args.timeout, args.cancel_after, retain_event_gaps=False,
                            known_workers=known_workers, validate_reply=args.prompt_style == "exact_reply",
                        )
                        active[future] = (offered, scheduled, offset)
                    offered += 1
                    continue

                if not may_offer and not active and (end is None or now >= end):
                    break
                wake_at = min(scheduled if may_offer else math.inf, next_window)
                if end is not None and now < end:
                    wake_at = min(wake_at, end)
                delay = max(0.0, wake_at - time.perf_counter())
                if active:
                    wait(active, timeout=None if math.isinf(delay) else delay, return_when=FIRST_COMPLETED)
                else:
                    time.sleep(delay)
        elapsed = max(horizon or 0, last_outcome_offset, 1e-9)
        observed_elapsed = max(time.perf_counter() - start, elapsed)
    finally:
        if control:
            control.stop()
    return measurement.finish(elapsed, observed_elapsed) if measurement else None


def quality_gates(baseline, candidate, args):
    gates = {}
    for label, run in candidate["workloads"].items():
        base = baseline["workloads"][label]
        reached = run["slo_attainment"]
        base_tokens = base["mean_reported_output_tokens"]
        output_tokens = run["mean_reported_output_tokens"]
        usage_complete = (run["completed"] > 0 and run["completions_with_usage"] == run["completed"]
                          and base["completed"] > 0 and base["completions_with_usage"] == base["completed"])
        ratio = output_tokens / base_tokens if output_tokens is not None and base_tokens else None
        exact = run["completed_exact_replies"]
        baseline_exact = base["completed_exact_replies"]
        gates[label] = {
            "baseline_observed_eligible_requests": base["slo_eligible_requests"],
            "candidate_observed_eligible_requests": run["slo_eligible_requests"],
            "slo_attainment_passed": reached is not None and reached >= args.min_slo_attainment,
            "output_length_passed": usage_complete and ratio is not None and ratio >= args.min_output_token_ratio,
            "candidate_to_baseline_mean_output_tokens": ratio,
            "both_reported_usage_for_all_completions": usage_complete,
            "exact_reply_passed": (None if exact is None else
                                   exact == run["completed"] and baseline_exact == base["completed"]),
        }
    passed = all(gate["slo_attainment_passed"] and gate["output_length_passed"]
                 and gate["exact_reply_passed"] is not False for gate in gates.values())
    return passed, gates


def paired_interval(differences, seed):
    if len(differences) < MIN_PAIRED_REPETITIONS:
        return None
    rng = random.Random(f"{seed}:paired-bootstrap")
    size = len(differences)
    samples = sorted(statistics.fmean(rng.choices(differences, k=size)) for _ in range(BOOTSTRAP_SAMPLES))
    alpha = 0.025
    return [samples[math.ceil(alpha * len(samples)) - 1], samples[math.ceil((1 - alpha) * len(samples)) - 1]]


def compare_targets(targets, args):
    baseline = next(target for target in targets if target["label"] == args.baseline)
    comparisons = []
    for candidate in targets:
        if candidate is baseline:
            continue
        per_gpu = baseline["gpu_count"] is not None and candidate["gpu_count"] is not None
        count_mismatch = (baseline["gpu_count"] is None) != (candidate["gpu_count"] is None)
        control_ok = all(run.get("loopback_observations", {}).get("control_succeeded", True)
                         for target in (baseline, candidate) for run in target["runs"])
        units = "requests/second/GPU" if per_gpu else "requests/second"
        key = "goodput_requests_per_second" + ("_per_gpu" if per_gpu else "")
        differences = [right["aggregate"][key] - left["aggregate"][key]
                       for left, right in zip(baseline["runs"], candidate["runs"], strict=True)]
        interval = paired_interval(differences, args.seed)
        quality_passed, gates = quality_gates(baseline, candidate, args)
        if not control_ok:
            verdict = "loopback_control_failed"
        elif not quality_passed:
            verdict = "quality_gate_failed"
        elif count_mismatch:
            verdict = "gpu_counts_incomplete"
        elif interval is None or interval[0] <= 0 < interval[1]:
            verdict = "inconclusive"
        elif interval[0] > 0:
            verdict = "improvement_supported"
        else:
            verdict = "no_improvement"
        base_rate = baseline["aggregate"][key]
        candidate_rate = candidate["aggregate"][key]
        comparisons.append({
            "baseline": baseline["label"], "candidate": candidate["label"], "unit": units,
            "verdict": verdict, "quality_gates_passed": quality_passed, "quality_gates_by_workload": gates,
            "candidate_to_baseline_goodput": candidate_rate / base_rate if base_rate else None,
            "paired_mean_goodput_delta": statistics.fmean(differences),
            "paired_goodput_delta_ci95": interval,
            "paired_repetitions": len(differences),
        })
    return comparisons


def benchmark(args, raw, windows):
    with ExitStack() as stack:
        if args.gateaegis_bin:
            if args.scenario in SCHEDULING_SCENARIOS:
                from inference_scheduling_mock import SchedulingCluster
                cluster = stack.enter_context(SchedulingCluster(args))
            else:
                from inference_mock_cluster import MockCluster
                cluster = stack.enter_context(MockCluster(args))
            matrix = [(label, None) for label in loopback_labels(args)]
        else:
            cluster = None
            matrix = [(endpoint.label, endpoint) for endpoint in bench.configured_endpoints(args)]
        totals = {label: Totals(args, endpoint.gpu_count if endpoint else None) for label, endpoint in matrix}
        runs = {label: [] for label, _ in matrix}
        for repetition in range(args.repetitions):
            offset = repetition % len(matrix)
            for label, endpoint in matrix[offset:] + matrix[:offset]:
                with ExitStack() as target_stack:
                    control = None
                    if cluster:
                        endpoint, control = target_stack.enter_context(cluster.target(label, repetition, windows))
                    run_load(endpoint, args, repetition)
                    measurement = Measurement(endpoint, args, repetition, totals[label], raw, windows)
                    report = run_load(endpoint, args, repetition, measurement, control)
                    if control:
                        report["loopback_observations"] = control.report()
                    runs[label].append(report)
        targets = [{"label": label, "gpu_count": totals[label].gpus, "runs": runs[label], **totals[label].report()}
                   for label, _ in matrix]
        mock_settings = cluster.settings() if cluster else None
    return {
        "schema_version": 2,
        "settings": {
            "target_kind": "synthetic_loopback" if cluster else "user_configured_endpoints",
            "baseline": args.baseline, "mode": args.mode,
            "scheduled_rate": args.rate if args.mode == "open" else None, "concurrency": args.concurrency,
            "requests_per_repetition": args.requests if args.duration is None else None,
            "duration_seconds_per_repetition": args.duration,
            "window_seconds": args.window_seconds, "warmup_requests_per_target": args.warmup,
            "repetitions": args.repetitions, "seed": args.seed, "timeout_seconds": args.timeout,
            "planned_cancel_fraction": args.cancel_fraction, "planned_cancel_after_seconds": args.cancel_after,
            "prompt_style": args.prompt_style,
            "slo_ms": {"first_visible": args.slo_ttft_ms, "completion": args.slo_completion_ms,
                       "estimated_tpot": args.slo_tpot_ms},
            "min_workload_slo_attainment": args.min_slo_attainment,
            "min_workload_candidate_to_baseline_output_tokens": args.min_output_token_ratio,
            "workloads": [{"label": item.name, "input_words": item.words,
                           "max_tokens": item.max_tokens, "weight": item.weight} for item in args.workload],
            "mock": mock_settings,
        },
        "definitions": {
            "first_visible": "Scheduled arrival to first nonempty text; first_useful also includes tool output or a refusal.",
            "completion": "Scheduled arrival to response EOF after a valid terminal event.",
            "estimated_tpot": "Proxy measure: first-to-last useful event span divided by reported output tokens minus one.",
            "max_useful_event_gap": "Largest gap between successive useful events in a request; events may contain multiple tokens.",
            "percentiles": "Nearest rank using 2%-wide latency buckets with exact counts and maxima.",
            "latency_population": "Completed non-planned-cancellation requests; schedule lag includes all measured arrivals.",
            "slo_attainment": "Latency and protocol SLOs, plus exact reply when requested, divided by offers excluding planned cancellations.",
            "goodput": "Attained requests divided by the full offer window or last outcome time, whichever is later. Warmup is excluded. Use identical pools and specify GPU counts explicitly.",
            "confidence_interval": "95% percentile bootstrap of paired repetition-level mean goodput deltas, with at least five pairs.",
            "output_quality": "Output length parity is a proxy. exact_reply additionally checks the normalized full answer against a fixed phrase.",
            "window_population": "Rolling JSONL summaries group requests by when their outcome is observed, including during drain.",
            "arrivals": "Repetition-matched seeded workload and cancellation draws. Open-loop offsets are fixed by the offered rate. Closed-loop time depends on completion.",
        },
        "targets": targets,
        "comparisons": compare_targets(targets, args),
    }


def main(argv=None):
    args = parse_args(argv)
    with ExitStack() as stack:
        try:
            raw = stack.enter_context(args.raw.open("x", encoding="utf-8")) if args.raw else None
            windows = JsonLines(stack.enter_context(args.windows.open("x", encoding="utf-8"))) if args.windows else None
        except OSError:
            raise SystemExit("could not create fresh raw/window JSONL files") from None
        report = benchmark(args, raw, windows)
    payload = json.dumps(report, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")
    return 0
