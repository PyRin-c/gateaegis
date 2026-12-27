#!/usr/bin/env python3
"""Summarize the per-round metrics without averaging percentiles across requests."""

import argparse
from collections import defaultdict
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from statistics import median

STAGES = ("small_2000", "small_6000", "small_12000", "large_1000")
SUCCESS_SLO = 0.999
P99_SLO_MS = 10.0


def measurements(run):
    data = defaultdict(list)
    for file in sorted(run.glob("[0-9][0-9]-*.json")):
        record = json.loads(file.read_text(encoding="utf-8"))
        data[record["engine"]].append(record)
    return data


def request_counts(row):
    expected = row["target_rps"] * row["duration_s"]
    return row["good"], expected


def p99(row):
    return row["latency_ms"].get("p(99)", float("inf"))


def passed(row):
    good, expected = request_counts(row)
    return good / expected >= SUCCESS_SLO and p99(row) <= P99_SLO_MS


def cell(entries, stage):
    rows = [r["scenarios"][stage] for r in entries]
    ratios = [min(good / expected, 1) for good, expected in map(request_counts, rows)]
    p99s = [p99(row) for row in rows]
    passes = sum(map(passed, rows))
    return f"{median(ratios):.2%} / {median(p99s):.2f} / {passes}/{len(rows)}"


def resources(entries):
    memory = []
    cpu = []
    for entry in entries:
        before = entry.get("resources_before", {})
        after = entry.get("resources_after", {})
        if "memory_peak" in after:
            memory.append(after["memory_peak"] / 2 ** 20)
        if "cpu_us" in before and "cpu_us" in after:
            cpu.append((after["cpu_us"] - before["cpu_us"]) / 1e6)
    a = f"{median(memory):.1f}" if memory else "-"
    b = f"{median(cpu):.2f}" if cpu else "-"
    return f"{a} | {b}"


def report(run):
    data = measurements(run)
    metadata = json.loads((run / "metadata.json").read_text(encoding="utf-8"))
    rounds = metadata["settings"]["rounds"]

    for stage in STAGES:
        direct = [r["scenarios"][stage] for r in data["Direct"] if "scenarios" in r]
        if len(direct) != rounds:
            print(f"- {stage} は直接オリジン対照の全試行が揃っていない。")
        elif not all(map(passed, direct)):
            print(f"- {stage} は直接オリジン対照が全試行で基準を満たしていない。容量比較には使わない。")
    print()
    print("| 実装 | 4 KiB @ 2k/s | 4 KiB @ 6k/s | 4 KiB @ 12k/s | 64 KiB @ 1k/s | メモリピーク MiB | CPU 秒 |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    order = ["Direct"] + sorted(set(metadata["settings"]["engines"]) - {"Direct"})
    for engine in order:
        entries = [r for r in data[engine] if r.get("scenarios")]
        stage_cells = [cell(entries, stage) for stage in STAGES] if entries else ["-"] * len(STAGES)
        if len(entries) != rounds:
            failed = next((r["error"] for r in data[engine] if "error" in r), metadata["skipped"].get(engine))
            engine += f" ({len(entries)}/{rounds} 走行)"
            if failed:
                print_failure = failed.splitlines()[-1].replace("|", "/")
                print(f"| {engine} | {print_failure[:160]} | - | - | - | - | - |")
                continue
        print(f"| {engine} | {' | '.join(stage_cells)} | {resources(entries)} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--output", type=Path)
    opts = parser.parse_args()
    if opts.output:
        rendered = StringIO()
        with redirect_stdout(rendered):
            report(opts.run)
        opts.output.write_text(rendered.getvalue(), encoding="utf-8")
    else:
        report(opts.run)


if __name__ == "__main__":
    main()
