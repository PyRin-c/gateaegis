#!/usr/bin/env python3
"""Summarize extended multi-suite OSS benchmark results."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median


def load_records(run_dir: Path):
    by_engine = defaultdict(list)
    for f in sorted(run_dir.glob("[0-9][0-9]-*.json")):
        rec = json.loads(f.read_text(encoding="utf-8"))
        by_engine[rec["engine"]].append(rec)
    return by_engine


def mib(val):
    return val / (1024 * 1024)


def summarize_https(run_dir: Path):
    by_engine = load_records(run_dir)
    print("### Suite 2: HTTPS (TLS 1.3 + HTTP/2) Reverse Proxy\n")
    print("| 実装 | H2 4KiB@2k p50/p99 (ms) | H2 64KiB@1k p50/p99 (ms) | Cold TLS1.3 @400/s 成功率 / p50 / p99 (ms) | TLS握手 p50/p99 (ms) | Peak Mem (MiB) | Anon (MiB) | H2 CPU (s) | Cold CPU (s) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for eng in sorted(by_engine):
        recs = [r for r in by_engine[eng] if "scenarios_h2" in r and "scenarios_cold" in r]
        if not recs:
            err = next((r.get("error", "") for r in by_engine[eng] if "error" in r), "no data")
            print(f"| {eng} | ERROR: {err.splitlines()[-1][:100]} | - | - | - | - | - | - | - |")
            continue
        h2_4k_p50 = median(r["scenarios_h2"]["h2_4k_2000"]["latency_ms"]["med"] for r in recs)
        h2_4k_p99 = median(r["scenarios_h2"]["h2_4k_2000"]["latency_ms"]["p(99)"] for r in recs)
        h2_64k_p50 = median(r["scenarios_h2"]["h2_64k_1000"]["latency_ms"]["med"] for r in recs)
        h2_64k_p99 = median(r["scenarios_h2"]["h2_64k_1000"]["latency_ms"]["p(99)"] for r in recs)
        cold_ok = median(min(r["scenarios_cold"]["tls_cold_400"]["good"] / 2000.0, 1.0) for r in recs)
        cold_p50 = median(r["scenarios_cold"]["tls_cold_400"]["latency_ms"]["med"] for r in recs)
        cold_p99 = median(r["scenarios_cold"]["tls_cold_400"]["latency_ms"]["p(99)"] for r in recs)
        tls_p50 = median(r["scenarios_cold"]["tls_cold_400"]["tls_ms"]["med"] for r in recs)
        tls_p99 = median(r["scenarios_cold"]["tls_cold_400"]["tls_ms"]["p(99)"] for r in recs)
        peak = median(mib(r["resources_after"].get("memory_peak", 0)) for r in recs)
        anon = median(mib(r["resources_after"].get("stat_anon", 0)) for r in recs)
        h2_cpu = median((r["resources_after_h2"]["cpu_us"] - r["resources_before"]["cpu_us"]) / 1e6 for r in recs)
        cold_cpu = median((r["resources_after"]["cpu_us"] - r["resources_after_h2"]["cpu_us"]) / 1e6 for r in recs)
        print(
            f"| {eng} | {h2_4k_p50:.2f} / {h2_4k_p99:.2f} | {h2_64k_p50:.2f} / {h2_64k_p99:.2f} | "
            f"{cold_ok:.2%} / {cold_p50:.2f} / {cold_p99:.2f} | {tls_p50:.2f} / {tls_p99:.2f} | "
            f"{peak:.1f} | {anon:.1f} | {h2_cpu:.2f} | {cold_cpu:.2f} |"
        )


def summarize_two_stage(run_dir: Path, title: str, s1_key: str, s2_key: str, show_origin: bool = False):
    by_engine = load_records(run_dir)
    print(f"### {title}\n")
    extra_h = " | Origin Hits (4k/64k)" if show_origin else ""
    extra_s = "|---:" if show_origin else ""
    print(f"| 実装 | {s1_key} 成功率 / p50 / p99 (ms) | {s2_key} 成功率 / p50 / p99 (ms) | Peak Mem (MiB) | Anon (MiB) | CPU (s){extra_h} |")
    print(f"|---|---:|---:|---:|---:|---:{extra_s}|")
    for eng in sorted(by_engine):
        recs = [r for r in by_engine[eng] if "scenarios" in r]
        if not recs:
            err = next((r.get("error", "") for r in by_engine[eng] if "error" in r), "no data")
            print(f"| {eng} | ERROR: {err.splitlines()[-1][:100]} | - | - | - | - |")
            continue
        def fmt(k):
            ok = median(min(r["scenarios"][k]["good"] / (r["scenarios"][k]["target_rps"] * r["scenarios"][k]["duration_s"]), 1.0) for r in recs)
            p50 = median(r["scenarios"][k]["latency_ms"]["med"] for r in recs)
            p99 = median(r["scenarios"][k]["latency_ms"]["p(99)"] for r in recs)
            return f"{ok:.2%} / {p50:.2f} / {p99:.2f}"
        peak = median(mib(r["resources_after"].get("memory_peak", 0)) for r in recs)
        anon = median(mib(r["resources_after"].get("stat_anon", 0)) for r in recs)
        cpu = median((r["resources_after"]["cpu_us"] - r["resources_before"]["cpu_us"]) / 1e6 for r in recs)
        orig = ""
        if show_origin:
            h4 = median(r.get("origin_stats", {}).get("cache_4k", -1) for r in recs)
            h64 = median(r.get("origin_stats", {}).get("cache_64k", -1) for r in recs)
            orig = f" | {int(h4)} / {int(h64)}"
        print(f"| {eng} | {fmt(s1_key)} | {fmt(s2_key)} | {peak:.1f} | {anon:.1f} | {cpu:.2f}{orig} |")


def summarize_sustained(run_dir: Path):
    by_engine = load_records(run_dir)
    print("### Suite 5: Sustained 30s (4 KiB @ 2k/s) + 10s Burst (64 KiB @ 1k/s) + 15s Idle Memory\n")
    print("| 実装 | 30s 4KiB 成功率 / p50 / p99 / p99.9 (ms) | 10s 64KiB 成功率 / p50 / p99 / p99.9 (ms) | Peak Mem (MiB) | Post-Load Anon (MiB) | Idle+15s Anon (MiB) | Idle+15s File (MiB) | CPU (s) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for eng in sorted(by_engine):
        recs = [r for r in by_engine[eng] if "scenarios" in r]
        if not recs:
            continue
        r = recs[0]
        def fmt(k):
            row = r["scenarios"][k]
            ok = min(row["good"] / (row["target_rps"] * row["duration_s"]), 1.0)
            l = row["latency_ms"]
            return f"{ok:.2%} / {l['med']:.2f} / {l['p(99)']:.2f} / {l.get('p(99.9)', l['max']):.2f}"
        peak = mib(r["resources_after_idle"].get("memory_peak", 0))
        anon_load = mib(r["resources_after_load"].get("stat_anon", 0))
        anon_idle = mib(r["resources_after_idle"].get("stat_anon", 0))
        file_idle = mib(r["resources_after_idle"].get("stat_file", 0))
        cpu = (r["resources_after_load"]["cpu_us"] - r["resources_before"]["cpu_us"]) / 1e6
        print(f"| {eng} | {fmt('sustained_4k_2000_30s')} | {fmt('burst_64k_1000_10s')} | {peak:.1f} | {anon_load:.1f} | {anon_idle:.1f} | {file_idle:.1f} | {cpu:.2f} |")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["https_h2", "cache_hit", "static_files", "sustained_memory"])
    parser.add_argument("run_dir", type=Path)
    opts = parser.parse_args()
    if opts.suite == "https_h2":
        summarize_https(opts.run_dir)
    elif opts.suite == "cache_hit":
        summarize_two_stage(opts.run_dir, "Suite 3: In-Memory HTTP Cache Hit", "cache_4k_4000", "cache_64k_1500", show_origin=True)
    elif opts.suite == "static_files":
        summarize_two_stage(opts.run_dir, "Suite 4: Static File Serving", "static_4k_4000", "static_64k_1500", show_origin=False)
    elif opts.suite == "sustained_memory":
        summarize_sustained(opts.run_dir)


if __name__ == "__main__":
    main()
