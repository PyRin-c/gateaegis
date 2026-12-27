#!/usr/bin/env python3
"""Compare two benchmark archive summary.json files (e.g., baseline vs new optimization)."""

import argparse
import json
from pathlib import Path


def pct_delta(old, new):
    if old in (None, 0) or new is None:
        return "n/a"
    d = 100.0 * (new - old) / old
    return f"{d:+.1f}%"


def compare_gateaegis(base_path: Path, cand_path: Path, engine: str, out_json: Path | None):
    base = json.loads(base_path.read_text(encoding="utf-8"))
    cand = json.loads(cand_path.read_text(encoding="utf-8"))

    rows = []
    print(f"# Benchmark Comparison ({engine}): `{base['archive_id']}` -> `{cand['archive_id']}`\n")
    print("| Suite | Metric | Baseline | Candidate | Delta |")
    print("|---|---|---:|---:|---:|")

    common_suites = [s for s in base.get("suites", {}) if s in cand.get("suites", {})]
    for suite in common_suites:
        b_eng = base["suites"][suite].get(engine)
        c_eng = cand["suites"][suite].get(engine)
        if not b_eng or not c_eng:
            continue

        # Resources
        for rk, label, unit in [
            ("memory_peak_mib_median", "Memory Peak", "MiB"),
            ("anon_mib_median", "Anon Memory", "MiB"),
            ("idle15s_anon_mib", "Idle+15s Anon", "MiB"),
            ("cpu_total_s_median", "CPU Total", "s"),
            ("cpu_h2_s_median", "CPU H2", "s"),
            ("cpu_cold_s_median", "CPU Cold TLS", "s"),
        ]:
            bv = b_eng["resources"].get(rk)
            cv = c_eng["resources"].get(rk)
            if bv is not None and cv is not None:
                d = pct_delta(bv, cv)
                print(f"| `{suite}` | {label} ({unit}) | {bv:.2f} | {cv:.2f} | **{d}** |")
                rows.append({"suite": suite, "metric": rk, "unit": unit, "baseline": bv, "candidate": cv, "delta_pct": d})

        # Stages
        for stg, b_st in b_eng["stages"].items():
            c_st = c_eng["stages"].get(stg)
            if not c_st:
                continue
            for mk, label in [
                ("p50_ms_median", f"{stg} p50 (ms)"),
                ("p99_ms_median", f"{stg} p99 (ms)"),
                ("p999_ms_median", f"{stg} p99.9 (ms)"),
                ("tls_p50_ms_median", f"{stg} TLS p50 (ms)"),
            ]:
                bv = b_st.get(mk)
                cv = c_st.get(mk)
                if bv is not None and cv is not None:
                    d = pct_delta(bv, cv)
                    print(f"| `{suite}` | {label} | {bv:.2f} | {cv:.2f} | **{d}** |")
                    rows.append({"suite": suite, "metric": f"{stg}.{mk}", "unit": "ms", "baseline": bv, "candidate": cv, "delta_pct": d})

    if out_json:
        payload = {
            "engine": engine,
            "baseline_archive": base["archive_id"],
            "candidate_archive": cand["archive_id"],
            "comparisons": rows,
        }
        out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Baseline summary.json")
    parser.add_argument("candidate", type=Path, help="Candidate summary.json")
    parser.add_argument("--engine", default="GateAegis")
    parser.add_argument("--json-out", type=Path)
    opts = parser.parse_args()
    compare_gateaegis(opts.baseline, opts.candidate, opts.engine, opts.json_out)


if __name__ == "__main__":
    main()
