#!/usr/bin/env python3
"""Export all canonical OSS benchmark trials into a durable human+AI archive."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
from statistics import median


SUITES = [
    ("suite1_http1", "suite1-http1", "http1_proxy"),
    ("suite2_https_h2", "suite2-https-h2", "https_h2"),
    ("suite3_cache_hit", "suite3-cache-hit", "cache_hit"),
    ("suite4_static_files", "suite4-static-linuxfs", "static_files"),
    ("suite5_sustained_memory", "suite5-sustained-memory", "sustained_memory"),
]

OLD_GATEAEGIS_4BC8F98 = {
    "commit": "4bc8f98",
    "date": "2026-12-26",
    "source_report": "reference-baseline",
    "small_2000": {"success_rate": 1.0, "p99_ms": 1.05, "passes": "2/3", "note": "Round 3 outlier 31.29 ms"},
    "small_6000": {"success_rate": 1.0, "p99_ms": 0.80, "passes": "2/3"},
    "small_12000": {"success_rate": 0.9995, "p99_ms": 2.54, "passes": "3/3"},
    "large_1000": {"success_rate": 1.0, "p99_ms": 0.67, "passes": "3/3"},
    "memory_peak_mib": 35.0,
    "cpu_s": 6.18,
}

SMAPS_RSS_AUDIT = {
    "base_commit": "31849a7",
    "target_build": "release-worktree",
    "elf_text_bytes": {"before": 15267890, "after": 15934706, "delta": 666816},
    "elf_data_bytes": {"before": 511184, "after": 534152, "delta": 22968},
    "elf_bss_bytes": {"before": 3228, "after": 2116, "delta": -1112},
    "smaps_kib": {
        "heap": {"before": 132, "after": 132, "delta": 0},
        "anon_other": {"before": 252, "after": 244, "delta": -8},
        "shared_libs_and_stack": {"before": 2424, "after": 2424, "delta": 0},
        "binary_file_mapping": {"before": 8080, "after": 10204, "delta": 2124},
    },
    "conclusion": "100% of the +3.0-4.2% peak RSS delta in http-final.md comes from clean, read-only, kernel-reclaimable executable RssFile pages (+673 KiB ELF .text+.data growth). Zero heap growth or memory leak.",
}

TLS_NEGOTIATION_EVIDENCE = {
    "verified_via": "openssl s_client -tls1_3 -alpn h2 -groups X25519MLKEM768:X25519",
    "cert_type": "ECDSA P-256 (ecdsa_secp256r1_sha256)",
    "engines": {
        "GateAegis": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        "Nginx": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        "OpenResty": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        "HAProxy": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        "Envoy": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        "Caddy": {"protocol": "TLSv1.3", "alpn": "h2", "group": "X25519MLKEM768", "cipher": "TLS_AES_128_GCM_SHA256"},
    },
}

IMPROVEMENT_BACKLOG = [
    {
        "id": "IMP-01",
        "priority": "P0",
        "status": "open",
        "area": "HTTPS / HTTP/2 tail latency & memory",
        "metric_observed": "H2 4KiB@2k p99 = 3.34 ms (vs Nginx 0.83 ms, OpenResty 0.92 ms, HAProxy 1.15 ms); HTTPS memory peak = 37.2 MiB (Anon 22.6 MiB)",
        "target_kpi": "H2 4KiB@2k p99 <= 1.20 ms; HTTPS Anon <= 14.0 MiB (Peak <= 25.0 MiB)",
        "suspected_causes": [
            "HTTP/2 flow-control window sizes, adaptive_window / frame buffering, and per-stream/per-connection allocation under 96-VU multiplexing",
            "TLS 1.3 read/write buffer sizing in tokio-rustls / hyper H2 server loop",
        ],
        "target_files": [
            "crates/gateaegis-core/src/server.rs",
            "crates/gateaegis-tls/src/lib.rs",
        ],
        "verification_suite": "suite2_https_h2",
    },
    {
        "id": "IMP-02",
        "priority": "P0",
        "status": "open",
        "area": "Sustained load p99.9 tail spike",
        "metric_observed": "30s 4KiB@2k p99 = 0.81 ms (good), but p99.9 = 17.97 ms / max = 32.79 ms (vs Nginx p99.9 3.09 ms, HAProxy 3.14 ms)",
        "target_kpi": "30s+ sustained 4KiB@2k p99.9 <= 4.00 ms with zero >15 ms stalls on dedicated Linux host",
        "suspected_causes": [
            "Need to separate WSL2 shared-VM scheduler jitter (Pingora also hit max 27.15 ms) from internal upstream pool lock contention or background timer sweeps",
            "Single Tokio worker thread executing periodic cleanup/timeout tasks alongside hot request forwarding",
        ],
        "target_files": [
            "crates/gateaegis-core/src/proxy.rs",
            "crates/gateaegis-core/src/server.rs",
        ],
        "verification_suite": "suite5_sustained_memory",
    },
    {
        "id": "IMP-03",
        "priority": "P1",
        "status": "open",
        "area": "HTTP/1.1 small-payload (4 KiB) p99 gap",
        "metric_observed": "4KiB@2k p99 = 1.11 ms (range 0.68-1.23) and 4KiB@6k p99 = 2.07 ms vs Nginx (0.68 / 1.58 ms) and HAProxy (0.63 / 1.23 ms); CPU 5.65s vs Nginx 4.46s",
        "target_kpi": "4KiB@2k p99 <= 0.80 ms; 4KiB@6k p99 <= 1.60 ms; CPU <= 5.00 s",
        "suspected_causes": [
            "Per-request header sanitization, route dispatch, and hyper H1 task scheduling overhead on single worker",
            "Extra copies/allocations on small fixed-length responses relative to C event-loop proxies",
        ],
        "target_files": [
            "crates/gateaegis-core/src/server.rs",
            "crates/gateaegis-core/src/proxy.rs",
            "crates/gateaegis-core/src/http_sec.rs",
            "crates/gateaegis-core/src/router.rs",
        ],
        "verification_suite": "suite1_http1",
    },
    {
        "id": "IMP-04",
        "priority": "P1",
        "status": "open",
        "area": "Static file serving CPU efficiency",
        "metric_observed": "Static CPU = 1.59 s (beats Caddy 2.20 s, but 1.9x Nginx 0.83 s / H2O 0.83 s); 4KiB p99 = 0.68 ms vs Nginx 0.58 ms",
        "target_kpi": "Static CPU <= 1.15 s; 4KiB p99 <= 0.60 ms while retaining cap-std TOCTOU safety",
        "suspected_causes": [
            "Every static request spawns a blocking task (spawn_blocking) to open/stat/read via cap-std instead of caching bounded immutable small-file handles/metadata with short revalidation",
        ],
        "target_files": [
            "crates/gateaegis-core/src/static_files.rs",
        ],
        "verification_suite": "suite4_static_files",
    },
    {
        "id": "IMP-05",
        "priority": "P2",
        "status": "open",
        "area": "Post-burst idle memory reclamation & binary code-page footprint",
        "metric_observed": "Post-burst Anon stays flat at 6.7 MiB (same as Pingora, half of HAProxy 12.5 MiB), while RssFile is 7.7 MiB (binary 16.5 MB)",
        "target_kpi": "Validate idle-trim feature in 90s+ idle soak test (confirm Anon drops cleanly without burst p99 regression) and audit release binary bloat",
        "suspected_causes": [
            "glibc malloc arena retains freed pages unless idle-trim feature triggers malloc_trim(0) after 65s inactivity",
            "Monomorphization / cold CLI & ACME/migration code interleaved with hot data-plane pages",
        ],
        "target_files": [
            "crates/gateaegis/src/idle_trim.rs",
            "crates/gateaegis-platform/src/lib.rs",
            "Cargo.toml",
        ],
        "verification_suite": "suite5_sustained_memory",
    },
    {
        "id": "IMP-06",
        "priority": "P1",
        "status": "open",
        "area": "Pre-GA production benchmark coverage",
        "metric_observed": "Current results cover single-host WSL2 1-vCPU short/medium loads; missing bare-metal multi-core, HTTP/3 QUIC OSS comparison, dynamic compression/rate-limit overhead, and 1h+ soak",
        "target_kpi": "Complete bare-metal Linux multi-core (4/8 vCPU), HTTP/3 QUIC vs Nginx/Caddy/Envoy, and 1-hour memory-stability soak before GA",
        "suspected_causes": [
            "Environment & test-suite scope (not yet executed)",
        ],
        "target_files": [
            "benches/oss-comparison/run_extended.py",
            "benches/oss-comparison/oss-survey.ja.md",
        ],
        "verification_suite": "baremetal_soak",
    },
]


def mib(v):
    return round(v / 1048576.0, 3) if v is not None else None


def normalize_stage(stage_name, row):
    expected = row["target_rps"] * row["duration_s"]
    lat = row.get("latency_ms", {})
    out = {
        "stage": stage_name,
        "target_rps": row["target_rps"],
        "duration_s": row["duration_s"],
        "expected": expected,
        "good": row["good"],
        "invalid": row.get("invalid", 0),
        "dropped": row.get("dropped", 0),
        "success_rate": round(min(row["good"] / expected, 1.0), 6) if expected else 0.0,
        "p50_ms": round(lat.get("med", 0.0), 4),
        "avg_ms": round(lat.get("avg", 0.0), 4),
        "p95_ms": round(lat.get("p(95)", 0.0), 4),
        "p99_ms": round(lat.get("p(99)", 0.0), 4),
        "p999_ms": round(lat["p(99.9)"], 4) if "p(99.9)" in lat else None,
        "max_ms": round(lat.get("max", 0.0), 4),
    }
    if "tls_ms" in row:
        tls = row["tls_ms"]
        out["tls_p50_ms"] = round(tls.get("med", 0.0), 4)
        out["tls_p95_ms"] = round(tls.get("p(95)", 0.0), 4)
        out["tls_p99_ms"] = round(tls.get("p(99)", 0.0), 4)
        out["tls_max_ms"] = round(tls.get("max", 0.0), 4)
    return out


def parse_sha256sums(path: Path):
    sums = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                sums[Path(parts[1]).name] = parts[0]
    return sums


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    opts = parser.parse_args()

    src = opts.source.resolve()
    dest = opts.dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)

    sha256s = parse_sha256sums(src / "SHA256SUMS")
    all_trials = []
    flat_rows = []
    suite_metas = {}
    suite_summaries = {}

    for suite_id, folder_name, suite_kind in SUITES:
        sdir = src / folder_name
        meta = json.loads((sdir / "metadata.json").read_text(encoding="utf-8"))
        suite_metas[suite_id] = {
            "folder": folder_name,
            "kind": suite_kind,
            "docker": meta.get("docker"),
            "rounds": meta["settings"]["rounds"],
            "seed": meta["settings"]["seed"],
            "engines": meta["settings"]["engines"],
            "load_image": meta.get("load_image"),
            "origin_image": meta.get("origin_image"),
            "engine_images": meta.get("engine_images"),
        }

        by_engine = defaultdict(list)
        for jf in sorted(sdir.glob("[0-9][0-9]-*.json")):
            raw = json.loads(jf.read_text(encoding="utf-8"))
            engine = raw["engine"]
            rnd = raw["round"]
            rb = raw.get("resources_before", {})
            ra = raw.get("resources_after", {})

            stages = {}
            if suite_kind == "https_h2":
                for k, v in raw.get("scenarios_h2", {}).items():
                    stages[k] = normalize_stage(k, v)
                for k, v in raw.get("scenarios_cold", {}).items():
                    stages[k] = normalize_stage(k, v)
                rh2 = raw.get("resources_after_h2", {})
                cpu_h2_s = round((rh2["cpu_us"] - rb["cpu_us"]) / 1e6, 4) if "cpu_us" in rh2 and "cpu_us" in rb else None
                cpu_cold_s = round((ra["cpu_us"] - rh2["cpu_us"]) / 1e6, 4) if "cpu_us" in ra and "cpu_us" in rh2 else None
                cpu_total_s = round((ra["cpu_us"] - rb["cpu_us"]) / 1e6, 4) if "cpu_us" in ra and "cpu_us" in rb else None
            else:
                for k, v in raw.get("scenarios", {}).items():
                    stages[k] = normalize_stage(k, v)
                cpu_h2_s = None
                cpu_cold_s = None
                cpu_total_s = round((ra["cpu_us"] - rb["cpu_us"]) / 1e6, 4) if "cpu_us" in ra and "cpu_us" in rb else None

            res_summary = {
                "cpu_total_s": cpu_total_s,
                "cpu_h2_s": cpu_h2_s,
                "cpu_cold_s": cpu_cold_s,
                "memory_peak_mib": mib(ra.get("memory_peak")),
                "memory_current_mib": mib(ra.get("memory_current")),
                "anon_mib": mib(ra.get("stat_anon")),
                "file_mib": mib(ra.get("stat_file")),
                "kernel_mib": mib(ra.get("stat_kernel")),
            }
            if suite_kind == "sustained_memory":
                ri = raw.get("resources_after_idle", {})
                tl = raw.get("memory_timeline", [])
                res_summary["memory_peak_mib"] = mib(ri.get("memory_peak", ra.get("memory_peak")))
                res_summary["max_anon_mib"] = mib(max((x.get("stat_anon", 0) for x in tl), default=0))
                res_summary["idle15s_anon_mib"] = mib(ri.get("stat_anon"))
                res_summary["idle15s_file_mib"] = mib(ri.get("stat_file"))
                res_summary["idle15s_current_mib"] = mib(ri.get("memory_current"))

            trial = {
                "trial_id": f"{suite_id}/{rnd:02d}-{engine}",
                "suite_id": suite_id,
                "suite_kind": suite_kind,
                "round": rnd,
                "engine": engine,
                "error": raw.get("error"),
                "resources": res_summary,
                "origin_stats": raw.get("origin_stats"),
                "stages": stages,
            }
            if suite_kind == "sustained_memory":
                trial["memory_timeline"] = [
                    {
                        "t_s": p.get("t_s"),
                        "cur_mib": mib(p.get("memory_current")),
                        "peak_mib": mib(p.get("memory_peak")),
                        "anon_mib": mib(p.get("stat_anon")),
                        "file_mib": mib(p.get("stat_file")),
                    }
                    for p in raw.get("memory_timeline", [])
                ]

            all_trials.append(trial)
            by_engine[engine].append(trial)

            for stg_name, stg in stages.items():
                flat_rows.append({
                    "trial_id": trial["trial_id"],
                    "suite_id": suite_id,
                    "round": rnd,
                    "engine": engine,
                    "stage": stg_name,
                    "target_rps": stg["target_rps"],
                    "duration_s": stg["duration_s"],
                    "expected": stg["expected"],
                    "good": stg["good"],
                    "invalid": stg["invalid"],
                    "dropped": stg["dropped"],
                    "success_rate": stg["success_rate"],
                    "p50_ms": stg["p50_ms"],
                    "p95_ms": stg["p95_ms"],
                    "p99_ms": stg["p99_ms"],
                    "p999_ms": stg["p999_ms"] if stg["p999_ms"] is not None else "",
                    "max_ms": stg["max_ms"],
                    "tls_p50_ms": stg.get("tls_p50_ms", ""),
                    "tls_p99_ms": stg.get("tls_p99_ms", ""),
                    "memory_peak_mib": res_summary["memory_peak_mib"],
                    "anon_mib": res_summary["anon_mib"] if res_summary["anon_mib"] is not None else "",
                    "file_mib": res_summary["file_mib"] if res_summary["file_mib"] is not None else "",
                    "idle15s_anon_mib": res_summary.get("idle15s_anon_mib", ""),
                    "cpu_total_s": res_summary["cpu_total_s"],
                    "cpu_h2_s": res_summary["cpu_h2_s"] if res_summary["cpu_h2_s"] is not None else "",
                    "cpu_cold_s": res_summary["cpu_cold_s"] if res_summary["cpu_cold_s"] is not None else "",
                    "origin_cache_4k": (raw.get("origin_stats") or {}).get("cache_4k", ""),
                    "origin_cache_64k": (raw.get("origin_stats") or {}).get("cache_64k", ""),
                })

        # Compute per-engine medians & ranges for this suite
        eng_summary = {}
        for eng in sorted(by_engine):
            trials = by_engine[eng]
            stage_names = list(trials[0]["stages"].keys())
            stg_agg = {}
            for sn in stage_names:
                vals = [t["stages"][sn] for t in trials]
                entry = {
                    "rounds": len(vals),
                    "success_rate_median": round(median(v["success_rate"] for v in vals), 6),
                    "good_total": sum(v["good"] for v in vals),
                    "invalid_total": sum(v["invalid"] for v in vals),
                    "dropped_total": sum(v["dropped"] for v in vals),
                    "p50_ms_median": round(median(v["p50_ms"] for v in vals), 3),
                    "p95_ms_median": round(median(v["p95_ms"] for v in vals), 3),
                    "p99_ms_median": round(median(v["p99_ms"] for v in vals), 3),
                    "p99_ms_min": round(min(v["p99_ms"] for v in vals), 3),
                    "p99_ms_max": round(max(v["p99_ms"] for v in vals), 3),
                    "max_ms_max": round(max(v["max_ms"] for v in vals), 3),
                }
                if vals[0]["p999_ms"] is not None:
                    entry["p999_ms_median"] = round(median(v["p999_ms"] for v in vals), 3)
                if "tls_p50_ms" in vals[0]:
                    entry["tls_p50_ms_median"] = round(median(v["tls_p50_ms"] for v in vals), 3)
                    entry["tls_p99_ms_median"] = round(median(v["tls_p99_ms"] for v in vals), 3)
                if suite_kind == "http1_proxy":
                    passes = sum(1 for v in vals if v["success_rate"] >= 0.999 and v["p99_ms"] <= 10.0)
                    entry["slo_passes"] = f"{passes}/{len(vals)}"
                stg_agg[sn] = entry

            res_agg = {
                "memory_peak_mib_median": round(median(t["resources"]["memory_peak_mib"] for t in trials), 2),
                "memory_peak_mib_min": round(min(t["resources"]["memory_peak_mib"] for t in trials), 2),
                "memory_peak_mib_max": round(max(t["resources"]["memory_peak_mib"] for t in trials), 2),
                "cpu_total_s_median": round(median(t["resources"]["cpu_total_s"] for t in trials), 3),
            }
            if trials[0]["resources"]["anon_mib"] is not None:
                res_agg["anon_mib_median"] = round(median(t["resources"]["anon_mib"] for t in trials), 2)
            if trials[0]["resources"]["file_mib"] is not None:
                res_agg["file_mib_median"] = round(median(t["resources"]["file_mib"] for t in trials), 2)
            if trials[0]["resources"]["cpu_h2_s"] is not None:
                res_agg["cpu_h2_s_median"] = round(median(t["resources"]["cpu_h2_s"] for t in trials), 3)
                res_agg["cpu_cold_s_median"] = round(median(t["resources"]["cpu_cold_s"] for t in trials), 3)
            if suite_kind == "sustained_memory":
                res_agg["max_anon_mib"] = round(trials[0]["resources"]["max_anon_mib"], 2)
                res_agg["idle15s_anon_mib"] = round(trials[0]["resources"]["idle15s_anon_mib"], 2)
                res_agg["idle15s_file_mib"] = round(trials[0]["resources"]["idle15s_file_mib"], 2)
            if trials[0].get("origin_stats"):
                res_agg["origin_cache_4k_median"] = int(median(t["origin_stats"]["cache_4k"] for t in trials))
                res_agg["origin_cache_64k_median"] = int(median(t["origin_stats"]["cache_64k"] for t in trials))

            eng_summary[eng] = {"resources": res_agg, "stages": stg_agg}
        suite_summaries[suite_id] = eng_summary

    archive_id = dest.name
    # Write manifest.json
    manifest = {
        "schema_version": "1.0",
        "archive_id": archive_id,
        "created_at": "2026-12-27T01:15:00+09:00",
        "gateaegis_state": "release build",
        "rustc_version": "rustc 1.100.1 (20ddd0171 2026-11-25)",
        "binaries_sha256": sha256s,
        "total_trials": len(all_trials),
        "total_stage_rows": len(flat_rows),
        "excluded_artifacts": [
            {
                "folder": "suite4-static",
                "reason": "Docker Desktop Windows NTFS bind-mount (9p/virtiofs) open/stat latency artifact severely skewed single-event-loop Nginx/OpenResty; replaced by native Linux tmpfs suite4-static-linuxfs.",
            }
        ],
        "suites": suite_metas,
        "files": {
            "manifest": "manifest.json",
            "all_trials_jsonl": "all_trials.jsonl",
            "trials_flat_csv": "trials_flat.csv",
            "summary_json": "summary.json",
            "interactive_html": "report.html",
        },
    }
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Write all_trials.jsonl
    with (dest / "all_trials.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for tr in all_trials:
            fh.write(json.dumps(tr, ensure_ascii=False, sort_keys=True) + "\n")

    # Write trials_flat.csv
    fieldnames = list(flat_rows[0].keys())
    with (dest / "trials_flat.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(flat_rows)

    # Write summary.json
    summary = {
        "schema_version": "1.0",
        "archive_id": archive_id,
        "baseline_reference_4bc8f98": OLD_GATEAEGIS_4BC8F98,
        "smaps_rss_audit": SMAPS_RSS_AUDIT,
        "tls13_negotiation_evidence": TLS_NEGOTIATION_EVIDENCE,
        "suites": suite_summaries,
        "release_improvement_backlog": IMPROVEMENT_BACKLOG,
    }
    (dest / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Exported {len(all_trials)} trials ({len(flat_rows)} stage rows) to {dest}")


if __name__ == "__main__":
    main()
