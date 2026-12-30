#!/usr/bin/env python3
"""Summarize the isolated outputs against the committed compatibility evidence."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def p0_projection(row):
    rejection = row.get("rejection") or {}
    return (row.get("verdict"), (row.get("nginx_t") or {}).get("exit"), row["strict"]["exit"],
            row["destination_created"], row.get("compared"), rejection.get("second_exit"),
            rejection.get("destination_retained"))


def p0(stage, audit):
    base = stage / "final-p0"
    result = {}
    for name, ref in (("31", "p0-p1-final"), ("followup", "p0-followup-p1-final"), ("final", "p0-targets-p1-final")):
        actual = read(base / f"p0-{name}.stdout")["cases"]
        old = read(audit / f"{ref}.json")["cases"]
        changes = [key for key in sorted(actual.keys() | old.keys()) if key not in actual or key not in old
                   or p0_projection(actual[key]) != p0_projection(old[key])]
        result[name] = {"verdicts": Counter(row["verdict"] for row in actual.values()), "changes": changes}
    for name in ("redirect_matrix", "slash_error"):
        data = read(base / f"p0-{name}.stdout")
        result[name] = {key: data[key] for key in ("matches", "total", "both_origins_untouched") if key in data}
    certificates = read(base / "p0-design.stdout")["certificate"]
    result["tls"] = {key: {"exit": row["strict"]["exit"], "new_created": row["destination_created"],
                           "existing_preserved": (row["rejection"] or {}).get("destination_retained")}
                     for key, row in certificates.items()}
    return result


def p1(stage):
    base = stage / "final-p1"
    data = read(base / "p1.stdout")
    buffers = read(base / "p1-buffers.stdout")
    return {"http48": data["frozen"]["counts"], "http48_sha256": digest(base / "http48.csv"),
            "http48_intentional": [key for key, row in data["frozen"]["rows"].items() if row["verdict"] == "intentional-difference"],
            "p0_design_guards": data["p0_guard"]["checks"],
            "contracts_passed": sum(data["contract_checks"].values()), "contracts_total": len(data["contract_checks"]),
            "regressions": data["regressions"],
            "migration": {name: {"verdict": row["verdict"], "counts": row["counts"]} for name, row in data["migration"].items()},
            "transport_preserved": data["migration"]["transport"]["rejection"],
            "buffers": {name: {"passed": sum(buffers[name]["checks"].values()), "total": len(buffers[name]["checks"]),
                               "final_origin_active": buffers[name]["origin_active_after"],
                               "failures": [key for key, val in buffers[name]["checks"].items() if not val]}
                        for name in ("native", "migrated")},
            "p0-body-size-2mib-plus-1-chunked": {side: buffers["p0-body-size"][side]["2097153/chunked"]["status"]
                                               for side in ("nginx", "gateaegis")}}


def p2(stage, audit):
    def response(row):
        return (row["target"], row["x_marker"], row["status"], row["content_type"], row["body"])

    base = stage / "final-p2"
    reference = read(audit / "p2-migration-acceptance.json")["suites"]
    late = read(audit / "p2-migration-hostnames-acceptance.json")["late_hostnames"]
    result = {}
    for name, group in (("56", "56"), ("initial", "20"), ("related", "related"), ("semantics", "semantics"), ("hostnames", None)):
        gate = read(base / f"p2-{name}{'-gateaegis' if name != '56' else ''}.json")
        cases = gate["cases"]
        nginx = {} if name == "56" else read(base / f"p2-{name}-nginx.json")["cases"]
        changes = []
        counts = Counter(row["strict_observed"] for row in cases.values())
        if group is not None:
            previous = reference[group]["cases"]
            for key, row in cases.items():
                prior = previous.get(key)
                if prior is None or row["strict_observed"] != prior["after"] or any(
                    row["observed_manual_sites"][mode] != prior["manual_sites_in_normal_and_both_strict_runs"]
                    for mode in ("normal", "strict_new", "strict_existing")
                ) or row["strict_created_new"] != prior["new_destination_created"] or (
                    row["strict_retained_existing"] != prior["existing_destination_retained"]
                ):
                    changes.append(key)
            changes.extend(sorted(previous.keys() - cases.keys()))
        else:
            previous = late["gateaegis"]["previous"]["statuses"]
            for key, row in cases.items():
                status = previous[key]
                if (row["strict_observed"], row["strict_created_new"], row["strict_outputs_match_draft"]) != (
                    status["strict"], status["new_written"], status["destinations_equal_to_draft"]
                ) or any(row["observed_manual_sites"].values()):
                    changes.append(key)
        live_matches = nginx_only = 0
        runtime_changes = []
        for key, row in nginx.items():
            expected = row["responses"] or []
            actual = cases[key]["gateaegis_responses"]
            if actual is not None:
                matches = [response(n) == response(g) for n, g in zip(expected, actual)]
                live_matches += sum(matches)
                if len(expected) != len(actual) or not all(matches):
                    runtime_changes.append(key)
            elif cases[key]["strict_observed"] != "accepted":
                nginx_only += len(expected)
        result[name] = {"cases": len(cases), "strict": counts, "baseline_changes": changes,
                        "harness_failures": gate.get("failing", gate.get("failures")),
                        "nginx_validated": sum(row["syntax"]["exit"] == 0 for row in nginx.values()),
                        "live_matches": live_matches, "nginx_only_requests": nginx_only, "live_changes": runtime_changes}
    return result


def code(stage):
    original = read(stage / "final-code/code-original.json")
    strict = read(stage / "final-proof/extra-code.stdout")
    cases = {}
    for name, row in original["cases"].items():
        draft = row.get("non_strict_draft", {})
        nginx = row.get("nginx_responses") or []
        gate = row.get("gateaegis_responses") or draft.get("draft_responses") or []
        case = {"nginx_exit": row.get("nginx_t_exit"), "strict_exit": row["strict_migrate"]["exit"],
                "live_pairs": len(gate), "response_matches": sum(n == g for n, g in zip(nginx, gate))}
        if name in strict:
            case["refusal"] = strict[name]
        if gate and "CODE-08" in name:
            case["draft_forwarding"] = [json.loads(record["body"]) for record in gate]
            for record in case["draft_forwarding"]:
                if record["host"].startswith("127.0.0.1:"):
                    record["host"] = "127.0.0.1:ORIGIN"
        cases[name] = case
    return original["binaries"], cases


def ops(stage, suite, prefix="final"):
    base = stage / f"{prefix}-{suite}"
    data = read(base / f"ops-{suite}.stdout")
    counts, errors = Counter(), Counter()
    for phases in data["phases"].values():
        for engine, stats in phases.items():
            counts[engine] += stats["requests"]
            errors[engine] += stats["contract_failures"]
    result = {key: data[key] for key in ("cycles", "result", "generations", "fd", "tls_checks", "sse_in_flight", "error",
                                        "startup_only_reload", "bind_collision", "graceful_stop") if key in data}
    return {**result, "phases": len(data["phases"]), "requests": counts, "contract_failures": errors}


def fd_investigation(stage, prefix):
    result = {}
    for name in ("fd-observe", "fd-overlap", "fd-focused", "fd-focused-recovery"):
        output_prefix = prefix if name == "fd-focused-recovery" else "final"
        file = stage / f"{output_prefix}-{name}/{name}.stdout"
        if not file.is_file():
            continue
        data = read(file)
        if "overlaps" in data:
            rows = data.pop("overlaps")
            data["old_count_gate_failures"] = sum(not row["original_count_gate_passed"] for row in rows)
            data["last_one_shot_close_wait_at_baseline"] = sum(row["last_single_at_baseline"] == "08" for row in rows)
            data["prior_socket_fd_departures"] = Counter(row["prior_socket_fds_disappeared"] for row in rows)
        result[name] = {"fd": data["fd"]} if "fd" in data else data
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "source", "manifest"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--ops-prefix", default="final")
    parser.add_argument("--final-binary", type=Path)
    args = parser.parse_args()
    stage, source, manifest = args.stage, args.source, args.manifest
    audit = source / "docs/nginx-compatibility"
    snapshot = read(manifest)
    binaries, cases = code(stage)
    proof = stage / "final-proof"
    result = {"head": snapshot["head"], "files": len(snapshot["files"]), "manifest_sha256": digest(manifest),
              "binaries": binaries, "p0": p0(stage, audit), "p1": p1(stage), "p2": p2(stage, audit), "code": cases,
              "original_runtime_exit": int((stage / "final-runtime/runtime-original.exit").read_text()),
              "ops": {mode: ops(stage, mode, args.ops_prefix) for mode in ("http", "https")},
              "operations_example_check_exit": {name: int((stage / f"final-examples/{name}.exit").read_text())
                                                for name in ("gateaegis", "buffered-upload", "gateaegis.service")}}
    if (stage / "one-https/ops-https.stdout").is_file():
        result["ops_https_initial_attempt"] = ops(stage, "https", "one")
    observations = fd_investigation(stage, args.ops_prefix)
    if observations:
        result["fd_investigation"] = observations
    code06 = proof / "extra-code06.stdout"
    if (stage / "final-code06/extra-code06.stdout").is_file():
        code06 = stage / "final-code06/extra-code06.stdout"
    if code06.is_file():
        result["code06_check"] = read(code06)
    for name in ("runtime", "guard", "tls", "ws", "stream", "legacy"):
        result[name] = read(proof / f"extra-{name}.stdout")
    if args.final_binary is not None:
        latest = digest(args.final_binary)
        result["comparison_binary_sha256"] = binaries["gateaegis"]["sha256"]
        binaries["gateaegis"]["sha256"] = latest
    fleet = stage / "final-rt03/rt03.stdout"
    if fleet.is_file():
        observed = read(fleet)
        result["final_rt03"] = {"matches_prior": observed == result["runtime"]["RT-03"], "observed": observed}
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
