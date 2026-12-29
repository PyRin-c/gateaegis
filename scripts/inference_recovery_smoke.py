"""Run the local inference recovery scenario with functional assertions for CI."""

import argparse
import json

import inference_compare as compare


RELEASED_GAUGES = (
    "gateaegis_inference_active_admissions",
    "gateaegis_inference_pending_admissions",
    "gateaegis_inference_quota_active",
    "gateaegis_inference_request_buffer_reserved_bytes",
)


def verify(report):
    targets = {target["label"]: target for target in report["targets"]}
    if set(targets) != set(compare.MOCK_TARGETS):
        raise SystemExit(f"recovery smoke produced unexpected targets: {sorted(targets)}")

    failures = []
    for label, target in targets.items():
        (run,) = target["runs"]
        outcomes = run["aggregate"]["outcomes"]
        observations = run["loopback_observations"]
        before, after = observations["before"], observations["after"]
        replacement = next((event for event in observations["transitions"]
                            if event["phase"] == "replace_and_reload"), None)
        if not outcomes.get("completed") or set(outcomes) != {"completed"}:
            failures.append(f"{label}: unexpected request outcomes {outcomes}")
        if (not replacement or type(before["generation"]) is not int
                or replacement.get("published_generation") != before["generation"] + 1
                or after["generation"] != replacement.get("published_generation")):
            failures.append(f"{label}: replacement generation was not published")
        if not observations["control_succeeded"]:
            transitions = {event["phase"]: event.get("error", event["ok"])
                           for event in observations["transitions"]}
            failures.append(f"{label}: recovery control failed with transitions {transitions}, "
                            f"telemetry {observations['recovery_telemetry']}, and "
                            f"{observations['snapshot_errors']} snapshot errors")
        reserved = {name: after["gateway_metrics"].get(name) for name in RELEASED_GAUGES}
        if not observations["drained"] or any(value != 0 for value in reserved.values()):
            failures.append(f"{label}: admissions or buffers failed to drain {reserved}")

        print(json.dumps({
            "mode": label,
            "outcomes": outcomes,
            "generations": [before["generation"], after["generation"]],
            "control_succeeded": observations["control_succeeded"],
            "drained": observations["drained"],
        }))

    if failures:
        raise SystemExit("\n".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis-bin", required=True)
    options = parser.parse_args()
    args = compare.parse_args([
        "--gateaegis-bin", options.gateaegis_bin, "--scenario", "recovery", "--duration", "5",
        "--rate", "10", "--concurrency", "32", "--warmup", "3", "--repetitions", "1",
        "--workload", "short:8:4",
    ])
    verify(compare.benchmark(args, raw=None, windows=None))


if __name__ == "__main__":
    main()
