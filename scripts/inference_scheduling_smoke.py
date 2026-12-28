"""Check inference scheduling through a live loopback gateway without latency thresholds."""

import argparse
import json

import inference_compare as compare


def verify(report):
    targets = {target["label"]: target for target in report["targets"]}
    if set(targets) != set(compare.SCHEDULING_TARGETS):
        raise SystemExit(f"unexpected scheduling targets: {sorted(targets)}")
    for label, target in targets.items():
        (run,) = target["runs"]
        observations = run["loopback_observations"]
        outcomes = run["aggregate"]["outcomes"]
        if (set(outcomes) != {"completed"} or not observations["control_succeeded"]
                or not observations["drained"] or not observations["routing_outstanding_tokens_drained"]):
            raise SystemExit(f"{label} did not finish and drain all requests: {outcomes}")
        work = observations["measured_work"]
        estimated = work["estimated_time_dispatches"]
        hinted = work["kv_reuse_dispatches"]
        reused = work["cache_hits"]
        if (bool(estimated) != (label != "pressure") or bool(hinted) != (label == "kv")
                or not 0 <= hinted <= estimated <= outcomes["completed"]
                or not hinted <= reused <= outcomes["completed"]):
            raise SystemExit(f"{label} unexpected estimated={estimated}, KV={hinted}, worker hits={reused}")
        print(json.dumps(dict(mode=label, outcomes=outcomes, estimated=estimated, hinted=hinted, reused=reused)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis-bin", required=True)
    options = parser.parse_args()
    # One serial workload cannot evict itself. Every predicted hit must be redeemable.
    args = compare.parse_args([
        "--gateaegis-bin", options.gateaegis_bin, "--scenario", "locality",
        "--mode", "closed", "--concurrency", "1", "--warmup", "2", "--requests", "6",
        "--workload", "prefix:64:4", "--repetitions", "1",
    ])
    verify(compare.benchmark(args, raw=None, windows=None))


if __name__ == "__main__":
    main()
