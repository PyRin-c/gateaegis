#!/usr/bin/env bash
# Run cache synchronization regressions on one build, with and without CPU affinity.
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "Usage: bash $0 SOURCE TARGET_DIR LOG_DIR" >&2
    exit 2
fi
source_dir=$1
target_dir=$2
log_dir=$3
mkdir -p "$log_dir"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR="$target_dir"
cd "$source_dir"

messages="$log_dir/cache-test-build.jsonl"
cargo test --locked -j 1 -p gateaegis-core --test video_streaming_audit_regressions \
    --no-run --message-format=json > "$messages" 2> "$log_dir/cache-test-build.log"
executable=$(python3 -c '
import json
import sys
with open(sys.argv[1]) as source:
    for line in source:
        item = json.loads(line)
        if item.get("target", {}).get("name") == "video_streaming_audit_regressions" and item.get("executable"):
            print(item["executable"])
            break
' "$messages")
test -x "$executable"

cases=(
    server_reload_durability_and_vary_regressions
    server_reload_reject_refill_regressions
    cache_l2_hot_vary_refresh_regressions
    quiescent_l2_shutdown_reconcile_preflight_and_reload_regressions
    server_reload_same_dir_refill_regressions
)
inventory=$("$executable" --list --format terse)
for name in "${cases[@]}"; do
    if ! grep -Fxq "$name: test" <<< "$inventory"; then
        printf 'Missing cache test: %s\n' "$name" >&2
        exit 1
    fi
done

mask=$(awk '/^Cpus_allowed_list:/ {print $2}' /proc/self/status)
first_group=${mask%%,*}
cpu=${first_group%%-*}
status=0
{
    printf 'Unrestricted process affinity: %s\n' "$mask"
    for name in "${cases[@]}"; do
        "$executable" --exact "$name" --test-threads=1 || status=1
    done
    printf '\nSingle-CPU affinity: %s\n' "$cpu"
    taskset -c "$cpu" awk '/^Cpus_allowed_list:/ {print}' /proc/self/status
    for name in "${cases[@]}"; do
        taskset -c "$cpu" "$executable" --exact "$name" --test-threads=1 || status=1
    done
} > "$log_dir/p1-final-cache-tests.txt" 2>&1
exit "$status"
