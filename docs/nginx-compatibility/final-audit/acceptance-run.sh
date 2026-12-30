#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} != --inside ]]; then
    if [[ $# != 6 ]]; then
        echo 'Usage: bash acceptance-run.sh SOURCE GATEAEGIS NGINX NGINX_SAMPLE NEW_OUTPUT SUITE' >&2
        exit 2
    fi
    source_dir=$(realpath -e -- "$1")
    ga=$(realpath -e -- "$2")
    ng=$(realpath -e -- "$3")
    sample=$(realpath -e -- "$4")
    output=$(realpath -m -- "$5")
    if [[ -n ${ACCEPTANCE_CODE_OUTPUT:-} ]]; then
        ACCEPTANCE_CODE_OUTPUT=$(realpath -e -- "$ACCEPTANCE_CODE_OUTPUT")
        export ACCEPTANCE_CODE_OUTPUT
    fi
    mkdir -m 700 "$output"
    mkdir -m 700 "$output/tmp" "$output/work"
    exec unshare --map-current-user --keep-caps --net --mount \
        bash "$(realpath "$0")" --inside "$source_dir" "$ga" "$ng" "$sample" "$output" "$6"
fi
shift
if [[ ${GATEAEGIS_ACCEPTANCE_NAMESPACE:-} != isolated ]]; then
    ip link set lo up
    test "$(ip -j link show | python3 -c 'import json,sys; print([i["ifname"] for i in json.load(sys.stdin)])')" = "['lo']"
    mount --bind "$5/tmp" /tmp
    export GATEAEGIS_ACCEPTANCE_NAMESPACE=isolated
    exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        bash "$(realpath "$0")" --inside "$@"
fi

source_dir=$1
ga=$2
ng=$3
sample=$4
out=$5
suite=$6
audit="$source_dir/docs/nginx-compatibility"
export TMPDIR=/tmp NO_COLOR=1 RUST_LOG=info PYTHONDONTWRITEBYTECODE=1 LC_ALL=C
umask 077
cd "$source_dir"

capture() {
    local name=$1 status=0
    shift
    timeout --kill-after=10 600 "$@" > "$out/$name.stdout" 2> "$out/$name.stderr" || status=$?
    printf '%s\n' "$status" > "$out/$name.exit"
    printf '%s %s\n' "$name" "$status"
}

case "$suite" in
    p0)
        capture p0-31 python3 -B "$audit/compare_p0.py" "$ng" "$ga" \
            --audit "$audit" --nginx-sample "$sample" \
            --inference "$source_dir/docs/benchmarks/inference-p1/nginx-loopback.conf"
        for check in followup final redirect_matrix slash_error design; do
            capture "p0-$check" python3 -B "$audit/compare_p0_$check.py" "$ng" "$ga"
        done
        ;;
    p1)
        capture p1 python3 -B "$audit/compare_p1.py" "$ng" "$ga" \
            --compare-reference "$audit/p1-final.json" --frozen-output "$out/http48.csv"
        capture p1-buffers python3 -B "$audit/compare_p1_buffers.py" "$ga" --nginx "$ng"
        ;;
    p2)
        capture p2-56 python3 -B "$audit/compare_p2.py" "$ga" \
            --work-dir "$out/work" --output "$out/p2-56.json"
        for engine in nginx gateaegis; do
            bin=$ng
            if [[ $engine == gateaegis ]]; then bin=$ga; fi
            for subset in initial related semantics hostnames; do
                options=()
                case "$subset" in
                    related|semantics) options=("--$subset") ;;
                    hostnames) options=(--case map-hostnames-after-entry) ;;
                esac
                key="p2-$subset-$engine"
                capture "$key" python3 -B "$audit/p2-migration-supplement.py" \
                    "--$engine" "$bin" "${options[@]}" --work-dir "$out/work" --output "$out/$key.json"
            done
        done
        ;;
    code)
        capture code-original python3 -B "$audit/final-audit/code-verify.py" --gateaegis "$ga" \
            --nginx "$ng" --work-dir "$out/work" --output "$out/code-original.json"
        ;;
    runtime)
        capture runtime-original python3 -B "$audit/final-audit/runtime-repro.py" --gateaegis "$ga" \
            --nginx "$ng" --work-dir "$out/work" --output "$out/runtime-original.json"
        ;;
    examples)
        cd "$source_dir/examples/operations"
        for name in gateaegis buffered-upload gateaegis.service; do
            capture "$name" "$ga" check --config "$name.toml"
        done
        ;;
    extras)
        for probe in code code06 runtime guard tls ws stream legacy; do
            capture "extra-$probe" python3 -B "$(dirname "$0")/acceptance-probes.py" \
                "$audit" "$out/work" "${ACCEPTANCE_CODE_OUTPUT:?Set to the completed code suite output directory}" \
                "$ga" "$ng" "$probe"
        done
        ;;
    code06)
        capture extra-code06 python3 -B "$(dirname "$0")/acceptance-probes.py" \
            "$audit" "$out/work" "${ACCEPTANCE_CODE_OUTPUT:?Set to the completed code suite output directory}" \
            "$ga" "$ng" code06
        ;;
    rt03)
        capture rt03 python3 -B "$(dirname "$0")/acceptance-probes.py" \
            "$audit" "$out/work" "$out" "$ga" "$ng" rt03
        ;;
    http|https)
        options=()
        if [[ $suite == https ]]; then options=(--https); fi
        capture "ops-$suite" python3 -B "$source_dir/scripts/operations_rehearsal.py" \
            --gateaegis "$ga" --nginx "$ng" --cycles 40 --p1-examples "${options[@]}"
        ;;
    fd-observe|fd-overlap)
        mode=natural
        if [[ $suite == fd-overlap ]]; then mode=control; fi
        capture "$suite" python3 -B "$(dirname "$0")/acceptance-fd-observe.py" \
            "$source_dir/scripts/operations_rehearsal.py" "$mode" \
            --gateaegis "$ga" --nginx "$ng" --cycles 40 --p1-examples --https
        ;;
    fd-focused|fd-focused-recovery)
        mode=${suite#fd-}
        capture "$suite" python3 -B "$(dirname "$0")/acceptance-fd-observe.py" \
            "$source_dir/scripts/operations_rehearsal.py" "$mode" "$ga"
        ;;
    *) echo "Unknown suite: $suite" >&2; exit 2 ;;
esac
