#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo ./scripts/03-smoke-ebpf.sh" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILER="${ROOT_DIR}/target/release/ebpf-profiler"
OUT_DIR="${ROOT_DIR}/results/smoke"
CACHE_DIR="${ROOT_DIR}/results/elf-cache"

if [[ ! -x "$PROFILER" ]]; then
    echo "ERROR: ${PROFILER} not found. Run 'cargo build --release -p ebpf-profiler' first." >&2
    exit 1
fi

mkdir -p "$OUT_DIR" "$CACHE_DIR"

run_case() {
    local target="$1"
    local mode="$2"
    local cname="unwinding-smoke-${target}-${mode}"

    docker rm -f "$cname" >/dev/null 2>&1 || true
    docker run -d --rm --name "$cname" --cpuset-cpus="2" \
        "unwinding/${target}:latest" --duration 10 >/dev/null

    # Wait 400ms after container start so ld-linux finishes mmap()'ing libc.so.6
    sleep 0.4

    echo ">>> Profiling unwinding/${target} [mode=${mode}] for 5s ..."
    "$PROFILER" \
        --mode "$mode" \
        --container "$cname" \
        --freq 97 \
        --duration 5 \
        --cache-binaries "$CACHE_DIR" \
        --out "${OUT_DIR}/${target}_${mode}.json"

    docker rm -f "$cname" >/dev/null 2>&1 || true
    echo
}

echo "=== Phase 3 Live Smoke Test: Wolfi Distroless Containers (FP vs EH_FRAME) ==="
echo
for target in c-o2-stripped rust-rel-stripped rust-rel-no-eh-stripped go-stripped; do
    run_case "$target" "fp"
    run_case "$target" "eh"
done

echo "=== Summary Comparison (Saved to ${OUT_DIR}/) ==="
python3 - "$OUT_DIR" << 'PYEOF'
import glob, json, os, sys
out_dir = sys.argv[1]
print(f"{'Target':<24} | {'Mode':<4} | {'Samples':>7} | {'AvgDep':>6} | {'P50':>3} | {'P95':>3} | {'Drop':>4} | {'Top Stop Reasons'}")
print("-" * 105)
for path in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
    with open(path) as f:
        d = json.load(f)
    name = os.path.basename(path).removesuffix(".json")
    target, mode = name.rsplit("_", 1)
    stops = ", ".join(f"{k}={v}" for k, v in sorted(d["stop_reasons"].items(), key=lambda kv: -kv[1])[:3])
    print(f"{target:<24} | {mode:<4} | {d['total_samples']:>7} | {d['avg_depth']:>6.2f} | {d['p50_depth']:>3} | {d['p95_depth']:>3} | {d['dropped_samples']:>4} | {stops}")
PYEOF
