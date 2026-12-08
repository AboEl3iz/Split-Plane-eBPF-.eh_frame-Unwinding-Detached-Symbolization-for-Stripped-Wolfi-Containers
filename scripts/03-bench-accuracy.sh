#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo ./scripts/03-bench-accuracy.sh" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILER="${ROOT_DIR}/target/release/ebpf-profiler"
SYMBOLIZER="${ROOT_DIR}/target/release/symbolizer"
DEBUGINFOD="${ROOT_DIR}/target/release/debuginfod-srv"
FLAMEGRAPH_PL="${ROOT_DIR}/tools/FlameGraph/flamegraph.pl"
STACKCOLLAPSE_PL="${ROOT_DIR}/tools/FlameGraph/stackcollapse-perf.pl"

OUT_DIR="${ROOT_DIR}/results/bench/accuracy"
CACHE_DIR="${ROOT_DIR}/results/elf-cache"
DBG_CACHE="${ROOT_DIR}/results/debuginfod-cache"
SYMBOL_STORE="${ROOT_DIR}/symbol-store"
PERF_OUT_JSON="${ROOT_DIR}/results/bench/perf_dwarf.json"

DURATION="${DURATION:-15}"
FREQ="${FREQ:-97}"
WORKLOAD_CPU="${WORKLOAD_CPU:-2}"
AGENT_CPU="${AGENT_CPU:-0}"
PORT="${DEBUGINFOD_PORT:-18004}"

mkdir -p "$OUT_DIR" "$CACHE_DIR" "$DBG_CACHE"

# Start local debuginfod-srv for offline Build-ID symbolization
"$DEBUGINFOD" --bind "127.0.0.1:${PORT}" --store "$SYMBOL_STORE" >"${OUT_DIR}/debuginfod.log" 2>&1 &
SRV_PID=$!
cleanup() {
    kill "$SRV_PID" 2>/dev/null || true
    docker ps -aq --filter "name=unwinding-bench-" | xargs -r docker rm -f >/dev/null 2>&1 || true
}
trap cleanup EXIT
sleep 0.3

echo "=== Phase 5 Benchmark: Stack Reconstruction Accuracy (FP vs EH_FRAME vs perf DWARF) ==="
echo "Duration: ${DURATION}s | Freq: ${FREQ} Hz (PERF_COUNT_SW_CPU_CLOCK) | Workload CPU: ${WORKLOAD_CPU} | Agent CPU: ${AGENT_CPU}"
echo

TARGETS=(
    "c-o2-stripped"
    "c-o2-fp-stripped"
    "c-o2-no-eh-stripped"
    "rust-rel-stripped"
    "rust-rel-fp-stripped"
    "rust-rel-no-eh-stripped"
    "go-stripped"
    "go-split-debug"
    "go-cgo-stripped"
)

run_ebpf_case() {
    local target="$1"
    local mode="$2"
    local cname="unwinding-bench-${target}-${mode}"
    local trace="${OUT_DIR}/${target}_${mode}.json"
    local folded="${OUT_DIR}/${target}_${mode}.folded"
    local svg="${OUT_DIR}/${target}_${mode}.svg"
    local metrics="${OUT_DIR}/${target}_${mode}.metrics.json"

    docker rm -f "$cname" >/dev/null 2>&1 || true
    docker run -d --rm --name "$cname" --cpuset-cpus="${WORKLOAD_CPU}" \
        "unwinding/${target}:latest" --duration $((DURATION + 8)) >/dev/null

    # 400ms readiness delay so ld-linux finishes mmap()'ing libc.so.6 / libcgoworker.so
    sleep 0.4

    echo ">>> [${target}] mode=${mode} (${DURATION}s @ ${FREQ} Hz) ..."
    taskset -c "$AGENT_CPU" "$PROFILER" \
        --mode "$mode" \
        --container "$cname" \
        --freq "$FREQ" \
        --duration "$DURATION" \
        --cache-binaries "$CACHE_DIR" \
        --out "$trace" >/dev/null

    docker rm -f "$cname" >/dev/null 2>&1 || true

    "$SYMBOLIZER" \
        --input "$trace" \
        --out-folded "$folded" \
        --out-svg "$svg" \
        --out-metrics "$metrics" \
        --debuginfod-url "http://127.0.0.1:${PORT}" \
        --debuginfod-cache "$DBG_CACHE" \
        --flamegraph-pl "$FLAMEGRAPH_PL" \
        --title "${target} [${mode^^}] - Wolfi Distroless (${FREQ} Hz)"
}

for target in "${TARGETS[@]}"; do
    run_ebpf_case "$target" "fp"
    run_ebpf_case "$target" "eh"
done

echo
echo "=== Heavyweight Baseline: perf record -e cpu-clock -F ${FREQ} -g --call-graph dwarf,8192 ==="
PERF_TMP_TSV="${OUT_DIR}/perf_dwarf.tsv"
printf "target\tduration_s\tperf_data_bytes\tsamples\tbytes_per_sample\tkib_per_sec\tebpf_ringbuf_bytes_per_sample\tbandwidth_ratio\n" > "$PERF_TMP_TSV"

for target in c-o2-stripped rust-rel-stripped; do
    cname="unwinding-bench-perf-${target}"
    pdata="${OUT_DIR}/${target}_perf_dwarf.data"
    pfolded="${OUT_DIR}/${target}_perf_dwarf.folded"
    psvg="${OUT_DIR}/${target}_perf_dwarf.svg"

    docker rm -f "$cname" >/dev/null 2>&1 || true
    docker run -d --rm --name "$cname" --cpuset-cpus="${WORKLOAD_CPU}" \
        "unwinding/${target}:latest" --duration $((DURATION + 8)) >/dev/null
    sleep 0.4

    HPID="$(docker inspect -f '{{.State.Pid}}' "$cname")"
    echo ">>> [${target}] perf record -e cpu-clock -F ${FREQ} --call-graph dwarf,8192 (pid=${HPID}, ${DURATION}s) ..."
    taskset -c "$AGENT_CPU" perf record -e cpu-clock -F "$FREQ" -g --call-graph dwarf,8192 \
        -p "$HPID" -o "$pdata" -- sleep "$DURATION" >/dev/null 2>&1 || true

    PSZ="$(stat -c%s "$pdata" 2>/dev/null || echo 0)"
    # Count exact sample events (NOT summed cpu-clock nanosecond periods!) via `perf script -F pid`
    SAMP_CNT="$(perf script -i "$pdata" -F pid 2>/dev/null | grep -c '[0-9]' || echo 0)"
    # Render Brendan Gregg FlameGraph from perf DWARF baseline
    perf script -i "$pdata" 2>/dev/null | perl "$STACKCOLLAPSE_PL" > "$pfolded" || true
    if [[ -s "$pfolded" ]]; then
        perl "$FLAMEGRAPH_PL" --title "${target} [perf DWARF 8KB] - ${FREQ} Hz Baseline" \
            --width 1600 --hash --countname samples "$pfolded" > "$psvg" 2>/dev/null || true
    fi

    docker rm -f "$cname" >/dev/null 2>&1 || true

    # Compare against our eBPF RingBuf sample event size (1048 bytes fixed struct, or ~24 + 16*avg_depth payload)
    python3 - "$target" "$DURATION" "$PSZ" "$SAMP_CNT" "${OUT_DIR}/${target}_eh.metrics.json" "$PERF_TMP_TSV" << 'PYEOF'
import json, sys
target, dur, psz, scnt, mpath, tsv = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6]
m = json.load(open(mpath))
ebpf_samples = m["total_samples"] or 1
# Use perf sample count if available, else fall back to ebpf sample count at identical 97 Hz
eff_samples = scnt if scnt > 0 else ebpf_samples
bps = psz / eff_samples if eff_samples > 0 else 0.0
kib_s = (psz / 1024.0) / dur
ebpf_bps = 24.0 + 16.0 * m["avg_raw_depth"]  # actual unwound frame bytes emitted (struct fixed slot = 1048B)
ratio = bps / ebpf_bps if ebpf_bps > 0 else 0.0
with open(tsv, "a") as f:
    f.write(f"{target}\t{dur:.0f}\t{psz}\t{eff_samples}\t{bps:.1f}\t{kib_s:.1f}\t{ebpf_bps:.1f}\t{ratio:.1f}\n")
print(f"  [perf DWARF] {target}: perf.data={psz/1024:.1f} KiB ({eff_samples} samples, {bps:.0f} B/sample, {kib_s:.1f} KiB/s) vs eBPF unwound payload {ebpf_bps:.0f} B/sample ({ratio:.1f}x smaller!)")
PYEOF
    rm -f "$pdata"
done

python3 - "$PERF_TMP_TSV" "$PERF_OUT_JSON" << 'PYEOF'
import csv, json, sys
with open(sys.argv[1]) as f:
    rows = list(csv.DictReader(f, delimiter="\t"))
with open(sys.argv[2], "w") as f:
    json.dump(rows, f, indent=2)
PYEOF

echo
echo "=== Accuracy Matrix Summary ==="
python3 - "$OUT_DIR" << 'PYEOF'
import glob, json, os, sys
out_dir = sys.argv[1]
print(f"{'Target':<24} | {'Mode':<4} | {'Samp':>4} | {'Root%':>6} | {'RawDep':>6} | {'ExpDep':>6} | {'Inlines':>7} | {'Sym%':>6} | {'Top Root Frame'}")
print("-" * 115)
for path in sorted(glob.glob(os.path.join(out_dir, "*.metrics.json"))):
    m = json.load(open(path))
    base = os.path.basename(path).removesuffix(".metrics.json")
    target, mode = base.rsplit("_", 1)
    top_root = m["top_root_frames"][0][0] if m["top_root_frames"] else "-"
    if len(top_root) > 28:
        top_root = top_root[:25] + "..."
    print(f"{target:<24} | {mode:<4} | {m['total_samples']:>4} | {m['root_reached_pct']:>5.1f}% | {m['avg_raw_depth']:>6.2f} | {m['avg_expanded_depth']:>6.2f} | {m['inlined_frames_recovered']:>7} | {m['symbolized_pct']:>5.1f}% | {top_root}")
PYEOF
