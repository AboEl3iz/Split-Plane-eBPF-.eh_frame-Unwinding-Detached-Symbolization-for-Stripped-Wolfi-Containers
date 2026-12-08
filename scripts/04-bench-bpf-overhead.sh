#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo ./scripts/04-bench-bpf-overhead.sh" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILER="${ROOT_DIR}/target/release/ebpf-profiler"
OUT_DIR="${ROOT_DIR}/results/bench"
OUT_JSON="${OUT_DIR}/bpf_overhead.json"
CACHE_DIR="${ROOT_DIR}/results/elf-cache"

PROFILE_SEC="${PROFILE_SEC:-12}"
FREQ="${FREQ:-97}"
WORKLOAD_CPU="${WORKLOAD_CPU:-2}"
AGENT_CPU="${AGENT_CPU:-0}"

mkdir -p "$OUT_DIR" "$CACHE_DIR"

ORIG_BPF_STATS="$(sysctl -n kernel.bpf_stats_enabled)"
sysctl -w kernel.bpf_stats_enabled=1 >/dev/null

cleanup() {
    sysctl -w "kernel.bpf_stats_enabled=${ORIG_BPF_STATS}" >/dev/null 2>&1 || true
    docker ps -aq --filter "name=unwinding-ovh-" | xargs -r docker rm -f >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== Phase 5 Benchmark: In-Kernel eBPF Unwinder Overhead (bpftool prog profile + bpf_stats) ==="
echo "Profile window: ${PROFILE_SEC}s @ ${FREQ} Hz (PERF_COUNT_SW_CPU_CLOCK — zero HW PMU conflict!)"
echo

RESULTS_NDJSON="${OUT_DIR}/bpf_overhead.ndjson"
: > "$RESULTS_NDJSON"

measure_case() {
    local target="$1"
    local mode="$2"
    local cname="unwinding-ovh-${target}-${mode}"
    local pid_file="${OUT_DIR}/tmp_prog_${target}_${mode}.out"
    local trace_tmp="${OUT_DIR}/tmp_trace_${target}_${mode}.json"

    docker rm -f "$cname" >/dev/null 2>&1 || true
    docker run -d --rm --name "$cname" --cpuset-cpus="${WORKLOAD_CPU}" \
        "unwinding/${target}:latest" --duration $((PROFILE_SEC + 15)) >/dev/null
    sleep 0.4

    : > "$pid_file"
    taskset -c "$AGENT_CPU" "$PROFILER" \
        --mode "$mode" \
        --container "$cname" \
        --cpu "$WORKLOAD_CPU" \
        --freq "$FREQ" \
        --duration $((PROFILE_SEC + 6)) \
        --cache-binaries "$CACHE_DIR" \
        --out "$trace_tmp" >"$pid_file" 2>"${pid_file}.err" &
    local prof_pid=$!

    # Wait up to 5s for BPF_PROG_ID=<id>
    local prog_id=""
    for _ in $(seq 1 50); do
        prog_id="$(awk -F= '/^BPF_PROG_ID=/ {print $2; exit}' "$pid_file" 2>/dev/null || true)"
        [[ -n "$prog_id" ]] && break
        sleep 0.1
    done
    if [[ -z "$prog_id" ]]; then
        echo "ERROR: did not receive BPF_PROG_ID for ${target}/${mode}:" >&2
        cat "${pid_file}.err" >&2
        kill "$prof_pid" 2>/dev/null || true
        exit 1
    fi

    # Snapshot run_time_ns & run_cnt BEFORE the profile window
    local before_json after_json prof_out
    before_json="$(bpftool prog show id "$prog_id" --json)"

    echo ">>> Profiling BPF prog id=${prog_id} (${target} / mode=${mode}) for ${PROFILE_SEC}s ..."
    prof_out="$(bpftool prog profile id "$prog_id" duration "$PROFILE_SEC" cycles instructions llc_misses 2>&1 || true)"

    after_json="$(bpftool prog show id "$prog_id" --json)"

    kill -INT "$prof_pid" 2>/dev/null || true
    wait "$prof_pid" 2>/dev/null || true
    docker rm -f "$cname" >/dev/null 2>&1 || true

    python3 - "$target" "$mode" "$prog_id" "$FREQ" "$PROFILE_SEC" "$before_json" "$after_json" "$prof_out" "$trace_tmp" "$RESULTS_NDJSON" << 'PYEOF'
import json, re, sys

target, mode, prog_id, freq, dur = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
before = json.loads(sys.argv[6])
after = json.loads(sys.argv[7])
prof_txt = sys.argv[8]
trace_path = sys.argv[9]
out_ndjson = sys.argv[10]

d_cnt = max(0, after.get("run_cnt", 0) - before.get("run_cnt", 0))
d_ns = max(0, after.get("run_time_ns", 0) - before.get("run_time_ns", 0))
avg_ns = (d_ns / d_cnt) if d_cnt > 0 else 0.0

trace = json.load(open(trace_path))
matched_samples = trace.get("total_samples", 0)
avg_depth = trace.get("avg_depth", 0.0)

def parse_metric(name):
    m = re.search(rf"([0-9]+)\s+{name}\b", prof_txt)
    return int(m.group(1)) if m else 0

prof_runs = parse_metric("run_cnt")
cycles = parse_metric("cycles")
insns = parse_metric("instructions")
llc = parse_metric("llc_misses")

# Because we attach exclusively to WORKLOAD_CPU (--cpu 2), d_cnt == matched invocations!
eff_runs = d_cnt if d_cnt > 0 else max(1, prof_runs)
prof_denom = prof_runs if prof_runs > 0 else eff_runs
cpu_pct_of_1core = (d_ns / (dur * 1e9)) * 100.0
ns_per_sample = d_ns / eff_runs
cyc_per_sample = cycles / prof_denom
ins_per_sample = insns / prof_denom
llc_per_sample = llc / prof_denom

rec = {
    "target": target,
    "mode": mode,
    "prog_id": prog_id,
    "freq_hz": freq,
    "window_s": dur,
    "bytes_xlated": after.get("bytes_xlated", 0),
    "bytes_jited": after.get("bytes_jited", 0),
    "delta_run_cnt": d_cnt,
    "delta_run_time_ns": d_ns,
    "avg_depth": round(avg_depth, 2),
    "est_ns_per_unwound_sample": round(ns_per_sample, 1),
    "cpu_pct_of_one_core": round(cpu_pct_of_1core, 4),
    "profile_run_cnt": prof_runs,
    "profile_cycles": cycles,
    "profile_instructions": insns,
    "profile_llc_misses": llc,
    "est_cycles_per_unwound_sample": round(cyc_per_sample, 1),
    "est_insns_per_unwound_sample": round(ins_per_sample, 1),
    "est_llc_misses_per_unwound_sample": round(llc_per_sample, 2),
    "raw_profile_output": prof_txt.strip(),
}
with open(out_ndjson, "a") as f:
    f.write(json.dumps(rec) + "\n")

print(f"  [{target}/{mode}] runs={d_cnt} (prof_runs={prof_runs}, avg_depth={avg_depth:.1f}) | "
      f"ns/sample={ns_per_sample:.0f} ns | cycles/sample={cyc_per_sample:.0f} | "
      f"insns/sample={ins_per_sample:.0f} | llc/sample={llc_per_sample:.2f} | "
      f"CPU(1-core)={cpu_pct_of_1core:.4f}% | jited={rec['bytes_jited']}B")
PYEOF

    rm -f "$pid_file" "${pid_file}.err" "$trace_tmp"
}

for target in c-o2-stripped rust-rel-stripped go-stripped; do
    measure_case "$target" "fp"
    measure_case "$target" "eh"
done

python3 - "$RESULTS_NDJSON" "$OUT_JSON" << 'PYEOF'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
with open(sys.argv[2], "w") as f:
    json.dump(rows, f, indent=2)
PYEOF
rm -f "$RESULTS_NDJSON"

echo
echo "Saved BPF kernel overhead benchmark -> ${OUT_JSON}"
