#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS="${ROOT_DIR}/workloads/corpus/payload.json"
OUT_DIR="${ROOT_DIR}/results/bench"
OUT_CSV="${OUT_DIR}/fp_tax.csv"
OUT_JSON="${OUT_DIR}/fp_tax_summary.json"
REPS="${REPS:-10}"
ITERS="${ITERS:-1500}"
PIN_CPU="${PIN_CPU:-2}"

mkdir -p "$OUT_DIR"

echo "=== Phase 5 Benchmark: Application -fno-omit-frame-pointer Tax (perf stat) ==="
echo "Pinned CPU: core ${PIN_CPU} | Warmup: 1 run | Repetitions: N=${REPS} | Iterations/run: ${ITERS}"
GOV="$(cat /sys/devices/system/cpu/cpu${PIN_CPU}/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
TURBO="$(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
echo "CPU Governor: ${GOV} | intel_pstate/no_turbo: ${TURBO}"
echo

printf "target,lang,fp_mode,rep,ops_per_sec,elapsed_ms,cycles,instructions,ipc,branches,branch_misses,l1_icache_misses,text_bytes,bin_bytes\n" > "$OUT_CSV"

text_size() {
    readelf -SW "$1" | awk '
        /^[[:space:]]*\[[[:space:]]*[0-9]+\]/ {
            line = $0
            sub(/^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]*/, "", line)
            split(line, f, /[[:space:]]+/)
            if (f[1] == ".text") { print strtonum("0x" f[5]); exit }
        }'
}

run_target() {
    local target="$1"
    local lang="$2"
    local fp_mode="$3"
    local bin="${ROOT_DIR}/results/staging/${target}/app"
    local tbytes bbytes
    tbytes="$(text_size "$bin")"
    bbytes="$(stat -c%s "$bin")"

    echo ">>> Benchmarking ${target} (${lang}, ${fp_mode}) ..."
    # Warmup run
    taskset -c "$PIN_CPU" "$bin" --corpus "$CORPUS" --iterations 300 >/dev/null

    for rep in $(seq 1 "$REPS"); do
        local pfile app_out
        pfile="$(mktemp)"
        app_out="$(taskset -c "$PIN_CPU" perf stat -x, \
            -e cpu-cycles:u,instructions:u,branches:u,branch-misses:u,L1-icache-load-misses:u \
            -o "$pfile" -- \
            "$bin" --corpus "$CORPUS" --iterations "$ITERS" | tail -n1)"

        local ops elapsed cycles insns branches bmiss icache ipc
        ops="$(awk '{for(i=1;i<=NF;i++) if($i~/^ops_per_sec=/) {sub(/^ops_per_sec=/,"",$i); print $i}}' <<<"$app_out")"
        elapsed="$(awk '{for(i=1;i<=NF;i++) if($i~/^elapsed_ms=/) {sub(/^elapsed_ms=/,"",$i); print $i}}' <<<"$app_out")"
        cycles="$(awk -F, '$3 ~ /cpu-cycles/ {print $1; exit}' "$pfile")"
        insns="$(awk -F, '$3 ~ /instructions/ {print $1; exit}' "$pfile")"
        branches="$(awk -F, '$3 ~ /branches/ {print $1; exit}' "$pfile")"
        bmiss="$(awk -F, '$3 ~ /branch-misses/ {print $1; exit}' "$pfile")"
        icache="$(awk -F, '$3 ~ /L1-icache-load-misses/ {print $1; exit}' "$pfile")"
        rm -f "$pfile"

        # Handle "<not supported>" gracefully
        [[ "$icache" =~ ^[0-9]+$ ]] || icache="0"
        [[ "$cycles" =~ ^[0-9]+$ ]] || cycles="0"
        [[ "$insns" =~ ^[0-9]+$ ]] || insns="0"
        [[ "$branches" =~ ^[0-9]+$ ]] || branches="0"
        [[ "$bmiss" =~ ^[0-9]+$ ]] || bmiss="0"
        ipc="$(awk -v i="$insns" -v c="$cycles" 'BEGIN { if (c>0) printf "%.4f", i/c; else print "0" }')"

        printf "%s,%s,%s,%d,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n" \
            "$target" "$lang" "$fp_mode" "$rep" "$ops" "$elapsed" \
            "$cycles" "$insns" "$ipc" "$branches" "$bmiss" "$icache" "$tbytes" "$bbytes" >> "$OUT_CSV"
    done
}

run_target "c-o2-stripped"       "C (GCC 16 -O2)"     "omit-fp"
run_target "c-o2-fp-stripped"    "C (GCC 16 -O2)"     "keep-fp"
run_target "rust-rel-stripped"   "Rust (1.99 --rel)"  "omit-fp"
run_target "rust-rel-fp-stripped" "Rust (1.99 --rel)" "keep-fp"

python3 - "$OUT_CSV" "$OUT_JSON" << 'PYEOF'
import csv, json, math, statistics, sys
from collections import defaultdict

rows = defaultdict(list)
with open(sys.argv[1]) as f:
    for r in csv.DictReader(f):
        rows[r["target"]].append(r)

summary = {}
for target, rs in rows.items():
    ops = [float(x["ops_per_sec"]) for x in rs]
    cyc = [float(x["cycles"]) for x in rs]
    ins = [float(x["instructions"]) for x in rs]
    ipc = [float(x["ipc"]) for x in rs]
    bms = [float(x["branch_misses"]) for x in rs]
    icm = [float(x["l1_icache_misses"]) for x in rs]
    n = len(ops)
    ops_sd = statistics.stdev(ops) if n > 1 else 0.0
    ops_ci95 = 1.96 * ops_sd / math.sqrt(n) if n > 1 else 0.0
    summary[target] = {
        "lang": rs[0]["lang"],
        "fp_mode": rs[0]["fp_mode"],
        "n": n,
        "ops_median": statistics.median(ops),
        "ops_mean": statistics.mean(ops),
        "ops_stddev": ops_sd,
        "ops_ci95": ops_ci95,
        "ops_cv_pct": (ops_sd / statistics.mean(ops) * 100.0) if ops else 0.0,
        "cycles_median": statistics.median(cyc),
        "insns_median": statistics.median(ins),
        "ipc_median": statistics.median(ipc),
        "branch_misses_median": statistics.median(bms),
        "l1_icache_misses_median": statistics.median(icm),
        "text_bytes": int(rs[0]["text_bytes"]),
        "bin_bytes": int(rs[0]["bin_bytes"]),
    }

def delta_pct(base, new):
    return ((new - base) / base * 100.0) if base else 0.0

comparisons = {}
for lang_key, base_t, fp_t in [
    ("c", "c-o2-stripped", "c-o2-fp-stripped"),
    ("rust", "rust-rel-stripped", "rust-rel-fp-stripped"),
]:
    b, p = summary[base_t], summary[fp_t]
    comparisons[lang_key] = {
        "base": base_t,
        "fp": fp_t,
        "ops_delta_pct": delta_pct(b["ops_median"], p["ops_median"]),
        "cycles_delta_pct": delta_pct(b["cycles_median"], p["cycles_median"]),
        "insns_delta_pct": delta_pct(b["insns_median"], p["insns_median"]),
        "ipc_delta_pct": delta_pct(b["ipc_median"], p["ipc_median"]),
        "text_delta_bytes": p["text_bytes"] - b["text_bytes"],
    }

with open(sys.argv[2], "w") as f:
    json.dump({"targets": summary, "comparisons": comparisons}, f, indent=2)

print()
print(f"{'Target':<22} | {'Ops/s (Med)':>11} | {'CV%':>5} | {'Cycles (M)':>10} | {'Insns (M)':>10} | {'IPC':>6} | {'.text B':>8}")
print("-" * 92)
for t in ["c-o2-stripped", "c-o2-fp-stripped", "rust-rel-stripped", "rust-rel-fp-stripped"]:
    s = summary[t]
    print(f"{t:<22} | {s['ops_median']:>11.1f} | {s['ops_cv_pct']:>4.2f}% | {s['cycles_median']/1e6:>10.2f} | {s['insns_median']/1e6:>10.2f} | {s['ipc_median']:>6.3f} | {s['text_bytes']:>8}")
print()
for k, c in comparisons.items():
    print(f"FP Tax [{k.upper()}]: ops={c['ops_delta_pct']:+.2f}%, cycles={c['cycles_delta_pct']:+.2f}%, insns={c['insns_delta_pct']:+.2f}%, ipc={c['ipc_delta_pct']:+.2f}%, .text={c['text_delta_bytes']:+d} B")
PYEOF
echo
echo "Saved raw CSV -> ${OUT_CSV} and summary -> ${OUT_JSON}"
