#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMOKE_DIR="${ROOT_DIR}/results/smoke"
FG_DIR="${ROOT_DIR}/results/flamegraphs/smoke"
DBG_CACHE="${ROOT_DIR}/results/debuginfod-cache"
SYMBOL_STORE="${ROOT_DIR}/symbol-store"
DEBUGINFOD_BIN="${ROOT_DIR}/target/release/debuginfod-srv"
SYMBOLIZER_BIN="${ROOT_DIR}/target/release/symbolizer"
FLAMEGRAPH_PL="${ROOT_DIR}/tools/FlameGraph/flamegraph.pl"
PORT="${DEBUGINFOD_PORT:-18003}"

for req in "$DEBUGINFOD_BIN" "$SYMBOLIZER_BIN" "$FLAMEGRAPH_PL"; do
    if [[ ! -e "$req" ]]; then
        echo "ERROR: Missing $req" >&2
        exit 1
    fi
done

mkdir -p "$FG_DIR" "$DBG_CACHE"

# Start local debuginfod-srv backed by ./symbol-store/
"$DEBUGINFOD_BIN" --bind "127.0.0.1:${PORT}" --store "$SYMBOL_STORE" >"${FG_DIR}/debuginfod.log" 2>&1 &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT
sleep 0.3

echo "=== Phase 4: Offline Symbolization & Brendan Gregg FlameGraph Rendering ==="
echo "debuginfod-srv: http://127.0.0.1:${PORT} (store: ${SYMBOL_STORE})"
echo "flamegraph.pl:  ${FLAMEGRAPH_PL}"
echo

for trace in "${SMOKE_DIR}"/*.json; do
    base="$(basename "$trace" .json)"
    target="${base%_*}"
    mode="${base##*_}"
    title="${target} [${mode^^}] - Wolfi Distroless (97 Hz, Detached Symbolization)"

    "$SYMBOLIZER_BIN" \
        --input "$trace" \
        --out-folded "${FG_DIR}/${base}.folded" \
        --out-svg "${FG_DIR}/${base}.svg" \
        --out-metrics "${FG_DIR}/${base}.metrics.json" \
        --debuginfod-url "http://127.0.0.1:${PORT}" \
        --debuginfod-cache "$DBG_CACHE" \
        --flamegraph-pl "$FLAMEGRAPH_PL" \
        --title "$title"
done

echo
echo "=== Phase 4 Symbolization & Stack Reconstruction Summary ==="
python3 - "$FG_DIR" << 'PYEOF'
import glob, json, os, sys
fg_dir = sys.argv[1]
print(f"{'Target':<24} | {'Mode':<4} | {'Samp':>4} | {'Root%':>6} | {'RawDep':>6} | {'ExpDep':>6} | {'Inlines':>7} | {'Sym%':>6} | {'Top Root Frame'}")
print("-" * 115)
for path in sorted(glob.glob(os.path.join(fg_dir, "*.metrics.json"))):
    with open(path) as f:
        m = json.load(f)
    base = os.path.basename(path).removesuffix(".metrics.json")
    target, mode = base.rsplit("_", 1)
    top_root = m["top_root_frames"][0][0] if m["top_root_frames"] else "-"
    if len(top_root) > 28:
        top_root = top_root[:25] + "..."
    print(f"{target:<24} | {mode:<4} | {m['total_samples']:>4} | {m['root_reached_pct']:>5.1f}% | {m['avg_raw_depth']:>6.2f} | {m['avg_expanded_depth']:>6.2f} | {m['inlined_frames_recovered']:>7} | {m['symbolized_pct']:>5.1f}% | {top_root}")
PYEOF
echo
echo "SVGs rendered with Brendan Gregg's flamegraph.pl -> ${FG_DIR}/*.svg"
