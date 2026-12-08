#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="${ROOT_DIR}/results/build-manifest.tsv"
SYMBOL_STORE="${ROOT_DIR}/symbol-store"
DEBUGINFOD_BIN="${ROOT_DIR}/target/release/debuginfod-srv"

if [[ ! -f "$MANIFEST" ]]; then
    echo "ERROR: ${MANIFEST} not found. Run ./scripts/02-build-containers.sh first." >&2
    exit 1
fi

sec_size() {
    local bin="$1"
    local pat="$2"
    readelf -SW "$bin" | awk -v p="$pat" '
        /^[[:space:]]*\[[[:space:]]*[0-9]+\]/ {
            line = $0
            sub(/^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]*/, "", line)
            split(line, f, /[[:space:]]+/)
            if (f[1] ~ p) sum += strtonum("0x" f[5])
        }
        END { printf "%d", sum+0 }
    '
}

echo "=== 1. ELF Section & Wolfi Distroless Image Audit ==="
printf "%-23s | %8s | %8s | %8s | %8s | %9s | %5s | %7s | %10s | %7s\n" \
    "Target" "Bin(KiB)" "Img(MiB)" ".symtab" ".debug_*" ".eh_frame" "FDEs" ".sframe" ".gopclntab" "nm syms"
printf -- "------------------------+----------+----------+----------+----------+-----------+-------+---------+------------+--------\n"

tail -n +2 "$MANIFEST" | while IFS=$'\t' read -r target lang base_image rel_bin bid has_dbg strip_mode; do
    bin="${ROOT_DIR}/${rel_bin}"
    bin_kib=$(( $(stat -c%s "$bin") / 1024 ))
    sym_b="$(sec_size "$bin" '^[.]symtab$')"
    dbg_b="$(sec_size "$bin" '^[.]debug_')"
    eh_b="$(sec_size "$bin" '^[.]eh_frame$')"
    sf_b="$(sec_size "$bin" '^[.]sframe$')"
    go_b="$(sec_size "$bin" '^[.]gopclntab$')"
    fdes="$(readelf --debug-dump=frames "$bin" 2>/dev/null | awk '/ FDE / {c++} END {print c+0}')"
    nm_cnt="$(nm -C "$bin" 2>/dev/null | wc -l || echo 0)"
    img_mib="n/a"
    if [[ "$base_image" != "host-only" ]] && docker info >/dev/null 2>&1; then
        img_bytes="$(docker image inspect "unwinding/${target}:latest" --format '{{.Size}}' 2>/dev/null || echo 0)"
        if [[ "$img_bytes" -gt 0 ]]; then
            img_mib="$(awk -v b="$img_bytes" 'BEGIN { printf "%.2f", b/1048576 }')"
        fi
    fi
    printf "%-23s | %8d | %8s | %8d | %8d | %9d | %5d | %7d | %10d | %7d\n" \
        "$target" "$bin_kib" "$img_mib" "$sym_b" "$dbg_b" "$eh_b" "$fdes" "$sf_b" "$go_b" "$nm_cnt"
done

echo
echo "=== 2. Go Security-Theater Proof: .gopclntab Still Exposes All Function Names ==="
GO_STRIPPED="${ROOT_DIR}/results/staging/go-stripped/app"
GO_UNSTRIPPED="${ROOT_DIR}/results/staging/go-unstripped/app"
echo "  go-stripped nm symbol count: $(nm "$GO_STRIPPED" 2>&1 || true)"
echo "  go-stripped .gopclntab size: $(sec_size "$GO_STRIPPED" '^[.]gopclntab$') bytes"
echo "  Main package functions recovered DIRECTLY from stripped Go binary (.gopclntab, even though nm & go tool objdump fail!):"
python3 - "$GO_STRIPPED" << 'PYEOF'
import re, sys
with open(sys.argv[1], "rb") as f:
    data = f.read()
hits = sorted(set(re.findall(rb"main\.[A-Za-z0-9_.*()]+", data)))
print(f"    Recovered {len(hits)} main.* symbols from stripped Go binary:")
for h in hits[:15]:
    print("     ", h.decode())
PYEOF

echo
echo "=== 3. The 10-Line uprobe Proof: -ldflags=\"-s\" Breaks uprobe Symbol Attachment ==="
# Check whether ELF .symtab/.dynsym contains 'main.parseObject' (what uprobe/perf/bpftrace looks up!)
for pair in "go-unstripped:${GO_UNSTRIPPED}" "go-stripped:${GO_STRIPPED}"; do
    name="${pair%%:*}"
    path="${pair#*:}"
    sym_hit="$(readelf -sW "$path" 2>/dev/null | grep -E ' main\.parseObject$' || true)"
    if [[ -n "$sym_hit" ]]; then
        echo "  [OK]   ${name}: ELF symbol table HAS main.parseObject -> uprobe attachment by symbol name SUCCEEDS"
    else
        echo "  [FAIL] ${name}: ELF symbol table MISSING main.parseObject -> uprobe/bpftrace/perf-probe by symbol name FAILS!"
    fi
done
if [[ "${EUID}" -eq 0 ]]; then
    echo "  Live kernel perf probe check:"
    perf probe -x "$GO_UNSTRIPPED" --funcs 'main.parseObject' 2>&1 | sed 's/^/    [unstripped] /' || true
    perf probe -x "$GO_STRIPPED"   --funcs 'main.parseObject' 2>&1 | sed 's/^/    [stripped]   /' || true
else
    echo "  (Tip: run 'perf probe -x results/staging/go-stripped/app --add main.parseObject' as root to see kernel uprobe rejection live.)"
fi

echo
echo "=== 4. Detached debuginfod-srv HTTP 200 Verification ==="
if [[ -x "$DEBUGINFOD_BIN" ]]; then
    "$DEBUGINFOD_BIN" --bind 127.0.0.1:18002 --store "$SYMBOL_STORE" >/tmp/debuginfod-audit.log 2>&1 &
    SRV_PID=$!
    trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT
    sleep 0.3

    tail -n +2 "$MANIFEST" | while IFS=$'\t' read -r target lang base_image rel_bin bid has_dbg strip_mode; do
        if [[ "$has_dbg" == "yes" ]]; then
            code="$(curl -s -o /dev/null -w '%{http_code} %{size_download}' "http://127.0.0.1:18002/buildid/${bid}/debuginfo")"
            echo "  [debuginfod] ${target} (build-id=${bid:0:12}...) -> HTTP ${code} bytes"
        fi
    done
    kill "$SRV_PID" 2>/dev/null || true
else
    echo "  WARN: ${DEBUGINFOD_BIN} not built yet (run cargo build --release -p debuginfod-srv)"
fi
