#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/results/bench"
OUT_JSON="${OUT_DIR}/sframe_comparison.json"
mkdir -p "$OUT_DIR"

BIN_EH="${ROOT_DIR}/results/staging/c-o2-stripped/app"
BIN_SF="${ROOT_DIR}/results/staging/c-o2-sframe/app"
AUDIT_BIN="${ROOT_DIR}/target/release/audit-tables"

if [[ ! -x "$BIN_SF" ]]; then
    echo "ERROR: ${BIN_SF} not found. Run ./scripts/02-build-containers.sh first." >&2
    exit 1
fi
if [[ ! -x "$AUDIT_BIN" ]]; then
    cargo build --offline --release --manifest-path "${ROOT_DIR}/Cargo.toml" -p unwind-table --bin audit-tables >/dev/null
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

echo "=== Phase 5 Bonus: 2026 Linux Kernel SFrame v3 vs .eh_frame vs Compact Table ==="
echo "Kernel: $(uname -r)"
K_UNWIND_USER="$(zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(HAVE_)?UNWIND_USER' | tr '\n' ' ' || true)"
echo "Kernel config: ${K_UNWIND_USER}"
echo

EH_BYTES="$(sec_size "$BIN_SF" '^[.]eh_frame$')"
EH_HDR_BYTES="$(sec_size "$BIN_SF" '^[.]eh_frame_hdr$')"
SF_BYTES="$(sec_size "$BIN_SF" '^[.]sframe$')"
TEXT_BYTES="$(sec_size "$BIN_SF" '^[.]text$')"

SF_DUMP="$(readelf --sframe "$BIN_SF" 2>&1 || true)"
SF_VERSION="$(awk '/Version:/ {print $2; exit}' <<<"$SF_DUMP")"
SF_FDES="$(awk '/Num FDEs:/ {print $3; exit}' <<<"$SF_DUMP")"
SF_FRES="$(awk '/Num FREs:/ {print $3; exit}' <<<"$SF_DUMP")"

AUDIT_LINE="$("$AUDIT_BIN" "$BIN_EH" 2>/dev/null | awk 'NR==3')"
EH_FDES="$(awk -F'|' '{gsub(/ /,"",$3); print $3}' <<<"$AUDIT_LINE")"
EH_RAW_ROWS="$(awk -F'|' '{gsub(/ /,"",$4); print $4}' <<<"$AUDIT_LINE")"
EH_COALESCED="$(awk -F'|' '{gsub(/ /,"",$5); print $5}' <<<"$AUDIT_LINE")"
EH_SENTINELS="$(awk -F'|' '{gsub(/ /,"",$6); print $6}' <<<"$AUDIT_LINE")"
COMPACT_DATA_BYTES=$(( (EH_COALESCED + EH_SENTINELS) * 16 ))

echo "--- readelf --sframe header (c-o2-sframe compiled with gcc 16 -O2 -fomit-frame-pointer -Wa,--gsframe-3) ---"
head -n 22 <<<"$SF_DUMP"
echo

python3 - "$OUT_JSON" << PYEOF
import json, sys

data = {
    "kernel": "$(uname -r)",
    "kernel_config": "${K_UNWIND_USER}".strip(),
    "compiler": "$(gcc --version | head -n1)",
    "binary": "c-o2-sframe (-O2 -fomit-frame-pointer -Wa,--gsframe-3)",
    "text_bytes": ${TEXT_BYTES},
    "eh_frame": {
        "section_bytes": ${EH_BYTES},
        "hdr_bytes": ${EH_HDR_BYTES},
        "total_bytes": ${EH_BYTES} + ${EH_HDR_BYTES},
        "fdes": ${EH_FDES:-0},
        "raw_cfa_rows": ${EH_RAW_ROWS:-0}
    },
    "compact_ebpf_table": {
        "coalesced_rows": ${EH_COALESCED:-0},
        "sentinel_rows": ${EH_SENTINELS:-0},
        "total_rows": ${EH_COALESCED:-0} + ${EH_SENTINELS:-0},
        "bytes_per_row": 16,
        "payload_bytes": ${COMPACT_DATA_BYTES},
        "lookup": "O(log N) 2-level sharded binary search (userspace-compiled)"
    },
    "sframe_v3": {
        "version": "${SF_VERSION:-unknown}",
        "section_bytes": ${SF_BYTES},
        "fdes": int("${SF_FDES:-0}" or 0),
        "fres": int("${SF_FRES:-0}" or 0),
        "lookup": "O(log N) native sorted FDE array + simple FRE offsets (no DWARF VM)"
    }
}
with open(sys.argv[1], "w") as f:
    json.dump(data, f, indent=2)

print(f"{'Format':<28} | {'Bytes':>8} | {'FDEs':>5} | {'Rows/FREs':>9} | {'DWARF VM?'}")
print("-" * 76)
print(f"{'.eh_frame + .eh_frame_hdr':<28} | {data['eh_frame']['total_bytes']:>8} | {data['eh_frame']['fdes']:>5} | {data['eh_frame']['raw_cfa_rows']:>9} | Yes (LEB128 CFA bytecode)")
print(f"{'Our Compact eBPF Table':<28} | {data['compact_ebpf_table']['payload_bytes']:>8} | {data['eh_frame']['fdes']:>5} | {data['compact_ebpf_table']['total_rows']:>9} | No (userspace-flattened)")
print(f"{'.sframe (' + data['sframe_v3']['version'] + ')':<28} | {data['sframe_v3']['section_bytes']:>8} | {data['sframe_v3']['fdes']:>5} | {data['sframe_v3']['fres']:>9} | No (kernel-native format)")
PYEOF
echo
echo "Saved SFrame comparison -> ${OUT_JSON}"
