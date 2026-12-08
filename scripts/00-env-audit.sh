#!/usr/bin/env bash
set -euo pipefail

# Preserve invoking user's ~/.cargo/bin when run under sudo (secure_path drops it)
if [[ -n "${SUDO_USER:-}" ]]; then
    USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if [[ -d "${USER_HOME}/.cargo/bin" ]]; then
        export PATH="${PATH}:${USER_HOME}/.cargo/bin"
    fi
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VMLINUX_H="${ROOT_DIR}/crates/ebpf-profiler/src/bpf/vmlinux.h"

ok()   { printf "\033[32m[OK]\033[0m   %s\n" "$*"; }
warn() { printf "\033[33m[WARN]\033[0m %s\n" "$*"; }
fail() { printf "\033[31m[FAIL]\033[0m %s\n" "$*"; exit 1; }

echo "=== Phase 0: Environment & Empirical Wolfi Audit ==="
echo "Host:   $(uname -srmo)"
OS_NAME="$(awk -F= '/^PRETTY_NAME=/ {gsub(/"/, "", $2); print $2; exit}' /etc/os-release)"
echo "OS:     ${OS_NAME}"
echo "CPU:    $(lscpu | awk -F: '/Model name/ {gsub(/^[ \t]+/, "", $2); print $2}')"
echo "Cores:  $(nproc) logical CPUs"
echo

echo "--- 1. Kernel & BTF ---"
[[ -r /sys/kernel/btf/vmlinux ]] && ok "BTF present: /sys/kernel/btf/vmlinux" || fail "Missing /sys/kernel/btf/vmlinux"
if [[ -r /proc/config.gz ]]; then
    KCFG="$(zcat /proc/config.gz)"
    grep -q "^CONFIG_UNWIND_USER=y$" <<<"$KCFG" \
        && ok "CONFIG_UNWIND_USER=y (deferred user unwinding infra present)" \
        || warn "CONFIG_UNWIND_USER not enabled"
    grep -q "^CONFIG_BPF_JIT=y$" <<<"$KCFG" \
        && ok "CONFIG_BPF_JIT=y" \
        || fail "CONFIG_BPF_JIT not enabled"
fi
echo "Sysctls:"
sysctl kernel.perf_event_paranoid kernel.unprivileged_bpf_disabled kernel.bpf_stats_enabled kernel.kptr_restrict 2>/dev/null || true
echo

echo "--- 2. Toolchain ---"
for bin in gcc clang rustc cargo go bpftool perf readelf objcopy llvm-strip pahole docker; do
    if command -v "$bin" >/dev/null 2>&1; then
        ok "$bin -> $(command -v "$bin")"
    else
        fail "Missing required tool: $bin"
    fi
done
AS_HELP="$(as --help 2>&1)"
grep -q -- "--gsframe" <<<"$AS_HELP" \
    && ok "GNU assembler supports --gsframe / SFrame v3 (bonus ready)" \
    || warn "GNU assembler lacks --gsframe"
grep -q "define bpf_for(" /usr/include/bpf/bpf_helpers.h \
    && ok "libbpf headers provide bpf_for() open-coded iterator" \
    || fail "Missing bpf_for() in /usr/include/bpf/bpf_helpers.h"
echo

echo "--- 3. Generate vmlinux.h & Compile bpf_for() Smoke Test ---"
mkdir -p "$(dirname "$VMLINUX_H")"
if [[ ! -s "$VMLINUX_H" ]]; then
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$VMLINUX_H"
fi
ok "vmlinux.h ready ($(du -h "$VMLINUX_H" | cut -f1))"

TMPDIR_AUDIT="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_AUDIT"' EXIT

cat << 'EOF' > "${TMPDIR_AUDIT}/smoke_bpf_for.bpf.c"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_DEPTH 64

struct smoke_event {
    __u64 ip[MAX_DEPTH];
    __u8 depth;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} rb SEC(".maps");

SEC("perf_event")
int smoke_eh(struct bpf_perf_event_data *ctx)
{
    __u64 ip = PT_REGS_IP(&ctx->regs);
    __u64 sp = PT_REGS_SP(&ctx->regs);
    struct smoke_event *ev = bpf_ringbuf_reserve(&rb, sizeof(*ev), 0);
    if (!ev)
        return 0;

    ev->depth = 0;
    int depth;
    bpf_for(depth, 0, MAX_DEPTH) {
        if (depth < 0 || depth >= MAX_DEPTH)
            break;
        ev->ip[depth] = ip;
        ev->depth = depth + 1;
        __u64 next = 0;
        if (bpf_probe_read_user(&next, sizeof(next), (void *)sp) != 0)
            break;
        if (next == 0)
            break;
        ip = next - 1;
        sp += 16;
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
EOF

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
    -I"$(dirname "$VMLINUX_H")" \
    -c "${TMPDIR_AUDIT}/smoke_bpf_for.bpf.c" \
    -o "${TMPDIR_AUDIT}/smoke_bpf_for.bpf.o"
ok "Compiled CO-RE bpf_for() + bpf_ringbuf_reserve() smoke object"
echo

echo "--- 4. Unprivileged perf stat Check ---"
perf stat -- true >/dev/null 2>&1 \
    && ok "perf stat hardware counters operational" \
    || warn "perf stat failed (check perf_event_paranoid)"
echo

echo "--- 5. Wolfi glibc-dynamic Empirical Audit ---"
if docker info >/dev/null 2>&1; then
    ok "Docker daemon reachable ($(docker info --format '{{.ServerVersion}}'))"
    for img in cgr.dev/chainguard/glibc-dynamic:latest cgr.dev/chainguard/static:latest cgr.dev/chainguard/wolfi-base:latest; do
        docker image inspect "$img" >/dev/null 2>&1 \
            && ok "Cached image: $img" \
            || warn "Image not pulled yet: $img"
    done

    CID="$(docker create cgr.dev/chainguard/glibc-dynamic:latest /bin/true)"
    docker cp "${CID}:/usr/lib/libc.so.6" "${TMPDIR_AUDIT}/libc.so.6"
    docker rm "$CID" >/dev/null

    LIBC="${TMPDIR_AUDIT}/libc.so.6"
    GLIBC_VER="$(strings "$LIBC" | awk '/GNU C Library/ {print; exit}')"
    BUILD_ID="$(readelf -n "$LIBC" | awk '/Build ID:/ {print $3; exit}')"
    FDE_CNT="$(readelf --debug-dump=frames "$LIBC" | awk '/ FDE / {c++} END {print c+0}')"
    echo "  glibc:   ${GLIBC_VER}"
    echo "  BuildID: ${BUILD_ID:-<NONE - uses .note.package FDO metadata only!>}"
    echo "  FDEs:    ${FDE_CNT}"
    readelf --debug-dump=frames-interp "$LIBC" | awk '
    /^[[:space:]]*[0-9a-f]{16} / {
      total++;
      if ($2 ~ /^rsp/) rsp++;
      else if ($2 ~ /^rbp/) rbp++;
      else other++;
    }
    END {
      printf "  CFA:     total=%d | rsp=%d (%.1f%%) | rbp=%d (%.1f%%) | expr/other=%d (%.2f%%)\n",
        total, rsp, 100*rsp/total, rbp, 100*rbp/total, other, 100*other/total;
    }'
else
    warn "Docker daemon not accessible in current context"
fi
echo

echo "--- 6. Privileged Checks (Run with sudo to verify kernel verifier + bpftool profile + perf DWARF) ---"
if [[ "${EUID}" -eq 0 ]]; then
    PIN_PATH="/sys/fs/bpf/unwinding_phase0_smoke"
    rm -f "$PIN_PATH"
    if bpftool prog load "${TMPDIR_AUDIT}/smoke_bpf_for.bpf.o" "$PIN_PATH"; then
        PROG_ID="$(bpftool prog show pinned "$PIN_PATH" | awk -F: 'NR==1 {print $1}')"
        ok "Loaded bpf_for() smoke prog through Linux $(uname -r) verifier (prog id=${PROG_ID})"

        sysctl -w kernel.bpf_stats_enabled=1 >/dev/null
        ok "Enabled kernel.bpf_stats_enabled=1"

        if bpftool prog profile id "$PROG_ID" duration 1 cycles instructions llc_misses; then
            ok "bpftool prog profile (cycles, instructions, llc_misses) operational"
        else
            warn "bpftool prog profile returned error"
        fi
        rm -f "$PIN_PATH"
    else
        fail "BPF verifier rejected bpf_for() smoke prog"
    fi

    if perf record -e cpu-clock -F 97 -g --call-graph dwarf,8192 -o "${TMPDIR_AUDIT}/perf.data" -- sleep 0.2 >/dev/null 2>&1; then
        ok "perf record -e cpu-clock -F 97 --call-graph dwarf,8192 operational"
    else
        warn "perf record DWARF failed"
    fi
else
    warn "Not running as root; run 'sudo ./scripts/00-env-audit.sh' to verify BPF verifier load, bpftool prog profile, and perf record DWARF."
fi
