# Phase 0 Empirical Environment & Wolfi Audit Findings

Captured on **2026-12-06** on the target development host before writing application or eBPF code.

## 1. Host & Kernel Verification

| Item | Result | Notes |
|---|---|---|
| Kernel | `6.18.60-3-cachyos-lts` (`x86_64`) | `CONFIG_UNWIND_USER=y`, `CONFIG_HAVE_UNWIND_USER_FP=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y` |
| BTF | `/sys/kernel/btf/vmlinux` (6.1 MB) | Generated `crates/ebpf-profiler/src/bpf/vmlinux.h` (3.3 MB) cleanly via `bpftool btf dump` |
| Compilers | `gcc 16.2.1`, `clang 23.1.5`, `rustc 1.99.1`, `go 1.27.4` | GNU `as` supports `--gsframe-3` (SFrame v3 bonus ready) |
| libbpf / bpftool | `libbpf 1.8.0`, `bpftool v7.8.0` | `/usr/include/bpf/bpf_helpers.h` provides `bpf_for()` open-coded iterators |
| CO-RE `bpf_for()` compile | **PASS** | Compiled `SEC("perf_event")` with `bpf_ringbuf_reserve()` + `bpf_for(depth, 0, 64)` using `clang -O2 -g -target bpf` with zero warnings |
| Docker | Engine `29.10.0` | Pulled and cached `cgr.dev/chainguard/glibc-dynamic:latest`, `static:latest`, `wolfi-base:latest` |
| `perf stat` | **PASS** (unprivileged) | Hardware PMU counters (`cpu-cycles:u`, `instructions:u`, `branches:u`, `branch-misses:u`) work directly |
| Privileged checks | Pending user `sudo ./scripts/00-env-audit.sh` | `kernel.perf_event_paranoid = 2`, `kernel.unprivileged_bpf_disabled = 2` (standard hardened defaults) |

## 2. Empirical Audit of Wolfi `libc.so.6` (`cgr.dev/chainguard/glibc-dynamic:latest`)

Extracted `/usr/lib/libc.so.6` (`2.4 MB`, digest `sha256:4f076ea9...`, **`glibc-2.44-r32`**) and analyzed with `readelf` + `objdump`:

1. **Frame Pointers & Shrink-Wrapping Nuance:**
   * Wolfi's `glibc-2.44-r32` compiles standard non-leaf functions (`qsort_r`, `snprintf`) with frame pointers (`push %rbp; mov %rsp, %rbp`), **62.4%** of `.eh_frame` CFA rows use `CFA = rbp + off`.
   * **Crucial Discovery:** **37.6%** (`8,145 / 21,682`) of `.eh_frame` CFA rows still use **`CFA = rsp + off`** — including **shrink-wrapped hot fast paths** such as `__libc_malloc`'s tcache fast path (`0xa9df0..0xa9e67`), prologues/epilogues, and leaf routines! Even with `-fno-omit-frame-pointer` in `glibc`, naive FP unwinding (`bpf_get_stack`) still drops callers whenever samples hit shrink-wrapped fast paths or application code compiled with default `-O2` / `--release`.
2. **`.eh_frame` Size Immediately Vindicates Sharded Tables:**
   * `.eh_frame` size: `0x24db8` (**151 KB**), **3,964 FDEs**, **21,682 raw CFA rows** — which already exceeds a naive `16,384`-row fixed array before even loading the application binary!
   * **99.97%** of all CFA rows (`21,676 / 21,682`) are pure `RSP`/`RBP` offsets; only **6 rows (0.03%)** use DWARF expressions!
   * No `.sframe` section is shipped yet in Wolfi's `glibc-2.44-r32`.
3. **Missing `.note.gnu.build-id` in Wolfi's `libc.so.6`:**
   * Wolfi's `libc.so.6` carries `.note.gnu.property`, `.note.ABI-tag`, and `.note.package` (FDO packaging metadata), **but NO `.note.gnu.build-id`!**
   * This immediately validates our plan's **deterministic SHA-256 ELF FileID fallback** (Section 3.5) — any profiler assuming every ELF has `.note.gnu.build-id` would drop Wolfi's `libc.so.6`!
   * Wolfi's `libc.so.6` retains `.symtab` (`5,387` symbols, `205 KB`), so `blazesym` can symbolize `libc.so.6` frames directly from `/proc/<pid>/map_files/<start>-<end>` without external debuginfo.
