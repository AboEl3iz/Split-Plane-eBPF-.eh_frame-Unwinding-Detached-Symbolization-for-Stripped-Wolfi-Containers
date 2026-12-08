# Split-Plane eBPF `.eh_frame` Unwinding & Detached Symbolization for Stripped Wolfi Containers

A production-inspired **split-plane eBPF continuous profiler** (modeled after Parca Agent & OpenTelemetry eBPF Profiler) built from scratch in **CO-RE C (`libbpf`) + Rust**, paired with a rigorous 3-language (**C, Rust, Go + hybrid CGO**) benchmark suite running inside **stripped Wolfi distroless containers** (zero shell, zero `.symtab`, zero `.debug_*`).

> **Core Thesis:** Most production profiling failures on hardened containers happen because teams conflate **stack unwinding** (in-kernel, sampling-time, requires Frame Pointers or `.eh_frame`) with **symbolization** (offline, userspace/remote, requires only a Build-ID + detached `.debug` file). Shipping stripped distroless images without breaking continuous profiling—or paying a **5.8% `-fno-omit-frame-pointer` CPU tax**—is completely solvable.

---

## Architecture

```mermaid
flowchart TB
    subgraph Container["Wolfi Distroless Container (No Shell, No .symtab, No .debug_*)"]
        APP["Stripped Binary (C / Rust / Go / CGO)<br/>Retains .eh_frame or FP/.gopclntab + Build-ID"]
        LIBC["Wolfi libc.so.6 (glibc 2.44)<br/>No GNU Build-ID -> SHA-256 FileID fallback"]
    end

    subgraph ControlPlane["Userspace Control Plane (Host NS - Rust + libbpf-rs)"]
        TRACK["ProcTracker<br/>cgroup v2 filter + /proc/<pid>/map_files + [vdso] + Lazy VMA Rescan"]
        COMP["unwind-table (object + gimli)<br/>DWARF CFI -> coalesced 16B rows + END sentinels -> 64 KiB shards"]
    end

    subgraph Kernel["Linux 6.18 Kernel Space (eBPF CO-RE C)"]
        PERF["SEC('perf_event') @ 97 Hz<br/>PERF_COUNT_SW_CPU_CLOCK (zero HW PMU conflict)"]
        MAPS[("BPF Maps<br/>proc_vmas | binary_shard_dirs | unwind_shards (64 KiB)")]
        WALK["bpf_for() Open-Coded Iterator + Global BPF Subprogs<br/>64-frame walk | EH_FRAME + FP hybrid | stack-switch safe"]
        RB[("BPF_MAP_TYPE_RINGBUF<br/>(binary_id, elf_vaddr)[] + stop_reason")]
    end

    subgraph Offline["Offline Symbolizer & Brendan Gregg FlameGraph"]
        SRV["debuginfod-srv<br/>GET /buildid/<hex>/debuginfo"]
        SYM["symbolizer<br/>blazesym (DWARF + inlines) + Go 1.27 .gopclntab/.go.module"]
        FG["tools/FlameGraph/flamegraph.pl<br/>Interactive SVG FlameGraphs"]
    end

    APP -. "/proc/<pid>/map_files" .-> TRACK
    LIBC -. "/proc/<pid>/map_files" .-> TRACK
    TRACK --> COMP -- "bpf() map updates" --> MAPS
    PERF --> WALK <--> MAPS
    WALK --> RB --> SYM
    SYM <--> SRV
    SYM --> FG
```

---

## Key Empirical Results (`Linux 6.18.60-3-cachyos-lts`, `x86_64`, Core 2 Pinned @ 97 Hz)

Full raw tables and methodology live in [`results/REPORT.md`](results/REPORT.md) and the full deep-dive writeup in [`docs/article.md`](docs/article.md).

### 1. Stack Reconstruction Accuracy Across Stripped Wolfi Containers (`1,456` samples each @ 97 Hz)

| Target (Wolfi Distroless) | Mode | Root Reached | Avg Raw Depth | Expanded (w/ Inlines) | Inlines Recovered | Symbolized | Top Root Frame |
|---|---|---:|---:|---:|---:|---:|---|
| `c-o2-stripped` (`-fomit-fp`) | `fp` | **0.0%** | 1.11 | 1.80 | 1,009 | 100.0% | `sha256_compress` *(truncated!)* |
| **`c-o2-stripped` (`-fomit-fp`)** | **`eh`** | **100.0%** | **22.83** | **23.57** | **1,085** | **100.0%** | `_start` |
| `rust-rel-stripped` (`panic=abort`) | `fp` | **0.0%** | 1.13 | 2.68 | 2,249 | 100.0% | `<rust_app::Sha256>::compress` |
| **`rust-rel-stripped` (`panic=abort`)** | **`eh`** | **100.0%** | **26.90** | **37.50** | **15,426** | **100.0%** | `_start` |
| `c-o2-no-eh-stripped` *(no `.eh_frame`)* | `eh` | **0.0%** | 1.05 | 1.05 | 0 | 4.8% | `[unknown]` *(footgun proven)* |
| `rust-rel-no-eh-stripped` *(`force-unwind-tables=no`)* | `eh` | **0.0%** | 2.54 | 2.54 | 0 | 3.6% | `[unknown]` *(footgun proven)* |
| `go-stripped` (`-ldflags="-s -w"`) | `eh` | **100.0%** | 38.28 | 38.28 | 0 | **100.0%** | `runtime.goexit` *(via `.gopclntab`)* |
| **`go-split-debug`** *(same 6.40 MiB image!)* | **`eh`** | **100.0%** | **38.60** | **39.11** | **743** | **100.0%** | `runtime.goexit` *(via `debuginfod`)* |
| `go-cgo-stripped` *(Go FP -> C `.so` `-fomit-fp`)* | `fp` | **4.9%** | 1.45 | 1.68 | 329 | 100.0% | `c_sha256_mix_leaf` *(broken in C)* |
| **`go-cgo-stripped`** *(hybrid stack switch)* | **`eh`** | **99.0%** | **22.29** | **22.53** | **348** | **95.8%** | `runtime.goexit` *(Go + C unified!)* |

Verbatim hybrid stack reconstructed from stripped `unwinding/go-cgo-stripped` across `runtime.asmcgocall`'s `g0 <-> g` stack switch (Go frames via `.gopclntab` + C frames & inlined `rotr32` via `debuginfod` + `blazesym`):
```text
runtime.goexit;runtime.main;main.main;main.runHybridLoop;main.goRecurseStage (x7);main.goInvokeC;main._Cfunc_cgo_compute_deep;runtime.cgocall;runtime.asmcgocall;[unknown] go+0x4a959c;c_recurse_work (cgoworker.c) (x6);c_sha256_mix_leaf (cgoworker.c);rotr32 [inlined] (cgoworker.c)
```

---

## FlameGraph Examples (Rendered with Brendan Gregg's `flamegraph.pl`)

All SVGs below are generated directly from live 97 Hz sampling of stripped Wolfi distroless containers (zero `.symtab`, zero `.debug_*`, no `/bin/sh`) and stored in [`docs/flamegraphs/`](docs/flamegraphs/). Open any `.svg` in a browser for interactive search and zoom.

### C (`c-o2-stripped`, GCC 16 `-O2 -fomit-frame-pointer` + `strip --strip-all`)

| Frame Pointers (`bpf_get_stack` — **0.0% root**, depth 1.1) | Split-Plane `.eh_frame` + `debuginfod` (**100.0% `_start`**, depth 22.8 + inlines) |
|---|---|
| ![c-o2-stripped FP](docs/flamegraphs/c-o2-stripped_fp.svg) | ![c-o2-stripped EH](docs/flamegraphs/c-o2-stripped_eh.svg) |
| [Open SVG](docs/flamegraphs/c-o2-stripped_fp.svg) | [Open SVG](docs/flamegraphs/c-o2-stripped_eh.svg) |

### Rust (`rust-rel-stripped`, rustc 1.99 `--release`, `panic=abort`, `strip --strip-all`)

| Frame Pointers (`bpf_get_stack` — **0.0% root**, depth 1.1) | Split-Plane `.eh_frame` + `debuginfod` (**100.0% `_start`**, 37.5 expanded w/ 15,426 inlines) |
|---|---|
| ![rust-rel-stripped FP](docs/flamegraphs/rust-rel-stripped_fp.svg) | ![rust-rel-stripped EH](docs/flamegraphs/rust-rel-stripped_eh.svg) |
| [Open SVG](docs/flamegraphs/rust-rel-stripped_fp.svg) | [Open SVG](docs/flamegraphs/rust-rel-stripped_eh.svg) |

### Go (`go-stripped` `.gopclntab` vs. `go-split-debug` `debuginfod` Inlines — Identical 6.40 MiB Wolfi Static Image)

| `go-stripped` (`-ldflags="-s -w"` — **100.0% `runtime.goexit`** via `.gopclntab`) | `go-split-debug` (`objcopy` + `strip` — **100.0% + 743 Go inlines** via `debuginfod`) |
|---|---|
| ![go-stripped EH](docs/flamegraphs/go-stripped_eh.svg) | ![go-split-debug EH](docs/flamegraphs/go-split-debug_eh.svg) |
| [Open SVG](docs/flamegraphs/go-stripped_eh.svg) | [Open SVG](docs/flamegraphs/go-split-debug_eh.svg) |

### Hybrid Bonus: `go-cgo-stripped` (Go FP -> Stripped `libcgoworker.so` `-O2 -fomit-frame-pointer`)

| Frame Pointers (`bpf_get_stack` — **4.9% root**, broken in C `.so`) | Hybrid `.eh_frame` + Go FP (**99.0% `runtime.goexit`** across `runtime.asmcgocall`!) |
|---|---|
| ![go-cgo-stripped FP](docs/flamegraphs/go-cgo-stripped_fp.svg) | ![go-cgo-stripped EH](docs/flamegraphs/go-cgo-stripped_eh.svg) |
| [Open SVG](docs/flamegraphs/go-cgo-stripped_fp.svg) | [Open SVG](docs/flamegraphs/go-cgo-stripped_eh.svg) |

### 2. Kernel Unwinder Overhead vs. Application `-fno-omit-frame-pointer` Tax

| Measurement | C (`GCC 16 -O2`) | Rust (`rustc 1.99 --release`) | Go (`go 1.27`) |
|---|---:|---:|---:|
| **In-Kernel `.eh_frame` Unwinder (`bpftool prog profile`, 97 Hz, Core 2)** | **19.8 µs/sample (`0.201%` CPU)** | **22.2 µs/sample (`0.225%` CPU)** | **14.5 µs/sample (`0.147%` CPU)** |
| **In-Kernel `bpf_get_stack` FP Baseline (`bpftool prog profile`, 97 Hz)** | 8.6 µs/sample (depth 1.1, `0.088%` CPU) | 10.9 µs/sample (depth 1.1, `0.110%` CPU) | 16.8 µs/sample (depth 38.8, `0.171%` CPU) |
| **App `-fno-omit-frame-pointer` Tax (`perf stat`, N=10)** | **-5.78% throughput** (`+6.36%` cycles, `+5.39M` loads/stores) | **-5.76% throughput** (`+6.06%` cycles, `+8.53M` loads/stores) | FP always on by default |
| **Bandwidth vs. `perf --call-graph dwarf,8192`** | **21.7× smaller** (`389 B` vs `8,438 B`/sample) | **18.6× smaller** (`454 B` vs `8,439 B`/sample) | — |

> **Takeaway:** Split-plane `.eh_frame` unwinding at 97 Hz costs **~0.20–0.23% of a single core** (only **+0.11% CPU** over `bpf_get_stack`) — **25–50× cheaper** than paying the **5.8% application-level throughput tax** of `-fno-omit-frame-pointer` on register-heavy x86_64 workloads, while cutting kernel-to-userspace profiling bandwidth by **~20×** compared to `perf --call-graph dwarf,8192`.

### 3. 2026 Kernel Bonus: `.sframe` v3 vs. `.eh_frame` vs. Compact Table (`Linux 6.18.60`)

| Format (`c-o2-sframe`, `gcc 16 -Wa,--gsframe-3`) | Bytes | FDEs | Rows / FREs | Requires DWARF VM? |
|---|---:|---:|---:|---|
| `.eh_frame` + `.eh_frame_hdr` | 1,032 | 18 | 141 | Yes (LEB128 CFA bytecode) |
| Our Compact eBPF Table (16 B/row) | 2,032 | 18 | 127 | No (userspace-flattened) |
| **`.sframe` (`SFRAME_VERSION_3`)** | **974** | 19 | 115 | **No (kernel-native sorted format)** |

---

## Quickstart

### Prerequisites
* Linux `>= 6.4` (`x86_64`) with `/sys/kernel/btf/vmlinux` (tested on `6.18.60-3-cachyos-lts`)
* `gcc`, `clang`, `rustc`/`cargo`, `go`, `libbpf`, `bpftool`, `perf`, `perl`, `docker`, `python3`
* Brendan Gregg's `FlameGraph` cloned into `tools/FlameGraph`:
  ```bash
  git clone --depth 1 https://github.com/brendangregg/FlameGraph.git tools/FlameGraph
  ```

### Step-by-Step Commands

```bash
# 1. Audit host kernel, BTF, toolchain, and Wolfi glibc-2.44
./scripts/00-env-audit.sh

# 2. Build all stripped Wolfi distroless containers & populate ./symbol-store/
make build-containers

# 3. Run the ELF, .gopclntab leakage, uprobe failure & debuginfod HTTP 200 audit
make inspect-elf

# 4. Run Rust unit tests (ABI layout, .eh_frame compiler, eBPF unwind simulator, .gopclntab)
make test-unwind
make audit-tables

# 5. Run unprivileged local benchmarks (SFrame v3 & perf stat FP tax)
make bench-sframe
make bench-fp-tax

# 6. Build all binaries and run the full privileged kernel benchmark suite -> results/REPORT.md
make bench-root
```

---

## Repository Layout

```text
.
├── .github/workflows/            # GitHub Actions CI (ci.yml, testing.yml, release.yml)
├── PLAN.md                       # Master architectural plan & locked design decisions
├── Makefile                      # End-to-end build, audit, and benchmark targets
├── Cargo.toml                    # Rust workspace (5 crates)
├── crates/
│   ├── unwind-common/            # Shared #[repr(C)] ABI structs (compile-time layout checks)
│   ├── unwind-table/             # object + gimli .eh_frame compiler, sharder, simulator & audit CLI
│   ├── ebpf-profiler/            # CO-RE C (unwind_eh.bpf.c + unwind_fp.bpf.c) & Rust control plane
│   ├── symbolizer/               # debuginfod client + blazesym + Go .gopclntab/.go.module + flamegraph.pl
│   └── debuginfod-srv/           # Zero-dependency local HTTP/1.1 debuginfod server
├── workloads/
│   ├── corpus/payload.json       # Deterministic 16-level nested JSON benchmark corpus
│   ├── c-app/                    # C11 recursive JSON parser + SHA-256 + libc qsort callback
│   ├── rust-app/                 # Rust equivalent (panic=abort, extern "C" qsort callback)
│   ├── go-app/                   # Go equivalent (bit-for-bit identical SHA-256 checksum)
│   ├── go-cgo-app/               # Hybrid bonus: Go (FP) -> stripped libcgoworker.so (-fomit-fp)
│   └── Dockerfile.wolfi-*        # Distroless Wolfi glibc-dynamic & static packaging
├── scripts/                      # Automated Phase 0-5 audit, benchmark & report scripts
├── tools/FlameGraph/             # Brendan Gregg's flamegraph.pl & stackcollapse-perf.pl
└── docs/
    ├── phase0-findings.md        # Empirical Wolfi glibc-2.44 & kernel 6.18 audit
    ├── article.md                # Full companion deep-dive technical article
    └── flamegraphs/              # Example rendered Brendan Gregg SVG FlameGraphs
```
