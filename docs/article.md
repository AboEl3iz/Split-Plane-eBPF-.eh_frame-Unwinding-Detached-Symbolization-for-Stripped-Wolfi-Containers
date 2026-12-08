# Profiling Stripped Wolfi Distroless Containers With Split-Plane eBPF `.eh_frame` Unwinding

*Why "strip everything" is often security theater, how Parca and OpenTelemetry unwind stacks without frame pointers inside the Linux kernel, and real benchmarks on Linux 6.18 across C, Rust, and Go.*

---

## 1. The Misconception Behind 90% of Production Profiling Outages

Almost every conversation about profiling hardened containers collapses two completely separate problems into one:

1. **Stack Unwinding (In-Kernel, Sampling Time):** Walking a user thread's stack during a `perf_event` interrupt to collect raw addresses (`0x55a120 -> 0x55a108 -> 0x7f8210`). This requires **Frame Pointers (`RBP`)** or **unwind metadata (`.eh_frame`, or `.sframe` in newer kernels)**. It **never** reads `.symtab` or DWARF debug info.
2. **Symbolization (Offline, Userspace / Remote Server):** Translating `(Build-ID, offset)` pairs into function names, inlined call frames, and `file:line`. This **never** needs debug symbols inside the production container.

What happens in real DevSecOps pipelines is predictable: someone applies a hardening checklist (`strip --strip-all`, Go `-ldflags="-s -w"`, Rust `-C debuginfo=0 -C force-unwind-tables=no`, and a shell-less Wolfi distroless base image). In one stroke they break **unwinding** (stacks collapse to 1 frame), **symbolization** (`[unknown]`), or both — while achieving almost no real security gain.

To replace hand-waving with verifiable engineering data, I built a complete **split-plane eBPF profiler** (CO-RE C + Rust `libbpf-rs` + `gimli` + `blazesym` + a local `debuginfod` server + Brendan Gregg's `flamegraph.pl`) and benchmarked identical deep-stack workloads in **C (GCC 16.2)**, **Rust (1.99)**, and **Go (1.27)** inside **Wolfi distroless containers** on **Linux `6.18.60` (`x86_64`)**.

---

## 2. What Actually Survives Inside Stripped Wolfi Containers (C vs. Rust vs. Go)

All three languages implement the exact same CPU-bound pipeline: a 16-level recursive descent JSON parser feeding a 64-round SHA-256 leaf compressor, followed by a sort stage (`qsort` with a callback crossing into Wolfi's `libc.so.6` in C and Rust), producing a **bit-for-bit identical SHA-256 checksum** across all 9 Wolfi distroless containers (`no-shell=YES`).

Inspecting the actual ELF sections inside those stripped Wolfi containers reveals several surprises that contradict common folklore:

| Target | Bin (KiB) | Wolfi Img (MiB) | `.symtab` | `.debug_*` | `.eh_frame` | FDEs | `.gopclntab` | `nm` syms | Detached `debuginfod` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `c-o2-stripped` | 18 | 16.12 | 0 | 0 | 876 B | 18 | 0 | 0 | 95.5 KiB |
| `c-o2-no-eh-stripped` | 18 | 16.12 | 0 | 0 | 88 B | 2 | 0 | 0 | — |
| `rust-rel-stripped` (`panic=abort`) | 395 | 16.69 | 0 | 34 B | 23,656 B | 603 | 0 | 0 | 4.34 MiB |
| `rust-rel-no-eh-stripped` | 394 | 16.69 | 0 | 0 | 22,800 B | 581 | 0 | 0 | — |
| `go-stripped` (`-ldflags="-s -w"`) | 1,680 | **6.40** | 0 | 0 | 0 | 0 | **717,266 B** | 0 | — |
| `go-split-debug` (`objcopy` + `strip`) | 1,677 | **6.40** | 0 | 0 | 0 | 0 | 717,266 B | 0 | 1.02 MiB |
| `go-unstripped` | 2,673 | 8.24 | 68,088 B | 873,512 B | 0 | 2,022* | 717,266 B | 2,835 | — |

*\*Unstripped Go stores FDEs in `.debug_frame`, not `.eh_frame`.*

### Four Real-World ELF Discoveries From That Table

1. **Go `-ldflags="-s -w"` Is Pure Security Theater:**
   Running `nm` on `go-stripped` prints `no symbols`, and attaching a Linux `uprobe` / `perf probe` to `main.parseObject` **fails** because `.symtab` is gone. Yet **`.gopclntab` (`717 KiB`) remains intact inside the `PT_LOAD` segment** because Go's runtime requires it for panics and GC. Our ~150-line Rust `.gopclntab` parser recovered all **2,024 functions** (`main.parseObject`, `main.(*sha256Ctx).compress`, `runtime.goexit`) directly from the stripped binary — giving **100.0% symbolization** without any `.debug` file! Meanwhile, `go-split-debug` (`-ldflags="-B gobuildid"` -> `objcopy --only-keep-debug` -> `strip --strip-all`) ships the **exact same 6.40 MiB Wolfi static image** as `go-stripped` while also letting `blazesym` + `debuginfod` recover **743 inlined Go frames** offline.
2. **Rust 1.92+ Saves You Under `panic=abort` — Unless You Pass `-C force-unwind-tables=no`:**
   Starting in Rust 1.92, `rustc` emits `.eh_frame` by default even with `panic = "abort"` (`603` FDEs in `rust-rel-stripped`). Adding `-C debuginfo=0 -C force-unwind-tables=no` drops our 22 user functions' FDEs (`603 -> 581`) — **while precompiled `libstd` still leaves 22.8 KiB of `.eh_frame` behind**, fooling engineers who only check `readelf -SW`!
3. **Wolfi `libc.so.6` (`glibc-2.44-r32`) Has Two Surprises:**
   * Even though Wolfi compiles `glibc-2.44` with frame pointers (`62.4%` of CFA rows use `CFA = rbp + off`), **37.6% (`8,145 / 21,682`) still use `CFA = rsp + off`** — including shrink-wrapped hot fast paths like `__libc_malloc`'s tcache path (`0xa9df0..0xa9e67`), where naive FP unwinding still drops the caller!
   * Wolfi's `libc.so.6` ships **without `.note.gnu.build-id`** (only `.note.package` FDO metadata), yet keeps `.symtab` (`5,387` symbols). Any profiler assuming every ELF has a GNU Build-ID silently drops Wolfi's `libc.so.6` unless it implements a **SHA-256 ELF FileID fallback** (as Parca/OTel do).
4. **Wolfi `libc.so.6` Alone Breaks Naive Single-Array Tables:**
   `glibc-2.44` contains **23,262 raw `.eh_frame` CFA rows** (`14,183` after coalescing + `3,631` end-of-FDE gap sentinels = `17,814` emitted rows), immediately overflowing a naive `16,384`-row BPF array before even loading the application!

---

## 3. Why `bpf_get_stack()` Fails Without Frame Pointers

The kernel's built-in `bpf_get_stack(ctx, buf, size, BPF_F_USER_STACK)` walks `RBP`: read `next_ip = *(RBP + 8)` and `next_bp = *(RBP + 0)`, repeat. When GCC `-O2` or `rustc --release` uses `RBP` as a general-purpose register, the first dereference reads garbage and terminates at depth 1.

In our live 97 Hz benchmarks on Wolfi distroless containers:
* `c-o2-stripped` under `bpf_get_stack`: **0.0% root reached**, average depth **`1.11` frames** (stuck on `sha256_compress`).
* `rust-rel-stripped` under `bpf_get_stack`: **0.0% root reached**, average depth **`1.13` frames** (stuck on `<rust_app::Sha256>::compress`).

---

## 4. Split-Plane `.eh_frame` Unwinding in eBPF (And 5 Real Bugs We Hit Building It)

You cannot interpret DWARF CFA LEB128 bytecode inside an eBPF interrupt handler. Instead, the **userspace control plane** (`object` + `gimli`) reads container ELFs from `/proc/<host_pid>/map_files/<start>-<end>` (crossing the distroless mount namespace with zero `docker exec` and zero shell!), evaluates the DWARF CFA state machine offline, coalesces identical adjacent rows (**-39% compression on `libc.so.6`**), inserts `CFA_RULE_END` sentinels at FDE gaps, and uploads fixed **16-byte rows** packed into **64 KiB (4,096-row) shards** into eBPF maps.

Inside the kernel (`SEC("perf_event")` attached to **`PERF_TYPE_SOFTWARE` / `PERF_COUNT_SW_CPU_CLOCK` @ 97 Hz** so zero hardware PMU counters are consumed), `unwind_eh.bpf.c` unwinds up to 64 frames using **Linux 6.4+ open-coded iterators (`bpf_for(depth, 0, MAX_STACK_DEPTH)`)**, keeping the `bpf_ringbuf_reserve()` pointer directly in-frame with no `bpf_loop()` callback trampoline.

### Five Real Production Traps Solved Along the Way

1. **ELF `vaddr` vs. File Offset (`load_bias`):**
   `gimli` decodes FDE `pc_begin` as **ELF linked virtual addresses (`vaddr`)**, not raw file offsets. Comparing `(ip - vm_start) + vm_pgoff` directly breaks whenever `p_vaddr != p_offset`. Computing a per-VMA `load_bias = vm_start - vm_pgoff + p_offset - p_vaddr` in userspace reduces the kernel normalization to a single subtraction: `elf_vaddr = ip - vma.load_bias`.
2. **The BPF Verifier's `if (count > 4096) count = 4096` State Explosion:**
   Clamping `count = SHARD_SIZE` created an explicit verifier branch where `hi` became the **exact constant `4096`** alongside `lo = 0`. Inside a 12-step binary search, the verifier symbolically explored all $2^{12} = 4,096$ exact-constant paths (`4064`, `4072`, ...) and blew past the 1,000,000-instruction limit (`141,250` peak states)!
   **Fix:** Replace clamping with `if (count == 0 || count > SHARD_SIZE) return -1;` (keeping `hi` an unknown bounded scalar `[1, 4096]`) and move `lookup_vma` and `lookup_unwind_row` into **global (non-`static`) `__noinline` BPF subprogs** verified independently once. Also, keeping `struct unwind_row` at **16 bytes** lets the BPF JIT compile `index * 16` into a single `<< 4` bitshift!
3. **The Callee-Saved `RBP` (`RegisterRule::Undefined`) Bug:**
   On our first live run of `rust-rel-stripped`, unwinding reached depth 22 and then failed on 100% of samples with `STOP_INVALID_CFA` right at `std::rt::lang_start_internal` (and on 3 samples inside glibc's `qsort_r`). Both functions use `CFA = rbp + 16`. In DWARF CFI, when a callee compiled with `-fomit-frame-pointer` does *not* touch callee-saved `RBP`, `gimli` reports `RegisterRule::Undefined` — meaning **`RBP` still holds the caller's value**! Zeroing `bp = 0` on `RBP_UNDEFINED` destroyed `std::rt::lang_start_internal`'s frame pointer 20 frames earlier. Preserving `bp` immediately jumped `rust-rel-stripped` from **0.0% -> 100.0% `_start`** and `c-o2-stripped` from **99.4% -> 100.0% `_start`**!
4. **Dynamic Linker Timing (`sched_process_exec`) & `[vdso]`:**
   `sched_process_exec` fires inside `execve()` **before** `ld-linux` maps `libc.so.6`. Instead, we wait for startup readiness + implement **Lazy VMA Rescan** triggered whenever eBPF emits `STOP_VMA_NOT_FOUND`, and explicitly classify `[vdso]` (absent from `/proc/<pid>/map_files/`) as `STRATEGY_VDSO`.
5. **Hybrid `go-cgo-stripped` (`g0 <-> g` Stack Switch & Go 1.27 `.go.module`):**
   When Go calls an `-O2 -fomit-frame-pointer` C shared library (`libcgoworker.so`) via `runtime.asmcgocall`, the runtime switches from the goroutine stack (`g`, in the Go heap at `0xc000...`) to the OS system stack (`m->g0`, at `0x7fff...`). A blanket `cfa > sp` monotonicity check truncates the entire Go half! Relaxing monotonicity across `VMA_FLAG_ALLOW_STACK_SWITCH` / `EH_FRAME <-> FP` transitions — and resolving Go 1.27's `firstmoduledata.minpc` inside `.go.module` (accounting for `crt1.o`'s `+0x140` byte shift before `runtime.text`) — produced **99.0% end-to-end root reconstruction** (`runtime.goexit -> main.goRecurseStage (x7) -> runtime.asmcgocall -> c_recurse_work (x6) -> c_sha256_mix_leaf -> rotr32 [inlined]`), unifying Go `.gopclntab` and C `debuginfod` in a single FlameGraph!

---

## 5. The Benchmarks (Linux `6.18.60`, Core 2 Pinned, 97 Hz)

### 5.1 Stack Reconstruction Rate (`1,456` Samples / Target)

| Target | Mode | Root Reached | Avg Depth | Expanded (w/ Inlines) | Inlines | Sym% | Top Root |
|---|---|---:|---:|---:|---:|---:|---|
| `c-o2-stripped` | `fp` | 0.0% | 1.11 | 1.80 | 1,009 | 100.0% | `sha256_compress` |
| **`c-o2-stripped`** | **`eh`** | **100.0%** | **22.83** | **23.57** | **1,085** | **100.0%** | `_start` |
| `rust-rel-stripped` | `fp` | 0.0% | 1.13 | 2.68 | 2,249 | 100.0% | `Sha256::compress` |
| **`rust-rel-stripped`** | **`eh`** | **100.0%** | **26.90** | **37.50** | **15,426** | **100.0%** | `_start` |
| `c-o2-no-eh-stripped` | `eh` | 0.0% | 1.05 | 1.05 | 0 | 4.8% | `[unknown]` |
| `rust-rel-no-eh-stripped` | `eh` | 0.0% | 2.54 | 2.54 | 0 | 3.6% | `[unknown]` |
| `go-stripped` | `eh` | **100.0%** | 38.28 | 38.28 | 0 | **100.0%** | `runtime.goexit` |
| **`go-split-debug`** | **`eh`** | **100.0%** | **38.60** | **39.11** | **743** | **100.0%** | `runtime.goexit` |
| `go-cgo-stripped` | `fp` | 4.9% | 1.45 | 1.68 | 329 | 100.0% | `c_sha256_mix_leaf` |
| **`go-cgo-stripped`** | **`eh`** | **99.0%** | **22.29** | **22.53** | **348** | **95.8%** | `runtime.goexit` |

### 5.2 Data-Plane Bandwidth vs. `perf --call-graph dwarf,8192`

`perf record -e cpu-clock -F 97 -g --call-graph dwarf,8192` copies 8 KiB of raw user stack per sample to userspace (~800 KiB/s per active core). Our in-kernel `.eh_frame` unwinder emits only unwound `(binary_id, elf_vaddr)` pairs:

| Target | `perf.data` (15s) | `perf` B/sample | eBPF Unwound B/sample | Reduction |
|---|---:|---:|---:|---:|
| `c-o2-stripped` | 12,047.3 KiB | 8,438 B | **389 B** | **21.7× smaller** |
| `rust-rel-stripped` | 11,982.4 KiB | 8,439 B | **454 B** | **18.6× smaller** |

### 5.3 In-Kernel Unwinder Cost (`bpftool prog profile`, `--cpu 2`, Zero PMU Multiplexing)

Attaching `PERF_COUNT_SW_CPU_CLOCK` exclusively to the pinned workload core (`--cpu 2`) avoids idle-core dilution and eliminates hardware PMU conflicts with `bpftool prog profile`:

| Target | Mode | Avg Depth | ns / Sample | Cycles / Sample | Insns / Sample | LLC Misses / Sample | CPU % (1 Core @ 97 Hz) |
|---|---|---:|---:|---:|---:|---:|---:|
| `c-o2-stripped` | `fp` | 1.1 | 8,620 ns | 15,777 | 3,111 | 41.8 | 0.0876% |
| **`c-o2-stripped`** | **`eh`** | **22.9** | **19,770 ns** | **43,258** | **46,620** | **85.3** | **0.2008%** |
| `rust-rel-stripped` | `fp` | 1.1 | 10,851 ns | 20,786 | 3,244 | 51.3 | 0.1101% |
| **`rust-rel-stripped`** | **`eh`** | **27.0** | **22,190 ns** | **49,128** | **53,448** | **107.4** | **0.2254%** |
| `go-stripped` | `fp` | 38.8 | 16,826 ns | 35,391 | 24,390 | 58.6 | 0.1709% |
| **`go-stripped`** | **`eh`** | **38.4** | **14,472 ns** | **29,964** | **37,079** | **31.0** | **0.1470%** |

Unwinding 23–27 `.eh_frame` frames in-kernel takes **~20–22 µs/sample** (~1,850 cycles/frame), consuming just **0.20–0.23% of a single core** at 97 Hz!

### 5.4 Application `-fno-omit-frame-pointer` Tax (`perf stat`, N=10, Core 2, `no_turbo=1`)

| Target | Mode | Median Ops/s | Delta | Median Cycles (M) | IPC | `mem_inst_retired` Loads / Stores Delta |
|---|---|---:|---:|---:|---:|---|
| `c-o2-stripped` | `omit-fp` | 890.3 | baseline | 3,453.9 | **3.319** | baseline |
| `c-o2-fp-stripped` | `keep-fp` | 838.9 | **-5.78%** | 3,673.5 (+6.36%) | **3.125 (-5.85%)** | **+5.39M loads / +5.39M stores** |
| `rust-rel-stripped` | `omit-fp` | 918.5 | baseline | 3,353.4 | **3.449** | baseline |
| `rust-rel-fp-stripped` | `keep-fp` | 865.6 | **-5.76%** | 3,556.8 (+6.06%) | **3.221 (-6.60%)** | **+8.53M loads / +8.51M stores** |

Total retired instructions barely changed (`+0.02%` in C, `-0.99%` in Rust), yet pinning `RBP` stole 1 of x86_64's 14 allocatable GPRs inside SHA-256's register-hungry compression loop — adding **5.4–8.5 million symmetric stack loads/stores** and crushing **IPC by ~6%**.

**Bottom line:** On register-intensive x86_64 workloads, split-plane `.eh_frame` unwinding at 97 Hz (**0.20% CPU**) is **~25× cheaper** than compiling the application with `-fno-omit-frame-pointer` (**-5.8% throughput**).

---

## 6. Practical SRE Decision Framework & CI Recipe

### Stop Stripping Blindly — Split Debuginfo Instead

```bash
# In CI (C, Rust, and Go with -ldflags="-B gobuildid"):
BUILD_ID=$(readelf -n ./app | awk '/Build ID:/ {print $3; exit}')
mkdir -p "symbol-store/${BUILD_ID}"
objcopy --only-keep-debug ./app "symbol-store/${BUILD_ID}/debuginfo"  # Push to debuginfod / S3
strip --strip-all ./app                                               # Ship ONLY this in Wolfi distroless!
```

* **Never pass `-fno-asynchronous-unwind-tables` (C/C++) or `-C force-unwind-tables=no` (Rust)** in production unless you explicitly accept total profiling blindness.
* **For Go:** Stop assuming `-ldflags="-s -w"` hides your function names — `.gopclntab` still exposes all of them while `-s` breaks `uprobe` symbol attachment. Prefer `-ldflags="-B gobuildid"` + `objcopy --only-keep-debug` + `strip --strip-all` for the exact same container size **plus** full inline DWARF recovery in `debuginfod`.
* **When `-fno-omit-frame-pointer` makes sense:** Go services (already default), I/O-bound microservices where 1–2% CPU is negligible, or fleets standardizing on distro-wide FP (Fedora 38+ / Ubuntu 24.04+).
* **When split-plane `.eh_frame` wins:** CPU-bound C/C++/Rust services (crypto, parsers, databases, proxies, ML inference), third-party binaries you don't compile, and shrink-wrapped hot `glibc` paths.

---

## 7. Looking Ahead (2026 Linux Kernel): SFrame v3 & Deferred Unwinding

Running this project on **Linux `6.18.60`** (`CONFIG_UNWIND_USER=y`, merged in **Linux 6.17**, August 2025) alongside **GCC 16.2 / Binutils** lets us test the future of Linux stack unwinding firsthand.

Instead of forcing every profiler (Parca, OTel, Pyroscope) to reimplement a userspace DWARF compiler and upload megabytes of `.eh_frame` shards into BPF maps, **SFrame** (Simple Frame) encodes sorted FDEs and simple CFA/FP/RA offsets natively — and Linux's **deferred userspace unwinding (`task_work`)** defers reading `.sframe` and user stack pages until safe return-to-userspace where page faults are legal.

Compiling our C workload with `gcc -O2 -fomit-frame-pointer -Wa,--gsframe-3` produces:

| Format (`c-o2-sframe`) | Size (Bytes) | FDEs | Rows / FREs | Requires DWARF VM? |
|---|---:|---:|---:|---|
| `.eh_frame` + `.eh_frame_hdr` | 1,032 | 18 | 141 | Yes (LEB128 CFA bytecode) |
| Our Compact eBPF Table (16 B/row) | 2,032 | 18 | 127 | No (userspace-flattened) |
| **`.sframe` (`SFRAME_VERSION_3`)** | **974** | 19 | 115 | **No (kernel-native sorted format)** |

`.sframe` v3 is **smaller than `.eh_frame + .eh_frame_hdr`** (`974 B` vs `1,032 B`), **half the size of our flattened 16-byte BPF table**, and requires zero DWARF bytecode interpretation. Once distros (including Wolfi's `glibc`) enable `-Wa,--gsframe` broadly and kernel SFrame unwinding wires directly into eBPF stack helpers, the entire split-plane `.eh_frame` machinery we built here will gradually become a native Linux kernel primitive. Until then, split-plane `.eh_frame` unwinding + Build-ID `debuginfod` symbolization is the gold standard for hardened distroless containers.
