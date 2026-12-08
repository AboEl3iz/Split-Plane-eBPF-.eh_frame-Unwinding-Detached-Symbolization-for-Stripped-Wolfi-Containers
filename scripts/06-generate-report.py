#!/usr/bin/env python3
"""Aggregate all Phase 1-5 empirical benchmark artifacts into results/REPORT.md."""

import csv
import glob
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
BENCH = RESULTS / "bench"
REPORT = RESULTS / "REPORT.md"


def read_json(path: Path):
    if path.exists():
        with open(path) as f:
            return json.load(f)
    return None


def main():
    lines = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    kernel = platform.release()

    lines.append("# Benchmark & Verification Report: Split-Plane eBPF `.eh_frame` Unwinding on Stripped Wolfi Containers")
    lines.append("")
    lines.append(f"- **Generated:** {now}")
    lines.append(f"- **Host Kernel:** `Linux {kernel} ({platform.machine()})`")
    lines.append("- **Sampling Config:** `PERF_TYPE_SOFTWARE` / `PERF_COUNT_SW_CPU_CLOCK` @ `97 Hz`, workload pinned to physical core 2, agent pinned to core 0")
    lines.append("- **FlameGraph Renderer:** Brendan Gregg's `tools/FlameGraph/flamegraph.pl`")
    lines.append("")

    # ------------------------------------------------------------------
    # Table 1: ELF & Container Manifest
    # ------------------------------------------------------------------
    manifest = RESULTS / "build-manifest.tsv"
    if manifest.exists():
        lines.append("## Table 1: ELF Sections, Split-Debuginfo & Wolfi Distroless Build Matrix")
        lines.append("")
        lines.append("| Target | Lang | Wolfi Base | Bin (KiB) | `.eh_frame` (B) | `.gopclntab` (B) | Build-ID (prefix) | Detached `debuginfod` |")
        lines.append("|---|---|---|---:|---:|---:|---|---|")
        with open(manifest) as f:
            for r in csv.DictReader(f, delimiter="\t"):
                bpath = ROOT / r["bin_path"]
                bkib = bpath.stat().st_size // 1024 if bpath.exists() else 0
                eh_b, go_b = 0, 0
                if bpath.exists():
                    out = subprocess.check_output(["readelf", "-SW", str(bpath)], text=True)
                    for ln in out.splitlines():
                        if ".eh_frame " in ln and ".eh_frame_hdr" not in ln:
                            parts = ln.split("]", 1)[1].split()
                            eh_b = int(parts[4], 16)
                        if ".gopclntab " in ln:
                            parts = ln.split("]", 1)[1].split()
                            go_b = int(parts[4], 16)
                lines.append(
                    f"| `{r['target']}` | {r['lang']} | `{r['base_image']}` | {bkib} | {eh_b} | {go_b} | `{r['build_id'][:12]}` | {r['has_debuginfo']} |"
                )
        lines.append("")

    # ------------------------------------------------------------------
    # Table 2: Stack Reconstruction Accuracy
    # ------------------------------------------------------------------
    acc_dir = BENCH / "accuracy"
    metric_files = sorted(glob.glob(str(acc_dir / "*.metrics.json")))
    if metric_files:
        lines.append("## Table 2: Stack Reconstruction Accuracy (FP vs. `.eh_frame` eBPF @ 97 Hz)")
        lines.append("")
        lines.append("| Target | Mode | Samples | Root Reached | Avg Raw Depth | Expanded (w/ Inlines) | P50 / P95 | Inlines | Sym% | Top Root Frame |")
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
        for mf in metric_files:
            m = read_json(Path(mf))
            base = os.path.basename(mf).removesuffix(".metrics.json")
            target, mode = base.rsplit("_", 1)
            top_root = m["top_root_frames"][0][0] if m["top_root_frames"] else "-"
            lines.append(
                f"| `{target}` | `{mode}` | {m['total_samples']} | **{m['root_reached_pct']:.1f}%** ({m['root_reached_samples']}/{m['total_samples']}) | "
                f"{m['avg_raw_depth']:.2f} | {m['avg_expanded_depth']:.2f} | {m['p50_raw_depth']} / {m['p95_raw_depth']} | "
                f"{m['inlined_frames_recovered']} | {m['symbolized_pct']:.1f}% | `{top_root}` |"
            )
        lines.append("")

    # ------------------------------------------------------------------
    # Table 2b: perf --call-graph dwarf,8192 Bandwidth Baseline
    # ------------------------------------------------------------------
    perf_dwarf = read_json(BENCH / "perf_dwarf.json")
    if perf_dwarf:
        lines.append("## Table 2b: Data-Plane Bandwidth (`perf --call-graph dwarf,8192` vs. Split-Plane eBPF)")
        lines.append("")
        lines.append("| Target | `perf.data` (KiB) | `perf` B/sample | `perf` KiB/s | eBPF Unwound B/sample | Bandwidth Reduction |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for r in perf_dwarf:
            pkib = float(r["perf_data_bytes"]) / 1024.0
            lines.append(
                f"| `{r['target']}` | {pkib:.1f} | {float(r['bytes_per_sample']):.0f} | {float(r['kib_per_sec']):.1f} | "
                f"{float(r['ebpf_ringbuf_bytes_per_sample']):.0f} | **{float(r['bandwidth_ratio']):.1f}x smaller** |"
            )
        lines.append("")

    # ------------------------------------------------------------------
    # Table 3: In-Kernel eBPF Unwinder Cost (bpftool prog profile)
    # ------------------------------------------------------------------
    ovh = read_json(BENCH / "bpf_overhead.json")
    if ovh:
        lines.append("## Table 3: In-Kernel Unwinder Cost (`bpftool prog profile` + `kernel.bpf_stats_enabled=1`)")
        lines.append("")
        lines.append("| Target | Mode | Avg Depth | Est. ns / Unwound Sample | Est. Cycles / Sample | Est. Insns / Sample | Est. LLC Misses / Sample | CPU % (1 Core @ 97 Hz) | JIT Size (B) |")
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
        for r in ovh:
            lines.append(
                f"| `{r['target']}` | `{r['mode']}` | {r['avg_depth']:.1f} | **{r['est_ns_per_unwound_sample']:.0f} ns** | "
                f"{r['est_cycles_per_unwound_sample']:.0f} | {r['est_insns_per_unwound_sample']:.0f} | "
                f"{r['est_llc_misses_per_unwound_sample']:.2f} | {r['cpu_pct_of_one_core']:.4f}% | {r['bytes_jited']} |"
            )
        lines.append("")

    # ------------------------------------------------------------------
    # Table 4: Application -fno-omit-frame-pointer Tax (perf stat)
    # ------------------------------------------------------------------
    fp_tax = read_json(BENCH / "fp_tax_summary.json")
    if fp_tax:
        lines.append("## Table 4: Application `-fno-omit-frame-pointer` Tax (`perf stat`, N=10, Core 2 Pinned)")
        lines.append("")
        lines.append("| Target | Mode | Median Ops/s | 95% CI | CV% | Median Cycles (M) | Median Insns (M) | IPC | `.text` (B) |")
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
        for t in ["c-o2-stripped", "c-o2-fp-stripped", "rust-rel-stripped", "rust-rel-fp-stripped"]:
            if t not in fp_tax["targets"]:
                continue
            s = fp_tax["targets"][t]
            lines.append(
                f"| `{t}` | `{s['fp_mode']}` | {s['ops_median']:.1f} | +/-{s['ops_ci95']:.1f} | {s['ops_cv_pct']:.2f}% | "
                f"{s['cycles_median']/1e6:.2f} | {s['insns_median']/1e6:.2f} | {s['ipc_median']:.3f} | {s['text_bytes']} |"
            )
        lines.append("")
        lines.append("**Measured `-fno-omit-frame-pointer` Deltas:**")
        for k, c in fp_tax["comparisons"].items():
            lines.append(
                f"- **{k.upper()}** (`{c['base']}` -> `{c['fp']}`): throughput **`{c['ops_delta_pct']:+.2f}%`**, "
                f"cycles `{c['cycles_delta_pct']:+.2f}%`, instructions `{c['insns_delta_pct']:+.2f}%`, "
                f"IPC `{c['ipc_delta_pct']:+.2f}%`, `.text` `{c['text_delta_bytes']:+d} B`."
            )
        lines.append("")

    # ------------------------------------------------------------------
    # Table 5: 2026 SFrame v3 vs .eh_frame vs Compact Table
    # ------------------------------------------------------------------
    sf = read_json(BENCH / "sframe_comparison.json")
    if sf:
        lines.append("## Table 5: 2026 Kernel Landscape — `.sframe` v3 vs. `.eh_frame` vs. Compact eBPF Table")
        lines.append("")
        lines.append(f"- **Host Kernel Config:** `{sf['kernel_config']}` (`Linux {sf['kernel']}`)")
        lines.append(f"- **Toolchain:** `{sf['compiler']}` with `-Wa,--gsframe-3`")
        lines.append("")
        lines.append("| Format | Size (Bytes) | FDEs | Rows / FREs | Requires DWARF VM? |")
        lines.append("|---|---:|---:|---:|---|")
        lines.append(
            f"| `.eh_frame` + `.eh_frame_hdr` | {sf['eh_frame']['total_bytes']} | {sf['eh_frame']['fdes']} | {sf['eh_frame']['raw_cfa_rows']} | Yes (LEB128 CFA bytecode) |"
        )
        lines.append(
            f"| Our Compact eBPF Table (16 B/row) | {sf['compact_ebpf_table']['payload_bytes']} | {sf['eh_frame']['fdes']} | {sf['compact_ebpf_table']['total_rows']} | No (userspace-flattened) |"
        )
        lines.append(
            f"| **`.sframe` ({sf['sframe_v3']['version']})** | **{sf['sframe_v3']['section_bytes']}** | {sf['sframe_v3']['fdes']} | {sf['sframe_v3']['fres']} | **No (kernel-native format)** |"
        )
        lines.append("")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n")
    print(f"Generated {REPORT} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
