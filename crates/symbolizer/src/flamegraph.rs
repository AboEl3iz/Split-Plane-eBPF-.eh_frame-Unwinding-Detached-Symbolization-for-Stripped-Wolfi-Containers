use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::dwarf_sym::{BinaryRecord, SymbolEngine};

#[derive(Debug, Deserialize)]
pub struct FrameRecord {
    pub binary_id: u32,
    pub elf_vaddr: u64,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct SampleRecord {
    pub depth: u8,
    pub stop_reason: String,
    pub frames: Vec<FrameRecord>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct TraceInput {
    pub mode: String,
    pub freq_hz: u64,
    pub duration_s: u64,
    pub total_samples: usize,
    pub dropped_samples: u64,
    pub avg_depth: f64,
    pub p50_depth: u8,
    pub p95_depth: u8,
    pub stop_reasons: HashMap<String, usize>,
    pub binaries: Vec<BinaryRecord>,
    pub samples: Vec<SampleRecord>,
}

#[derive(Debug, Serialize)]
pub struct SymbolizationMetrics {
    pub mode: String,
    pub total_samples: usize,
    pub root_reached_samples: usize,
    pub root_reached_pct: f64,
    pub avg_raw_depth: f64,
    pub avg_expanded_depth: f64,
    pub p50_raw_depth: u8,
    pub p95_raw_depth: u8,
    pub total_frames: usize,
    pub symbolized_frames: usize,
    pub symbolized_pct: f64,
    pub inlined_frames_recovered: usize,
    pub source_counts: BTreeMap<String, usize>,
    pub top_root_frames: Vec<(String, usize)>,
    pub stop_reasons: HashMap<String, usize>,
}

/// Returns true if the bottom-most (root) frame of a reconstructed stack trace reached a
/// valid process/thread/goroutine entry point (`_start`, `__libc_start_main`, `main`, `runtime.goexit`, etc.).
pub fn is_valid_root_frame(name: &str) -> bool {
    let base = name.split(" (").next().unwrap_or(name).trim();
    matches!(
        base,
        "_start"
            | "__libc_start_main"
            | "__libc_start_call_main"
            | "main"
            | "runtime.goexit"
            | "runtime.goexit.abi0"
            | "runtime.mstart"
            | "runtime.rt0_go"
            | "start_thread"
            | "clone3"
            | "clone"
    ) || base.starts_with("__libc_start_main")
        || base.starts_with("__libc_start_call_main")
        || base.starts_with("runtime.goexit")
        || base.contains("::main")
}

/// Sanitize a symbol label for Brendan Gregg's `flamegraph.pl` folded format (cannot contain `;`).
fn sanitize_fg_label(name: &str, file_line: Option<&str>) -> String {
    let clean = name.replace(';', ":").replace('\n', " ");
    match file_line {
        Some(fl) => format!("{clean} ({})", fl.replace(';', ":")),
        None => clean,
    }
}

pub fn symbolize_trace(
    trace: &TraceInput,
    engine: &mut SymbolEngine,
) -> (BTreeMap<String, usize>, SymbolizationMetrics) {
    let mut folded: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_reached_samples = 0usize;
    let mut total_frames = 0usize;
    let mut symbolized_frames = 0usize;
    let mut inlined_frames_recovered = 0usize;
    let mut expanded_depth_sum = 0usize;
    let mut source_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut root_frame_hist: HashMap<String, usize> = HashMap::new();

    for sample in &trace.samples {
        if sample.frames.is_empty() {
            *folded.entry("[empty]".to_string()).or_insert(0) += 1;
            continue;
        }

        let mut stack_labels: Vec<String> = Vec::with_capacity(sample.frames.len() + 4);
        let mut bottom_name: Option<String> = None;

        // Walk from root (last frame) -> leaf (frame 0) for Brendan Gregg flamegraph.pl!
        for frame in sample.frames.iter().rev() {
            let syms = engine.resolve(frame.binary_id, frame.elf_vaddr);
            for sym in syms {
                if bottom_name.is_none() {
                    bottom_name = Some(sym.name.clone());
                }
                total_frames += 1;
                if sym.source_kind != "unknown" {
                    symbolized_frames += 1;
                }
                if sym.is_inlined {
                    inlined_frames_recovered += 1;
                }
                *source_counts.entry(sym.source_kind.to_string()).or_insert(0) += 1;
                stack_labels.push(sanitize_fg_label(&sym.name, sym.file_line.as_deref()));
            }
        }

        expanded_depth_sum += stack_labels.len();
        if let Some(root) = bottom_name {
            if is_valid_root_frame(&root) {
                root_reached_samples += 1;
            }
            *root_frame_hist.entry(root).or_insert(0) += 1;
        }

        let key = stack_labels.join(";");
        *folded.entry(key).or_insert(0) += 1;
    }

    let mut top_roots: Vec<(String, usize)> = root_frame_hist.into_iter().collect();
    top_roots.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_roots.truncate(5);

    let total_samples = trace.samples.len();
    let root_reached_pct = if total_samples > 0 {
        (root_reached_samples as f64) * 100.0 / (total_samples as f64)
    } else {
        0.0
    };
    let avg_expanded_depth = if total_samples > 0 {
        (expanded_depth_sum as f64) / (total_samples as f64)
    } else {
        0.0
    };
    let symbolized_pct = if total_frames > 0 {
        (symbolized_frames as f64) * 100.0 / (total_frames as f64)
    } else {
        0.0
    };

    let metrics = SymbolizationMetrics {
        mode: trace.mode.clone(),
        total_samples,
        root_reached_samples,
        root_reached_pct,
        avg_raw_depth: trace.avg_depth,
        avg_expanded_depth,
        p50_raw_depth: trace.p50_depth,
        p95_raw_depth: trace.p95_depth,
        total_frames,
        symbolized_frames,
        symbolized_pct,
        inlined_frames_recovered,
        source_counts,
        top_root_frames: top_roots,
        stop_reasons: trace.stop_reasons.clone(),
    };

    (folded, metrics)
}

pub fn write_folded(path: &Path, folded: &BTreeMap<String, usize>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = String::new();
    for (stack, count) in folded {
        out.push_str(stack);
        out.push(' ');
        out.push_str(&count.to_string());
        out.push('\n');
    }
    fs::write(path, out).with_context(|| format!("failed writing folded stacks to {}", path.display()))
}

/// Convert UTF-8 punctuation to plain ASCII so Perl `flamegraph.pl` never renders mojibake.
fn sanitize_fg_ascii(s: &str) -> String {
    s.replace(['—', '–'], "-")
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

/// Invoke Brendan Gregg's `flamegraph.pl` to render an interactive SVG FlameGraph.
pub fn render_gregg_flamegraph(
    flamegraph_pl: &Path,
    folded_path: &Path,
    svg_path: &Path,
    title: &str,
    subtitle: &str,
) -> Result<()> {
    if !flamegraph_pl.exists() {
        bail!(
            "Brendan Gregg's flamegraph.pl not found at {}",
            flamegraph_pl.display()
        );
    }
    if let Some(parent) = svg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let clean_title = sanitize_fg_ascii(title);
    let clean_subtitle = sanitize_fg_ascii(subtitle);
    let output = Command::new("perl")
        .arg(flamegraph_pl)
        .args([
            "--title",
            &clean_title,
            "--subtitle",
            &clean_subtitle,
            "--width",
            "1600",
            "--hash",
            "--countname",
            "samples",
        ])
        .arg(folded_path)
        .output()
        .with_context(|| format!("failed running perl {}", flamegraph_pl.display()))?;

    if !output.status.success() {
        bail!(
            "flamegraph.pl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fs::write(svg_path, &output.stdout)
        .with_context(|| format!("failed writing SVG to {}", svg_path.display()))
}
