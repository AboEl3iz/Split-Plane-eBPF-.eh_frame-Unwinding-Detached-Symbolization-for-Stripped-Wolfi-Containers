mod debuginfod;
mod dwarf_sym;
mod flamegraph;
mod gopclntab;

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use crate::debuginfod::DebuginfodClient;
use crate::dwarf_sym::SymbolEngine;
use crate::flamegraph::{TraceInput, render_gregg_flamegraph, symbolize_trace, write_folded};

#[derive(Debug, Parser)]
#[command(
    name = "symbolizer",
    about = "Offline Build-ID/debuginfod + blazesym + .gopclntab symbolizer & Brendan Gregg FlameGraph renderer"
)]
struct Cli {
    /// Input raw trace JSON produced by `ebpf-profiler`
    #[arg(long)]
    input: PathBuf,

    /// Output collapsed stack file (.folded) for Brendan Gregg's flamegraph.pl
    #[arg(long)]
    out_folded: PathBuf,

    /// Output SVG FlameGraph path (rendered via Brendan Gregg's flamegraph.pl)
    #[arg(long)]
    out_svg: Option<PathBuf>,

    /// Output JSON metrics summary path
    #[arg(long)]
    out_metrics: Option<PathBuf>,

    /// debuginfod server URL (e.g. http://127.0.0.1:8002)
    #[arg(long, default_value = "http://127.0.0.1:8002")]
    debuginfod_url: String,

    /// Disable remote debuginfod queries (use local cached ELFs / .gopclntab only)
    #[arg(long, default_value_t = false)]
    no_debuginfod: bool,

    /// Local cache directory for fetched debuginfod `.debug` files
    #[arg(long, default_value = "results/debuginfod-cache")]
    debuginfod_cache: PathBuf,

    /// Path to Brendan Gregg's `flamegraph.pl`
    #[arg(long, default_value = "tools/FlameGraph/flamegraph.pl")]
    flamegraph_pl: PathBuf,

    /// FlameGraph title
    #[arg(long)]
    title: Option<String>,

    /// Include `file:line` annotations in FlameGraph frames
    #[arg(long, default_value_t = false)]
    with_lines: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let raw = fs::read_to_string(&cli.input)
        .with_context(|| format!("failed reading {}", cli.input.display()))?;
    let trace: TraceInput = serde_json::from_str(&raw)
        .with_context(|| format!("failed parsing trace JSON {}", cli.input.display()))?;

    let mut debuginfod = if cli.no_debuginfod {
        None
    } else {
        Some(DebuginfodClient::new(
            cli.debuginfod_url.clone(),
            cli.debuginfod_cache.clone(),
        )?)
    };

    let mut engine = SymbolEngine::new(&trace.binaries, &mut debuginfod, cli.with_lines);
    let (folded, metrics) = symbolize_trace(&trace, &mut engine);

    write_folded(&cli.out_folded, &folded)?;

    if let Some(ref svg_path) = cli.out_svg {
        let title = cli.title.clone().unwrap_or_else(|| {
            format!(
                "eBPF {} Unwinder ({} Hz, {}s)",
                trace.mode.to_uppercase(),
                trace.freq_hz,
                trace.duration_s
            )
        });
        let subtitle = format!(
            "samples={} | root_reached={:.1}% | avg_depth={:.1} (expanded {:.1}) | inlines={} | sym={:.1}%",
            metrics.total_samples,
            metrics.root_reached_pct,
            metrics.avg_raw_depth,
            metrics.avg_expanded_depth,
            metrics.inlined_frames_recovered,
            metrics.symbolized_pct,
        );
        render_gregg_flamegraph(&cli.flamegraph_pl, &cli.out_folded, svg_path, &title, &subtitle)?;
    }

    if let Some(ref metrics_path) = cli.out_metrics {
        if let Some(parent) = metrics_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(metrics_path, serde_json::to_string_pretty(&metrics)?)?;
    }

    eprintln!(
        "[symbolizer] mode={} samples={} root_reached={}/{} ({:.1}%) avg_depth={:.2} expanded={:.2} inlines={} sym={:.1}% sources={:?}",
        metrics.mode,
        metrics.total_samples,
        metrics.root_reached_samples,
        metrics.total_samples,
        metrics.root_reached_pct,
        metrics.avg_raw_depth,
        metrics.avg_expanded_depth,
        metrics.inlined_frames_recovered,
        metrics.symbolized_pct,
        metrics.source_counts,
    );
    Ok(())
}
