use std::env;
use std::path::PathBuf;

use unwind_table::analyze_elf_file;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: audit-tables <elf-path> [<elf-path> ...]");
        std::process::exit(1);
    }

    println!(
        "{:<26} | {:<14} | {:>5} | {:>7} | {:>7} | {:>6} | {:>6} | {:>7} | {:>6} | {:>7}",
        "Binary",
        "ID Kind",
        "FDEs",
        "RawRows",
        "Coalesc",
        "Sentnl",
        "Shards",
        "BPF KiB",
        "Supp%",
        "Unsupp"
    );
    println!("{}", "-".repeat(118));

    for arg in args {
        let path = PathBuf::from(&arg);
        match analyze_elf_file(&path) {
            Ok(a) => {
                let s = &a.unwind.stats;
                let unsupp = s.signal_frame_rows
                    + s.unsupported_cfa_expr_rows
                    + s.unsupported_cfa_reg_rows
                    + s.ra_offset_out_of_range_rows
                    + s.cfa_offset_out_of_range_rows;
                let label = path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .map(|parent| {
                        let fname = path.file_name().and_then(|f| f.to_str()).unwrap_or("");
                        if fname == "app" {
                            parent.to_string()
                        } else {
                            fname.to_string()
                        }
                    })
                    .unwrap_or_else(|| arg.clone());

                println!(
                    "{:<26} | {:<14} | {:>5} | {:>7} | {:>7} | {:>6} | {:>6} | {:>7.1} | {:>6.2} | {:>7}",
                    label,
                    a.meta.binary_id.kind(),
                    s.fde_count,
                    s.raw_rows,
                    s.coalesced_rows,
                    s.sentinel_rows,
                    s.shard_count,
                    (s.bpf_memory_bytes() as f64) / 1024.0,
                    s.supported_pct(),
                    unsupp,
                );
                if unsupp > 0 || s.plt_expr_rows > 0 || s.root_ra_undefined_rows > 0 {
                    eprintln!(
                        "   detail[{}]: plt={}, root_ra_undef={}, sig={}, cfa_expr={}, cfa_reg={}, ra_oor={}, cfa_oor={}, rbp_oor={}",
                        label,
                        s.plt_expr_rows,
                        s.root_ra_undefined_rows,
                        s.signal_frame_rows,
                        s.unsupported_cfa_expr_rows,
                        s.unsupported_cfa_reg_rows,
                        s.ra_offset_out_of_range_rows,
                        s.cfa_offset_out_of_range_rows,
                        s.rbp_offset_out_of_range_rows,
                    );
                }
            }
            Err(err) => {
                eprintln!("ERROR analyzing {}: {}", path.display(), err);
                std::process::exit(1);
            }
        }
    }
}
