pub mod eh_frame;
pub mod elf_meta;
pub mod simulator;

use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::eh_frame::{CompiledUnwindTable, compile_eh_frame};
use crate::elf_meta::{ElfMetadata, parse_elf_metadata};

#[derive(Debug, Error)]
pub enum UnwindTableError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("object parse error: {0}")]
    Object(#[from] object::Error),
    #[error("gimli DWARF error: {0}")]
    Gimli(#[from] gimli::Error),
    #[error("ELF format error: {0}")]
    ElfFormat(String),
}

#[derive(Debug, Clone)]
pub struct AnalyzedBinary {
    pub meta: ElfMetadata,
    pub unwind: CompiledUnwindTable,
}

/// Analyze an ELF binary in memory: extract Build-ID, `PT_LOAD` segments, and sharded `.eh_frame` table.
pub fn analyze_elf_bytes(bytes: &[u8]) -> Result<AnalyzedBinary, UnwindTableError> {
    let meta = parse_elf_metadata(bytes)?;
    let unwind = if meta.has_eh_frame {
        compile_eh_frame(bytes)?
    } else {
        CompiledUnwindTable {
            rows: Vec::new(),
            shard_dir: unwind_common::BinaryShardDir::default(),
            shards: Vec::new(),
            stats: eh_frame::CompileStats::default(),
        }
    };
    Ok(AnalyzedBinary { meta, unwind })
}

/// Analyze an ELF file from disk (including `/proc/<pid>/map_files/<start>-<end>`).
pub fn analyze_elf_file(path: &Path) -> Result<AnalyzedBinary, UnwindTableError> {
    let bytes = fs::read(path)?;
    analyze_elf_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use unwind_common::{
        CfaRuleType, ProcVmaTable, RbpRuleType, SHARD_SIZE, UnwindRow, UnwindStopReason,
        VMA_FLAG_ALLOW_STACK_SWITCH, VmaEntry, VmaUnwindStrategy,
    };
    use crate::simulator::{RegState, lookup_row, simulate_unwind};

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn build_synthetic_table(rows: Vec<UnwindRow>) -> CompiledUnwindTable {
        let mut shards = Vec::new();
        let mut dir = unwind_common::BinaryShardDir::default();
        for (idx, chunk) in rows.chunks(SHARD_SIZE).enumerate() {
            let mut shard = unwind_common::UnwindShard {
                count: chunk.len() as u32,
                ..Default::default()
            };
            shard.rows[..chunk.len()].copy_from_slice(chunk);
            dir.shards[idx] = unwind_common::ShardIndexEntry {
                pc_min: chunk[0].pc_vaddr,
                shard_id: idx as u32,
                _pad: 0,
            };
            shards.push(shard);
        }
        dir.num_shards = shards.len() as u32;
        CompiledUnwindTable {
            rows,
            shard_dir: dir,
            shards,
            stats: eh_frame::CompileStats::default(),
        }
    }

    #[test]
    fn sharded_binary_search_boundaries_and_gap_sentinels() {
        // Construct > 1 shard (5,000 rows) to verify two-level shard directory + shard search.
        let mut rows = Vec::new();
        for i in 0..2500u64 {
            let base = 0x1000 + i * 0x20;
            rows.push(UnwindRow::new(
                base,
                CfaRuleType::Rsp,
                8,
                RbpRuleType::Unchanged,
                0,
                -8,
            ));
            rows.push(UnwindRow::sentinel_end(base + 0x10));
        }
        let tbl = build_synthetic_table(rows);
        assert_eq!(tbl.shards.len(), 2);

        // Before first PC -> None
        assert!(lookup_row(&tbl, 0x0fff).is_none());

        // Exact start of function in shard 0
        let r0 = lookup_row(&tbl, 0x1000).unwrap();
        assert_eq!(r0.cfa_rule(), CfaRuleType::Rsp);
        assert_eq!(r0.cfa_offset, 8);

        // Mid-function in shard 0
        let r_mid = lookup_row(&tbl, 0x100f).unwrap();
        assert_eq!(r_mid.pc_vaddr, 0x1000);
        assert_eq!(r_mid.cfa_rule(), CfaRuleType::Rsp);

        // Gap between functions -> hits CFA_RULE_END sentinel!
        let r_gap = lookup_row(&tbl, 0x1010).unwrap();
        assert_eq!(r_gap.cfa_rule(), CfaRuleType::End);
        let r_gap2 = lookup_row(&tbl, 0x101f).unwrap();
        assert_eq!(r_gap2.cfa_rule(), CfaRuleType::End);

        // Exact start and mid-function inside shard 1 (index >= 4096)
        let shard1_pc = 0x1000 + 2200 * 0x20;
        let r1 = lookup_row(&tbl, shard1_pc + 4).unwrap();
        assert_eq!(r1.pc_vaddr, shard1_pc);
        assert_eq!(r1.cfa_rule(), CfaRuleType::Rsp);

        // Past final FDE -> hits final END sentinel
        let r_end = lookup_row(&tbl, 0xffff_0000).unwrap();
        assert_eq!(r_end.cfa_rule(), CfaRuleType::End);
    }

    #[test]
    fn simulated_unwind_handles_prologue_noreturn_and_libc_callback() {
        // Simulates a 4-frame stack crossing:
        //   Frame 0 (app leaf, prologue instr 0 before `push rbp`, CFA=RSP+8)
        //   Frame 1 (libc qsort_r, CFA=RBP+16, RBP saved at CFA-16)
        //   Frame 2 (app caller right at end of FDE -> tests `next_ip - 1`!)
        //   Frame 3 (_start root, next_ip == 0)
        let app_load_bias = 0x5555_0000_0000u64;
        let libc_load_bias = 0x7f00_0000_0000u64;

        let app_tbl = build_synthetic_table(vec![
            // cmp_u64_asc prologue @ 0x2000..0x2020 (no RBP yet: CFA = RSP + 8)
            UnwindRow::new(0x2000, CfaRuleType::Rsp, 8, RbpRuleType::Unchanged, 0, -8),
            UnwindRow::sentinel_end(0x2020),
            // stage_sort_digests @ 0x3000..0x3040 (CALL is last instruction -> RA = 0x3040!)
            UnwindRow::new(0x3000, CfaRuleType::Rsp, 32, RbpRuleType::CfaOffset, -16, -8),
            UnwindRow::sentinel_end(0x3040),
            // _start @ 0x4000..0x4020 (CFA=RSP+8, RA=0 on stack)
            UnwindRow::new(0x4000, CfaRuleType::Rsp, 8, RbpRuleType::Unchanged, 0, -8),
            UnwindRow::sentinel_end(0x4020),
        ]);

        let libc_tbl = build_synthetic_table(vec![
            // qsort_r @ 0x43150..0x43200 (CFA = RBP + 16, saved RBP at CFA - 16)
            UnwindRow::new(0x43150, CfaRuleType::Rbp, 16, RbpRuleType::CfaOffset, -16, -8),
            UnwindRow::sentinel_end(0x43200),
        ]);

        let mut vmas = ProcVmaTable {
            count: 2,
            ..Default::default()
        };
        vmas.vmas[0] = VmaEntry {
            vm_start: app_load_bias + 0x1000,
            vm_end: app_load_bias + 0x8000,
            load_bias: app_load_bias,
            table_id: 1,
            binary_id: 10,
            strategy: VmaUnwindStrategy::EhFrame as u8,
            flags: 0,
            _pad: [0; 6],
        };
        vmas.vmas[1] = VmaEntry {
            vm_start: libc_load_bias + 0x24000,
            vm_end: libc_load_bias + 0x1a0000,
            load_bias: libc_load_bias,
            table_id: 2,
            binary_id: 20,
            strategy: VmaUnwindStrategy::EhFrame as u8,
            flags: 0,
            _pad: [0; 6],
        };

        let mut tables = HashMap::new();
        tables.insert(1, app_tbl);
        tables.insert(2, libc_tbl);

        // Build mock stack memory (grows downward, unwinding walks upward):
        let mut stack: HashMap<u64, u64> = HashMap::new();
        let sp0 = 0x7fff_0000_1000u64;
        let bp0 = 0x7fff_0000_1040u64; // qsort_r's RBP (untouched by leaf frame 0!)
        // Frame 0: CFA = sp0 + 8 = 0x1008; RA at CFA - 8 = sp0 -> returns into libc qsort_r + 0x20
        stack.insert(sp0, libc_load_bias + 0x43170);
        // Frame 1 (libc qsort_r): CFA = bp0 + 16 = 0x1050; saved RBP at 0x1040; RA at 0x1048 -> returns to EXACT end of stage_sort_digests (0x3040)!
        stack.insert(bp0, 0x7fff_0000_1090);
        stack.insert(bp0 + 8, app_load_bias + 0x3040); // tests next_ip - 1 -> 0x303f!
        // Frame 2 (stage_sort_digests): sp2 = 0x1050; CFA = sp2 + 32 = 0x1070; RA at 0x1068 -> _start + 0x10
        stack.insert(0x7fff_0000_1060, 0); // saved RBP
        stack.insert(0x7fff_0000_1068, app_load_bias + 0x4010);
        // Frame 3 (_start): sp3 = 0x1070; CFA = 0x1078; RA at 0x1070 -> 0 (root!)
        stack.insert(0x7fff_0000_1070, 0);

        let res = simulate_unwind(
            RegState {
                ip: app_load_bias + 0x2000, // Frame 0 exact prologue instruction 0!
                sp: sp0,
                bp: bp0,
            },
            &vmas,
            &tables,
            |addr| stack.get(&addr).copied(),
        );

        assert_eq!(res.stop_reason, UnwindStopReason::ReachedRoot);
        assert_eq!(res.frames.len(), 4);
        assert_eq!((res.frames[0].binary_id, res.frames[0].elf_vaddr), (10, 0x2000));
        assert_eq!((res.frames[1].binary_id, res.frames[1].elf_vaddr), (20, 0x4316f));
        assert_eq!((res.frames[2].binary_id, res.frames[2].elf_vaddr), (10, 0x303f));
        assert_eq!((res.frames[3].binary_id, res.frames[3].elf_vaddr), (10, 0x400f));
    }

    #[test]
    fn simulated_go_cgo_stack_switch_does_not_trip_invalid_cfa() {
        // C frame on OS g0 stack (0x7fff_0000_1000) unwinding back into Go goroutine stack
        // in Go heap (0xc000_0001_0000 — MUCH LOWER address than 0x7fff...!)
        let go_bias = 0x0u64;
        let c_bias = 0x7f00_0000_0000u64;

        let c_tbl = build_synthetic_table(vec![
            UnwindRow::new(0x1000, CfaRuleType::Rsp, 16, RbpRuleType::CfaOffset, -16, -8),
            UnwindRow::sentinel_end(0x1100),
        ]);

        let mut vmas = ProcVmaTable {
            count: 2,
            ..Default::default()
        };
        vmas.vmas[0] = VmaEntry {
            vm_start: 0x400000,
            vm_end: 0x500000,
            load_bias: go_bias,
            table_id: 0,
            binary_id: 1,
            strategy: VmaUnwindStrategy::FramePointer as u8,
            flags: VMA_FLAG_ALLOW_STACK_SWITCH,
            _pad: [0; 6],
        };
        vmas.vmas[1] = VmaEntry {
            vm_start: c_bias + 0x1000,
            vm_end: c_bias + 0x2000,
            load_bias: c_bias,
            table_id: 2,
            binary_id: 2,
            strategy: VmaUnwindStrategy::EhFrame as u8,
            flags: 0,
            _pad: [0; 6],
        };

        let mut tables = HashMap::new();
        tables.insert(2, c_tbl);

        let mut stack: HashMap<u64, u64> = HashMap::new();
        let c_sp = 0x7fff_0000_1000u64;
        let go_bp1 = 0x00c0_0001_0040u64; // Goroutine stack in Go heap (lower address!)
        let go_bp2 = 0x00c0_0001_0080u64;
        // C frame restores Go's goroutine RBP and returns into Go code @ 0x450100
        stack.insert(c_sp, go_bp1);
        stack.insert(c_sp + 8, 0x450100);
        // Go frame 1 (FP walk on goroutine stack): next_bp = go_bp2, RA = 0x460200
        stack.insert(go_bp1, go_bp2);
        stack.insert(go_bp1 + 8, 0x460200);
        // Go frame 2 (root): next_bp = 0, RA = 0
        stack.insert(go_bp2, 0);
        stack.insert(go_bp2 + 8, 0);

        let res = simulate_unwind(
            RegState {
                ip: c_bias + 0x1020,
                sp: c_sp,
                bp: 0,
            },
            &vmas,
            &tables,
            |addr| stack.get(&addr).copied(),
        );

        assert_eq!(res.stop_reason, UnwindStopReason::ReachedRoot);
        assert_eq!(res.frames.len(), 3);
        assert_eq!((res.frames[0].binary_id, res.frames[0].elf_vaddr), (2, 0x1020));
        assert_eq!((res.frames[1].binary_id, res.frames[1].elf_vaddr), (1, 0x4500ff));
        assert_eq!((res.frames[2].binary_id, res.frames[2].elf_vaddr), (1, 0x4601ff));
    }

    #[test]
    fn plt_cfa_expr_handles_classic_and_cet_ibt_thresholds() {
        // Classic x86_64 `.plt`:
        // DW_OP_breg7(8), DW_OP_breg16(0), DW_OP_lit15, DW_OP_and, DW_OP_lit11, DW_OP_ge, DW_OP_lit3, DW_OP_shl, DW_OP_plus
        let classic_bytes: &[u8] = &[0x77, 0x08, 0x80, 0x00, 0x3f, 0x1a, 0x3b, 0x2a, 0x33, 0x24, 0x22];
        let classic_expr = gimli::Expression(gimli::EndianSlice::new(classic_bytes, gimli::LittleEndian));
        assert_eq!(eh_frame::parse_x86_64_plt_cfa_expr(classic_expr), Some(11));

        // Intel CET/IBT x86_64 `.plt` (Ubuntu 24.04 `-fcf-protection=full` default):
        // DW_OP_breg7(8), DW_OP_breg16(0), DW_OP_lit15, DW_OP_and, DW_OP_lit9, DW_OP_ge, DW_OP_lit3, DW_OP_shl, DW_OP_plus
        let cet_bytes: &[u8] = &[0x77, 0x08, 0x80, 0x00, 0x3f, 0x1a, 0x39, 0x2a, 0x33, 0x24, 0x22];
        let cet_expr = gimli::Expression(gimli::EndianSlice::new(cet_bytes, gimli::LittleEndian));
        assert_eq!(eh_frame::parse_x86_64_plt_cfa_expr(cet_expr), Some(9));

        // Verify simulator uses `row.cfa_offset` as the CET/IBT threshold (= 9):
        // At `elf_vaddr = 0x1039` (offset 9 inside 16-byte CET PLT stub), extra 8-byte reloc index is on stack!
        let tbl = build_synthetic_table(vec![
            UnwindRow::new(0x1030, CfaRuleType::Plt, 9, RbpRuleType::Unchanged, 0, -8),
            UnwindRow::sentinel_end(0x1100),
            UnwindRow::sentinel_end(0x2000),
        ]);
        let bias = 0x5555_5555_0000u64;
        let mut vmas = ProcVmaTable {
            count: 1,
            ..Default::default()
        };
        vmas.vmas[0] = VmaEntry {
            vm_start: bias + 0x1000,
            vm_end: bias + 0x3000,
            load_bias: bias,
            table_id: 1,
            binary_id: 1,
            strategy: VmaUnwindStrategy::EhFrame as u8,
            flags: 0,
            _pad: [0; 6],
        };
        let mut tables = HashMap::new();
        tables.insert(1, tbl);

        let sp = 0x7fff_0000_2000u64;
        let mut stack = HashMap::new();
        // sp+0 = reloc index (pushed by PLT stub), sp+8 = return address into caller (0x2005)
        stack.insert(sp, 0xdead_beef);
        stack.insert(sp + 8, bias + 0x2005);

        let res = simulate_unwind(
            RegState {
                ip: bias + 0x1039,
                sp,
                bp: 0,
            },
            &vmas,
            &tables,
            |addr| stack.get(&addr).copied(),
        );
        assert_eq!(res.stop_reason, UnwindStopReason::EndSentinel);
        assert_eq!(res.frames.len(), 2);
        assert_eq!(res.frames[0].elf_vaddr, 0x1039);
        assert_eq!(res.frames[1].elf_vaddr, 0x2004);
    }

    #[test]
    fn real_phase1_binaries_compile_cleanly_over_99_5_pct() {
        let root = workspace_root();
        let targets = [
            ("results/staging/c-o2-stripped/app", VmaUnwindStrategy::EhFrame, true),
            ("results/staging/c-o2-fp-stripped/app", VmaUnwindStrategy::EhFrame, true),
            ("results/staging/rust-rel-stripped/app", VmaUnwindStrategy::EhFrame, true),
            ("results/staging/rust-rel-fp-stripped/app", VmaUnwindStrategy::EhFrame, true),
            ("results/staging/go-stripped/app", VmaUnwindStrategy::FramePointer, false),
        ];

        for (rel, expected_strategy, expect_eh) in targets {
            let path = root.join(rel);
            if !path.exists() {
                continue;
            }
            let analyzed = analyze_elf_file(&path).expect("ELF analysis should succeed");
            assert_eq!(analyzed.meta.default_strategy, expected_strategy, "target={rel}");
            assert!(!analyzed.meta.exec_segments.is_empty(), "target={rel}");
            if expect_eh {
                let min_pct = if analyzed.unwind.stats.raw_rows < 500 {
                    99.0
                } else {
                    99.5
                };
                assert!(
                    analyzed.unwind.stats.supported_pct() >= min_pct,
                    "target={rel} supported_pct={:.2}% < {min_pct:.1}% stats={:?}",
                    analyzed.unwind.stats.supported_pct(),
                    analyzed.unwind.stats,
                );
                assert!(analyzed.unwind.stats.fde_count > 0);
                // Verify all rows are strictly sorted by pc_vaddr
                for win in analyzed.unwind.rows.windows(2) {
                    assert!(
                        win[0].pc_vaddr < win[1].pc_vaddr,
                        "unsorted rows in {rel}: {:#x} >= {:#x}",
                        win[0].pc_vaddr,
                        win[1].pc_vaddr
                    );
                }
            }
        }
    }
}
