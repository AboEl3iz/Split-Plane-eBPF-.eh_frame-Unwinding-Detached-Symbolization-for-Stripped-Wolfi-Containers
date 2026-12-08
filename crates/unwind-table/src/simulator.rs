//! Pure-Rust simulator mirroring the exact x86_64 eBPF binary search and unwind loop
//! (`crates/ebpf-profiler/src/bpf/unwind_eh.bpf.c`). Enables millisecond unit testing
//! of all edge cases before loading a single BPF instruction into the kernel.

use std::collections::HashMap;
use unwind_common::arch::x86_64::USER_ADDR_MAX;
use unwind_common::{
    BinaryShardDir, CfaRuleType, MAX_SHARDS_PER_TABLE, MAX_STACK_DEPTH, MAX_VMAS_PER_PROC,
    ProcVmaTable, RbpRuleType, SHARD_DIR_SEARCH_STEPS, SHARD_SEARCH_STEPS, SHARD_SIZE,
    StackFrameOut, UnwindRow, UnwindShard, UnwindStopReason, VMA_FLAG_ALLOW_STACK_SWITCH,
    VMA_SEARCH_STEPS, VmaEntry, VmaUnwindStrategy,
};

use crate::eh_frame::CompiledUnwindTable;

/// Exact mirror of eBPF 6-step binary search on `proc_vma_table`.
pub fn find_vma(table: &ProcVmaTable, ip: u64) -> Option<&VmaEntry> {
    let count = (table.count as usize).min(MAX_VMAS_PER_PROC);
    if count == 0 {
        return None;
    }
    let mut lo: usize = 0;
    let mut hi: usize = count;
    for _ in 0..VMA_SEARCH_STEPS {
        if lo + 1 >= hi {
            break;
        }
        let mid = (lo + hi) >> 1;
        if mid >= MAX_VMAS_PER_PROC {
            break;
        }
        if table.vmas[mid].vm_start <= ip {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let vma = &table.vmas[lo];
    if ip >= vma.vm_start && ip < vma.vm_end {
        Some(vma)
    } else {
        None
    }
}

/// Exact mirror of eBPF 6-step binary search on `binary_shard_dir`.
pub fn find_shard_id(dir: &BinaryShardDir, pc_vaddr: u64) -> Option<u32> {
    let count = (dir.num_shards as usize).min(MAX_SHARDS_PER_TABLE);
    if count == 0 {
        return None;
    }
    if pc_vaddr < dir.shards[0].pc_min {
        return None;
    }
    let mut lo: usize = 0;
    let mut hi: usize = count;
    for _ in 0..SHARD_DIR_SEARCH_STEPS {
        if lo + 1 >= hi {
            break;
        }
        let mid = (lo + hi) >> 1;
        if mid >= MAX_SHARDS_PER_TABLE {
            break;
        }
        if dir.shards[mid].pc_min <= pc_vaddr {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(dir.shards[lo].shard_id)
}

/// Exact mirror of eBPF 12-step binary search inside a 4,096-row `unwind_shard`.
pub fn find_row_in_shard(shard: &UnwindShard, pc_vaddr: u64) -> Option<UnwindRow> {
    let count = (shard.count as usize).min(SHARD_SIZE);
    if count == 0 {
        return None;
    }
    if pc_vaddr < shard.rows[0].pc_vaddr {
        return None;
    }
    let mut lo: usize = 0;
    let mut hi: usize = count;
    for _ in 0..SHARD_SEARCH_STEPS {
        if lo + 1 >= hi {
            break;
        }
        let mid = (lo + hi) >> 1;
        if mid >= SHARD_SIZE {
            break;
        }
        if shard.rows[mid].pc_vaddr <= pc_vaddr {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let row = shard.rows[lo];
    if row.pc_vaddr <= pc_vaddr {
        Some(row)
    } else {
        None
    }
}

/// Two-level lookup combining `find_shard_id` + `find_row_in_shard`.
pub fn lookup_row(table: &CompiledUnwindTable, pc_vaddr: u64) -> Option<UnwindRow> {
    let shard_id = find_shard_id(&table.shard_dir, pc_vaddr)? as usize;
    let shard = table.shards.get(shard_id)?;
    find_row_in_shard(shard, pc_vaddr)
}

#[derive(Debug, Clone, Copy)]
pub struct RegState {
    pub ip: u64,
    pub sp: u64,
    pub bp: u64,
}

#[derive(Debug, Clone)]
pub struct SimUnwindResult {
    pub frames: Vec<StackFrameOut>,
    pub stop_reason: UnwindStopReason,
}

/// Simulates the exact `bpf_for(depth, 0, MAX_STACK_DEPTH)` loop in `unwind_eh.bpf.c`.
pub fn simulate_unwind<F>(
    initial: RegState,
    vmas: &ProcVmaTable,
    tables: &HashMap<u32, CompiledUnwindTable>,
    mut read_u64: F,
) -> SimUnwindResult
where
    F: FnMut(u64) -> Option<u64>,
{
    let mut ip = initial.ip;
    let mut sp = initial.sp;
    let mut bp = initial.bp;
    let mut prev_strategy: Option<VmaUnwindStrategy> = None;
    let mut frames = Vec::with_capacity(MAX_STACK_DEPTH);
    let mut stop_reason = UnwindStopReason::MaxDepth;

    for depth in 0..MAX_STACK_DEPTH {
        // Frame 0 uses raw interrupted IP; caller frames already have (next_ip - 1).
        if ip == 0 || ip >= USER_ADDR_MAX {
            stop_reason = UnwindStopReason::ReachedRoot;
            break;
        }

        let Some(vma) = find_vma(vmas, ip) else {
            stop_reason = UnwindStopReason::VmaNotFound;
            break;
        };

        let elf_vaddr = ip.wrapping_sub(vma.load_bias);
        frames.push(StackFrameOut {
            elf_vaddr,
            binary_id: vma.binary_id,
            _pad: 0,
        });

        let strategy = VmaUnwindStrategy::from_u8(vma.strategy);
        let allow_stack_switch = (vma.flags & VMA_FLAG_ALLOW_STACK_SWITCH) != 0
            || matches!(
                (prev_strategy, strategy),
                (Some(VmaUnwindStrategy::EhFrame), VmaUnwindStrategy::FramePointer)
                    | (Some(VmaUnwindStrategy::FramePointer), VmaUnwindStrategy::EhFrame)
            );

        match strategy {
            VmaUnwindStrategy::Stop => {
                stop_reason = UnwindStopReason::TableNotFound;
                break;
            }
            VmaUnwindStrategy::Vdso => {
                stop_reason = UnwindStopReason::Vdso;
                break;
            }
            VmaUnwindStrategy::FramePointer => {
                if bp == 0 || bp >= USER_ADDR_MAX {
                    stop_reason = UnwindStopReason::ReachedRoot;
                    break;
                }
                let Some(next_bp) = read_u64(bp) else {
                    stop_reason = UnwindStopReason::UserReadFault;
                    break;
                };
                let Some(next_ip) = read_u64(bp.wrapping_add(8)) else {
                    stop_reason = UnwindStopReason::UserReadFault;
                    break;
                };
                if next_ip == 0 || next_ip >= USER_ADDR_MAX {
                    stop_reason = UnwindStopReason::ReachedRoot;
                    break;
                }
                let next_sp = bp.wrapping_add(16);
                if !allow_stack_switch && next_bp != 0 && next_bp <= bp {
                    stop_reason = UnwindStopReason::InvalidCfa;
                    break;
                }
                sp = next_sp;
                bp = next_bp;
                ip = next_ip - 1;
                prev_strategy = Some(strategy);
            }
            VmaUnwindStrategy::EhFrame => {
                let Some(tbl) = tables.get(&vma.table_id) else {
                    stop_reason = UnwindStopReason::TableNotFound;
                    break;
                };
                let Some(row) = lookup_row(tbl, elf_vaddr) else {
                    stop_reason = UnwindStopReason::EndSentinel;
                    break;
                };

                let cfa = match row.cfa_rule() {
                    CfaRuleType::End => {
                        stop_reason = UnwindStopReason::EndSentinel;
                        break;
                    }
                    CfaRuleType::Unsupported => {
                        stop_reason = UnwindStopReason::UnsupportedExpr;
                        break;
                    }
                    CfaRuleType::Rsp => sp.wrapping_add_signed(row.cfa_offset as i64),
                    CfaRuleType::Rbp => bp.wrapping_add_signed(row.cfa_offset as i64),
                    CfaRuleType::Plt => {
                        let threshold = if (1..=15).contains(&row.cfa_offset) {
                            row.cfa_offset as u64
                        } else {
                            11u64
                        };
                        let extra = if (elf_vaddr & 15) >= threshold {
                            8u64
                        } else {
                            0u64
                        };
                        sp.wrapping_add(8).wrapping_add(extra)
                    }
                };

                // Enforce strict monotonicity (cfa > sp) within same-stack EH_FRAME;
                // allow non-monotonic stack switches (cfa != sp) across Go/cgo boundaries.
                if cfa == 0 || cfa >= USER_ADDR_MAX {
                    stop_reason = UnwindStopReason::InvalidCfa;
                    break;
                }
                if allow_stack_switch {
                    if cfa == sp && depth > 0 {
                        stop_reason = UnwindStopReason::InvalidCfa;
                        break;
                    }
                } else if cfa <= sp {
                    stop_reason = UnwindStopReason::InvalidCfa;
                    break;
                }

                let ra_addr = cfa.wrapping_add_signed(row.ra_offset as i64);
                let Some(next_ip) = read_u64(ra_addr) else {
                    stop_reason = UnwindStopReason::UserReadFault;
                    break;
                };
                if next_ip == 0 || next_ip >= USER_ADDR_MAX {
                    stop_reason = UnwindStopReason::ReachedRoot;
                    break;
                }

                match row.rbp_rule() {
                    RbpRuleType::CfaOffset => {
                        let rbp_addr = cfa.wrapping_add_signed(row.rbp_offset as i64);
                        if let Some(prev_bp) = read_u64(rbp_addr) {
                            bp = prev_bp;
                        }
                    }
                    RbpRuleType::Unchanged | RbpRuleType::Undefined => {}
                }

                sp = cfa;
                ip = next_ip - 1;
                prev_strategy = Some(strategy);
            }
        }
    }

    SimUnwindResult {
        frames,
        stop_reason,
    }
}
