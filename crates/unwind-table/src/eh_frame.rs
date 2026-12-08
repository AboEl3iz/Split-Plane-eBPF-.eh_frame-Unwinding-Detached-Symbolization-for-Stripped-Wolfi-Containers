use gimli::{
    BaseAddresses, CfaRule, CieOrFde, EhFrame, EndianSlice, LittleEndian, Operation, Register,
    RegisterRule, UnwindContext, UnwindSection,
};
use object::{Object, ObjectSection};
use unwind_common::arch::x86_64::{DEFAULT_RA_OFFSET, DWARF_REG_RA, DWARF_REG_RBP, DWARF_REG_RSP};
use unwind_common::{
    BinaryShardDir, CfaRuleType, MAX_SHARDS_PER_TABLE, RbpRuleType, SHARD_SIZE, ShardIndexEntry,
    UnwindRow, UnwindShard,
};

use crate::UnwindTableError;

#[derive(Debug, Clone, Default)]
pub struct CompileStats {
    pub fde_count: usize,
    pub raw_rows: usize,
    pub coalesced_rows: usize,
    pub sentinel_rows: usize,
    pub total_emitted_rows: usize,
    pub supported_rows: usize,
    pub plt_expr_rows: usize,
    pub root_ra_undefined_rows: usize,
    pub signal_frame_rows: usize,
    pub unsupported_cfa_expr_rows: usize,
    pub unsupported_cfa_reg_rows: usize,
    pub ra_offset_out_of_range_rows: usize,
    pub cfa_offset_out_of_range_rows: usize,
    pub rbp_offset_out_of_range_rows: usize,
    pub truncated_rows: usize,
    pub shard_count: usize,
}

impl CompileStats {
    /// Percentage of raw `.eh_frame` rows translated into supported executable rules
    /// (including `CFA_RULE_END` for root `RA == Undefined` and `CFA_RULE_PLT`).
    pub fn supported_pct(&self) -> f64 {
        if self.raw_rows == 0 {
            return 100.0;
        }
        (self.supported_rows as f64) * 100.0 / (self.raw_rows as f64)
    }

    pub fn bpf_memory_bytes(&self) -> usize {
        self.shard_count * std::mem::size_of::<UnwindShard>()
            + std::mem::size_of::<BinaryShardDir>()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledUnwindTable {
    pub rows: Vec<UnwindRow>,
    pub shard_dir: BinaryShardDir,
    pub shards: Vec<UnwindShard>,
    pub stats: CompileStats,
}

/// Detect canonical x86_64 GNU ld / lld `.plt` DWARF CFA expressions and return the
/// 16-byte stub offset threshold where the extra 8-byte relocation index sits on the stack:
/// - Classic x86_64 `.plt` (`jmp *got(%rip)` [6B] + `push $idx` [5B]): `threshold = 11`
///   `CFA = RSP + 8 + ((RIP & 15) >= 11 ? 8 : 0)` (or `> 10`).
/// - Intel CET/IBT `.plt` (`endbr64` [4B] + `push $idx` [5B], default on Ubuntu 24.04): `threshold = 9`
///   `CFA = RSP + 8 + ((RIP & 15) >= 9 ? 8 : 0)` (or `> 8`).
pub(crate) fn parse_x86_64_plt_cfa_expr(
    expr: gimli::Expression<EndianSlice<'_, LittleEndian>>,
) -> Option<i32> {
    let mut ops = expr.operations(gimli::Encoding {
        address_size: 8,
        format: gimli::Format::Dwarf32,
        version: 4,
    });
    let mut parsed = Vec::with_capacity(12);
    while let Ok(Some(op)) = ops.next() {
        parsed.push(op);
        if parsed.len() > 16 {
            return None;
        }
    }

    // Standard GCC/ld/lld x86_64 PLT expression sequence:
    // [RegisterOffset(RSP, 8), RegisterOffset(RIP, 0), UnsignedConstant(15), And,
    //  UnsignedConstant(k), Ge/Gt, UnsignedConstant(3), Shl, Plus]
    if parsed.len() != 9 {
        return None;
    }

    let prefix_ok = matches!(
        (&parsed[0], &parsed[1], &parsed[2], &parsed[3]),
        (
            Operation::RegisterOffset {
                register: Register(DWARF_REG_RSP),
                offset: 8,
                ..
            },
            Operation::RegisterOffset {
                register: Register(DWARF_REG_RA),
                offset: 0,
                ..
            },
            Operation::UnsignedConstant { value: 15 },
            Operation::And,
        )
    );
    let suffix_ok = matches!(
        (&parsed[6], &parsed[7], &parsed[8]),
        (
            Operation::UnsignedConstant { value: 3 },
            Operation::Shl,
            Operation::Plus,
        )
    );
    if !prefix_ok || !suffix_ok {
        return None;
    }

    match (&parsed[4], &parsed[5]) {
        (Operation::UnsignedConstant { value: k }, Operation::Ge) if (1..=15).contains(k) => {
            Some(*k as i32)
        }
        (Operation::UnsignedConstant { value: k }, Operation::Gt) if *k <= 14 => {
            Some((*k + 1) as i32)
        }
        _ => None,
    }
}

#[derive(Debug)]
struct FdeBlock {
    start_pc: u64,
    end_pc: u64,
    rows: Vec<UnwindRow>,
}

/// Compile an ELF binary's `.eh_frame` section into coalesced, sentinel-terminated,
/// 4096-row sharded `UnwindShard`s ready for direct upload into eBPF maps.
pub fn compile_eh_frame(elf_bytes: &[u8]) -> Result<CompiledUnwindTable, UnwindTableError> {
    let obj = object::File::parse(elf_bytes)?;
    let Some(eh_sec) = obj.section_by_name(".eh_frame") else {
        return Ok(CompiledUnwindTable {
            rows: Vec::new(),
            shard_dir: BinaryShardDir::default(),
            shards: Vec::new(),
            stats: CompileStats::default(),
        });
    };

    let eh_data = eh_sec.data()?;
    let mut bases = BaseAddresses::default().set_eh_frame(eh_sec.address());
    if let Some(sec) = obj.section_by_name(".eh_frame_hdr") {
        bases = bases.set_eh_frame_hdr(sec.address());
    }
    if let Some(sec) = obj.section_by_name(".text") {
        bases = bases.set_text(sec.address());
    }
    if let Some(sec) = obj.section_by_name(".got") {
        bases = bases.set_got(sec.address());
    } else if let Some(sec) = obj.section_by_name(".got.plt") {
        bases = bases.set_got(sec.address());
    }

    let eh_frame = EhFrame::new(eh_data, LittleEndian);
    let mut entries = eh_frame.entries(&bases);
    let mut unwind_ctx = UnwindContext::new();

    let mut stats = CompileStats::default();
    let mut fde_blocks: Vec<FdeBlock> = Vec::new();

    while let Some(entry) = entries.next()? {
        let partial_fde = match entry {
            CieOrFde::Cie(_) => continue,
            CieOrFde::Fde(partial) => partial,
        };

        let fde = partial_fde.parse(|_, bases, offset| eh_frame.cie_from_offset(bases, offset))?;
        let start_pc = fde.initial_address();
        let end_pc = start_pc.saturating_add(fde.len());
        if fde.len() == 0 {
            continue;
        }
        stats.fde_count += 1;

        let is_signal_frame = fde.cie().is_signal_trampoline();
        let mut table = fde.rows(&eh_frame, &bases, &mut unwind_ctx)?;
        let mut fde_rows: Vec<UnwindRow> = Vec::new();

        while let Some(row) = table.next_row()? {
            stats.raw_rows += 1;
            let pc = row.start_address();

            if is_signal_frame {
                stats.signal_frame_rows += 1;
                push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                continue;
            }

            // 1. Check RA rule first (on x86_64 SysV ABI, `_start` marks RA = Undefined!)
            let ra_offset: i8 = match row.register(Register(DWARF_REG_RA)) {
                RegisterRule::Undefined => {
                    stats.root_ra_undefined_rows += 1;
                    stats.supported_rows += 1;
                    push_coalesced(&mut fde_rows, UnwindRow::sentinel_end(pc));
                    continue;
                }
                RegisterRule::Offset(off) => match i8::try_from(off) {
                    Ok(v) => v,
                    Err(_) => {
                        stats.ra_offset_out_of_range_rows += 1;
                        push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                        continue;
                    }
                },
                RegisterRule::SameValue => DEFAULT_RA_OFFSET,
                _ => {
                    stats.unsupported_cfa_expr_rows += 1;
                    push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                    continue;
                }
            };

            // 2. Translate CFA rule
            let (cfa_rule, cfa_offset): (CfaRuleType, i32) = match row.cfa() {
                CfaRule::RegisterAndOffset { register, offset } => {
                    let rule_ty = match register.0 {
                        DWARF_REG_RSP => CfaRuleType::Rsp,
                        DWARF_REG_RBP => CfaRuleType::Rbp,
                        _ => {
                            stats.unsupported_cfa_reg_rows += 1;
                            push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                            continue;
                        }
                    };
                    match i32::try_from(*offset) {
                        Ok(off32) => (rule_ty, off32),
                        Err(_) => {
                            stats.cfa_offset_out_of_range_rows += 1;
                            push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                            continue;
                        }
                    }
                }
                CfaRule::Expression(expr) => {
                    if let Ok(resolved) = expr.get(&eh_frame)
                        && let Some(threshold) = parse_x86_64_plt_cfa_expr(resolved)
                    {
                        stats.plt_expr_rows += 1;
                        (CfaRuleType::Plt, threshold)
                    } else {
                        stats.unsupported_cfa_expr_rows += 1;
                        push_coalesced(&mut fde_rows, UnwindRow::unsupported(pc));
                        continue;
                    }
                }
            };

            // 3. Translate saved RBP rule.
            // On x86_64 SysV ABI, RBP is callee-saved: DWARF leaves untouched callee-saved
            // registers as default `Undefined`, meaning RBP still holds the caller's value!
            let (rbp_rule, rbp_offset): (RbpRuleType, i16) =
                match row.register(Register(DWARF_REG_RBP)) {
                    RegisterRule::SameValue | RegisterRule::Undefined => {
                        (RbpRuleType::Unchanged, 0)
                    }
                    RegisterRule::Offset(off) => match i16::try_from(off) {
                        Ok(off16) => (RbpRuleType::CfaOffset, off16),
                        Err(_) => {
                            stats.rbp_offset_out_of_range_rows += 1;
                            (RbpRuleType::Unchanged, 0)
                        }
                    },
                    _ => (RbpRuleType::Unchanged, 0),
                };

            stats.supported_rows += 1;
            let compiled = UnwindRow::new(pc, cfa_rule, cfa_offset, rbp_rule, rbp_offset, ra_offset);
            push_coalesced(&mut fde_rows, compiled);
        }

        if !fde_rows.is_empty() {
            fde_blocks.push(FdeBlock {
                start_pc,
                end_pc,
                rows: fde_rows,
            });
        }
    }

    // Sort FDE blocks by start_pc ascending and deduplicate any overlapping start_pc.
    fde_blocks.sort_by_key(|b| (b.start_pc, b.end_pc));

    let mut flat_rows: Vec<UnwindRow> = Vec::with_capacity(stats.raw_rows);
    for (idx, block) in fde_blocks.iter().enumerate() {
        for &row in &block.rows {
            if let Some(last) = flat_rows.last_mut() {
                if last.pc_vaddr == row.pc_vaddr {
                    *last = row;
                    continue;
                }
                if last.pc_vaddr > row.pc_vaddr {
                    continue;
                }
            }
            flat_rows.push(row);
        }

        // Emit explicit CFA_RULE_END sentinel at fde.end whenever there is a gap
        // before the next FDE (or after the final FDE).
        let next_start = fde_blocks.get(idx + 1).map(|b| b.start_pc);
        let needs_sentinel = match next_start {
            Some(ns) => ns > block.end_pc,
            None => true,
        };
        if needs_sentinel {
            let should_push = flat_rows
                .last()
                .map(|last| last.pc_vaddr < block.end_pc)
                .unwrap_or(true);
            if should_push {
                flat_rows.push(UnwindRow::sentinel_end(block.end_pc));
                stats.sentinel_rows += 1;
            }
        }
    }

    stats.coalesced_rows = flat_rows.len().saturating_sub(stats.sentinel_rows);
    stats.total_emitted_rows = flat_rows.len();

    // Shard flat_rows into 4096-row UnwindShards (up to MAX_SHARDS_PER_TABLE = 64 -> 262,144 rows)
    let max_capacity = MAX_SHARDS_PER_TABLE * SHARD_SIZE;
    if flat_rows.len() > max_capacity {
        stats.truncated_rows = flat_rows.len() - max_capacity;
        flat_rows.truncate(max_capacity);
    }

    let mut shard_dir = BinaryShardDir::default();
    let mut shards: Vec<UnwindShard> = Vec::new();

    for (local_idx, chunk) in flat_rows.chunks(SHARD_SIZE).enumerate() {
        let mut shard = UnwindShard {
            count: chunk.len() as u32,
            ..Default::default()
        };
        shard.rows[..chunk.len()].copy_from_slice(chunk);

        shard_dir.shards[local_idx] = ShardIndexEntry {
            pc_min: chunk[0].pc_vaddr,
            shard_id: local_idx as u32, // Re-indexed globally when uploaded to BPF map
            _pad: 0,
        };
        shards.push(shard);
    }
    shard_dir.num_shards = shards.len() as u32;
    stats.shard_count = shards.len();

    Ok(CompiledUnwindTable {
        rows: flat_rows,
        shard_dir,
        shards,
        stats,
    })
}

#[inline]
fn push_coalesced(rows: &mut Vec<UnwindRow>, row: UnwindRow) {
    if let Some(last) = rows.last_mut() {
        if last.pc_vaddr == row.pc_vaddr {
            *last = row;
            return;
        }
        if last.same_rule(&row) {
            return;
        }
    }
    rows.push(row);
}
