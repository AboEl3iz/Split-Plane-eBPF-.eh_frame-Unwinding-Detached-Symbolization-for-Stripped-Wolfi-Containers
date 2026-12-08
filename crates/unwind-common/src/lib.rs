//! Shared C11-compatible ABI definitions between the x86_64 eBPF data plane
//! (`crates/ebpf-profiler/src/bpf/common.h`) and the Rust userspace control plane.

pub mod arch {
    /// x86_64 DWARF register numbers (System V AMD64 ABI) and address constants.
    pub mod x86_64 {
        pub const DWARF_REG_RBP: u16 = 6;
        pub const DWARF_REG_RSP: u16 = 7;
        pub const DWARF_REG_RA: u16 = 16;

        pub const DEFAULT_RA_OFFSET: i8 = -8;
        pub const USER_ADDR_MAX: u64 = 0x0000_8000_0000_0000;
    }
}

pub const MAX_STACK_DEPTH: usize = 64;
pub const MAX_VMAS_PER_PROC: usize = 64;
pub const SHARD_SIZE: usize = 4096;
pub const SHARD_SEARCH_STEPS: usize = 12; // log2(4096)
pub const MAX_SHARDS_PER_TABLE: usize = 64;
pub const SHARD_DIR_SEARCH_STEPS: usize = 6; // log2(64)
pub const VMA_SEARCH_STEPS: usize = 6; // log2(64)

/// Set on Go/cgo VMAs where `runtime.asmcgocall` switches between goroutine stack (`g`)
/// and OS system stack (`m->g0`), permitting non-monotonic stack pointer transitions.
pub const VMA_FLAG_ALLOW_STACK_SWITCH: u8 = 1 << 0;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfaRuleType {
    /// Sentinel at FDE end / padding gap or root (`RA == Undefined`): stop cleanly.
    End = 0,
    /// `CFA = RSP + cfa_offset`
    Rsp = 1,
    /// `CFA = RBP + cfa_offset`
    Rbp = 2,
    /// x86_64 PLT expression: `CFA = RSP + 8 + ((ip & 15) >= 11 ? 8 : 0)`
    Plt = 3,
    /// Complex DWARF expression / DRAP / signal frame / `ra_offset` out of `i8` range.
    Unsupported = 4,
}

impl CfaRuleType {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::End,
            1 => Self::Rsp,
            2 => Self::Rbp,
            3 => Self::Plt,
            _ => Self::Unsupported,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbpRuleType {
    /// `RBP` unchanged (`SameValue`).
    Unchanged = 0,
    /// `RBP = *(CFA + rbp_offset)`.
    CfaOffset = 1,
    /// `RBP` clobbered / not recoverable (`Undefined`).
    Undefined = 2,
}

impl RbpRuleType {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Unchanged,
            1 => Self::CfaOffset,
            _ => Self::Undefined,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaUnwindStrategy {
    Stop = 0,
    EhFrame = 1,
    FramePointer = 2,
    Vdso = 3,
}

impl VmaUnwindStrategy {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::EhFrame,
            2 => Self::FramePointer,
            3 => Self::Vdso,
            _ => Self::Stop,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnwindStopReason {
    None = 0,
    ReachedRoot = 1,
    EndSentinel = 2,
    VmaNotFound = 3,
    TableNotFound = 4,
    UnsupportedExpr = 5,
    UserReadFault = 6,
    InvalidCfa = 7,
    Vdso = 8,
    MaxDepth = 9,
}

impl UnwindStopReason {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::None,
            1 => Self::ReachedRoot,
            2 => Self::EndSentinel,
            3 => Self::VmaNotFound,
            4 => Self::TableNotFound,
            5 => Self::UnsupportedExpr,
            6 => Self::UserReadFault,
            7 => Self::InvalidCfa,
            8 => Self::Vdso,
            9 => Self::MaxDepth,
            _ => Self::None,
        }
    }
}

/// 16-byte compact unwind row.
/// Power-of-two size guarantees `index * 16` compiles to `(index << 4)` in the BPF JIT.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnwindRow {
    pub pc_vaddr: u64,
    pub cfa_offset: i32,
    pub rbp_offset: i16,
    pub ra_offset: i8,
    /// Packed bits: `[3:0]` = `CfaRuleType`, `[7:4]` = `RbpRuleType`.
    pub flags: u8,
}

impl UnwindRow {
    #[inline]
    pub const fn pack_flags(cfa: CfaRuleType, rbp: RbpRuleType) -> u8 {
        ((cfa as u8) & 0x0f) | (((rbp as u8) & 0x0f) << 4)
    }

    #[inline]
    pub const fn new(
        pc_vaddr: u64,
        cfa_rule: CfaRuleType,
        cfa_offset: i32,
        rbp_rule: RbpRuleType,
        rbp_offset: i16,
        ra_offset: i8,
    ) -> Self {
        Self {
            pc_vaddr,
            cfa_offset,
            rbp_offset,
            ra_offset,
            flags: Self::pack_flags(cfa_rule, rbp_rule),
        }
    }

    #[inline]
    pub const fn sentinel_end(pc_vaddr: u64) -> Self {
        Self::new(
            pc_vaddr,
            CfaRuleType::End,
            0,
            RbpRuleType::Unchanged,
            0,
            0,
        )
    }

    #[inline]
    pub const fn unsupported(pc_vaddr: u64) -> Self {
        Self::new(
            pc_vaddr,
            CfaRuleType::Unsupported,
            0,
            RbpRuleType::Undefined,
            0,
            0,
        )
    }

    #[inline]
    pub const fn cfa_rule(&self) -> CfaRuleType {
        CfaRuleType::from_u8(self.flags & 0x0f)
    }

    #[inline]
    pub const fn rbp_rule(&self) -> RbpRuleType {
        RbpRuleType::from_u8((self.flags >> 4) & 0x0f)
    }

    /// True if two adjacent rows within the same FDE encode identical unwind rules.
    #[inline]
    pub const fn same_rule(&self, other: &Self) -> bool {
        self.cfa_offset == other.cfa_offset
            && self.rbp_offset == other.rbp_offset
            && self.ra_offset == other.ra_offset
            && self.flags == other.flags
    }
}

/// 64 KiB fixed shard of 4,096 sorted `UnwindRow` entries (plus 8-byte header).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnwindShard {
    pub count: u32,
    pub _pad: u32,
    pub rows: [UnwindRow; SHARD_SIZE],
}

impl std::fmt::Debug for UnwindShard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwindShard")
            .field("count", &self.count)
            .finish()
    }
}

impl Default for UnwindShard {
    fn default() -> Self {
        Self {
            count: 0,
            _pad: 0,
            rows: [UnwindRow::default(); SHARD_SIZE],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShardIndexEntry {
    pub pc_min: u64,
    pub shard_id: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BinaryShardDir {
    pub num_shards: u32,
    pub _pad: u32,
    pub shards: [ShardIndexEntry; MAX_SHARDS_PER_TABLE],
}

impl std::fmt::Debug for BinaryShardDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BinaryShardDir")
            .field("num_shards", &self.num_shards)
            .finish()
    }
}

impl Default for BinaryShardDir {
    fn default() -> Self {
        Self {
            num_shards: 0,
            _pad: 0,
            shards: [ShardIndexEntry::default(); MAX_SHARDS_PER_TABLE],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmaEntry {
    pub vm_start: u64,
    pub vm_end: u64,
    /// `elf_vaddr = ip.wrapping_sub(load_bias)`
    pub load_bias: u64,
    pub table_id: u32,
    pub binary_id: u32,
    pub strategy: u8,
    pub flags: u8,
    pub _pad: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcVmaTable {
    pub count: u32,
    pub _pad: u32,
    pub vmas: [VmaEntry; MAX_VMAS_PER_PROC],
}

impl Default for ProcVmaTable {
    fn default() -> Self {
        Self {
            count: 0,
            _pad: 0,
            vmas: [VmaEntry::default(); MAX_VMAS_PER_PROC],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StackFrameOut {
    pub elf_vaddr: u64,
    pub binary_id: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SampleEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub depth: u8,
    pub stop_reason: u8,
    pub mode: u8,
    pub _pad: [u8; 5],
    pub frames: [StackFrameOut; MAX_STACK_DEPTH],
}

impl Default for SampleEvent {
    fn default() -> Self {
        Self {
            timestamp_ns: 0,
            pid: 0,
            tid: 0,
            depth: 0,
            stop_reason: 0,
            mode: 0,
            _pad: [0; 5],
            frames: [StackFrameOut::default(); MAX_STACK_DEPTH],
        }
    }
}

/// Unified identifier for ELF binaries across C, Rust, Go, and Wolfi `libc.so.6`
/// (which omits `.note.gnu.build-id` and relies on our SHA-256 fallback).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BinaryId {
    GnuBuildId(String),
    GoBuildId(String),
    Sha256FileId(String),
}

impl BinaryId {
    pub fn as_str(&self) -> &str {
        match self {
            Self::GnuBuildId(s) | Self::GoBuildId(s) | Self::Sha256FileId(s) => s,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::GnuBuildId(_) => "gnu-build-id",
            Self::GoBuildId(_) => "go-build-id",
            Self::Sha256FileId(_) => "sha256-file-id",
        }
    }

    /// Returns the hex Build-ID if this binary can be queried from `debuginfod`.
    pub fn debuginfod_build_id(&self) -> Option<&str> {
        match self {
            Self::GnuBuildId(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Encode bytes as lowercase hexadecimal.
pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Convert any `#[repr(C)]` ABI struct to raw bytes for `libbpf` map updates.
///
/// # Safety
/// All ABI structs in this crate have explicit padding fields and are `Copy + 'static`.
pub fn as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

// Compile-time ABI layout invariants matching `crates/ebpf-profiler/src/bpf/common.h`.
const _: () = {
    assert!(std::mem::size_of::<UnwindRow>() == 16);
    assert!(std::mem::align_of::<UnwindRow>() == 8);
    assert!(std::mem::size_of::<UnwindShard>() == 8 + SHARD_SIZE * 16);
    assert!(std::mem::size_of::<ShardIndexEntry>() == 16);
    assert!(std::mem::size_of::<BinaryShardDir>() == 8 + MAX_SHARDS_PER_TABLE * 16);
    assert!(std::mem::size_of::<VmaEntry>() == 40);
    assert!(std::mem::size_of::<ProcVmaTable>() == 8 + MAX_VMAS_PER_PROC * 40);
    assert!(std::mem::size_of::<StackFrameOut>() == 16);
    assert!(std::mem::size_of::<SampleEvent>() == 24 + MAX_STACK_DEPTH * 16);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_unpack_flags() {
        let row = UnwindRow::new(
            0x401000,
            CfaRuleType::Rsp,
            16,
            RbpRuleType::CfaOffset,
            -16,
            -8,
        );
        assert_eq!(row.cfa_rule(), CfaRuleType::Rsp);
        assert_eq!(row.rbp_rule(), RbpRuleType::CfaOffset);
        assert_eq!(row.cfa_offset, 16);
        assert_eq!(row.rbp_offset, -16);
        assert_eq!(row.ra_offset, -8);
    }
}
