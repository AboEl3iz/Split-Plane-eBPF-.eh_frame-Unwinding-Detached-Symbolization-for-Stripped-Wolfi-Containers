use object::elf::{FileHeader64, PF_X, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection};
use sha2::{Digest, Sha256};
use unwind_common::{BinaryId, VmaUnwindStrategy, to_hex_lower};

use crate::UnwindTableError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecSegment {
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

#[derive(Debug, Clone)]
pub struct ElfMetadata {
    pub binary_id: BinaryId,
    pub exec_segments: Vec<ExecSegment>,
    pub has_eh_frame: bool,
    pub has_gopclntab: bool,
    pub has_symtab: bool,
    pub has_debug_info: bool,
    pub default_strategy: VmaUnwindStrategy,
}

impl ElfMetadata {
    /// Compute the per-VMA `load_bias` so the eBPF unwinder converts any runtime
    /// virtual IP into an ELF linked virtual address via a single subtraction:
    ///
    /// ```text
    /// file_off  = (ip - vm_start) + vm_pgoff
    /// elf_vaddr = file_off - p_offset + p_vaddr
    ///           = ip - (vm_start - vm_pgoff + p_offset - p_vaddr)
    ///           = ip - load_bias
    /// ```
    pub fn compute_load_bias(&self, vm_start: u64, vm_pgoff: u64) -> u64 {
        // Find the PT_LOAD PF_X segment whose file range covers vm_pgoff.
        let seg = self
            .exec_segments
            .iter()
            .find(|s| {
                let seg_start = s.p_offset & !0xfff;
                let seg_end = s.p_offset.saturating_add(s.p_filesz);
                vm_pgoff >= seg_start && vm_pgoff < seg_end
            })
            .or_else(|| self.exec_segments.first());

        match seg {
            Some(s) => vm_start
                .wrapping_sub(vm_pgoff)
                .wrapping_add(s.p_offset)
                .wrapping_sub(s.p_vaddr),
            None => vm_start.wrapping_sub(vm_pgoff),
        }
    }

    /// Convert an ELF virtual address back to a raw file offset (for symbolizers expecting file offsets).
    pub fn vaddr_to_file_offset(&self, elf_vaddr: u64) -> Option<u64> {
        self.exec_segments.iter().find_map(|s| {
            let end = s.p_vaddr.saturating_add(s.p_memsz);
            if elf_vaddr >= s.p_vaddr && elf_vaddr < end {
                Some(elf_vaddr - s.p_vaddr + s.p_offset)
            } else {
                None
            }
        })
    }
}

/// Extract `.note.go.buildid` raw string if present.
fn extract_go_build_id(obj: &object::File<'_>) -> Option<String> {
    let sec = obj.section_by_name(".note.go.buildid")?;
    let data = sec.data().ok()?;
    // ELF note header: namesz (u32), descsz (u32), type (u32), name ("Go\0\0"), desc (UTF-8 build id)
    if data.len() < 12 {
        return None;
    }
    let namesz = u32::from_le_bytes(data[0..4].try_into().ok()?) as usize;
    let descsz = u32::from_le_bytes(data[4..8].try_into().ok()?) as usize;
    let name_aligned = (namesz + 3) & !3;
    let desc_start = 12 + name_aligned;
    let desc_end = desc_start.checked_add(descsz)?;
    if desc_end > data.len() {
        return None;
    }
    let raw = &data[desc_start..desc_end];
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
    std::str::from_utf8(trimmed).ok().map(|s| s.to_string())
}

/// Parse ELF64 metadata: `PT_LOAD` executable segments, unified Build-ID, and section flags.
pub fn parse_elf_metadata(data: &[u8]) -> Result<ElfMetadata, UnwindTableError> {
    let obj = object::File::parse(data)?;
    let header = FileHeader64::<Endianness>::parse(data)
        .map_err(|e| UnwindTableError::ElfFormat(e.to_string()))?;
    let endian = header
        .endian()
        .map_err(|e| UnwindTableError::ElfFormat(e.to_string()))?;
    let phdrs = header
        .program_headers(endian, data)
        .map_err(|e| UnwindTableError::ElfFormat(e.to_string()))?;

    let mut exec_segments = Vec::new();
    for ph in phdrs {
        if ph.p_type(endian) == PT_LOAD && (ph.p_flags(endian) & PF_X) != 0 {
            exec_segments.push(ExecSegment {
                p_offset: ph.p_offset(endian),
                p_vaddr: ph.p_vaddr(endian),
                p_filesz: ph.p_filesz(endian),
                p_memsz: ph.p_memsz(endian),
            });
        }
    }

    // Unified BinaryId priority:
    // 1. .note.gnu.build-id (C, Rust, Go with -B gobuildid)
    // 2. .note.go.buildid (pure Go -ldflags="-s -w")
    // 3. Deterministic SHA-256 ELF file hash (Wolfi libc.so.6 has no GNU Build-ID!)
    let binary_id = if let Ok(Some(gnu_bid)) = obj.build_id() {
        BinaryId::GnuBuildId(to_hex_lower(gnu_bid))
    } else if let Some(go_bid) = extract_go_build_id(&obj) {
        BinaryId::GoBuildId(go_bid)
    } else {
        let mut hasher = Sha256::new();
        hasher.update(data);
        BinaryId::Sha256FileId(to_hex_lower(&hasher.finalize()))
    };

    let has_eh_frame = obj.section_by_name(".eh_frame").is_some();
    let has_gopclntab = obj.section_by_name(".gopclntab").is_some()
        || obj.section_by_name(".data.rel.ro.gopclntab").is_some();
    let has_symtab = obj.section_by_name(".symtab").is_some();
    let has_debug_info = obj.section_by_name(".debug_info").is_some();

    let default_strategy = if has_eh_frame {
        VmaUnwindStrategy::EhFrame
    } else if has_gopclntab {
        VmaUnwindStrategy::FramePointer
    } else {
        VmaUnwindStrategy::Stop
    };

    Ok(ElfMetadata {
        binary_id,
        exec_segments,
        has_eh_frame,
        has_gopclntab,
        has_symtab,
        has_debug_info,
        default_strategy,
    })
}
