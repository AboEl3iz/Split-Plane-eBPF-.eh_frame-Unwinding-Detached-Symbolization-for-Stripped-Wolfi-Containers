//! Compact Go 1.20–1.27 `.gopclntab` (`0xfffffff1`) symbolizer.
//!
//! Demonstrates empirically that `go build -ldflags="-s -w"` strips `.symtab` and DWARF
//! (breaking `uprobe` attachment by symbol name) while leaving `.gopclntab` intact with
//! every Go function name still readable directly inside the stripped binary.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use object::{Object, ObjectSection};

const GO120_MAGIC: u32 = 0xffff_fff1;

#[derive(Debug, Clone)]
struct GoFuncEntry {
    start_pc: u64,
    end_pc: u64,
    name: String,
}

#[derive(Debug)]
pub struct GoPclntab {
    funcs: Vec<GoFuncEntry>,
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let slice = data.get(off..off + 4)?;
    Some(i32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let slice = data.get(off..off + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_cstr(data: &[u8], off: usize) -> Option<String> {
    let tail = data.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    Some(String::from_utf8_lossy(&tail[..nul]).into_owned())
}

/// Locate Go's `runtime.firstmoduledata.minpc` (which equals `runtime.text`) by scanning
/// data sections for the `pcHeader` pointer (`pclntab_vaddr`) and matching the adjacent
/// `(minpc, maxpc)` pair satisfying `maxpc - minpc == end_entry_off`.
fn find_moduledata_text_start(
    obj: &object::File<'_>,
    pclntab_vaddr: u64,
    text_sec_start: u64,
    text_sec_end: u64,
    end_entry_off: u64,
) -> Option<u64> {
    if pclntab_vaddr == 0 || end_entry_off == 0 {
        return None;
    }
    let needle = pclntab_vaddr.to_le_bytes();
    for sec_name in [".go.module", ".noptrdata", ".data", ".data.rel.ro"] {
        let Some(sec) = obj.section_by_name(sec_name) else {
            continue;
        };
        let Ok(bytes) = sec.data() else {
            continue;
        };
        let mut pos = 0usize;
        while pos + 8 <= bytes.len() {
            if bytes[pos..pos + 8] == needle {
                // Check offsets +0x60..+0x120 for (minpc, maxpc) where maxpc - minpc == end_entry_off
                let mut delta = 0x60usize;
                while delta + 16 <= 0x120 && pos + delta + 16 <= bytes.len() {
                    let minpc = read_u64_le(bytes, pos + delta)?;
                    let maxpc = read_u64_le(bytes, pos + delta + 8)?;
                    if minpc >= text_sec_start
                        && minpc < text_sec_end
                        && maxpc.saturating_sub(minpc) == end_entry_off
                    {
                        return Some(minpc);
                    }
                    delta += 8;
                }
            }
            pos += 8;
        }
    }
    None
}

impl GoPclntab {
    /// Parse `.gopclntab` (or `.data.rel.ro.gopclntab`) from an ELF binary file.
    pub fn from_elf_file(path: &Path) -> Result<Option<Self>> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed reading ELF for gopclntab: {}", path.display()))?;
        Self::from_elf_bytes(&bytes)
    }

    pub fn from_elf_bytes(bytes: &[u8]) -> Result<Option<Self>> {
        let obj = object::File::parse(bytes)?;
        let Some(sec) = obj
            .section_by_name(".gopclntab")
            .or_else(|| obj.section_by_name(".data.rel.ro.gopclntab"))
        else {
            return Ok(None);
        };
        let data = sec.data()?;
        if data.len() < 72 {
            bail!(".gopclntab too small ({} bytes)", data.len());
        }

        let magic = read_u32_le(data, 0).context("missing gopclntab magic")?;
        if magic != GO120_MAGIC {
            bail!("unsupported .gopclntab magic: {magic:#x} (expected Go 1.20+ {GO120_MAGIC:#x})");
        }
        let ptr_size = data[7];
        if ptr_size != 8 {
            bail!("unsupported gopclntab ptrSize={ptr_size} (expected 8 for x86_64)");
        }

        let nfunc = read_u64_le(data, 8).context("nfunc")? as usize;
        let _nfiles = read_u64_le(data, 16).context("nfiles")?;
        let header_text_start = read_u64_le(data, 24).context("textStart")?;
        let funcname_off = read_u64_le(data, 32).context("funcnameOffset")? as usize;
        let _cu_off = read_u64_le(data, 40).context("cuOffset")?;
        let _filetab_off = read_u64_le(data, 48).context("filetabOffset")?;
        let _pctab_off = read_u64_le(data, 56).context("pctabOffset")?;
        let pcln_off = read_u64_le(data, 64).context("pclnOffset")? as usize;

        let end_entry_off = read_u32_le(data, pcln_off + nfunc * 8).unwrap_or(0) as u64;

        // In Go 1.20+ binaries, header `textStart` is 0. For static CGO_ENABLED=0 binaries,
        // Go's runtime.text == ELF `.text` sh_addr. For externally-linked CGO_ENABLED=1 binaries,
        // crt1.o precedes Go's runtime.text inside `.text` (e.g. +0x140 bytes), so we locate
        // `runtime.firstmoduledata` (which starts with `pcHeader == .gopclntab.address()`) and
        // mathematically verify `(minpc, maxpc)` where `maxpc - minpc == end_entry_off`!
        let text_sec = obj.section_by_name(".text");
        let text_sec_addr = text_sec.as_ref().map(|s| s.address()).unwrap_or(0);
        let text_sec_end = text_sec
            .as_ref()
            .map(|s| s.address().saturating_add(s.size()))
            .unwrap_or(u64::MAX);

        let text_start = if header_text_start != 0 {
            header_text_start
        } else if let Some(mod_text) = find_moduledata_text_start(
            &obj,
            sec.address(),
            text_sec_addr,
            text_sec_end,
            end_entry_off,
        ) {
            mod_text
        } else {
            text_sec_addr
        };

        let mut funcs = Vec::with_capacity(nfunc);
        for i in 0..nfunc {
            let ftab_pos = pcln_off + i * 8;
            let Some(entry_off) = read_u32_le(data, ftab_pos) else {
                break;
            };
            let Some(func_off) = read_u32_le(data, ftab_pos + 4) else {
                break;
            };
            let next_entry_off = read_u32_le(data, ftab_pos + 8).unwrap_or(entry_off);

            // Go 1.20+ _func struct: [0..4] entryOff (u32), [4..8] nameOff (i32)
            let func_hdr = pcln_off + (func_off as usize);
            let name = read_i32_le(data, func_hdr + 4)
                .and_then(|no| {
                    if no < 0 {
                        None
                    } else {
                        read_cstr(data, funcname_off + (no as usize))
                    }
                })
                .unwrap_or_else(|| format!("go_func_{:#x}", text_start + entry_off as u64));

            funcs.push(GoFuncEntry {
                start_pc: text_start + (entry_off as u64),
                end_pc: text_start + (next_entry_off as u64),
                name,
            });
        }

        Ok(Some(Self { funcs }))
    }

    pub fn func_count(&self) -> usize {
        self.funcs.len()
    }

    pub fn lookup(&self, pc_vaddr: u64) -> Option<&str> {
        let idx = self.funcs.partition_point(|f| f.start_pc <= pc_vaddr);
        if idx == 0 {
            return None;
        }
        let entry = &self.funcs[idx - 1];
        if pc_vaddr >= entry.start_pc && pc_vaddr < entry.end_pc {
            Some(entry.name.as_str())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_go_stripped_gopclntab_and_finds_main_functions() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let bin = root.join("results/staging/go-stripped/app");
        if !bin.exists() {
            return;
        }
        let pcln = GoPclntab::from_elf_file(&bin)
            .expect("parse should succeed")
            .expect("go-stripped must contain .gopclntab");
        assert!(pcln.func_count() > 1500);

        let parse_obj = pcln
            .funcs
            .iter()
            .find(|f| f.name == "main.parseObject")
            .expect("main.parseObject must be recoverable from stripped Go binary");
        assert_eq!(
            pcln.lookup(parse_obj.start_pc + 4),
            Some("main.parseObject")
        );
    }
}
