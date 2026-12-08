use std::collections::HashMap;
use std::path::{Path, PathBuf};

use blazesym::symbolize::source::{Elf, Source};
use blazesym::symbolize::{Input, Symbolized, Symbolizer};
use object::Object;
use serde::Deserialize;

use crate::debuginfod::DebuginfodClient;
use crate::gopclntab::GoPclntab;

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct BinaryRecord {
    pub binary_id: u32,
    pub id_kind: String,
    pub id_value: String,
    pub debuginfod_build_id: Option<String>,
    pub proc_path: String,
    pub cached_elf_path: Option<String>,
    pub strategy: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedSymbol {
    pub name: String,
    pub file_line: Option<String>,
    pub is_inlined: bool,
    pub source_kind: &'static str,
}

enum BinarySymbolBackend {
    Vdso,
    DebuginfodElf(PathBuf),
    GoPclntab(GoPclntab),
    CachedElf(PathBuf),
    Unknown(String),
}

pub struct SymbolEngine {
    blaze: Symbolizer,
    backends: HashMap<u32, BinarySymbolBackend>,
    cache: HashMap<(u32, u64), Vec<ResolvedSymbol>>,
    include_lines: bool,
}

fn elf_has_symtab_or_debug(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(obj) = object::File::parse(bytes.as_slice()) else {
        return false;
    };
    obj.section_by_name(".symtab").is_some() || obj.section_by_name(".debug_info").is_some()
}

fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}

impl SymbolEngine {
    pub fn new(
        binaries: &[BinaryRecord],
        debuginfod: &mut Option<DebuginfodClient>,
        include_lines: bool,
    ) -> Self {
        let blaze = Symbolizer::builder()
            .enable_code_info(true)
            .enable_inlined_fns(true)
            .enable_demangling(true)
            .build();

        let mut backends = HashMap::new();
        for b in binaries {
            if b.id_kind == "vdso" || b.proc_path == "[vdso]" {
                backends.insert(b.binary_id, BinarySymbolBackend::Vdso);
                continue;
            }

            // Priority 1: Detached `.debug` from debuginfod via GNU Build-ID (C, Rust, go-split-debug)
            if let (Some(client), Some(bid)) = (debuginfod.as_mut(), b.debuginfod_build_id.as_deref())
                && let Some(dbg_path) = client.fetch_debuginfo(bid)
            {
                eprintln!(
                    "[symbolizer] binary_id={} ({}) -> debuginfod ({})",
                    b.binary_id,
                    basename(&b.proc_path),
                    dbg_path.display()
                );
                backends.insert(b.binary_id, BinarySymbolBackend::DebuginfodElf(dbg_path));
                continue;
            }

            // Priority 2: Cached container ELF (Wolfi libc.so.6 with .symtab, or go-stripped .gopclntab)
            if let Some(ref cached) = b.cached_elf_path {
                let p = PathBuf::from(cached);
                if p.exists() {
                    if !elf_has_symtab_or_debug(&p)
                        && let Ok(Some(pcln)) = GoPclntab::from_elf_file(&p)
                    {
                        eprintln!(
                            "[symbolizer] binary_id={} ({}) -> .gopclntab ({} funcs recovered from stripped Go binary!)",
                            b.binary_id,
                            basename(&b.proc_path),
                            pcln.func_count()
                        );
                        backends.insert(b.binary_id, BinarySymbolBackend::GoPclntab(pcln));
                        continue;
                    }
                    eprintln!(
                        "[symbolizer] binary_id={} ({}) -> cached ELF ({})",
                        b.binary_id,
                        basename(&b.proc_path),
                        p.display()
                    );
                    backends.insert(b.binary_id, BinarySymbolBackend::CachedElf(p));
                    continue;
                }
            }

            backends.insert(
                b.binary_id,
                BinarySymbolBackend::Unknown(basename(&b.proc_path)),
            );
        }

        Self {
            blaze,
            backends,
            cache: HashMap::new(),
            include_lines,
        }
    }

    /// Resolve `(binary_id, elf_vaddr)` to a list of frames ordered **outermost -> innermost**
    /// (so appending them as we walk root -> leaf gives the exact Brendan Gregg FlameGraph order!).
    pub fn resolve(&mut self, binary_id: u32, elf_vaddr: u64) -> Vec<ResolvedSymbol> {
        if let Some(hit) = self.cache.get(&(binary_id, elf_vaddr)) {
            return hit.clone();
        }

        let resolved = match self.backends.get(&binary_id) {
            Some(BinarySymbolBackend::Vdso) => vec![ResolvedSymbol {
                name: "[vdso]".to_string(),
                file_line: None,
                is_inlined: false,
                source_kind: "vdso",
            }],
            Some(BinarySymbolBackend::GoPclntab(pcln)) => match pcln.lookup(elf_vaddr) {
                Some(name) => vec![ResolvedSymbol {
                    name: name.to_string(),
                    file_line: None,
                    is_inlined: false,
                    source_kind: "gopclntab",
                }],
                None => vec![ResolvedSymbol {
                    name: format!("[unknown] go+{elf_vaddr:#x}"),
                    file_line: None,
                    is_inlined: false,
                    source_kind: "unknown",
                }],
            },
            Some(BinarySymbolBackend::DebuginfodElf(path)) => {
                self.resolve_with_blazesym(path, elf_vaddr, "debuginfod")
            }
            Some(BinarySymbolBackend::CachedElf(path)) => {
                self.resolve_with_blazesym(path, elf_vaddr, "cached-elf")
            }
            Some(BinarySymbolBackend::Unknown(name)) => vec![ResolvedSymbol {
                name: format!("[unknown] {name}+{elf_vaddr:#x}"),
                file_line: None,
                is_inlined: false,
                source_kind: "unknown",
            }],
            None => vec![ResolvedSymbol {
                name: format!("[unknown] bin{binary_id}+{elf_vaddr:#x}"),
                file_line: None,
                is_inlined: false,
                source_kind: "unknown",
            }],
        };

        self.cache.insert((binary_id, elf_vaddr), resolved.clone());
        resolved
    }

    fn resolve_with_blazesym(
        &self,
        elf_path: &Path,
        elf_vaddr: u64,
        source_kind: &'static str,
    ) -> Vec<ResolvedSymbol> {
        let src = Source::Elf(Elf::new(elf_path));
        let Ok(Symbolized::Sym(sym)) = self
            .blaze
            .symbolize_single(&src, Input::VirtOffset(elf_vaddr))
        else {
            return vec![ResolvedSymbol {
                name: format!("[unknown] {}+{elf_vaddr:#x}", basename(&elf_path.to_string_lossy())),
                file_line: None,
                is_inlined: false,
                source_kind: "unknown",
            }];
        };

        // In blazesym, `sym.name` is the outermost (concrete) function, while `sym.inlined`
        // contains inlined callees ordered from innermost to outermost or outermost to innermost;
        // in blazesym 0.2, `sym.inlined` is ordered innermost-first? Wait: blazesym iterates DWARF
        // frames from innermost -> outermost, sets `sym` to the outermost concrete function and
        // stores `inlined` in call order (outermost inline -> innermost inline) when reversed.
        // We emit `sym` first (concrete caller), followed by each inlined callee.
        let mut out = Vec::with_capacity(1 + sym.inlined.len());
        let outer_loc = sym.code_info.as_ref().map(|ci| {
            let file = ci.file.to_string_lossy();
            match (self.include_lines, ci.line) {
                (true, Some(l)) => format!("{file}:{l}"),
                _ => file.into_owned(),
            }
        });

        out.push(ResolvedSymbol {
            name: sym.name.into_owned(),
            file_line: outer_loc,
            is_inlined: false,
            source_kind,
        });

        for inl in sym.inlined.iter() {
            let loc = inl.code_info.as_ref().map(|ci| {
                let file = ci.file.to_string_lossy();
                match (self.include_lines, ci.line) {
                    (true, Some(l)) => format!("{file}:{l}"),
                    _ => file.into_owned(),
                }
            });
            out.push(ResolvedSymbol {
                name: format!("{} [inlined]", inl.name),
                file_line: loc,
                is_inlined: true,
                source_kind,
            });
        }

        out
    }
}
