use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use libbpf_rs::MapMut;
use serde::Serialize;
use unwind_common::{
    MAX_VMAS_PER_PROC, ProcVmaTable, VMA_FLAG_ALLOW_STACK_SWITCH, VmaEntry, VmaUnwindStrategy,
};
use unwind_table::analyze_elf_file;

use crate::map_loader::MapLoader;

pub const VDSO_BINARY_ID: u32 = 0xffff_fffe;
const LAZY_RESCAN_COOLDOWN: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Serialize)]
pub struct BinaryRecord {
    pub binary_id: u32,
    pub id_kind: String,
    pub id_value: String,
    pub debuginfod_build_id: Option<String>,
    pub proc_path: String,
    pub cached_elf_path: Option<String>,
    pub strategy: String,
    pub table_id: u32,
    pub fde_count: usize,
    pub raw_rows: usize,
    pub coalesced_rows: usize,
    pub shard_count: usize,
    pub supported_pct: f64,
}

#[derive(Debug)]
struct ParsedMapLine {
    vm_start: u64,
    vm_end: u64,
    vm_pgoff: u64,
    pathname: String,
}

fn parse_exec_maps(tgid: u32) -> Result<Vec<ParsedMapLine>> {
    let maps_path = format!("/proc/{tgid}/maps");
    let content = fs::read_to_string(&maps_path)
        .with_context(|| format!("failed to read {maps_path}"))?;

    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        if !perms.contains('x') {
            continue;
        }
        let Some(offset_hex) = parts.next() else { continue };
        let _dev = parts.next();
        let _inode = parts.next();
        let pathname = parts.collect::<Vec<_>>().join(" ");

        let Some((s_hex, e_hex)) = range.split_once('-') else {
            continue;
        };
        let Ok(vm_start) = u64::from_str_radix(s_hex, 16) else {
            continue;
        };
        let Ok(vm_end) = u64::from_str_radix(e_hex, 16) else {
            continue;
        };
        let Ok(vm_pgoff) = u64::from_str_radix(offset_hex, 16) else {
            continue;
        };

        out.push(ParsedMapLine {
            vm_start,
            vm_end,
            vm_pgoff,
            pathname,
        });
    }
    Ok(out)
}

/// Resolve a Docker container name or ID to its host root-namespace PID.
pub fn resolve_container_pid(container: &str) -> Result<u32> {
    let out = Command::new("docker")
        .args(["inspect", "-f", "{{.State.Pid}}", container])
        .output()
        .with_context(|| format!("failed running `docker inspect` for {container}"))?;
    if !out.status.success() {
        bail!(
            "docker inspect {container} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let pid: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .context("invalid PID from docker inspect")?;
    if pid == 0 {
        bail!("container {container} is not running (State.Pid == 0)");
    }
    Ok(pid)
}

/// Resolve a host PID's cgroup v2 directory path and kernel cgroup inode ID
/// (matches `bpf_get_current_cgroup_id()`).
pub fn resolve_pid_cgroup(pid: u32) -> Result<(PathBuf, u64)> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .with_context(|| format!("failed to read /proc/{pid}/cgroup"))?;
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let full = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
            let meta = fs::metadata(&full)
                .with_context(|| format!("failed to stat cgroup path {}", full.display()))?;
            return Ok((full, meta.ino()));
        }
    }
    bail!("no cgroup v2 (`0::`) entry found in /proc/{pid}/cgroup");
}

pub fn resolve_cgroup_id(cgroup_path: &Path) -> Result<u64> {
    let meta = fs::metadata(cgroup_path)
        .with_context(|| format!("failed to stat cgroup path {}", cgroup_path.display()))?;
    Ok(meta.ino())
}

pub fn list_cgroup_pids(cgroup_path: &Path) -> Result<Vec<u32>> {
    let procs = fs::read_to_string(cgroup_path.join("cgroup.procs"))
        .with_context(|| format!("failed reading {}/cgroup.procs", cgroup_path.display()))?;
    let mut pids = Vec::new();
    for line in procs.lines() {
        if let Ok(pid) = line.trim().parse::<u32>() {
            pids.push(pid);
        }
    }
    Ok(pids)
}

pub struct ProcTracker {
    next_binary_id: u32,
    /// Deduplicate binaries across processes/VMAs by kernel `(dev, ino)` of the mapped ELF.
    inode_cache: HashMap<(u64, u64), (BinaryRecord, unwind_table::elf_meta::ElfMetadata)>,
    pub records: Vec<BinaryRecord>,
    last_rescan: HashMap<u32, Instant>,
    pub lazy_rescan_count: u64,
    cache_binaries_dir: Option<PathBuf>,
}

impl ProcTracker {
    pub fn new(cache_binaries_dir: Option<PathBuf>) -> Result<Self> {
        if let Some(ref dir) = cache_binaries_dir {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed creating binary cache dir {}", dir.display()))?;
        }
        let records = vec![BinaryRecord {
            binary_id: VDSO_BINARY_ID,
            id_kind: "vdso".to_string(),
            id_value: "[vdso]".to_string(),
            debuginfod_build_id: None,
            proc_path: "[vdso]".to_string(),
            cached_elf_path: None,
            strategy: "vdso".to_string(),
            table_id: 0,
            fde_count: 0,
            raw_rows: 0,
            coalesced_rows: 0,
            shard_count: 0,
            supported_pct: 100.0,
        }];
        Ok(Self {
            next_binary_id: 1,
            inode_cache: HashMap::new(),
            records,
            last_rescan: HashMap::new(),
            lazy_rescan_count: 0,
            cache_binaries_dir,
        })
    }

    /// Scan `/proc/<tgid>/maps`, extract ELF binaries via `/proc/<tgid>/map_files/<start>-<end>`,
    /// upload any new `.eh_frame` tables (when `eh_maps` is `Some`), and upload `proc_vmas`.
    pub fn sync_pid(
        &mut self,
        tgid: u32,
        proc_vmas_map: &mut MapMut<'_>,
        mut eh_maps: Option<(&mut MapLoader, &mut MapMut<'_>, &mut MapMut<'_>)>,
    ) -> Result<usize> {
        let lines = parse_exec_maps(tgid)?;
        let mut entries: Vec<VmaEntry> = Vec::new();

        for m in lines {
            if m.pathname == "[vdso]" {
                entries.push(VmaEntry {
                    vm_start: m.vm_start,
                    vm_end: m.vm_end,
                    load_bias: m.vm_start,
                    table_id: 0,
                    binary_id: VDSO_BINARY_ID,
                    strategy: VmaUnwindStrategy::Vdso as u8,
                    flags: 0,
                    _pad: [0; 6],
                });
                continue;
            }
            if m.pathname.is_empty() || m.pathname.starts_with('[') {
                // Anonymous JIT / [vsyscall] / etc.
                continue;
            }

            // Prefer /proc/<tgid>/map_files/<start>-<end> (direct inode across container mount ns!)
            let map_file = PathBuf::from(format!(
                "/proc/{tgid}/map_files/{:x}-{:x}",
                m.vm_start, m.vm_end
            ));
            let elf_open_path = if map_file.exists() {
                map_file
            } else {
                let cleaned = m.pathname.strip_suffix(" (deleted)").unwrap_or(&m.pathname);
                PathBuf::from(format!("/proc/{tgid}/root")).join(cleaned.trim_start_matches('/'))
            };

            let Ok(fs_meta) = fs::metadata(&elf_open_path) else {
                continue;
            };
            let inode_key = (fs_meta.dev(), fs_meta.ino());

            let (rec, elf_meta) = if let Some(cached) = self.inode_cache.get(&inode_key) {
                cached.clone()
            } else {
                let analyzed = match analyze_elf_file(&elf_open_path) {
                    Ok(a) => a,
                    Err(err) => {
                        eprintln!(
                            "[proc_tracker] skipping non-ELF or unreadable VMA {} ({}): {err}",
                            m.pathname,
                            elf_open_path.display()
                        );
                        continue;
                    }
                };

                let binary_id = self.next_binary_id;
                self.next_binary_id += 1;

                let mut table_id = 0u32;
                let strategy = analyzed.meta.default_strategy;
                if strategy == VmaUnwindStrategy::EhFrame
                    && let Some((ref mut loader, ref mut dir_map, ref mut shards_map)) = eh_maps
                    && !analyzed.unwind.shards.is_empty()
                {
                    table_id = loader.upload_unwind_table(dir_map, shards_map, &analyzed.unwind)?;
                }

                // Optionally cache a copy of the container ELF for offline symbolization
                // (crucial for Wolfi libc.so.6 which has .symtab but no debuginfod Build-ID,
                // and for go-stripped which symbolizes directly from .gopclntab!).
                let cached_elf_path = if let Some(ref cache_dir) = self.cache_binaries_dir {
                    let safe_id: String = analyzed
                        .meta
                        .binary_id
                        .as_str()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .take(48)
                        .collect();
                    let dst = cache_dir.join(format!("bin{binary_id}_{safe_id}.elf"));
                    if !dst.exists() {
                        let _ = fs::copy(&elf_open_path, &dst);
                    }
                    Some(dst.to_string_lossy().to_string())
                } else {
                    None
                };

                let rec = BinaryRecord {
                    binary_id,
                    id_kind: analyzed.meta.binary_id.kind().to_string(),
                    id_value: analyzed.meta.binary_id.as_str().to_string(),
                    debuginfod_build_id: analyzed
                        .meta
                        .binary_id
                        .debuginfod_build_id()
                        .map(|s| s.to_string()),
                    proc_path: m.pathname.clone(),
                    cached_elf_path,
                    strategy: format!("{strategy:?}"),
                    table_id,
                    fde_count: analyzed.unwind.stats.fde_count,
                    raw_rows: analyzed.unwind.stats.raw_rows,
                    coalesced_rows: analyzed.unwind.stats.coalesced_rows,
                    shard_count: analyzed.unwind.stats.shard_count,
                    supported_pct: analyzed.unwind.stats.supported_pct(),
                };
                self.records.push(rec.clone());
                self.inode_cache
                    .insert(inode_key, (rec.clone(), analyzed.meta.clone()));
                (rec, analyzed.meta)
            };

            let load_bias = elf_meta.compute_load_bias(m.vm_start, m.vm_pgoff);
            let flags = if elf_meta.has_gopclntab {
                VMA_FLAG_ALLOW_STACK_SWITCH
            } else {
                0
            };

            entries.push(VmaEntry {
                vm_start: m.vm_start,
                vm_end: m.vm_end,
                load_bias,
                table_id: rec.table_id,
                binary_id: rec.binary_id,
                strategy: elf_meta.default_strategy as u8,
                flags,
                _pad: [0; 6],
            });
        }

        entries.sort_by_key(|v| v.vm_start);
        entries.truncate(MAX_VMAS_PER_PROC);

        let mut tbl = ProcVmaTable {
            count: entries.len() as u32,
            ..Default::default()
        };
        for (i, v) in entries.iter().enumerate() {
            tbl.vmas[i] = *v;
        }
        MapLoader::upload_proc_vmas(proc_vmas_map, tgid, &tbl)?;
        self.last_rescan.insert(tgid, Instant::now());
        Ok(entries.len())
    }

    /// Parca / OTel-style Lazy VMA Rescan: rate-limited per `tgid` whenever eBPF
    /// reports `STOP_VMA_NOT_FOUND` (handles `ld-linux` / `dlopen` mappings discovered after startup).
    pub fn maybe_lazy_rescan(
        &mut self,
        tgid: u32,
        proc_vmas_map: &mut MapMut<'_>,
        eh_maps: Option<(&mut MapLoader, &mut MapMut<'_>, &mut MapMut<'_>)>,
    ) {
        if let Some(prev) = self.last_rescan.get(&tgid)
            && prev.elapsed() < LAZY_RESCAN_COOLDOWN
        {
            return;
        }
        self.last_rescan.insert(tgid, Instant::now());
        if self.sync_pid(tgid, proc_vmas_map, eh_maps).is_ok() {
            self.lazy_rescan_count += 1;
        }
    }
}
