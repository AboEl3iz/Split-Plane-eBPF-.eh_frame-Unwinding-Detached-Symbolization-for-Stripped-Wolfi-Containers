use anyhow::{Context, Result, bail};
use libbpf_rs::{MapCore, MapFlags, MapMut};
use unwind_common::{ProcVmaTable, as_bytes};
use unwind_table::eh_frame::CompiledUnwindTable;

const MAX_GLOBAL_SHARDS: u32 = 128;

pub struct MapLoader {
    next_shard_id: u32,
    next_table_id: u32,
}

impl MapLoader {
    pub fn new() -> Self {
        Self {
            next_shard_id: 0,
            next_table_id: 1,
        }
    }

    pub fn used_shards(&self) -> u32 {
        self.next_shard_id
    }

    /// Upload a compiled binary's `.eh_frame` shards into `unwind_shards` and its
    /// re-indexed `BinaryShardDir` into `binary_shard_dirs`, returning the allocated `table_id`.
    pub fn upload_unwind_table(
        &mut self,
        dir_map: &mut MapMut<'_>,
        shards_map: &mut MapMut<'_>,
        compiled: &CompiledUnwindTable,
    ) -> Result<u32> {
        let needed = compiled.shards.len() as u32;
        if self.next_shard_id + needed > MAX_GLOBAL_SHARDS {
            bail!(
                "unwind_shards BPF map exhausted: need {needed} shards, used {}/{}",
                self.next_shard_id,
                MAX_GLOBAL_SHARDS
            );
        }

        let table_id = self.next_table_id;
        self.next_table_id += 1;

        let mut dir = compiled.shard_dir;
        for (local_idx, shard) in compiled.shards.iter().enumerate() {
            let global_shard_id = self.next_shard_id;
            self.next_shard_id += 1;

            dir.shards[local_idx].shard_id = global_shard_id;
            shards_map
                .update(&global_shard_id.to_ne_bytes(), as_bytes(shard), MapFlags::ANY)
                .with_context(|| {
                    format!("failed updating unwind_shards[{global_shard_id}] for table_id={table_id}")
                })?;
        }

        dir_map
            .update(&table_id.to_ne_bytes(), as_bytes(&dir), MapFlags::ANY)
            .with_context(|| format!("failed updating binary_shard_dirs[{table_id}]"))?;

        Ok(table_id)
    }

    /// Upload a process's sorted `ProcVmaTable` into `proc_vmas`.
    pub fn upload_proc_vmas(
        proc_vmas_map: &mut MapMut<'_>,
        tgid: u32,
        vmas: &ProcVmaTable,
    ) -> Result<()> {
        proc_vmas_map
            .update(&tgid.to_ne_bytes(), as_bytes(vmas), MapFlags::ANY)
            .with_context(|| format!("failed updating proc_vmas[tgid={tgid}]"))
    }
}
