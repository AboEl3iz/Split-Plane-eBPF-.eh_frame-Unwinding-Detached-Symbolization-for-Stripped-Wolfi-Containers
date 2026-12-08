mod map_loader;
mod perf_attach;
mod proc_tracker;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{AsRawLibbpf, MapCore, RingBufferBuilder};
use serde::Serialize;
use unwind_common::{MAX_STACK_DEPTH, SampleEvent, UnwindStopReason};

use crate::map_loader::MapLoader;
use crate::perf_attach::attach_sw_cpu_clock;
use crate::proc_tracker::{
    BinaryRecord, ProcTracker, list_cgroup_pids, resolve_cgroup_id, resolve_container_pid,
    resolve_pid_cgroup,
};

mod eh_skel {
    include!(concat!(env!("OUT_DIR"), "/unwind_eh.skel.rs"));
}

mod fp_skel {
    include!(concat!(env!("OUT_DIR"), "/unwind_fp.skel.rs"));
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfilerMode {
    Eh,
    Fp,
}

#[derive(Debug, Parser)]
#[command(
    name = "ebpf-profiler",
    about = "Split-plane eBPF .eh_frame & FP profiler for stripped Wolfi distroless containers"
)]
struct Cli {
    /// Unwinder mode: `eh` (.eh_frame + bpf_for) or `fp` (bpf_get_stack baseline)
    #[arg(long, value_enum, default_value_t = ProfilerMode::Eh)]
    mode: ProfilerMode,

    /// Target Docker container name or ID (resolves host PID & cgroup v2 ID automatically)
    #[arg(long)]
    container: Option<String>,

    /// Target host PID (TGID)
    #[arg(long)]
    pid: Option<u32>,

    /// Target cgroup v2 directory path (e.g. /sys/fs/cgroup/system.slice/docker-....scope)
    #[arg(long)]
    cgroup_path: Option<PathBuf>,

    /// Sampling frequency in Hz (PERF_COUNT_SW_CPU_CLOCK)
    #[arg(long, default_value_t = 97)]
    freq: u64,

    /// Attach perf_event to a single CPU core only (avoids idle-core noise in bpftool prog profile)
    #[arg(long)]
    cpu: Option<i32>,

    /// Profiling duration in seconds
    #[arg(long, default_value_t = 15)]
    duration: u64,

    /// Optional readiness delay in ms before initial /proc/<pid>/maps scan
    #[arg(long, default_value_t = 0)]
    ready_delay_ms: u64,

    /// Output JSON trace file path
    #[arg(long, default_value = "results/raw-samples.json")]
    out: PathBuf,

    /// Directory to cache container ELF binaries for offline symbolization (Wolfi libc / Go)
    #[arg(long)]
    cache_binaries: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct FrameRecord {
    binary_id: u32,
    elf_vaddr: u64,
}

#[derive(Debug, Serialize)]
struct SampleRecord {
    pid: u32,
    tid: u32,
    depth: u8,
    stop_reason: String,
    frames: Vec<FrameRecord>,
}

#[derive(Debug, Serialize)]
struct TraceOutput {
    mode: String,
    freq_hz: u64,
    duration_s: u64,
    prog_id: u32,
    target_pid: u32,
    target_cgroup_id: u64,
    total_samples: usize,
    dropped_samples: u64,
    lazy_rescans: u64,
    avg_depth: f64,
    p50_depth: u8,
    p95_depth: u8,
    stop_reasons: HashMap<String, usize>,
    binaries: Vec<BinaryRecord>,
    samples: Vec<SampleRecord>,
}

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_sigint(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

fn read_bpf_prog_id(prog: &libbpf_rs::ProgramMut<'_>) -> u32 {
    unsafe {
        let fd = libbpf_rs::libbpf_sys::bpf_program__fd(prog.as_libbpf_object().as_ptr());
        if fd < 0 {
            return 0;
        }
        let mut info: libbpf_rs::libbpf_sys::bpf_prog_info = std::mem::zeroed();
        let mut len = std::mem::size_of::<libbpf_rs::libbpf_sys::bpf_prog_info>() as u32;
        if libbpf_rs::libbpf_sys::bpf_obj_get_info_by_fd(
            fd,
            (&mut info as *mut libbpf_rs::libbpf_sys::bpf_prog_info).cast(),
            &mut len,
        ) == 0
        {
            info.id
        } else {
            0
        }
    }
}

fn sum_percpu_stat(map: &libbpf_rs::MapMut<'_>, idx: u32) -> u64 {
    let Ok(Some(vals)) = map.lookup_percpu(&idx.to_ne_bytes(), libbpf_rs::MapFlags::ANY) else {
        return 0;
    };
    vals.iter()
        .filter_map(|bytes| {
            if bytes.len() >= 8 {
                Some(u64::from_ne_bytes(bytes[0..8].try_into().ok()?))
            } else {
                None
            }
        })
        .sum()
}

fn decode_sample(data: &[u8]) -> Option<SampleEvent> {
    if data.len() < std::mem::size_of::<SampleEvent>() {
        return None;
    }
    let mut ev = MaybeUninit::<SampleEvent>::uninit();
    unsafe {
        std::ptr::copy_nonoverlapping(
            data.as_ptr(),
            ev.as_mut_ptr().cast::<u8>(),
            std::mem::size_of::<SampleEvent>(),
        );
        Some(ev.assume_init())
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    unsafe {
        libc::signal(libc::SIGINT, handle_sigint as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_sigint as *const () as libc::sighandler_t);
    }

    if cli.ready_delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(cli.ready_delay_ms));
    }

    // Resolve target PID(s) and cgroup v2 ID
    let mut filter_pid: u32 = 0;
    let mut filter_cgroup_id: u64 = 0;
    let mut initial_pids: Vec<u32> = Vec::new();

    if let Some(ref container) = cli.container {
        let pid = resolve_container_pid(container)?;
        let (cg_path, cg_id) = resolve_pid_cgroup(pid)?;
        filter_cgroup_id = cg_id;
        initial_pids = list_cgroup_pids(&cg_path).unwrap_or_else(|_| vec![pid]);
        if !initial_pids.contains(&pid) {
            initial_pids.push(pid);
        }
        eprintln!(
            "[ebpf-profiler] container={container} host_pid={pid} cgroup_id={cg_id} ({})",
            cg_path.display()
        );
    } else if let Some(ref cg_path) = cli.cgroup_path {
        filter_cgroup_id = resolve_cgroup_id(cg_path)?;
        initial_pids = list_cgroup_pids(cg_path)?;
        eprintln!(
            "[ebpf-profiler] cgroup_id={filter_cgroup_id} ({}) pids={:?}",
            cg_path.display(),
            initial_pids
        );
    } else if let Some(pid) = cli.pid {
        filter_pid = pid;
        initial_pids.push(pid);
        eprintln!("[ebpf-profiler] target_pid={pid}");
    } else {
        bail!("must specify one of --container, --cgroup-path, or --pid");
    }

    let mut tracker = ProcTracker::new(cli.cache_binaries.clone())?;
    let collected: Rc<RefCell<Vec<SampleRecord>>> = Rc::new(RefCell::new(Vec::with_capacity(4096)));
    let pending_rescans: Rc<RefCell<Vec<u32>>> = Rc::new(RefCell::new(Vec::new()));
    let stop_counts: Rc<RefCell<HashMap<String, usize>>> = Rc::new(RefCell::new(HashMap::new()));

    let (prog_id, dropped_samples) = match cli.mode {
        ProfilerMode::Eh => {
            let mut open_obj = MaybeUninit::uninit();
            let mut open_skel = eh_skel::UnwindEhSkelBuilder::default()
                .open(&mut open_obj)
                .context("failed to open unwind_eh BPF skeleton")?;

            if let Some(rodata) = open_skel.maps.rodata_data.as_deref_mut() {
                rodata.target_cgroup_id = filter_cgroup_id;
                rodata.target_pid = filter_pid;
            }

            let mut skel = open_skel
                .load()
                .context("BPF verifier failed loading unwind_eh.bpf.c")?;
            let prog_id = read_bpf_prog_id(&skel.progs.profile_eh_frame);

            let mut loader = MapLoader::new();
            for &pid in &initial_pids {
                let n = tracker.sync_pid(
                    pid,
                    &mut skel.maps.proc_vmas,
                    Some((
                        &mut loader,
                        &mut skel.maps.binary_shard_dirs,
                        &mut skel.maps.unwind_shards,
                    )),
                )?;
                eprintln!(
                    "[ebpf-profiler] loaded {n} exec VMAs for pid={pid} (total shards used: {})",
                    loader.used_shards()
                );
            }

            let _attachments = attach_sw_cpu_clock(&mut skel.progs.profile_eh_frame, cli.freq, cli.cpu)?;
            println!("BPF_PROG_ID={prog_id}");
            io::stdout().flush().ok();

            let samples_cb = Rc::clone(&collected);
            let rescans_cb = Rc::clone(&pending_rescans);
            let stops_cb = Rc::clone(&stop_counts);

            let mut rb_builder = RingBufferBuilder::new();
            rb_builder.add(&skel.maps.rb, move |data: &[u8]| {
                if let Some(ev) = decode_sample(data) {
                    let sr = UnwindStopReason::from_u8(ev.stop_reason);
                    let sr_name = format!("{sr:?}");
                    *stops_cb.borrow_mut().entry(sr_name.clone()).or_insert(0) += 1;
                    if sr == UnwindStopReason::VmaNotFound {
                        rescans_cb.borrow_mut().push(ev.pid);
                    }
                    let depth = (ev.depth as usize).min(MAX_STACK_DEPTH);
                    let frames = ev.frames[..depth]
                        .iter()
                        .map(|f| FrameRecord {
                            binary_id: f.binary_id,
                            elf_vaddr: f.elf_vaddr,
                        })
                        .collect();
                    samples_cb.borrow_mut().push(SampleRecord {
                        pid: ev.pid,
                        tid: ev.tid,
                        depth: ev.depth,
                        stop_reason: sr_name,
                        frames,
                    });
                }
                0
            })?;
            let rb = rb_builder.build()?;

            let start = Instant::now();
            let dur = Duration::from_secs(cli.duration);
            while RUNNING.load(Ordering::SeqCst) && start.elapsed() < dur {
                let _ = rb.poll(Duration::from_millis(50));
                let pids_to_rescan: Vec<u32> = pending_rescans.borrow_mut().drain(..).collect();
                for pid in pids_to_rescan {
                    tracker.maybe_lazy_rescan(
                        pid,
                        &mut skel.maps.proc_vmas,
                        Some((
                            &mut loader,
                            &mut skel.maps.binary_shard_dirs,
                            &mut skel.maps.unwind_shards,
                        )),
                    );
                }
            }
            let _ = rb.consume();
            let dropped = sum_percpu_stat(&skel.maps.stats, 1);
            (prog_id, dropped)
        }
        ProfilerMode::Fp => {
            let mut open_obj = MaybeUninit::uninit();
            let mut open_skel = fp_skel::UnwindFpSkelBuilder::default()
                .open(&mut open_obj)
                .context("failed to open unwind_fp BPF skeleton")?;

            if let Some(rodata) = open_skel.maps.rodata_data.as_deref_mut() {
                rodata.target_cgroup_id = filter_cgroup_id;
                rodata.target_pid = filter_pid;
            }

            let mut skel = open_skel
                .load()
                .context("BPF verifier failed loading unwind_fp.bpf.c")?;
            let prog_id = read_bpf_prog_id(&skel.progs.profile_fp_baseline);

            for &pid in &initial_pids {
                let n = tracker.sync_pid(pid, &mut skel.maps.proc_vmas, None)?;
                eprintln!("[ebpf-profiler] loaded {n} exec VMAs for pid={pid} (FP mode)");
            }

            let _attachments = attach_sw_cpu_clock(&mut skel.progs.profile_fp_baseline, cli.freq, cli.cpu)?;
            println!("BPF_PROG_ID={prog_id}");
            io::stdout().flush().ok();

            let samples_cb = Rc::clone(&collected);
            let rescans_cb = Rc::clone(&pending_rescans);
            let stops_cb = Rc::clone(&stop_counts);

            let mut rb_builder = RingBufferBuilder::new();
            rb_builder.add(&skel.maps.rb, move |data: &[u8]| {
                if let Some(ev) = decode_sample(data) {
                    let sr = UnwindStopReason::from_u8(ev.stop_reason);
                    let sr_name = format!("{sr:?}");
                    *stops_cb.borrow_mut().entry(sr_name.clone()).or_insert(0) += 1;
                    if sr == UnwindStopReason::VmaNotFound {
                        rescans_cb.borrow_mut().push(ev.pid);
                    }
                    let depth = (ev.depth as usize).min(MAX_STACK_DEPTH);
                    let frames = ev.frames[..depth]
                        .iter()
                        .map(|f| FrameRecord {
                            binary_id: f.binary_id,
                            elf_vaddr: f.elf_vaddr,
                        })
                        .collect();
                    samples_cb.borrow_mut().push(SampleRecord {
                        pid: ev.pid,
                        tid: ev.tid,
                        depth: ev.depth,
                        stop_reason: sr_name,
                        frames,
                    });
                }
                0
            })?;
            let rb = rb_builder.build()?;

            let start = Instant::now();
            let dur = Duration::from_secs(cli.duration);
            while RUNNING.load(Ordering::SeqCst) && start.elapsed() < dur {
                let _ = rb.poll(Duration::from_millis(50));
                let pids_to_rescan: Vec<u32> = pending_rescans.borrow_mut().drain(..).collect();
                for pid in pids_to_rescan {
                    tracker.maybe_lazy_rescan(pid, &mut skel.maps.proc_vmas, None);
                }
            }
            let _ = rb.consume();
            let dropped = sum_percpu_stat(&skel.maps.stats, 1);
            (prog_id, dropped)
        }
    };

    let samples = Rc::try_unwrap(collected).unwrap().into_inner();
    let stop_reasons = Rc::try_unwrap(stop_counts).unwrap().into_inner();
    let total_samples = samples.len();

    let mut depths: Vec<u8> = samples.iter().map(|s| s.depth).collect();
    depths.sort_unstable();
    let avg_depth = if total_samples > 0 {
        depths.iter().map(|&d| d as f64).sum::<f64>() / (total_samples as f64)
    } else {
        0.0
    };
    let p50_depth = depths.get(total_samples / 2).copied().unwrap_or(0);
    let p95_depth = depths
        .get((total_samples * 95) / 100)
        .copied()
        .unwrap_or(0);

    let output = TraceOutput {
        mode: match cli.mode {
            ProfilerMode::Eh => "eh".to_string(),
            ProfilerMode::Fp => "fp".to_string(),
        },
        freq_hz: cli.freq,
        duration_s: cli.duration,
        prog_id,
        target_pid: filter_pid,
        target_cgroup_id: filter_cgroup_id,
        total_samples,
        dropped_samples,
        lazy_rescans: tracker.lazy_rescan_count,
        avg_depth,
        p50_depth,
        p95_depth,
        stop_reasons: stop_reasons.clone(),
        binaries: tracker.records,
        samples,
    };

    if let Some(parent) = cli.out.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(&output)?;
    fs::write(&cli.out, json)?;

    eprintln!(
        "[ebpf-profiler] DONE mode={:?} samples={} dropped={} avg_depth={:.2} p50={} p95={} lazy_rescans={} stops={:?} -> {}",
        cli.mode,
        total_samples,
        dropped_samples,
        avg_depth,
        p50_depth,
        p95_depth,
        tracker.lazy_rescan_count,
        stop_reasons,
        cli.out.display()
    );

    Ok(())
}
