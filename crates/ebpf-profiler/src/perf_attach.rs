use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, bail};
use libbpf_rs::{Link, ProgramMut};

// Linux UAPI <linux/perf_event.h> constants (x86_64)
const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_COUNT_SW_CPU_CLOCK: u64 = 0;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;

#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64, // bit 10 = freq
    wakeup_events_or_watermark: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
    aux_sample_size: u32,
    __reserved_3: u32,
    sig_data: u64,
    config3: u64,
}

const PERF_ATTR_FLAG_FREQ: u64 = 1 << 10;

pub struct PerfEventAttachments {
    _links: Vec<Link>,
    _fds: Vec<OwnedFd>,
}

/// Parse `/sys/devices/system/cpu/online` (e.g. `0-11` or `0-3,6-7`) into CPU indices.
pub fn parse_online_cpus() -> Result<Vec<i32>> {
    let content = fs::read_to_string("/sys/devices/system/cpu/online")
        .context("failed to read /sys/devices/system/cpu/online")?;
    let mut cpus = Vec::new();
    for part in content.trim().split(',') {
        if let Some((a, b)) = part.split_once('-') {
            let start: i32 = a.parse()?;
            let end: i32 = b.parse()?;
            for c in start..=end {
                cpus.push(c);
            }
        } else if !part.is_empty() {
            cpus.push(part.parse()?);
        }
    }
    if cpus.is_empty() {
        bail!("no online CPUs found");
    }
    Ok(cpus)
}

/// Open `PERF_TYPE_SOFTWARE` / `PERF_COUNT_SW_CPU_CLOCK` at `freq_hz` on either a single
/// specified CPU (`Some(cpu)`) or every online CPU (`None`), and attach the BPF program.
///
/// Using `PERF_COUNT_SW_CPU_CLOCK` (hrtimer hard-IRQ) instead of `PERF_COUNT_HW_CPU_CYCLES`
/// consumes zero hardware PMU counters so `bpftool prog profile` and `perf stat` collect
/// hardware counters simultaneously without PMU multiplexing noise.
pub fn attach_sw_cpu_clock(
    prog: &mut ProgramMut<'_>,
    freq_hz: u64,
    only_cpu: Option<i32>,
) -> Result<PerfEventAttachments> {
    let cpus = match only_cpu {
        Some(c) => vec![c],
        None => parse_online_cpus()?,
    };
    let mut links = Vec::with_capacity(cpus.len());
    let mut fds = Vec::with_capacity(cpus.len());

    let attr = PerfEventAttr {
        type_: PERF_TYPE_SOFTWARE,
        size: std::mem::size_of::<PerfEventAttr>() as u32,
        config: PERF_COUNT_SW_CPU_CLOCK,
        sample_period_or_freq: freq_hz,
        flags: PERF_ATTR_FLAG_FREQ,
        ..Default::default()
    };

    for cpu in cpus {
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const PerfEventAttr,
                -1i32, // all processes on this CPU (filtered in-kernel by cgroup/pid)
                cpu,
                -1i32,
                PERF_FLAG_FD_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!("perf_event_open(SW_CPU_CLOCK, cpu={cpu}, freq={freq_hz}Hz) failed: {err}");
        }
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        let link = prog
            .attach_perf_event(owned_fd.as_raw_fd())
            .with_context(|| format!("failed to attach BPF prog to perf_event fd on cpu={cpu}"))?;
        links.push(link);
        fds.push(owned_fd);
    }

    Ok(PerfEventAttachments {
        _links: links,
        _fds: fds,
    })
}
