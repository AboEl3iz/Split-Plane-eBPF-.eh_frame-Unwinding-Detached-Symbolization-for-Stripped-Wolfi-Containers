#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

/*
 * Baseline Frame-Pointer eBPF Profiler (`bpf_get_stack` with `BPF_F_USER_STACK`).
 *
 * Emits the exact same `struct sample_event` schema as `unwind_eh.bpf.c` (with `mode = 0`),
 * normalized via `proc_vmas`, so offline symbolization and `bpftool prog profile`
 * comparisons are strictly apples-to-apples.
 */

const volatile __u64 target_cgroup_id = 0;
const volatile __u32 target_pid = 0;

struct fp_scratch {
    __u64 ips[MAX_STACK_DEPTH];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct proc_vma_table);
} proc_vmas SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fp_scratch);
} scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

__noinline int lookup_vma_fp(__u32 tgid, __u64 ip, struct vma_entry *out)
{
    if (!out)
        return -1;

    struct proc_vma_table *tbl = bpf_map_lookup_elem(&proc_vmas, &tgid);
    if (!tbl)
        return -1;

    __u32 count = tbl->count;
    if (count == 0 || count > MAX_VMAS_PER_PROC)
        return -1;

    __u32 lo = 0;
    __u32 hi = count;
    int i;

    bpf_for(i, 0, VMA_SEARCH_STEPS) {
        __u32 mid = ((lo + hi) >> 1) & (MAX_VMAS_PER_PROC - 1);
        if (tbl->vmas[mid].vm_start <= ip)
            lo = mid;
        else
            hi = mid;
    }

    lo &= (MAX_VMAS_PER_PROC - 1);
    if (ip >= tbl->vmas[lo].vm_start && ip < tbl->vmas[lo].vm_end) {
        *out = tbl->vmas[lo];
        return 0;
    }
    return -1;
}

SEC("perf_event")
int profile_fp_baseline(struct bpf_perf_event_data *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid  = (__u32)pid_tgid;

    if (tgid == 0)
        return 0;
    if (target_pid != 0 && tgid != target_pid)
        return 0;
    if (target_cgroup_id != 0 && bpf_get_current_cgroup_id() != target_cgroup_id)
        return 0;

    inc_stat(0);

    __u32 zero = 0;
    struct fp_scratch *sc = bpf_map_lookup_elem(&scratch, &zero);
    if (!sc)
        return 0;

    long bytes = bpf_get_stack(ctx, sc->ips, sizeof(sc->ips), BPF_F_USER_STACK);
    if (bytes <= 0)
        return 0;

    __u32 nframes = (__u32)bytes / sizeof(__u64);
    if (nframes > MAX_STACK_DEPTH)
        nframes = MAX_STACK_DEPTH;

    struct sample_event *ev = bpf_ringbuf_reserve(&rb, sizeof(*ev), 0);
    if (!ev) {
        inc_stat(1);
        return 0;
    }

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = tgid;
    ev->tid = tid;
    ev->depth = 0;
    ev->stop_reason = STOP_REACHED_ROOT;
    ev->mode = 0; /* FP baseline */

    int i;
    bpf_for(i, 0, MAX_STACK_DEPTH) {
        if (i < 0 || (__u32)i >= nframes || i >= MAX_STACK_DEPTH)
            break;
        __u64 raw_ip = sc->ips[i];
        if (raw_ip == 0 || raw_ip >= USER_ADDR_MAX)
            break;
        __u64 adj_ip = (i > 0) ? (raw_ip - 1) : raw_ip;
        struct vma_entry vma = {};
        if (lookup_vma_fp(tgid, adj_ip, &vma) != 0) {
            ev->stop_reason = STOP_VMA_NOT_FOUND;
            break;
        }
        ev->frames[i].elf_vaddr = adj_ip - vma.load_bias;
        ev->frames[i].binary_id = vma.binary_id;
        ev->frames[i]._pad = 0;
        ev->depth = (__u8)(i + 1);
    }

    __u32 sr_idx = 2 + (ev->stop_reason & 0x0f);
    if (sr_idx < 16)
        inc_stat(sr_idx);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
