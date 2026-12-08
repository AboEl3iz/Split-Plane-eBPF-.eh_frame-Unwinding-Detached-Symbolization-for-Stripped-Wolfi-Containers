#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "common.h"

/*
 * Split-Plane .eh_frame eBPF Unwinder (x86_64, Linux 6.4+ open-coded iterator `bpf_for`).
 *
 * Verifier design highlights:
 * - `lookup_vma` and `lookup_unwind_row` are GLOBAL (`__noinline`, non-static) BPF subprogs:
 *   each is verified independently ONCE with zero state explosion into the outer `bpf_for` loop.
 * - Checking `if (count == 0 || count > MAX) return -1;` (instead of clamping `count = MAX`)
 *   prevents the verifier from creating an exact-constant `hi = 4096` branch that would explore
 *   2^12 = 4,096 constant paths.
 * - Attached to PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK @ 97 Hz (zero HW PMU conflict).
 */

const volatile __u64 target_cgroup_id = 0;
const volatile __u32 target_pid = 0;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct proc_vma_table);
} proc_vmas SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, struct binary_shard_dir);
} binary_shard_dirs SEC(".maps");

/* 128 shards * 64 KiB = 8 MiB -> capacity for 524,288 coalesced unwind rows */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 128);
    __type(key, __u32);
    __type(value, struct unwind_shard);
} unwind_shards SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} rb SEC(".maps");

/* Per-CPU telemetry counters: [0]=total, [1]=dropped, [2..11]=stop_reason counts */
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

/* Global BPF subprog: verified once independently from caller. */
__noinline int lookup_vma(__u32 tgid, __u64 ip, struct vma_entry *out)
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

/* Global BPF subprog: two-level sharded binary search, verified once independently. */
__noinline int lookup_unwind_row(__u32 table_id, __u64 pc_vaddr, struct unwind_row *out)
{
    if (!out)
        return -2;

    struct binary_shard_dir *dir = bpf_map_lookup_elem(&binary_shard_dirs, &table_id);
    if (!dir)
        return -2; /* STOP_TABLE_NOT_FOUND */

    __u32 num_shards = dir->num_shards;
    if (num_shards == 0 || num_shards > MAX_SHARDS_PER_TABLE)
        return -1; /* STOP_END_SENTINEL */
    if (pc_vaddr < dir->shards[0].pc_min)
        return -1;

    __u32 lo = 0;
    __u32 hi = num_shards;
    int i;

    bpf_for(i, 0, SHARD_DIR_SEARCH_STEPS) {
        __u32 mid = ((lo + hi) >> 1) & (MAX_SHARDS_PER_TABLE - 1);
        if (dir->shards[mid].pc_min <= pc_vaddr)
            lo = mid;
        else
            hi = mid;
    }

    lo &= (MAX_SHARDS_PER_TABLE - 1);
    __u32 shard_key = dir->shards[lo].shard_id;

    struct unwind_shard *shard = bpf_map_lookup_elem(&unwind_shards, &shard_key);
    if (!shard)
        return -2;

    __u32 count = shard->count;
    if (count == 0 || count > SHARD_SIZE)
        return -1;
    if (pc_vaddr < shard->rows[0].pc_vaddr)
        return -1;

    lo = 0;
    hi = count;

    bpf_for(i, 0, SHARD_SEARCH_STEPS) {
        __u32 mid = ((lo + hi) >> 1) & SHARD_MASK;
        if (shard->rows[mid].pc_vaddr <= pc_vaddr)
            lo = mid;
        else
            hi = mid;
    }

    lo &= SHARD_MASK;
    if (shard->rows[lo].pc_vaddr <= pc_vaddr) {
        *out = shard->rows[lo];
        return 0;
    }
    return -1;
}

SEC("perf_event")
int profile_eh_frame(struct bpf_perf_event_data *ctx)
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

    __u64 ip = PT_REGS_IP(&ctx->regs);
    __u64 sp = PT_REGS_SP(&ctx->regs);
    __u64 bp = PT_REGS_FP(&ctx->regs);

    if (ip == 0 || ip >= USER_ADDR_MAX) {
        struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
        struct pt_regs *uregs = (struct pt_regs *)bpf_task_pt_regs(task);
        if (!uregs)
            return 0;
        ip = PT_REGS_IP_CORE(uregs);
        sp = PT_REGS_SP_CORE(uregs);
        bp = PT_REGS_FP_CORE(uregs);
        if (ip == 0 || ip >= USER_ADDR_MAX)
            return 0;
    }

    inc_stat(0);

    struct sample_event *ev = bpf_ringbuf_reserve(&rb, sizeof(*ev), 0);
    if (!ev) {
        inc_stat(1);
        return 0;
    }

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = tgid;
    ev->tid = tid;
    ev->depth = 0;
    ev->stop_reason = STOP_MAX_DEPTH;
    ev->mode = 1; /* EH_FRAME */

    __u8 prev_strategy = STRATEGY_STOP;
    int depth;

    bpf_for(depth, 0, MAX_STACK_DEPTH) {
        if (depth < 0 || depth >= MAX_STACK_DEPTH)
            break;

        if (ip == 0 || ip >= USER_ADDR_MAX) {
            ev->stop_reason = STOP_REACHED_ROOT;
            break;
        }

        struct vma_entry vma = {};
        if (lookup_vma(tgid, ip, &vma) != 0) {
            ev->stop_reason = STOP_VMA_NOT_FOUND;
            break;
        }

        __u64 elf_vaddr = ip - vma.load_bias;
        ev->frames[depth].elf_vaddr = elf_vaddr;
        ev->frames[depth].binary_id = vma.binary_id;
        ev->frames[depth]._pad = 0;
        ev->depth = (__u8)(depth + 1);

        __u8 strategy = vma.strategy;
        bool allow_switch = ((vma.flags & VMA_FLAG_ALLOW_STACK_SWITCH) != 0) ||
                            (prev_strategy == STRATEGY_EH_FRAME && strategy == STRATEGY_FP) ||
                            (prev_strategy == STRATEGY_FP && strategy == STRATEGY_EH_FRAME);

        if (strategy == STRATEGY_VDSO) {
            ev->stop_reason = STOP_VDSO;
            break;
        }

        if (strategy == STRATEGY_STOP) {
            ev->stop_reason = STOP_TABLE_NOT_FOUND;
            break;
        }

        bool use_fp = (strategy == STRATEGY_FP);
        struct unwind_row row = {};

        if (!use_fp) {
            /* STRATEGY_EH_FRAME */
            int r = lookup_unwind_row(vma.table_id, elf_vaddr, &row);
            if (r == -2) {
                ev->stop_reason = STOP_TABLE_NOT_FOUND;
                break;
            }
            if (r != 0 || (row.flags & 0x0f) == CFA_RULE_END) {
                /* Hybrid CGO binary (/app has both .eh_frame for cgo stubs and .gopclntab
                 * for Go code): fall back seamlessly to Go FP unwinding when leaving FDEs! */
                if ((vma.flags & VMA_FLAG_ALLOW_STACK_SWITCH) != 0) {
                    use_fp = true;
                    allow_switch = true;
                } else {
                    ev->stop_reason = STOP_END_SENTINEL;
                    break;
                }
            }
        }

        if (use_fp) {
            if (bp == 0 || bp >= USER_ADDR_MAX) {
                ev->stop_reason = STOP_REACHED_ROOT;
                break;
            }
            __u64 next_bp = 0;
            __u64 next_ip = 0;
            if (bpf_probe_read_user(&next_bp, sizeof(next_bp), (void *)bp) != 0) {
                ev->stop_reason = STOP_USER_READ_FAULT;
                break;
            }
            if (bpf_probe_read_user(&next_ip, sizeof(next_ip), (void *)(bp + 8)) != 0) {
                ev->stop_reason = STOP_USER_READ_FAULT;
                break;
            }
            if (next_ip == 0 || next_ip >= USER_ADDR_MAX) {
                ev->stop_reason = STOP_REACHED_ROOT;
                break;
            }
            if (!allow_switch && next_bp != 0 && next_bp <= bp) {
                ev->stop_reason = STOP_INVALID_CFA;
                break;
            }
            sp = bp + 16;
            bp = next_bp;
            ip = next_ip - 1;
            prev_strategy = STRATEGY_FP;
            continue;
        }

        __u8 cfa_rule = row.flags & 0x0f;
        __u8 rbp_rule = (row.flags >> 4) & 0x0f;
        __u64 cfa = 0;

        if (cfa_rule == CFA_RULE_RSP) {
            cfa = sp + (__s64)row.cfa_offset;
        } else if (cfa_rule == CFA_RULE_RBP) {
            cfa = bp + (__s64)row.cfa_offset;
        } else if (cfa_rule == CFA_RULE_PLT) {
            __u64 threshold = (row.cfa_offset >= 1 && row.cfa_offset <= 15)
                                  ? (__u64)row.cfa_offset
                                  : 11ULL;
            __u64 extra = ((elf_vaddr & 15ULL) >= threshold) ? 8ULL : 0ULL;
            cfa = sp + 8ULL + extra;
        } else {
            ev->stop_reason = STOP_UNSUPPORTED_EXPR;
            break;
        }

        if (cfa == 0 || cfa >= USER_ADDR_MAX) {
            ev->stop_reason = STOP_INVALID_CFA;
            break;
        }
        if (allow_switch) {
            if (cfa == sp && depth > 0) {
                ev->stop_reason = STOP_INVALID_CFA;
                break;
            }
        } else if (cfa <= sp) {
            ev->stop_reason = STOP_INVALID_CFA;
            break;
        }

        __u64 next_ip = 0;
        __u64 ra_addr = cfa + (__s64)row.ra_offset;
        if (bpf_probe_read_user(&next_ip, sizeof(next_ip), (void *)ra_addr) != 0) {
            ev->stop_reason = STOP_USER_READ_FAULT;
            break;
        }
        if (next_ip == 0 || next_ip >= USER_ADDR_MAX) {
            ev->stop_reason = STOP_REACHED_ROOT;
            break;
        }

        if (rbp_rule == RBP_CFA_OFFSET) {
            __u64 prev_bp = 0;
            __u64 rbp_addr = cfa + (__s64)row.rbp_offset;
            if (bpf_probe_read_user(&prev_bp, sizeof(prev_bp), (void *)rbp_addr) == 0)
                bp = prev_bp;
        }
        /* For RBP_UNCHANGED (and DWARF default Undefined on x86_64 callee-saved RBP),
         * preserve `bp` so outer frames using CFA = RBP + off (e.g. libstd / glibc qsort_r)
         * still see their intact frame pointer. */

        sp = cfa;
        ip = next_ip - 1;
        prev_strategy = STRATEGY_EH_FRAME;
    }

    __u32 sr_idx = 2 + (ev->stop_reason & 0x0f);
    if (sr_idx < 16)
        inc_stat(sr_idx);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
