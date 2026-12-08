#ifndef __UNWIND_COMMON_H__
#define __UNWIND_COMMON_H__

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/*
 * Standard C11 ABI header shared with Rust crate `unwind-common`.
 * Keep every struct field size, order, and padding identical to `unwind-common/src/lib.rs`.
 */

#define MAX_STACK_DEPTH        64
#define MAX_VMAS_PER_PROC      64
#define SHARD_SIZE             4096
#define SHARD_MASK             (SHARD_SIZE - 1)
#define SHARD_SEARCH_STEPS     12
#define MAX_SHARDS_PER_TABLE   64
#define SHARD_DIR_SEARCH_STEPS 6
#define VMA_SEARCH_STEPS       6

#define USER_ADDR_MAX          0x0000800000000000ULL

#define VMA_FLAG_ALLOW_STACK_SWITCH (1U << 0)

enum cfa_rule_type {
    CFA_RULE_END         = 0,
    CFA_RULE_RSP         = 1,
    CFA_RULE_RBP         = 2,
    CFA_RULE_PLT         = 3,
    CFA_RULE_UNSUPPORTED = 4,
};

enum rbp_rule_type {
    RBP_UNCHANGED  = 0,
    RBP_CFA_OFFSET = 1,
    RBP_UNDEFINED  = 2,
};

enum vma_unwind_strategy {
    STRATEGY_STOP     = 0,
    STRATEGY_EH_FRAME = 1,
    STRATEGY_FP       = 2,
    STRATEGY_VDSO     = 3,
};

enum unwind_stop_reason {
    STOP_NONE             = 0,
    STOP_REACHED_ROOT     = 1,
    STOP_END_SENTINEL     = 2,
    STOP_VMA_NOT_FOUND    = 3,
    STOP_TABLE_NOT_FOUND  = 4,
    STOP_UNSUPPORTED_EXPR = 5,
    STOP_USER_READ_FAULT  = 6,
    STOP_INVALID_CFA      = 7,
    STOP_VDSO             = 8,
    STOP_MAX_DEPTH        = 9,
};

/* 16 bytes -> index * 16 compiles to (index << 4) in BPF JIT */
struct unwind_row {
    __u64 pc_vaddr;
    __s32 cfa_offset;
    __s16 rbp_offset;
    __s8  ra_offset;
    __u8  flags; /* [3:0] = cfa_rule_type, [7:4] = rbp_rule_type */
};

struct unwind_shard {
    __u32 count;
    __u32 _pad;
    struct unwind_row rows[SHARD_SIZE];
};

struct shard_index_entry {
    __u64 pc_min;
    __u32 shard_id;
    __u32 _pad;
};

struct binary_shard_dir {
    __u32 num_shards;
    __u32 _pad;
    struct shard_index_entry shards[MAX_SHARDS_PER_TABLE];
};

struct vma_entry {
    __u64 vm_start;
    __u64 vm_end;
    __u64 load_bias; /* elf_vaddr = ip - load_bias */
    __u32 table_id;
    __u32 binary_id;
    __u8  strategy;  /* enum vma_unwind_strategy */
    __u8  flags;     /* VMA_FLAG_* */
    __u8  _pad[6];
};

struct proc_vma_table {
    __u32 count;
    __u32 _pad;
    struct vma_entry vmas[MAX_VMAS_PER_PROC];
};

struct stack_frame_out {
    __u64 elf_vaddr;
    __u32 binary_id;
    __u32 _pad;
};

struct sample_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tid;
    __u8  depth;
    __u8  stop_reason;
    __u8  mode; /* 0 = FP baseline, 1 = EH_FRAME */
    __u8  _pad[5];
    struct stack_frame_out frames[MAX_STACK_DEPTH];
};

#endif /* __UNWIND_COMMON_H__ */
