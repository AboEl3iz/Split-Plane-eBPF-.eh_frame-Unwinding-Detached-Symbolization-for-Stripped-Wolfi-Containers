use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use libbpf_cargo::SkeletonBuilder;

fn build_skel(bpf_src: &str, out_file: &str, bpf_dir: &Path, out_dir: &Path) {
    let src = bpf_dir.join(bpf_src);
    let out = out_dir.join(out_file);
    println!("cargo:rerun-if-changed=src/bpf/{bpf_src}");

    SkeletonBuilder::new()
        .source(&src)
        .clang_args([
            OsStr::new("-I"),
            bpf_dir.as_os_str(),
            OsStr::new("-D__TARGET_ARCH_x86"),
            OsStr::new("-O2"),
            OsStr::new("-g"),
        ])
        .build_and_generate(&out)
        .unwrap_or_else(|e| panic!("failed to build BPF skeleton for {bpf_src}: {e:#}"));
}

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let bpf_dir = manifest_dir.join("src/bpf");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    println!("cargo:rerun-if-changed=src/bpf/common.h");
    println!("cargo:rerun-if-changed=src/bpf/vmlinux.h");

    build_skel("unwind_eh.bpf.c", "unwind_eh.skel.rs", &bpf_dir, &out_dir);
    build_skel("unwind_fp.bpf.c", "unwind_fp.skel.rs", &bpf_dir, &out_dir);
}
