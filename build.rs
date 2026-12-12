use std::env;
use std::fs::File;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "bpf/sysdrome.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));

    // vmlinux.h is generated from the build host's BTF. CO-RE relocations make
    // the resulting object portable to other kernels.
    let vmlinux = out.join("vmlinux.h");
    let bpftool = env::var("BPFTOOL").unwrap_or_else(|_| "bpftool".into());
    let status = Command::new(&bpftool)
        .args(["btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"])
        .stdout(Stdio::from(File::create(&vmlinux).expect("create vmlinux.h")))
        .status()
        .unwrap_or_else(|e| panic!("cannot run `{bpftool}` (set BPFTOOL to its path): {e}"));
    assert!(status.success(), "`{bpftool} btf dump` failed: {status}");

    SkeletonBuilder::new()
        .source(SRC)
        .clang_args([format!("-I{}", out.display()), "-Ibpf".to_string()])
        .build_and_generate(out.join("sysdrome.skel.rs"))
        .expect("build BPF object and skeleton");

    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-changed=bpf/sysdrome.h");
    println!("cargo:rerun-if-env-changed=BPFTOOL");
}
