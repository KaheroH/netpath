//! Embeds netpath's eBPF object (ebpf/), which only a nightly toolchain can build:
//! - NETPATH_EBPF_OBJ, a built object (the Nix package sets it from ebpf.nix), or
//! - NETPATH_BPF_CARGO, a nightly cargo to build ebpf/ with (`nix develop` sets it).

use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=NETPATH_EBPF_OBJ");
    println!("cargo:rerun-if-env-changed=NETPATH_BPF_CARGO");
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("netpath.bpf.o");
    if let Ok(obj) = env::var("NETPATH_EBPF_OBJ") {
        println!("cargo:rerun-if-changed={obj}");
        std::fs::copy(&obj, &out).unwrap_or_else(|e| panic!("copying NETPATH_EBPF_OBJ {obj}: {e}"));
        return;
    }
    let cargo = env::var("NETPATH_BPF_CARGO").unwrap_or_else(|_| {
        panic!("netpath's eBPF programs need a nightly cargo: run inside `nix develop` (it sets NETPATH_BPF_CARGO), or set NETPATH_EBPF_OBJ to a built object (`nix build .#ebpf`)")
    });
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    for p in ["ebpf/src", "ebpf/Cargo.toml", "ebpf/Cargo.lock", "ebpf/.cargo/config.toml", "common/src", "common/Cargo.toml"] {
        println!("cargo:rerun-if-changed={}", root.join(p).display());
    }
    let target = root.join("target/ebpf");
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(root.join("ebpf")).args(["build", "--release", "--target-dir"]).arg(&target);
    // The outer (stable) cargo's settings would leak into the nightly one: its rustc, flags and
    // per-package variables. Keep CARGO_HOME and the job limit.
    for (k, _) in env::vars() {
        let keep = k == "CARGO_HOME" || k == "CARGO_BUILD_JOBS";
        if !keep && (k.starts_with("CARGO_") || k.starts_with("RUSTC") || k.starts_with("RUSTDOC") || k == "RUSTFLAGS") {
            cmd.env_remove(&k);
        }
    }
    cmd.env("RUSTC", PathBuf::from(&cargo).with_file_name("rustc"));
    let status = cmd.status().unwrap_or_else(|e| panic!("running {cargo}: {e}"));
    assert!(status.success(), "building ebpf/ failed ({status})");
    let obj = target.join("bpfel-unknown-none/release/netpath-ebpf");
    std::fs::copy(&obj, &out).unwrap_or_else(|e| panic!("copying {}: {e}", obj.display()));
}
