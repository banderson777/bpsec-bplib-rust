// Build the CUDA source directly. No nvcc, toolkit headers or runtime compiler.
use std::{env, path::PathBuf, process::Command};

// Run the platform build steps for the device backend and report failure to the caller.
fn main() {
    println!("cargo:rerun-if-changed=src/gctr.cu");
    println!("cargo:rerun-if-env-changed=CUDA_CLANG");
    let compiler = env::var_os("CUDA_CLANG").unwrap_or_else(|| "clang++".into());
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("gctr.ptx");
    let status = Command::new(compiler)
        .args([
            "-x",
            "cuda",
            "--cuda-device-only",
            "-nocudainc",
            "-nocudalib",
            "--cuda-gpu-arch=sm_75",
            "-O2",
            "-S",
            "src/gctr.cu",
            "-o",
        ])
        .arg(output)
        .status()
        .expect("gpu-gcm needs Clang with NVPTX support (set CUDA_CLANG)");
    assert!(status.success(), "failed to build the CUDA GCTR kernel");
}
