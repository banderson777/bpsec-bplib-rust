# Experimental CUDA AES-256-GCM for Rust endpoints

> [Batched AES-GCM](gpu-gcm-batch.md) now groups independent targets for one launch.
> The single-target measurements below preserve the original baseline.

**Use only for lab measurements with software keys on a trusted GPU.**
The `gpu-gcm` feature adds a CUDA implementation of the AES counter
transform used for both encryption and decryption. The software provider
continues to use its normal CPU backend unless a confidentiality handle
explicitly selects CUDA. Ordinary builds have no CUDA or Clang requirement.
The independent [`gpu` feature](gpu-x25.md) handles X-25 CRCs.

## Build and select

On Ubuntu WSL the tested setup used Rust 1.96.0, Clang 14 with NVPTX,
OpenSSL 3.0.2 and the WSL NVIDIA CUDA driver. Build with a trusted compiler
and driver search path. The build script compiles [the kernel](../cuda-gcm/src/gctr.cu)
to PTX targeting `sm_75` and embeds it in the binary. The system driver
loads it at runtime. This build uses no CUDA toolkit headers or runtime
source compiler. The hardware tested was a GeForce RTX 3070 Ti.

```bash
export CUDA_CLANG=clang++-14
export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --locked --release --no-default-features \
  --features stcp,gpu-gcm --example full_endpoint --bin custody_node
```

With the existing private `full_endpoint` fixture, set `BPNODE_CUDA_GCM=1`
on the source and sink processes only. That switch requires pre-provisioned
lab keys and device zero. It rejects builds lacking the feature and the
example's PQ package mode. The separate `gpu` feature can be combined with
`gpu-gcm` to run both experiments. Relays continue to handle opaque frames.

In an application select a device once per software encryption handle.
The handle owns its stream and reuses scratch memory. Calls on the same
handle are serialized. The normal BCB and combined codecs need no changes.

```rust
use bpsec_bplib_rust::crypto::{KeyHandle, SoftwareCryptoProvider as Software, Usage};

fn load_lab_key() -> Result<KeyHandle, &'static str> {
    let key = Software::load("video.key", Usage::Confidentiality)?;
    Software::enable_cuda_gcm(key, 0)
}
```

`Software::cuda_gcm_launches(&key)` counts successful kernel launches
including output transfer, buffer cleanup and synchronization.
Use `Software::cuda_gcm_targets(&key)` to count nonempty targets across launches.
A valid empty message only needs the host tag computation. A driver failure
returns an error and disables the failed engine. There is no CPU retry.
The default software and device providers keep their existing behavior.

## Cryptographic boundary

* The [software provider](../crypto/src/software.rs) generates the usual
  fresh 12-byte IV and accepts only a 16-byte tag. This backend rejects
  other IV lengths, even where OpenSSL supports them. It caps both AAD and
  the encrypted target at 32 MiB each. Provisioning must still ensure IV
  uniqueness per key across senders and restarts.
* [Host code](../cuda-gcm/src/lib.rs) uses RustCrypto AES and GHASH for
  the authentication subkey, tag mask, padded AAD and ciphertext, and the
  two original bit lengths. The receive path compares the entire tag with
  `subtle` before a decryption launch. Invalid messages yield no plaintext.
  HMAC, the full BIB check, parsing, key usage and custody remain on CPU.
* CUDA processes disjoint 16-byte blocks, starting with counter 2 for the
  96-bit IV. Partial tails are bounded by the exact input length. The kernel
  uses arithmetic byte substitution without secret-indexed tables. See
  [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final),
  [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) and
  [RFC 9173 section 4](https://www.rfc-editor.org/rfc/rfc9173.html#section-4).
* The private `bpsec-cuda-gcm` dependency isolates the driver calls. The
  `bpsec-crypto` crate retains `forbid(unsafe_code)`. The CUDA driver and
  device see **key material and plaintext**. The
  [optimized backend](gpu-gcm-optimized.md) wipes the active staging
  area and submits a device wipe covering the expanded keys, descriptors
  and data. It synchronizes before reporting success. This cannot guarantee
  erasure of registers, caches, driver copies or state after faults or
  termination. Do not enable this on an untrusted or shared accelerator.
  Token handles and integrity keys cannot select this backend.
* This implementation has no independent cryptographic review, side-channel
  assessment, FIPS validation or flight qualification. The existing
  [combined profile](../src/combined.rs) remains experimental.

## Verification

Run the following from the repository root with the environment above.
The ordinary suite skips hardware-only checks. The two explicit commands
require a working GPU and fail if it cannot be used.

```bash
cargo test --locked --release --workspace --features gpu,gpu-gcm
cargo test --locked --release -p bpsec-crypto --features gpu-gcm \
  --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm \
  --test gpu_gcm -- --ignored
cargo run --locked --release --no-default-features --features gpu-gcm \
  --example gcm_cost
```

The [provider test](../crypto/tests/cuda_gcm.rs) includes the zero-key
AES-256-GCM known answer, CPU cross-checks in both directions, empty and
partial inputs, launch and buffer boundaries and a 1 MiB target. It
checks changes to the AAD, IV, tag and ciphertext, invalid lengths, the
size cap and an unchanged launch counter after rejected messages.
[Combined tests](../tests/gpu_gcm.rs) open C and Python fixtures, check
source and integrity policy, reject a damaged payload and exchange
new bundles with the ordinary CPU provider. [Boundary checks](../tests/crypto_boundary.rs)
reject token and integrity handles before driver initialization.

The [five-node report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-gcm.md)
covers the encrypted mission, recovery and GPU launch counts.

## Single-target timing on Ubuntu WSL

On 20 December 2026 the [provider benchmark](../examples/gcm_cost.rs)
ran separately from the five-node trials on the i7-12700 and RTX 3070 Ti
host. **OpenSSL was faster at all four target sizes.** For a 4,136-byte
record (4,096 data bytes plus 40 header bytes), the CUDA path cost about
154 µs to seal and 152 µs to open. The CPU path took less than 2 µs for
each operation. Even at 1 MiB the GPU path took about eight times as long.

Each cell is the median of six trial means, in microseconds per call.
Order alternated between CPU first and GPU first. The benchmark uses
64 bytes of AAD, a warm-up pair per trial and separate ephemeral software
keys. Encryption generates a fresh IV per call. Opening repeatedly verifies
the same valid record. See the [48 raw measurements](gpu-gcm-cost.csv).

| Bytes | Iterations per trial | CPU seal µs | GPU seal µs | CPU open µs | GPU open µs |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 96 | 1,000 | 1.26 | 162.13 | 0.70 | 155.60 |
| 4,136 | 1,000 | 1.82 | 154.16 | 1.31 | 152.19 |
| 65,536 | 128 | 11.13 | 204.78 | 10.14 | 211.29 |
| 1,048,576 | 16 | 162.78 | 1276.02 | 159.55 | 1290.54 |

These times include allocation, AES, host GHASH and authentication, plus
IV generation for sealing. GPU times include transfers, kernel execution,
device buffer clearing and synchronization. They exclude key loading,
context initialization, BIB processing, storage, STCP and CRC work.
The fixed cost is visible even on 96-byte targets. No kernel-only timing
or batched throughput is inferred. Keep the ordinary CPU provider for
this traffic on this host.

The release workspace run with `gpu,gpu-gcm` passed 174 checks. Both
hardware tests above passed separately. Two unrelated driver tests
(HDTN custody and a historical SQLite upgrade) remained ignored. The
default workspace passed 167 checks with those two ignored. Clippy passed
for the feature-enabled workspace and the private backend. The device-only
crypto configuration compiled, and the CPU mission dependency tree contained
no CUDA crates. A CPU-only endpoint rejected mandatory CUDA, and the GPU
endpoint rejected startup when no device was visible.
