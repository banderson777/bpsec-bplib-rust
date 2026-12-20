# Optional CUDA encoding and receive validation for BPv7

The Cargo feature `gpu` enables **CRC-16/X-25 payload checksums for BPv7 encoding and receive validation**. Existing single-bundle APIs, mission builds, CRC-32C hardware dispatch, TCPCL, BPSec, key storage, signature verification, and custody decisions continue to use their existing paths. The default dependency tree excludes CUDA. This version supports NVIDIA devices through the [cudarc driver API](https://docs.rs/cudarc/0.19.10/cudarc/driver/index.html). Only the Ubuntu WSL host had a GPU in this qualification.

## Build and run

From the Rust checkout, use a release build. No CUDA toolkit is needed for the embedded PTX kernel. Use a trusted driver installation and library search path. The driver loads dynamically. A host without a usable CUDA device runs the scalar encoder.

```bash
cargo build --locked --release --features gpu --bin lunar_node
cargo run --locked --release --features gpu --example batch_x25 -- --require-gpu
cargo test --locked --features gpu --test gpu_batch
cargo test --locked --features gpu --lib bundle::batch::tests
```

The benchmark compares complete wires with the scalar encoder and decodes them before measurement. Omit --require-gpu for a CPU-only host. A strict run exits nonzero if the requested device path is unavailable or a large batch falls back.

For the lunar host application, use `inject-x25-batch DIR SOURCE FIRST_SEQUENCE SERVICE FILE...`. For example, with two existing files and a fresh queue directory, the following command assigns sequence numbers 40 and 41.

```bash
mkdir -p lunar-queue
target/release/lunar_node inject-x25-batch lunar-queue 17 40 9 part-a.bin part-b.bin
```

Input order determines sequence order. The command accepts 1–4,096 files and at most 32 MiB of input. Each encoded frame, including its local ID, must fit the existing 16 MiB frame limit. The command reports the backend actually used. All rows enter the store in one transaction. A conflicting frame aborts the batch. Use fresh sequence numbers for new data. The existing `inject` command still uses CRC-32C. Only opt into this new command when sending unencrypted payload bytes to the selected device is acceptable.

## Encoding and limits

Reuse `bundle::batch::X25Batch::automatic()` between calls to `encode(&bundles)`. It tries device zero. `X25Batch::cuda(ordinal)` reports initialization errors for a selected device. Call `used_cuda()` after encoding to verify actual dispatch. A driver operation error discards the partial result and switches the instance to CPU processing. The GPU encoder accepts 256 KiB through 32 MiB of total payload, at most 65,536 bundles, and at least one payload of 64 bytes or more. Smaller, larger and empty workloads stay on the CPU. Performance depends on the host and workload.

The host creates each primary block, header and zeroed CRC field with the existing encoder. One device thread computes an uncomplemented remainder from zero for each full 64-byte tile. The CPU combines the ordered remainders using the zero-byte advance tables, processes short tails and emits the complemented result. The device runs no CBOR parser. Workspace memory includes staged payload bytes in host and device buffers. Those buffers are reused and are not a secure erasure mechanism. Use the CPU workflow where the GPU falls outside the permitted data boundary. This optional path has no independent FIPS or flight approval.

## Receive validation

The `gpu` feature exposes two opt-in decoders on the same reusable context.
Use `decode` for one received wire and `decode_batch` for frames that are
already available. An application can keep its normal receive deadline
and pass a partial group. Neither method waits for network input.

```rust
use bpsec_bplib_rust::bundle::batch::X25Batch;

fn validate_group(wires: &[Vec<u8>], codec: &mut X25Batch) -> Result<usize, &'static str> {
    let checked = codec.decode_batch(wires)?;
    Ok(checked.iter().map(|b| b.payload.len()).sum())
}
```

Create `X25Batch::automatic()` once per worker or choose a device with
`X25Batch::cuda(0)?`. Call `used_cuda()` after each operation to distinguish
completed device work from CPU fallback. Use the returned `Result` to decide
whether a wire is valid. A corrupt wire can complete device work and still
return an error. Ordinary `Bundle::decode` continues to run on the CPU.

The decoder uses the same two-block parser as `Bundle::decode`. It verifies
the primary CRC on the CPU and extracts the received payload checksum.
The GPU processes complete 64-byte tiles of the encoded payload block,
including its CBOR header. The CPU combines each frame's partial results
separately, processes the remaining bytes and two zero octets, then checks
the received CRC and bundle terminator. The wire remains immutable and the
decoded payload borrows its original bytes. A group returns an error if
any member fails. No partially validated group is exposed to a caller.

The receive threshold is 64 KiB through 32 MiB measured across the encoded
block prefixes through the CRC byte string marker. Groups can contain up
to 65,536 frames. Each prefix must have a complete tile. Mixed CRC types,
empty groups, unsupported sizes and missing devices use scalar validation.
After a device error the decoder discards intermediate results and validates
the complete input on the CPU. A mismatched CRC fails immediately. This
option does not enable offload in BPSec, custody or native mission workers.

The five-node worker requires successful offload and counts each launch at
each node. It knows the transfer length and groups sixteen 64 KiB frames,
or one larger frame, at each receiver. Waiting for that many frames on an
open-ended contact could stall delivery. Use the single-wire method or
flush a partial group by a deadline on such links. The
[receive benchmark](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-x25-rx.md)
includes the grouping delay in its latency measurements.

Regression tests cover all 64 tail lengths, single and grouped input,
context reuse in both directions, corruption within a group, truncation,
extra bytes, CPU fallback and mixed profiles. Run them with
`cargo test --locked --release --features gpu --lib bundle::batch::tests`.

## Measurements · 20 December 2026

Ubuntu WSL, Rust 1.96.0 release build, NVIDIA GeForce RTX 3070 Ti, driver 621.14. [Raw measurements](gpu-x25-results.csv) contain three process runs. Each run reports the median of nine timed batches after a correctness pass. The table gives the median of those three reported rates for each column. Ratios divide the two medians.

| Payload × count | Backend | CPU MiB/s | Batch MiB/s | Ratio |
| --- | --- | ---: | ---: | ---: |
| 64 B × 64 | CPU | 263.47 | 264.44 | 1.00× |
| 8 KiB × 128 | CUDA | 470.12 | 4,032.50 | 8.58× |
| 8 KiB × 1,024 | CUDA | 412.45 | 1,740.22 | 4.22× |
| 1 MiB × 16 | CUDA | 406.92 | 1,576.28 | 3.87× |

The timer includes wire construction, data transfers, kernel execution, synchronization and assembly. It excludes initial context setup, driver compilation, reading files, database writes, transmission, decoding and security. The measurements compare X-25 encoding only. A one-shot command can spend more time on initialization than it saves. End-to-end network throughput and CPU utilization were not measured.

## Regression evidence

* Ubuntu ran the real CUDA path with exact byte and decode comparisons. The release all-target run with gpu, ltp and epp passed 254 tests, with five external-driver cases skipped by Cargo. The CPU-only default and minimal gpu library configurations passed 52 and 15 tests. Strict Clippy passed. Hiding the GPU selected the CPU on every benchmark row.
* AlmaLinux 10.3, FIPS enabled and SELinux enforcing, ran without an NVIDIA device. The benchmark passed via CPU fallback and --require-gpu correctly returned an unavailable-driver error. The feature matrix passed all 15 configurations including gpu and gpu,stcp. The release workspace passed 259 tests and three doctests. Strict Clippy and the documentation build with warnings denied also passed. Five external drivers were exercised separately in the [preceding qualification](alma10-restart-2026-12-20.md).
* Tile combination tests cover every tail length. Mixed-size tests compare wire order, empty inputs, CBOR boundary lengths and buffer reuse. The lunar queue integration test checks both frame IDs and payloads, rejects sequence overflow and verifies rollback on a later conflict. The driver tests also revealed a compiler-specific lint on a test iterator. The final test uses fixed-size chunks. An equivalent zero-BSID predicate now passes the Ubuntu strict lint as well.

## Five-node receive results on Ubuntu WSL

On 20 December 2026, the RTX 3070 Ti completed 1,152 timed source launches
and 13,824 receive launches across 36 GPU transfers. The four receivers
validated 105,984 payloads. All three builds delivered the same warmup
wire image per size. Continuous medians across six 128 MiB transfers were

| Payload | Rust CPU MiB/s | GPU source only, earlier run | GPU send and receive MiB/s | GPU p95 ms | GPU CPU s/GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | 259.4 | 395.4 | 808.4 | 16.30 | 5.40 |
| 1 MiB | 357.7 | 398.9 | 868.1 | 13.95 | 4.89 |
| 4 MiB | 327.5 | 336.6 | 652.6 | 28.35 | 6.44 |

At 64 KiB, grouping reduced launch overhead while increasing time to
first delivery from 2.25 ms in the earlier run to 6.59 ms. At 1 MiB and
4 MiB the worker validated each received frame individually. The
[full report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-x25-rx.md)
includes C, scheduled holds, dispersion, per-node CPU measurements and
reproduction instructions. This loopback workload excludes BPSec and
persistent custody.

## Original source-only measurements on Ubuntu WSL

The [five-node report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-x25.md)
compares C, the default Rust build and Rust with `gpu`. The original Rust worker is pinned at
[8ea1856](https://github.com/banderson777/bpsec-bplib-rust/blob/8ea1856/examples/x25_node.rs). The integration controller supplies connected
STCP descriptors, waits for a full warmup batch and measures from the start
of source encoding through validation at the fifth node. The GPU build
requires successful CUDA execution on every source batch.

Across six runs per condition on 20 December 2026, the GPU reduced total
CPU seconds per GiB by 14-16% during continuous forwarding. Median throughput
rose from 272.3 to 395.4 MiB/s with 64 KiB bundles and from 329.0 to 336.6
MiB/s with 4 MiB bundles. At 1 MiB, throughput rose 8.9% while p95 latency
rose 20.7%. Device work covers the source payload CRC. Each relay and the
sink still decode and check the bundle on the CPU. The experiment uses
CRC-protected BPv7 over loopback and excludes encrypted mission traffic.
