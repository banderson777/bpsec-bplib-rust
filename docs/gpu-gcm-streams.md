# Overlapping CUDA transfers and AES-GCM on Rust endpoints

21 December 2026 UTC · [CUDA event samples](gpu-gcm-streams-events.csv) · [Provider trials](gpu-gcm-streams-cost.csv) · [Encrypted five-node results](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-streams.md)

The optional two-stream provider reduced median GPU time by 5.5–9.4%
on seal and 2.4–11.6% on open for the six configurations that split work.
At one 1 MiB record per group the medians fell from 920 to 854 µs on
seal and 904 to 853 µs on open. CPU-only processing was still faster.
Keep the GPU path experimental. A faster isolated transform does not
establish an advantage for a custody mission.

See the [host pipeline measurements](gpu-pipeline.md) for the subsequent
custody and publication changes.

## Configuration

The compile-time feature remains `gpu-gcm`. The ordinary software
provider stays on CPU. `SoftwareCryptoProvider::enable_cuda_gcm` still
uses one stream. Call `enable_cuda_gcm_streams(handle, ordinal, 2)` to
select two nonblocking CUDA streams on one device for a software
confidentiality key. Only 1 and 2 are valid counts. The handle mutex
serializes callers. Submission inside a call is asynchronous and the
public API returns only after all active streams finish.

To select two streams for the pre-provisioned lab endpoints, add
`BPNODE_GCM_STREAMS=2` to both source and sink alongside
`BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1`. Leave it unset for one stream.
The [existing 16-frame window and bundle cap](gpu-gcm-batch.md#selection)
are independent. The integration driver sets the per-process options
for a `GPU_GCM=streams` build. The CRC feature remains separate.

## Execution and integrity

1. The [host](../cuda-gcm/src/lib.rs) validates the whole group of up to
   32 targets. On open, the CPU authenticates all AAD and ciphertext
   before any decryption submission. Repeated IVs in a group are rejected.
   Empty targets keep their tags and positions. All-empty groups launch
   nothing.
2. Two-stream mode splits groups with at least 1,048,576 combined target
   data bytes. AAD is excluded. Smaller calls use the first stream only.
   The cut is near halfway through the packed data, rounded down to a
   16-byte block **relative to the containing target**. A preceding short
   target does not change its neighbor's counter alignment.
3. Both streams have private pinned and device buffers. The host expands
   the key once and packs each active lane with a copy of the schedule,
   lane-local descriptors and its data range. Only the first descriptor
   of the second lane may continue a target. The [kernel](../cuda-gcm/src/gctr.cu)
   adds the skipped block count only there. Later targets start at their
   normal counter. A split does not create a new IV, tag or wire record.
4. The host queues upload and GCTR for each lane, then both downloads
   and both wipes before waiting. Each stream orders its own operations.
   A group returns no output until all streams have synchronized successfully.
   The host rejoins output in target order before generating tags on seal.
   The combined codec retains its BIB checks before publication.
5. The provider attempts every active wipe and join even on submission
   failure, retires the engine on execution or cleanup failure, and
   zeroizes host staging on scope exit. Buffers grow on demand and are
   retained by the handle. The aggregate data cap stays at 32 MiB.
   Each active lane has a 1,008-byte header. Growth can temporarily
   retain both allocation sizes.

The [existing trust limits](gpu-gcm-optimized.md) apply. The driver and
GPU see plaintext and key material. Cleanup cannot guarantee erasure of
driver copies, registers, caches or state after faults. This is a trusted
lab implementation without FIPS validation or flight qualification.

`cuda_gcm_launches` counts physical kernels, `cuda_gcm_splits` counts
successful two-lane groups and `cuda_gcm_targets` counts original
nonempty targets. Subtract splits from launches to get the number of
nonempty logical groups. This distinction matters when checking that
the transport window and transaction policy stayed fixed.

## Measured overlap

We used Ubuntu 22.04.5 WSL2, a Core i7-12700 and GeForce RTX 3070 Ti
with NVIDIA driver 621.14, Rust 1.96.0 and Clang 14. The hardware
diagnostic sealed a single target of each indicated size. It discarded
one warm-up then measured 32 calls per size. Both streams used one common
CUDA event as the time origin. The second stream waited on that event
before the call. Each stream recorded five events around upload,
kernel and download. No diagnostics were enabled in mission binaries.

| Target MiB | Overlapping calls | Overlap µs | First upload through last download µs |
| ---: | ---: | ---: | ---: |
| 1 | 32/32 | 64.75 | 225.94 |
| 2 | 32/32 | 127.01 | 303.30 |
| 4 | 32/32 | 166.67 | 439.63 |
| 16 | 32/32 | 668.24 | 1489.34 |

Each duration is a median in microseconds. Overlap is the sum of
intersections of one stream's kernel interval with the other stream's
upload and download intervals, in both directions. The separate markers
for kernel end and download start exclude the gap between them. Event
intervals can include device idle time or submission delays. They show
overlapping intervals, not precise hardware utilization or time saved.

## Provider wall time

Values are microseconds per record. Negative change is faster. The
same uninstrumented binary ran four passes in two, one, one, two stream
order. Each pass rotated CPU and three GPU cases over eight trials at
each size. Each reported median uses 16 observations per mode. CPU and
pilot rows remain in the CSV. The table shows GPU results only.

| KiB | Cap | Split | Seal 1 | Seal 2 | Change | Open 1 | Open 2 | Change |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 1 | no | 88.82 | 90.11 | +1.4% | 85.46 | 89.02 | +4.2% |
| 16 | 4 | no | 31.40 | 32.42 | +3.3% | 30.33 | 29.24 | -3.6% |
| 16 | 16 | no | 20.21 | 21.51 | +6.4% | 20.36 | 19.95 | -2.0% |
| 64 | 1 | no | 124.43 | 120.40 | -3.2% | 121.93 | 121.76 | -0.1% |
| 64 | 4 | no | 73.70 | 74.46 | +1.0% | 79.16 | 75.73 | -4.3% |
| 64 | 16 | yes | 57.83 | 53.68 | -7.2% | 55.65 | 52.43 | -5.8% |
| 256 | 1 | no | 308.51 | 314.89 | +2.1% | 332.80 | 328.45 | -1.3% |
| 256 | 4 | yes | 232.40 | 215.45 | -7.3% | 237.75 | 210.12 | -11.6% |
| 256 | 16 | yes | 267.28 | 242.05 | -9.4% | 261.47 | 255.10 | -2.4% |
| 1024 | 1 | yes | 919.73 | 854.12 | -7.1% | 903.58 | 853.32 | -5.6% |
| 1024 | 4 | yes | 1034.48 | 977.15 | -5.5% | 1034.31 | 996.60 | -3.6% |
| 1024 | 16 | yes | 1102.58 | 1038.88 | -5.8% | 1139.75 | 1102.77 | -3.2% |

An earlier pilot used a 256 KiB cutoff. For example, at 256 KiB with
cap 1 it raised median seal time from 300 to 329 µs. We raised the
cutoff to 1 MiB before running the full comparison. CSV passes 1–2
are that pilot. Passes 3–6 use the published cutoff. The two settings
run the same one-lane path below it, so changes on those rows illustrate
noise. The cutoff is a host-specific choice, not a universal optimum.

The [provider benchmark](../examples/gcm_cost.rs) uses the same two
targets, 64-byte AAD, RNG, cleanup and warm-up as the [single-stream
study](gpu-gcm-optimized.md#synchronous-provider-time). It checks the
number of targets, physical launches and split calls. Mission receivers
can submit shorter groups. The event test uses one contiguous target,
so the event and provider tables measure different workloads.

## Reproduction

On a trusted CUDA host with the [build prerequisites](gpu-gcm.md#build-and-select),
use the following commands from the Rust repository. The standalone
CUDA crate is excluded from the workspace. Its tests and Clippy were
run from a private copy to keep its generated files separate.

```bash
export RUSTUP_TOOLCHAIN=1.96.0 CUDA_CLANG=clang++-14
export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --locked --release --no-default-features --features gpu-gcm,stcp \
  --example gcm_cost --example full_endpoint
bin="${CARGO_TARGET_DIR:-target}/release/examples/gcm_cost"
"$bin" --stream-sweep >dual.csv
"$bin" --segment-sweep >single.csv
"$bin" --segment-sweep >single2.csv
"$bin" --stream-sweep >dual2.csv
cargo test --release --manifest-path cuda-gcm/Cargo.toml -- \
  --include-ignored --nocapture --test-threads=1
cargo test --locked --release -p bpsec-crypto --features gpu-gcm --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm --test gpu_gcm -- --ignored
```

The `STREAM,` test output gives target KiB, trial and the five
timestamps per stream in the order of the event CSV. For the provider
CSV, prepend the pass number, threshold in KiB and configured GPU stream
count. The CPU rows in each pass are the CPU control.

## Regression results

The default workspace passed 168 release tests. The GPU-enabled workspace
passed 175. We ran the five ignored CUDA tests separately on hardware and
all passed, including bidirectional OpenSSL interoperability across an
unaligned prefix, an empty target, a split target and a short suffix.
A corrupted final tag caused no additional launches. The HDTN custody
and historical SQLite migration driver tests remained ignored.

All four standalone backend tests passed. They include the key schedule,
a full 32 MiB group, inspection of wiped device and pinned buffers,
single-stream equivalence at and below the cutoff, odd lengths, boundary
cuts, short-buffer reuse and the event diagnostic. Both endpoint tests,
the last-hop window check and CPU and GPU lost-ACK drivers passed.
Two invalid endpoint selections were rejected. Workspace, minimal
endpoint and standalone backend Clippy checks passed with warnings
denied. A CPU-only build passed with no CUDA compiler available.
