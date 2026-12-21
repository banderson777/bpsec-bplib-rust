# CUDA AES-256-GCM transfer and kernel optimization

21 December 2026 UTC · [Provider trials](gpu-gcm-optimized-cost.csv) · [CUDA event medians](gpu-gcm-optimized-events.csv) · [Five-node comparison](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-optimized.md)

See the [optional two-stream implementation and comparison](gpu-gcm-streams.md)
for the follow-up. The results below used one stream.

The optimized provider reduced median wall time for sealing by 27–46%
and opening by 25–45% across the twelve GPU configurations. The CPU
provider remained faster in both directions at every tested size.
For 1 MiB records the best GPU configuration was one record per launch.
It took 922 µs to seal and 909 µs to open, compared with 181 and 163 µs
on CPU in the same sweep. Choose the backend using complete delivery
measurements as well as isolated costs.

## What changed

The [previous backend](https://github.com/banderson777/bpsec-bplib-rust/tree/5426e2709353dc5fc276d93c89db146d681fc021/cuda-gcm)
created two host vectors each call, uploaded parameters separately,
computed the round keys in thread zero of every block and ran an
arithmetic inversion for each four-byte substitution. It cleared the
full device allocation even when the next group was smaller.

- [Host](../cuda-gcm/src/lib.rs) now retains one cacheable page-locked
  staging allocation and one device allocation per selected key handle.
  Both grow to the largest group seen and stay allocated until the handle
  is released. Each holds at most 32 MiB plus 1,008 header bytes. Growth
  temporarily needs space for both sizes. Allocation failure returns an
  error. The existing mutex serializes the workspace.
- The fixed header contains 240 bytes of round keys and space for 32
  descriptors of 24 bytes each. Data offsets are relative to the end of
  that header. One upload carries the active bytes. The download replaces
  only the data area. This saves a submission and the second host vector,
  at the expense of sending a fixed header for small groups.
- The CPU expands the AES-256 key once per group. Replicating a column
  across the RustCrypto AES round makes ShiftRows leave it unchanged.
  With a zero round key, reversing MixColumns gives SubWord. The GPU
  reads the common schedule directly. This removes per-tile key expansion,
  the shared key array and its two block barriers.
- The [kernel](../cuda-gcm/src/gctr.cu) groups all 16 state bytes into
  eight bit planes per thread for SubBytes. Its Boolean circuit is adapted
  from RustCrypto `aes` 0.8.4 `src/soft/fixslice32.rs` under the
  [MIT license](../cuda-gcm/LICENSE-RustCrypto-MIT). No secret-indexed
  lookup table was introduced. Counter allocation, partial-block bounds,
  2 KiB tiles and individual target IVs, AAD and tags are unchanged.

The [experimental trust limits](gpu-gcm.md) still apply. Keys, expanded
keys and plaintext are exposed to the trusted driver and device. The
provider verifies the entire group's tags on CPU before receive-side
launch and still checks the BIBs in the combined codec. The active device
prefix is cleared on the same stream, including an attempted wipe on
submission failure. The host waits before consuming output, retires a
handle on execution or cleanup failure and wipes the used host prefix on
scope exit. This cannot ensure erasure of driver copies, caches, registers
or state after faults or abrupt termination. No FIPS validation, side-channel
assessment or flight qualification is implied.

## CUDA intervals

Each cell gives baseline → optimized median microseconds **per group**.
These are separate diagnostic builds. We placed four timing-enabled CUDA
events in the same stream immediately before the first upload, after the
last upload, after the kernel and after the download. Events were created
once per engine. We read adjacent elapsed times after stream synchronization.
The sample count in the CSV includes seal and open, including warm-ups,
for a total of 14,976 groups per version. Counts by size and cap are
16 × (timed groups per case + 1). Event intervals include any stream
idle time between submissions. They exclude host packing, authentication
and the final cleanup. Instrumentation affects scheduling, so use the
separate uninstrumented wall times below for performance decisions.

| KiB | Cap | Upload µs | Kernel µs | Download µs |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 1 | 5.1 → 8.2 | 69.6 → 12.3 | 29.7 → 6.1 |
| 16 | 4 | 9.2 → 12.3 | 70.7 → 13.3 | 35.0 → 9.2 |
| 16 | 16 | 39.2 → 58.5 | 171.0 → 53.6 | 82.8 → 38.8 |
| 64 | 1 | 9.2 → 12.3 | 69.6 → 12.4 | 34.8 → 9.2 |
| 64 | 4 | 38.6 → 57.7 | 140.3 → 48.7 | 80.8 → 38.4 |
| 64 | 16 | 89.4 → 132.3 | 394.4 → 85.3 | 210.8 → 70.6 |
| 256 | 1 | 39.1 → 62.8 | 140.6 → 48.4 | 90.1 → 43.9 |
| 256 | 4 | 90.3 → 166.1 | 367.7 → 80.2 | 215.2 → 100.6 |
| 256 | 16 | 298.4 → 457.8 | 1325.7 → 241.2 | 564.3 → 235.7 |
| 1024 | 1 | 88.4 → 149.8 | 408.0 → 80.5 | 213.6 → 85.4 |
| 1024 | 4 | 309.0 → 435.7 | 1450.2 → 232.8 | 587.1 → 217.7 |
| 1024 | 16 | 2043.2 → 1114.7 | 5585.1 → 746.4 | 2328.0 → 761.1 |

For four 1 MiB records, kernel time fell by 84% and download time by
63%. Upload time rose by 41%. Upload plus download fell from about
896 to 653 µs, leaving transfers more expensive than the 233 µs kernel.
Uploads were slower in most configurations. The new submission combines
the header and data, and the driver handles pinned and pageable copies
differently. Event timing alone does not identify the cause of each
individual change. No separate ablation isolates the two kernel changes.

## Synchronous provider time

Medians in microseconds **per record** from the original and optimized
release builds on the same WSL2 machine (Ubuntu 22.04.5, Core i7-12700,
GeForce RTX 3070 Ti, driver 621.14). We ran the original sweep first
and the new sweep second. The CPU rows measure ordinary CPU calls in
each sweep and show host variation. Percentages compare unrounded
medians. Each record has two targets, even at cap 1.

| KiB | Cap | Old seal | New seal | Saving | Old open | New open | Saving |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | CPU | 4.87 | 5.00 | – | 3.69 | 3.86 | – |
| 16 | 1 | 146.87 | 86.99 | 40.8% | 143.31 | 83.63 | 41.6% |
| 16 | 4 | 49.37 | 32.07 | 35.0% | 48.34 | 29.15 | 39.7% |
| 16 | 16 | 34.28 | 22.04 | 35.7% | 34.30 | 19.96 | 41.8% |
| 64 | CPU | 12.01 | 12.53 | – | 10.83 | 11.00 | – |
| 64 | 1 | 193.24 | 117.77 | 39.1% | 189.45 | 110.32 | 41.8% |
| 64 | 4 | 128.56 | 78.74 | 38.8% | 126.71 | 70.75 | 44.2% |
| 64 | 16 | 100.52 | 54.24 | 46.0% | 98.81 | 56.74 | 42.6% |
| 256 | CPU | 41.58 | 41.66 | – | 39.35 | 40.11 | – |
| 256 | 1 | 540.91 | 292.25 | 46.0% | 501.99 | 288.45 | 42.5% |
| 256 | 4 | 396.81 | 222.68 | 43.9% | 394.75 | 222.60 | 43.6% |
| 256 | 16 | 364.21 | 265.52 | 27.1% | 367.09 | 274.14 | 25.3% |
| 1024 | CPU | 164.06 | 180.62 | – | 156.84 | 163.06 | – |
| 1024 | 1 | 1670.65 | 921.53 | 44.8% | 1648.53 | 908.55 | 44.9% |
| 1024 | 4 | 1488.60 | 1046.64 | 29.7% | 1492.64 | 1065.62 | 28.6% |
| 1024 | 16 | 1571.29 | 1095.38 | 30.3% | 1637.41 | 1177.46 | 28.1% |

The [benchmark](../examples/gcm_cost.rs) rotates CPU and the three GPU
limits over eight trials at each size. It checks warm-up plaintext and
the actual target and launch counts. Each payload is the indicated size
plus a 40-byte header, accompanied by a synthetic 96-byte integrity
target. Each target uses 64 bytes of AAD. Sealing uses fresh IVs. Opening
reuses a valid sealed group. Times include RNG for sealing, staging,
transfers, kernel execution, CPU tag processing, cleanup and output
allocation. They exclude context creation, bundle handling, HMAC, SQLite
and STCP. With full GPU groups the lowest cost moved from cap 16 at
16 and 64 KiB to cap 4 at 256 KiB and cap 1 at 1 MiB. A busy mission
receiver may have fewer ready records than its configured cap.

## Reproduction and checks

Use the [build prerequisites and per-process settings](gpu-gcm-batch.md).
Run this command in separate checkouts of the baseline linked above and
the current revision. The cost CSV adds the corresponding `base` or `opt`
label to each output row. The timing events were temporary instrumentation
and are absent from both published binaries.

```bash
export CUDA_CLANG=clang++-14 RUSTUP_TOOLCHAIN=1.96.0
export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo run --locked --release --no-default-features --features gpu-gcm \
  --example gcm_cost -- --segment-sweep >cost.csv
cargo test --locked --release -p bpsec-crypto --features gpu-gcm --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm --test gpu_gcm -- --ignored
cargo test --release --manifest-path cuda-gcm/Cargo.toml -- --include-ignored
```

The two private backend tests passed. One checks selected round keys of
the AES-256 example with key bytes 0 through 31. The other exercises
32 × 1 MiB targets at the 32 MiB limit, rejects an altered final tag
without launching, opens the valid group and reuses the same allocation
for 17 bytes under a different key. It inspects the full pinned and device
buffers for zeros after each step. The standalone backend crate sits
outside the workspace. We ran its tests and Clippy on a private copy.

The default release workspace passed 168 tests. With both GPU features,
175 passed. All four hardware integration tests passed separately,
including OpenSSL interoperability, partial blocks, mixed target lengths,
combined fixtures and rejection before launch. The HDTN custody and
historical SQLite migration driver tests remained ignored. Both endpoint
tests, the last-hop window check and CPU and GPU lost-ACK drivers passed.
Clippy passed with warnings denied for the GPU workspace, minimal
endpoint build and standalone backend. The CPU-only build passed with
an unavailable CUDA compiler and its dependency tree contained no CUDA
crate.
