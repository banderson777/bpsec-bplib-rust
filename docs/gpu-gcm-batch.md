# Batched AES-256-GCM on CUDA

20 December 2026 | [Provider timing CSV](gpu-gcm-batch-cost.csv) | [Five-node measurements](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-gcm-batch.md)

**Experimental software keys only.** The [original backend](gpu-gcm.md)
explains the trust boundary and build requirements. This extension submits
multiple independent AES counter transforms together. The BCB encoding,
authenticated data, per-target IV and 16-byte tag remain unchanged.
The GPU and driver see keys and plaintext. This implementation has no
independent cryptographic review, FIPS validation or flight qualification.

See the [optimized CUDA backend and new measurements](gpu-gcm-optimized.md)
for the current staging design and kernel. The timing tables here preserve
the earlier baseline.

## Selection

Use the system NVIDIA driver and Clang with NVPTX support. On Ubuntu WSL
we used the following locked release build.

```bash
export CUDA_CLANG=clang++-14
export LD_LIBRARY_PATH="/usr/lib/wsl/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --locked --release --no-default-features \
  --features stcp,gpu-gcm --example full_endpoint --bin custody_node
```

The compile-time `gpu-gcm` feature includes scalar and batch APIs. It
enables the software provider. The unrelated `gpu` feature adds CRC support
for the nested workload. Ordinary CPU handles need neither feature.

For the pre-provisioned lab fixture use the following **per-process**
settings. The integration driver sets them when built with `GPU_GCM=batch`.
The source and sink use device zero. Leave the package exchange and
PAUSE features off for this experiment.

| Process | Batched GPU comparison | Window-matched scalar GPU control |
| --- | --- | --- |
| Source | `BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1` | `BPNODE_CUDA_GCM=1` |
| Relays 2 and 3 | No overrides | No overrides |
| Relay 4 | `BPNODE_STCP_WINDOW=16` | `BPNODE_STCP_WINDOW=16` |
| Sink | `BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1 BPNODE_STCP_WINDOW=16` | `BPNODE_CUDA_GCM=1 BPNODE_STCP_WINDOW=16` |

For the matched CPU arm set only `BPNODE_STCP_WINDOW=16` on relay 4 and
the sink. The default relay still waits for each ACK before sending the next
frame. Without the window, batching the two targets of a single received
bundle remains possible.

## Data and failure handling

1. The [combined codec](../src/combined.rs) accepts 1–16 complete wires
   in `seal_cuda_batch` or `open_cuda_batch`. It retains the per-wire lab
   limit and caps total input at 32 MiB. The source signs the payload with
   the full-scope BIB. The two targets have independent AAD and fresh
   random IVs. The source flushes on 16 records, EOF or missing next input,
   including the single segment allowed before a scheduled outage.
2. The [software provider](../crypto/src/software.rs) accepts up to 32
   targets for one selected CUDA confidentiality handle. Combined data
   and combined AAD are each bounded at 32 MiB. It rejects bad lengths
   and repeated IVs inside a group. Callers remain responsible for key
   lifecycle and IV uniqueness across groups and restarts.
3. The [backend](../cuda-gcm/src/lib.rs) packs nonempty targets into one
   contiguous buffer. Each 24-byte descriptor contains a 12-byte IV,
   byte offset, byte length and first tile number. The [kernel](../cuda-gcm/src/gctr.cu)
   maps each 2 KiB tile to its target. Every target restarts its own
   counter at 2. Threads clip the final block to that target's length.
   Empty data still receives an authenticated tag. An all-empty group
   needs no launch. One cleanup and synchronization covers a nonempty
   batch. Counts distinguish completed launches from nonempty targets.
4. On receive the CPU computes and compares every full tag before any
   group decryption. A failed tag prevents the entire launch. All restored
   BIBs must verify before the combined API returns any bundles. The sink
   separately validates route, session correlation and record sequence
   before admission. Failed groups do not get a software retry.
5. The optional [final-hop relay](../src/host_custody.rs) waits once for
   4 ms if its nonempty queue has fewer than 16 records. It sends at most
   16 separate STCP connections, dropping each frame's memory reservation
   after send. It retains the connection, ID and digest until ACK processing.
   Only the prefix of matching ACK1 replies retires. A disconnect or bad
   reply leaves that frame and its suffix pending. Replays retain the
   original ID and ciphertext. ACK1 still assumes trusted peers.
6. The [sink](../examples/full_endpoint.rs) accepts the first frame, then
   drains already queued connections up to 16. It has no batch-fill timer.
   The windowed receiver allows 4 KiB above the configured segment size. Accepted sockets
   retain the normal I/O deadline, so a slow sender can hold up a group.
   Each durable record and publication still precedes its individual ACK.
   A rejected group can cause extra retries. Persistent malformed input
   can prevent progress on this ordered lab link.

## Reproduction and tests

```bash
cargo test --locked --release --workspace
cargo test --locked --release --workspace --features gpu,gpu-gcm
cargo test --locked --release -p bpsec-crypto --features gpu-gcm \
  --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm \
  --test gpu_gcm -- --ignored
cargo test --locked --release --no-default-features --features software,stcp \
  --test host_custody window_retires
cargo run --locked --release --no-default-features --features gpu-gcm \
  --example gcm_cost -- --batch
```

* [Provider tests](../crypto/tests/cuda_gcm.rs) exercise the known answer,
  CPU cross-checks, 32 mixed targets, empty inputs, 16-byte and tile
  boundaries, different AAD, invalid counts, aggregate size, duplicate
  IVs, and damaged tags in different positions. Rejection must leave the
  launch count unchanged.
* [Combined tests](../tests/gpu_gcm.rs) process independent C and Python
  fixtures together, use 16 new bundles in order and check individual CPU
  opens. They reject a wrong source, wrong BIB key and a corrupted middle
  payload. Only the BIB failure requires a successful decryption first.
* [Custody tests](../tests/host_custody.rs) require 16 sends before the
  first ACK. A stale second reply with a later ACK already available must
  leave the suffix pending across a database reopen. A fresh window
  delivers that suffix.

On the Ubuntu WSL host the feature-enabled workspace passed 175 tests.
All four hardware checks passed separately. The default workspace passed
168 tests. Two unrelated driver tests for HDTN and historical SQLite
migration remained ignored. Clippy passed for the workspace, minimal
endpoints and private CUDA dependency. The hardware-provider-only
configuration compiled, and the CPU dependency tree contained no CUDA
crates. The stale-ACK window test passed with PAUSE omitted.

The existing lost-ACK driver passed with both CPU and batched GPU endpoints.
It verified one publication and one durable record after a forced reset
and matching replay. Run it on each corresponding release binary.

```bash
python3 examples/check_endpoint_ack.py /path/to/cpu/full_endpoint
BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1 BPNODE_STCP_WINDOW=16 \
  python3 examples/check_endpoint_ack.py /path/to/gpu/full_endpoint --port 30776
```

## Warm provider cost

The [benchmark](../examples/gcm_cost.rs) represents each record with a
4,136-byte target and a synthetic 96-byte integrity target. Both use
64 bytes of AAD. It compares two separate CPU calls, two separate GPU
calls and one GPU call for groups of 1, 4, 8 or 16 records. It rotates
the six cases over six trials with 256 records per case per trial. Each
case first seals and opens a warm-up group and checks its contents.
Encryption uses fresh IVs. Opening repeats the same valid group.
Launch and target counts are checked. The medians below are microseconds
per record, including allocation, transfers, tag handling and cleanup.
They exclude context creation, HMAC, wire encoding, storage and STCP.

| Backend | Records per group | Seal µs/record | Open µs/record |
| --- | ---: | ---: | ---: |
| CPU | 1 | 3.19 | 2.11 |
| GPU scalar | 1 | 275.13 | 269.90 |
| GPU batch | 1 | 139.69 | 136.52 |
| GPU batch | 4 | 37.99 | 37.19 |
| GPU batch | 8 | 22.03 | 20.91 |
| GPU batch | 16 | 14.75 | 13.82 |

At 16 records per group, the GPU cost per record fell from 275.13 to
14.75 µs on seal and from 269.90 to 13.82 µs on open. The CPU remained
faster for this workload on the Core i7-12700 and RTX 3070 Ti. Real
receive groups varied with queue depth. The five-node report measures
end-to-end throughput separately.

## Larger mission segments

[Five-node sweep](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-segments.md) · [Provider CSV](gpu-gcm-segments-cost.csv)

The pre-provisioned `full_endpoint` example accepts two optional
settings. Configure both endpoints with the same values.

- `BPNODE_SEGMENT_BYTES` defaults to 4096. Supported values are 4096,
  16384, 65536, 262144 and 1048576. The declared data length and actual
  record length must match this configuration, with the same 40-byte
  header and fixed 40-byte EOF. A windowed STCP frame has at most 4096
  additional bytes above the segment. The override is unavailable in PQ mode.
- `BPNODE_GCM_BATCH_SIZE` requires `BPNODE_GCM_BATCH=1`. Its default is
  16 bundles. Limits 1, 2, 4, 8 and 16 divide the existing source
  transaction and final-hop window. One bundle still has two separate
  GCM targets. The source divides each ready group into launches without
  changing the transaction. The sink checks every subgroup before admitting
  any frame from the group to custody. No extra delay fills short groups.
  A later subgroup failure discards all results from that group.

Both endpoints print the active size and cap (zero when unbatched).
On a repeated authenticated sequence zero, the GPU sink records
`CUDA_GCM replay=0` after the durable digest check. The sender can
miss an ACK even when the sink's socket write succeeds. The comparison
allows one such replay during the scheduled gap and still requires a
unique archive, matching receipts and exactly two additional receive
targets. A preliminary outage test showed why socket write errors alone
were insufficient to account for this case.

### Isolated provider measurements

```bash
cargo run --locked --release --no-default-features --features gpu-gcm \
  --example gcm_cost -- --segment-sweep >gpu-gcm-segments-cost.csv
cargo test --locked --release --no-default-features --features stcp,gpu-gcm \
  --example full_endpoint
```

The provider benchmark above uses the same synthetic integrity target,
AAD, IV handling, warm-up and counter checks as `--batch`. The payload
target is the segment plus 40 bytes. Eight trials rotate four cases,
with 512, 128, 32 and 32 records per case at the four respective sizes.
The table gives median microseconds per record, including both targets.
CPU runs two ordinary provider calls per record. The GPU runs full
groups, unlike a receiving endpoint with variable queue depth.

Each cell gives seal / open in µs per record on the Core i7-12700
and RTX 3070 Ti under Ubuntu WSL2 (20 December 2026).

| Segment KiB | CPU | GPU 1 | GPU 4 | GPU 16 |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 4.85 / 3.72 | 145.51 / 145.15 | 49.52 / 47.96 | 35.31 / 34.01 |
| 64 | 11.98 / 10.87 | 196.31 / 192.89 | 128.71 / 125.28 | 102.31 / 103.37 |
| 256 | 40.88 / 39.01 | 565.86 / 549.66 | 406.62 / 403.26 | 373.23 / 373.86 |
| 1024 | 166.78 / 158.13 | 1693.80 / 1666.39 | 1524.55 / 1510.57 | 1615.81 / 1666.23 |

The CPU was faster in both directions at every size. For 1 MiB segments
the lowest GPU medians were with four records per launch. Even there,
the GPU path took 9.1 times the CPU seal time and 9.6 times the CPU
open time. These are synchronous provider costs including host work.
Five-node delivery also overlaps forwarding, persistence and endpoint
work, so its throughput ratios differ substantially.

### Regression checks for the sweep

Both endpoint tests passed, including exact lengths, truncated records,
mismatched declarations and fixed-size EOF across all five supported
sizes. The comparison also checked rejection of unsupported segment
sizes, an invalid batch divisor and a cap without batching. The CPU and
GPU lost-ACK drivers both passed with the original 4 KiB input.
The release workspace passed 168 tests with defaults and 175 with
`gpu,gpu-gcm`. The four CUDA hardware tests passed separately.
The HDTN custody and historical SQLite migration driver tests remained
ignored. Clippy passed with warnings denied for both the minimal
endpoint build and feature-enabled workspace.
