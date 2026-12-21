# Removing custody and publication stalls in the Rust GPU pipeline

21 December 2026 UTC · [Stage counters](gpu-pipeline-stages.csv) · [Encrypted five-node comparison and paired controls](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-pipeline.md)

The [two-stream backend](gpu-gcm-streams.md) could submit the next
range while the first ran. The five-node path still serialized most of
its work around that backend. The first three hops waited for an ACK
per frame. Each relay and the sink admitted one record at a time. The
sink synced a receipt, a segment and both directories for **each**
segment. At 16 KiB the sink spent 2.67 s publishing data in a 3.59 s
transfer and just 45 ms opening protected bundles. This is why the
next optimization targets host operations shared by CPU and GPU.

See [interrupted-contact recovery](gpu-recovery.md) for the subsequent
rolling window, sink read-ahead and increased file staging concurrency.

## Stage measurements

These are six diagnostic GPU transfers on Ubuntu WSL, one per cell
before and after the host changes. Each row shows total milliseconds
in that stage for one transfer, rounded to one decimal. The arrow
runs from [the previous revision](https://github.com/banderson777/bpsec-bplib-rust/tree/5ac936d1606ed71eaa69186f251f539ce7595033)
to the four-hop pipeline. Only the 16 KiB diagnostic used an 8 MiB
payload. Both other sizes used 32 MiB. Each added one protected EOF.

| Segment and cap | Source seal | Source admission | Relay 3 admission | Sink open | Sink admission | Data publication |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 KiB × 16 | 36.7 → 37.1 | 103.2 → 125.9 | 875.5 → 190.1 | 45.1 → 43.2 | 721.6 → 129.4 | 2668.7 → 733.3 |
| 256 KiB × 4 | 99.2 → 96.2 | 170.3 → 219.9 | 417.6 → 245.0 | 97.6 → 90.9 | 320.4 → 200.8 | 844.9 → 260.0 |
| 1 MiB × 1 | 95.3 → 93.2 | 140.2 → 150.8 | 297.6 → 161.0 | 100.3 → 96.2 | 202.7 → 150.6 | 319.8 → 108.5 |

At 16 KiB the number of sink admission calls fell from 513 to 67,
and relay 3 went from 513 to 68. At 1 MiB the sink was down to 9
calls from 33. As records grow, SQLite admission and the protected
bundle transforms consume more of the remaining time. Source admission
actually took longer in all three samples. The measurements cannot
isolate contention, storage latency or CPU scheduling within a call.

To repeat the diagnostic, use private instrumented copies of the two
revisions and the [comparison build procedure](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-pipeline.md#workload-and-reproduction).
Build `GPU_GCM=streams` on the earlier Rust revision and
`GPU_GCM=pipeline` on this one. In `examples/full_endpoint.rs` time
the full seal loop over `ready` chunks, source `accept_batch`, the
open loop over received chunks, sink `accept` or `accept_batch` and the
two data publication calls or `publish_group`. In `src/host_custody.rs`
time relay `accept` or `accept_batch` inside the receive path. Log
`Instant::elapsed().as_micros()` immediately after each region and
sum integer microseconds by node and stage. Use `compare_secure.py`
with `gpu live`, `--segment-kib`, `--segments` and `--batch-size`
set to (16, 512, 16), (256, 128, 4) and (1024, 32, 1) in order.

The CSV counts calls, including a possible empty data publication
at EOF in the pipeline. The publication clock includes worker joins
and syncs. It excludes the EOF reread and completion marker. Database
time includes lock wait, digest checks and commit. These wall times
overlap across nodes and omit work outside the probes. Do not add
them together. The probes affect scheduling and ran only in temporary
copies. The uninstrumented paired trials measure the combined effect.

## Opt-in behavior and bounds

Use the minimal STCP lab binaries, a private working directory per node,
one writer, one ordered sender per link and pre-provisioned keys.
Set `BPNODE_STCP_WINDOW=16 BPNODE_STCP_PIPELINE=1` on **all five**
Rust nodes. The endpoints reject a pipeline without the window, and
the window excludes PQ key exchange. Use relays built without PAUSE.
The GPU endpoint flags and the independent CUDA batch cap follow the
[stream configuration](gpu-gcm-streams.md#configuration). Rust CPU can
use the same pipeline with all CUDA flags unset. The integration driver
selects these settings automatically. Leave the pipeline variable unset
to retain the previous scheduling. The GPU feature remains optional.

1. The source and relays issue up to 16 queued records on distinct STCP
   connections. They skip the earlier final-hop 4 ms fill delay. They
   retire only the ordered prefix with matching ACK1 IDs and stored
   digests. A failed contact leaves unconfirmed custody pending for a
   one-second retry. The ten-second socket deadline is independent.
2. A relay takes only connections already queued on its single-reader
   listener. It stops at 16 frames or after crossing 16 MiB of frame
   bytes, so a group stays below 32 MiB. A configured
   `RUST_BPNODE_MEMORY_BYTES` limits admission to one frame at a time
   to avoid waiting for a second reservation. Reading an accepted
   connection still has a socket deadline. No network wait holds the
   SQLite writer lock. A single WAL transaction with `synchronous=FULL`
   precedes the downstream wakeup and upstream ACKs. Conflicting IDs
   roll back the admission group.
3. The sink opens every subgroup and checks route, layout and binding
   of the outer ID to the protected session prefix and sequence before
   admitting a group. EOF must be last. One failed check discards the
   group. Up to four scoped workers write and sync new temporary files.
   The single writer publishes complete files in order without replacing
   existing names. Both data directories are synced once per data group
   before any ACK. Each file still has its own sync.
4. A group of files is not atomically visible. A crash can leave a
   committed group partially published. Replays must match existing
   bytes and fill in missing files. Reused temporary names are unlinked
   before exclusive creation, even on the original publication path,
   so a leftover hard link cannot truncate a published file. EOF checks
   every receipt, full session identifier and segment before publishing
   and syncing `complete` and acknowledging EOF.

ACK1 assumes a trusted lab link. A slow peer can delay a whole group.
This experiment retains the existing AES-256-GCM and HMAC-SHA-512
processing and exposes software key material and data to the GPU
driver. It does not establish FIPS validation or suitability for
untrusted networks.

## Regression checks

Run from the Rust root with the CUDA prerequisites from the stream
report. The two `full_endpoint` commands use separate binaries copied
by the integration build into its private `OUT` directory.

```bash
cargo test --locked --release --no-default-features --features software,stcp,gpu,gpu-gcm --test host_custody --example full_endpoint
cargo test --locked --release --workspace
cargo test --locked --release --workspace --features gpu,gpu-gcm
cargo test --locked --release -p bpsec-crypto --features gpu-gcm --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm --test gpu_gcm -- --ignored
cargo clippy --locked --workspace --features gpu,gpu-gcm --all-targets -- -D warnings
export BPNODE_STCP_PIPELINE=1 BPNODE_STCP_WINDOW=16
python3 examples/check_endpoint_ack.py "$OUT/cpu/full_endpoint" --port 30771
BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1 BPNODE_GCM_STREAMS=2 python3 examples/check_endpoint_ack.py "$OUT/gpu/full_endpoint" --port 30776
unset BPNODE_STCP_PIPELINE BPNODE_STCP_WINDOW
```

The relay regression checks conflict rollback, wake after commit,
ordered ACKs and duplicate replay. The publication regression leaves
a stale hard link, reuses its slot, removes one published segment,
replays and attempts a conflicting write. The loopback driver queues
a valid frame followed by a damaged record or a mismatched outer ID.
It requires no ACK, no database record and no output for either group,
then retries the valid frame alone. A separate connection reset after
publication exercises lost ACK recovery and inode preservation.

On this host the default workspace passed 169 tests with two ignored.
The GPU workspace passed 176 with seven ignored. All five hardware
cases passed when run explicitly. The two other ignored cases require
the separate HDTN and old SQLite writer drivers, outside this comparison.
The private CUDA crate passed four tests including its hardware cases.
Both endpoint drivers passed, as did Clippy and the CPU-only build with
an unavailable CUDA compiler. On both minimal builds the endpoint and
relay rejected a missing window or pipeline value 2 before creating
any runtime state.
