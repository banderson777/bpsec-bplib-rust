# Reducing host CPU time during GPU custody recovery

22 December 2026 UTC · [Stage measurements](gpu-host-cost-stages.csv) · [Five-node results and reproduction](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-host-cost.md) · [Previous pipeline](gpu-recovery.md)

See the [delayed completion investigation](gpu-delay.md) for the next set of measurements.

The previous pipeline overlapped authenticated receive with delivery.
It still kept a CPU busy during GPU completion, created file workers
for each group and serialized SQLite admission with file publication.
Large receive windows at the relays could also hold several MiB
behind the same commit before the forwarder could start.

In 16 alternating GPU pairs at cap 16, the new release reached EOF
sooner after restart and consumed fewer CPU seconds per padded MiB
in every pair. Median recovery fell by 7.6–13.2% depending on segment
size. Mission CPU cost fell by 8.0–20.9%. Live CPU utilization rose
at three segment sizes across the two full application sweeps as
throughput increased. The shared host changes helped CPU-only Rust
too. It still recovered sooner in 116 of 120 comparisons.

## Where the host time went

The table shows one instrumented five-node interruption per build
and setting. Each transfer used sixteen 2 MiB checksummed bundles
with pre-provisioned keys, two CUDA streams and one-second retry
timers. Wait times are totals at the sink. Each arrow goes from
[the previous revision](https://github.com/banderson777/bpsec-bplib-rust/tree/fbfb87596ed2f5eb9480d6978f126c48809277ef) to this version.

| Segment KiB | Cap | Wait wall ms | Wait host CPU ms | Authenticated open CPU ms | Recovery ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 16 | 313 → 199 | 313 → 39 | 429 → 182 | 2322 → 2192 |
| 16 | 1 | 575 → 633 | 575 → 56 | 763 → 301 | 2593 → 2287 |
| 256 | 4 | 68 → 68 | 68 → 4 | 158 → 86 | 483 → 471 |
| 1024 | 16 | 30 → 36 | 30 → 10 | 143 → 129 | 696 → 624 |

With 16 KiB records at cap 1, the sink had 2,050 waits. Nearly
every microsecond of its original wait was charged to the calling
thread. Sleeping between queries saved about 519 ms of that CPU time
even though the waits themselves ran longer. Opening can overlap
other work. The whole transfer still has to pay for publication.
At cap 16 the original sink spent 468 ms in validation and admission
and 1,650 ms in publication across 254 groups. In the updated run
these stages took 620 and 1,856 ms across 257 groups, with work on
different groups now proceeding concurrently. Their sum exceeds
elapsed recovery time. No single probe isolates the speedup from
changing the worker pool or relay commit size.

### How to repeat the measurements

Use private copies of both revisions and the linked Ubuntu WSL build
procedure. In the copies only, time each scope with `Instant` and
`clock_gettime(CLOCK_THREAD_CPUTIME_ID)` on the executing thread.
Log whole microseconds before leaving each scope. Sum calls and times
by stage for node 1 (source) and node 5 (sink) over the complete
mission, including the initial record. The CSV repeats the trial's
recovery seconds and mission CPU seconds per padded MiB on each row.
The recovery clock starts at the request to restart relay 4 and stops
at verified EOF. These diagnostic builds are separate from the
uninstrumented controls and application comparison.

- In `cuda-gcm`, measure `queue` from submission through enqueueing
  the wipes and `wait` from there through completion, including event
  recording in the updated build. These scopes nest within the sink's
  batched `open`. They include driver work.
- Measure `admit` around record validation and SQLite acceptance,
  excluding channel waits. Time `publish` around `publish_group`.
- Measure `file` around `stage_file` in the old build and `write_temp`
  in the new one. The latter moves the data and receipt `sync_all`
  calls to workers, shown separately as `sync`. File counts include
  the completion marker. Worker wall times overlap and must not be
  added to publication time.

## Scheduling and durability

1. Each CUDA lane owns a blocking completion event. Submit downloads
   and wipes for all lanes and record every event before waiting.
   Check readiness at most 64 times, sleeping 25 µs on each miss.
   The scheduler can extend these sleeps. A final checked synchronize
   is mandatory even after a ready query. Any submission or completion failure poisons the
   engine. Unfinished work takes the stream cleanup path before host
   staging is zeroized. The kernel and shared CUDA context scheduling
   flags are unchanged.
2. A lab relay taking already queued STCP connections commits as soon
   as a group reaches 4 MiB or 16 frames, or sooner when input runs
   out. The last frame can cross the byte threshold. The frame limit
   is unchanged. A configured node memory budget still forces a single
   reservation. The callback and ACKs follow the FULL commit.
3. With `BPNODE_STCP_PIPELINE=1` and `BPNODE_STCP_WINDOW=16`, the
   pre-provisioned example has one reader, one admission worker with
   a separate SQLite connection and one ordered publisher. Two
   zero-capacity channels allow one group per stage. This can keep
   one more group of up to 16 links, frames and plaintexts live than
   the previous pipeline. The worker checks the entire group including
   route, sequence, record binding and EOF position before committing.
   The publisher reborrows the payload slices from the received group.
   A committed group may still await publication after a crash. Its
   sender retains unacknowledged custody and matching replay repairs
   any missing files. Ordinary synchronous and PQ paths remain separate.
4. The publisher writes temporary files and hands owned descriptors
   to up to eight reusable workers for `sync_all`. Each worker has
   four slots in each direction for at most 32 files per group.
   A staging failure drains already submitted jobs. Publication
   requires success from every job. Existing contents must match.
   Receipt and output directory barriers still precede ACKs, and EOF
   still requires the final reread and durable completion marker.
   Timing and authentication failures never authorize early ACKs.

## Regression checks

Run these in the Rust checkout with the toolchain and CUDA prerequisites
from the linked reproduction instructions. Use a fresh private path for
the standalone CUDA crate to avoid changing the production lockfile.

```bash
cargo test --locked --release --workspace
cargo test --locked --release --workspace --features gpu,gpu-gcm
cargo test --locked --release --no-default-features --features software,stcp,gpu,gpu-gcm --test host_custody --example full_endpoint
cargo test --locked --release -p bpsec-crypto --features gpu-gcm --test cuda_gcm -- --ignored
cargo test --locked --release --no-default-features --features gpu-gcm --test gpu_gcm -- --ignored
cargo clippy --locked --workspace --features gpu,gpu-gcm --all-targets -- -D warnings
cargo check --release --locked --features pq,gpu,gpu-gcm --example full_endpoint
tmp="$(mktemp -d)"
cp -R cuda-gcm "$tmp/cuda-gcm"
cargo test --release --offline --manifest-path "$tmp/cuda-gcm/Cargo.toml" -- --include-ignored --test-threads=1
cargo clippy --offline --manifest-path "$tmp/cuda-gcm/Cargo.toml" --all-targets -- -D warnings
```

Workspace results were 171 passed with two ignored by default and
178 passed with seven ignored with GPU features. Five opt-in CUDA
tests passed explicitly. The standalone CUDA suite passed four tests.
All 25 host custody and four endpoint tests passed in the combined
feature run. New tests exercise a queued third connection at the
4 MiB boundary and a failed staging write followed by a full 32-file
retry. Clippy, PQ compilation, the provider without defaults and
CPU-only compilation with an unavailable CUDA compiler passed.

Using `OUT` from the integration build, all four ACK driver invocations
passed. They cover replay after lost ACK, exact output and drain.
Pipeline checks include read-ahead under SQLite contention and
rejection of a bad group without admitting or ACKing its valid prefix.

```bash
python3 examples/check_endpoint_ack.py "$OUT/cpu/full_endpoint" --port 30786
export BPNODE_STCP_PIPELINE=1 BPNODE_STCP_WINDOW=16
python3 examples/check_endpoint_ack.py "$OUT/cpu/full_endpoint" --port 30771
export BPNODE_GCM_STREAMS=2 BPNODE_CUDA_GCM=1 BPNODE_GCM_BATCH=1
python3 examples/check_endpoint_ack.py "$OUT/gpu/full_endpoint" --port 30776
BPNODE_GCM_BATCH_SIZE=1 python3 examples/check_endpoint_ack.py "$OUT/gpu/full_endpoint" --port 30781
```
