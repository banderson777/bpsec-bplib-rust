# Overlapping sink file sync with ordered publication

22 December 2026 UTC · [Stage measurements](gpu-publication-stages.csv) · [Matched CPU and GPU controls and complete application sweep](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-publication.md) · [Earlier CUDA wait investigation](gpu-delay.md)

## Where the sink spent time

The [previous endpoint](https://github.com/banderson777/bpsec-bplib-rust/blob/1a00ff495eae27870724db1298f35cd2c1a0863e/examples/full_endpoint.rs)
used one ordered publisher. For each group it wrote two temporary
files per data record, submitted them to eight sync workers, waited
for every completion, linked each name, removed the temporary names
and synced both directories before starting the next group.

At 16 KiB and GPU batch cap 16 the three publication stages took 1.813 s over
255 groups. File staging took 1.367 s, directory barriers 413 ms and
linking 33 ms. Rereading receipts and outputs at EOF took another
20 ms. Reducing work on the first two steps offered the largest
opportunity while preserving the replay and EOF checks.

Each entry is a single instrumented transfer of sixteen checksummed
2 MiB bundles over five local nodes with a ten-second outage and
one-second retries. Values are summed wall milliseconds before and
after introducing staging with a fixed maximum of 16 workers.
These diagnostic builds predate the CPU limits described below. The stage totals cover the entire mission including
the first record. Recovery runs from the request to restart relay 4
through verified EOF. The stages overlap and must not be summed.

| KiB | Arm | Open ms | Stage ms | Directory ms | Recovery ms |
| ---: | --- | ---: | ---: | ---: | ---: |
| 16 | CPU | 84 → 82 | 1283 → 714 | 383 → 671 | 1982 → 1671 |
| 16 | GPU 16 | 465 → 471 | 1367 → 869 | 413 → 709 | 2217 → 2087 |
| 16 | GPU 1 | 1084 → 813 | 1376 → 797 | 436 → 572 | 2508 → 1941 |
| 256 | CPU | 112 → 64 | 348 → 129 | 66 → 38 | 912 → 436 |
| 256 | GPU 4 | 167 → 165 | 148 → 137 | 37 → 23 | 496 → 617 |
| 1024 | CPU | 76 → 73 | 71 → 103 | 7 → 7 | 579 → 621 |
| 1024 | GPU 16 | 133 → 153 | 134 → 93 | 36 → 8 | 700 → 672 |

Directory calls can take longer when syncs for the next group are
already in flight. CPU and GPU both use this publication path. The
reader still pays for authenticated opening and GPU completion before
any files can be staged. At 1 MiB, for example, both updated runs
had six groups, but GPU opening took 81 ms longer while the directory
totals differed by about 1 ms. Short transfers expose more startup and
end-of-stream work. Scheduling and storage varied across samples,
particularly the earlier 256 KiB CPU sample. Use the alternating
release controls for comparisons. Those releases omit stage timing probes. The final build measures
worker CPU time to control synchronization concurrency.

## Pipeline and failure behavior

This change applies to the pre-provisioned STCP example with
`BPNODE_STCP_WINDOW=16` and `BPNODE_STCP_PIPELINE=1`. Ordinary
delivery, PQ negotiation, the CUDA implementation, the wire format
and relay scheduling are unchanged.

1. The existing reader opens and authenticates a group. Admission
   checks layout, endpoint IDs, sequence binding and EOF position,
   then commits the complete group to SQLite with FULL synchronization.
2. A new staging thread takes only committed groups. It borrows
   payloads from the moved group, checks existing immutable files and
   intra-group duplicates, and writes private temporary files. It
   removes stale temporary names before creating new inodes.
3. Up to 16 persistent workers, created on demand, call `sync_all` on
   owned descriptors as soon as each write completes. At most 32
   files are submitted, distributed round-robin. Eight slots per worker
   in each direction cover even a full group with all results ready
   before the first receive. A failed write drains all previously
   submitted jobs. A write or sync error prevents the group from
   reaching the publisher as a success.
4. A rendezvous channel transfers the opened group and synced names
   to the sole publisher. It uses the existing no-replacement link
   operation in arrival order. A separate signal releases the staging
   names **only after all links and temporary-name removals succeed**.
   The stager may now prepare the next group while the publisher
   syncs the receipt and output directories. This signal is internal.
   Network ACKs remain behind both directory barriers, including
   for a matching replay.
5. The publisher cannot take another group until it finishes the
   current one. EOF requires rereading the full receipt and output
   sequence, then durably publishing the completion marker. A link,
   directory or EOF failure leaves unacknowledged custody at the
   sender. After a crash, byte-identical replay preserves already
   published names and repairs missing files. A conflict fails closed.

The additional stage can keep one more group of up to 16 frames,
plaintexts and connections live. The controlled first-ACK reset still uses synchronous
publication. No timer waits to fill a batch.

## Bounding sync CPU use

In the initial fixed-width sweep, one live GPU sink spent 12.84 of
14.37 CPU seconds on file sync workers. Eight workers also showed
spikes in separate screening. The data identify where the CPU time
went, without pinpointing a kernel or device cause.

The final pool starts with a limit of 16 on Linux when the thread
CPU clock is available. Each worker measures CPU time for `sync_all`
and close, excluding sleep. Only successful groups with at least
eight new files contribute. Files larger than 256 KiB plus 40 bytes
of framing limit the whole group to eight workers and exclude it
from accounting. At the first group boundary after at least 64
eligible files, the pool checks average cost and resets the counters.
Above 250 µs per file the limit drops from 16 to eight. A subsequent
window above 500 µs drops it to four. Each reduction logs
`SINK_SYNC_LIMIT`. Idle workers stay parked. An unavailable clock
limits concurrency to eight or fewer.

These thresholds are heuristics from this WSL host. Backoff lasts
for the transfer and can reduce throughput after a transient spike.
It does not cap total CPU time or bound the duration of a single
sync. Every file still has its own sync and completion.

## Reproducing the probes

In disposable copies of each revision, build the CPU and GPU versions
from the linked procedure. Use `Instant` for wall microseconds and
sum by stage in the sink log. Instrument `ReceiveConfig::open` from
the start of decryption through construction of `Opened`, the group
validation and `admit` call excluding channel waits, `SyncPool::stage`,
the link loop or `Staged::link`, the two directory syncs including
replay checks for data presence, and the EOF reread through marker
publication. Count one group per publication. Use `cpu5_s` from the
mission driver for whole-sink CPU seconds. Capture logs before private
state cleanup. For example, from the integration checkout with the
matching instrumented release tree selected, run the following.

```bash
unshare --user --map-current-user --ipc -- python3 scripts/secure_x25.py \
  "$OUT" "$OUT/apps" gpu gap "$lab/probe.csv" --port 30020 \
  --payload-mib 2 --total-mib 32 --segment-kib 16 --batch-size 16 --trial 2
```

Repeat for the seven rows above with separate ports and private state.
For CPU use `cpu` and omit the batch flag. The CSV records cap zero
for CPU. The comparison uses the same one-second retransmission
timer in both implementations and a separate ten-second I/O deadline.

## Regression coverage

Use the [Rust build, unit and ACK commands](gpu-host-cost.md#regression-checks).
The default and GPU workspaces passed 171 and 179 tests respectively,
with two and seven ignored. All five opt-in CUDA tests passed when run
explicitly. The focused build passed 25 host custody and six endpoint
tests. Clippy, formatting, PQ compilation and CPU-only compilation
with an unavailable CUDA compiler passed.

A new test verifies that staged data is invisible under final names,
that an intervening conflict cannot be overwritten, that a partially
linked group can be repaired and that a missing output directory
fails the barrier. The existing full-window retry exercises all 32
file jobs. The budget test exercises both thresholds, an incomplete
window, a missing CPU clock and all 32 jobs at widths 16, eight
and four, checking for stale completions and exact bytes. The ACK driver creates a directory at `output/partial-0`
to force a staging failure after archive commit. It checks for no ACK
or final file, restarts the sink and sends the same frame twice. The
archive contains one original frame and both published files match.
CPU, GPU default batch and GPU cap one passed this test. All four
driver configurations passed their applicable replay and drain tests.
