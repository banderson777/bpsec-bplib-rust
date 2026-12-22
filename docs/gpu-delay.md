# Slow GPU completions and checksummed transfer CPU time

22 December 2026 UTC · [Completion probe](gpu-delay-probes.csv) · [Five-node diagnostics](gpu-delay-mission.csv) · [Qualification and controls](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-gpu-delay.md)

See the [sink publication follow-up](gpu-publication.md) for the next comparison.

## What the slow run tells us

In [the previous sweep](https://github.com/banderson777/bpsec-bplib-integration/blob/59d7f8b9a423ed5aed9b4cfb8d49249614afbe1c/docs/wsl-gpu-host-cost.csv),
trial 2 with 16 KiB segments, batch cap 1 and sixteen 2 MiB application
bundles took 7.437757 s to recover. The sink used 5.36 CPU seconds.
It launched 2,050 kernels for 2,050 unique records, with no replay.
The ten-second outage was outside the recovery clock. No per-event
timestamps survived. The cause of that particular delay remains unknown.

I reproduced a mechanism that converts a delayed GPU completion into
sustained host CPU use. The [previous engine](https://github.com/banderson777/bpsec-bplib-rust/blob/2506fb2b2a7507b1ec2e94f7f292883f1fd74bb1/cuda-gcm/src/lib.rs)
polled an event at most 64 times, sleeping 25 µs between queries.
After roughly 6 ms on this WSL host it entered a blocking driver wait
even when the event was still pending. The calling thread then
consumed nearly a core until completion.

| Build | Median wall ms | Median waiting thread CPU ms | Sink CPU s with 4.4 s hold | Recovery s with hold |
| --- | ---: | ---: | ---: | ---: |
| Previous | 20.197 | 14.596 | 5.36 | 6.763 |
| Immediate backoff experiment | 20.605 | 0.156 | 1.01 | 6.972 |
| Final | 20.684 | 0.326 | 1.04 | 6.690 |

The first two columns are from 20 runs per build with a 20 ms
stream delay. The last two columns are single five-node trials
with a deliberately chosen delay large enough to exercise the
slow path. These are diagnostic experiments. Matching the earlier
CPU total cannot identify the event that started the historical
stall. A GPU that is unavailable for seconds still delays delivery.
The final wait used 97.8% less thread CPU in the 20 ms experiment,
at a cost of about 0.49 ms of additional median wall time.

Three unforced instrumented restarts of the previous version took
2.968–3.173 s. The ordered publisher accounted for 2.480–2.715 s
of wall time. Authenticated opening took 0.854–0.933 s, including
0.604–0.682 s of CUDA waits. Final synchronization consumed only
3.1–3.4 ms of thread CPU summed over 2,050 operations. A slow device
changes this profile substantially. Publication and opening overlap,
so their times cannot be added.

## Changes

- The first eight misses each sleep for 25 µs. Subsequent misses
  double the requested sleep up to 1 ms. This caps wakeup frequency
  during a stall. The OS can extend a sleep. Readiness queries
  propagate errors, and a final successful synchronization remains
  mandatory before host output can be read. There is no forced
  success, retry timer change or automatic switch to software GCM.
  A device that never completes or reports an error can still block
  a transfer. External supervision remains important.
- A timing-disabled completion event covers the ordered download
  and device wipe on each lane. We disable automatic cross-stream
  dependency tracking **only on the engine's private cudarc wrapper**.
  Each allocation and all its views belong exclusively to a single
  stream, including release. No CUDA context scheduling flags change.
  Any future cross-lane sharing must restore tracking or explicitly
  order every use. Failed work still poisons the engine and uses the
  stream cleanup path. Authentication and CUDA kernels are unchanged.
- The source retains each original encoded buffer until sealing.
  It releases the input chunk before appending protected output to
  custody IDs. This avoids an intermediate copy of each plaintext
  bundle. The source still checks group cardinality, commits in
  order and holds at most 16 input records.
- A singleton CUDA X-25 encode now borrows the contiguous tiles in
  the encoded block. Multi-bundle launches still gather complete
  tiles. Wire format, tail processing and launch counts are unchanged.
  This saves one payload-sized copy on 4 MiB application bundles.
- The initial version doubled the sleep immediately. In eight
  alternating pairs its median recovery rose from 2.296 to 2.394 s,
  despite lower CPU cost. The final schedule preserves the earlier
  short waits for the common case. A separate trial with larger SQLite
  pages showed no consistent benefit and was discarded.

## Diagnostic reproduction

Use the linked integration procedure on Ubuntu WSL and private
copies of both Rust revisions. The early schedule is reproducible
by changing the initial `short` in `wait_until_ready` from 8 to 1.
The CSV labels `previous`, `early` and `final` distinguish the builds.
The diagnostic holds and logging were only in disposable copies.

1. In a Linux standalone `cuda-gcm` test create `Engine::new(0)`.
   Enqueue a `cuLaunchHostFunc` callback on lane 0's stream. It
   sleeps for 20 ms and makes no CUDA calls. Record the lane event
   immediately after queueing the callback. Time the previous polling
   loop and synchronization, or `wait_for_completion`, using `Instant`
   and `clock_gettime(CLOCK_THREAD_CPUTIME_ID)`. Repeat 20 times
   serially and record integer microseconds.
2. For the five-node hold use a separate build. After queueing the
   wipes and just before recording completion events, insert the same
   callback with a 4,400 ms sleep once on lane 0 when `self.launches`
   is 128 and argument 1 is `sink`. Check submission success and a
   single marker in node 5's log. Use the 16 KiB cap-one interruption
   command below. The early hold used the previous endpoint with only
   the early driver changes. A first-record replay explains its extra
   launch. The final hold used the complete updated endpoint.
3. For the unforced previous-build measurements omit the hold. Use
   the [stage timing method](gpu-host-cost.md#how-to-repeat-the-measurements)
   and also time `self.done.synchronize()` inside `wait`. Record
   microseconds over the entire sink process. Sample indices 1, 2
   and 8 identify the three gap runs in a sequence containing five
   intervening live diagnostics. Blank stage columns indicate that
   tracing was off.

```bash
unshare --user --map-current-user --ipc -- python3 scripts/secure_x25.py \
  "$OUT" "$OUT/apps" gpu gap "$lab/diagnostic.csv" --port 30010 \
  --payload-mib 2 --total-mib 32 --segment-kib 16 --batch-size 1 --trial 2
```

These diagnostics keep temporary keys, payloads and logs in the private
test directory. Remove that directory after collecting the aggregates.
The published qualification used fresh uninstrumented builds and an
independent archive audit.

## Tests

Run the [GPU and CPU checks](gpu-host-cost.md#regression-checks).
The CUDA crate tests use the same private-copy method. The new
wait test models 100 consecutive pending results, both success and
driver failure, immediate completion and the capped delays. The X-25
test switches from a gathered batch to a singleton and compares all
64 tile tails to scalar encoding, checking that no gather remains.

The GPU workspace passed 179 tests with seven ignored. The default
workspace passed 171 with two ignored. Five opt-in CUDA tests passed
explicitly. The standalone CUDA crate passed all five tests.
The combined build passed 25 host custody and four endpoint tests.
Clippy, formatting, the CPU-only dependency and build checks, PQ
compilation, and four lost-ACK driver configurations passed.
