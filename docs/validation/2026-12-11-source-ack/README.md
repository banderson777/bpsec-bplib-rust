# Source ACKs and timed contact use at 4,096 bundles

The corrected build delivered all 4,096 files byte for byte with 1,024 at each MOC. Both the disk and tmpfs runs finished with zero pending frames, retry rows, staged handoffs, offer authorizations and protected retry images across 40 databases. No reserved transfer memory remained. **LEO-0 to Wallops was the last downlink to finish on disk.**

## Results, December 11–12, 2026

A is the published build, B adds memory-aware scheduling, C adds graph source batching, bounded writer acquisition and a contact recheck, and D also preserves encrypted retries. The [previous uninstrumented disk pair](../2026-12-11-backpressure/README.md) ran A then B in 247.679 and 320.468 seconds. The traced disk pair reversed the order. Both timed out, for different reasons. Timed-out rows show time observed, not a completed drain.

| Storage and order | Build | Seconds | CPU seconds | Verified files | Pending frames | Source sessions | ACK p95 ms | Receiver admission p95 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Disk 1 | B | 444.046 timeout | 571.19 | 3,167 | 939 | 3,582 | 81.656 | 79.486 |
| Disk 2 | A | 444.092 timeout | 362.75 | 4,096 | 1 | 4,115 | 32.868 | 31.250 |
| Disk 3 | C | 358.453 | 296.76 | 4,096 | 0 | 187 | 85.025 | 81.685 |
| Disk 4 | D | 398.408 | 284.80 | 4,096 | 0 | 180 | 70.978 | 69.300 |
| tmpfs 1 | A | 85.168 | 147.51 | 4,096 | 0 | 4,108 | 1.747 | 1.278 |
| tmpfs 2 | B | 85.336 | 145.76 | 4,096 | 0 | 4,112 | 1.664 | 1.180 |
| tmpfs 3 | B | 85.022 | 139.47 | 4,096 | 0 | 4,110 | 1.412 | 1.007 |
| tmpfs 4 | A | 85.347 | 141.05 | 4,096 | 0 | 4,103 | 1.519 | 1.032 |
| tmpfs 5 | D | 51.656 | 144.61 | 4,096 | 0 | 131 | 2.546 | 1.800 |
| tmpfs 6 | C | 61.132 | 202.74 | 4,096 | 0 | 134 | 11.121 | 6.662 |

* The ABBA storage control averaged 85.258 s for A and 85.179 s for B. The earlier 29.4% penalty did not repeat under this control. B recorded no memory waits or denials in either control. The historical pair lacks receiver probes and these tests cannot uniquely attribute that earlier delay.
* D took 39.4% less time than the B control mean on tmpfs, with slightly higher total CPU (144.61 versus 142.62 core-seconds). More transfers fit in a pass even though ACK p95 rose. LUN1 went from six passes to two, with 512 transfers per pass. The same change occurred at Wallops. Do not use the tmpfs speedup to predict disk performance.
* On disk D took 39.955 seconds longer than C and used 11.96 fewer CPU seconds. D adds persistent ciphertext writes to make protected retries safe. The two single runs had different storage and contact timing. They cannot isolate the cost of that write. D also took longer than the previous untraced A run. A durable-storage speedup over the historical baseline remains unproven.
* The host clock advanced by roughly 8½ hours during the first C tmpfs attempt. I stopped that invalid trial and repeated C from scratch. The retry overlapped part of offline analysis, so treat it as a functional control. Disk D and tmpfs D ran after the clock change. Future replays abort on a wall versus monotonic clock discrepancy over one second. This does not correct clock drift.
* The four disk trials paired every successful source ACK with a receiver operation. In D, receiver admission accounted for 94.33% of summed ACK time. Residual p95 was 2.992 ms. One attempted transfer ACK failed and 16 arming operations failed. The final inventory and delivery audit passed. No exactly-once claim is made for individual links.

### Where time went in D on disk

| Source | Sessions | Successful ACKs | ACK p95 ms | Receiver p95 ms | First-hop passes | ACKs per pass |
|---|---:|---:|---:|---:|---:|---:|
| LUN1 | 44 | 1,024 | 74.099 | 73.577 | 18 | 56.89 |
| LUN2 | 44 | 1,024 | 67.409 | 65.266 | 16 | 64.00 |
| LUN3 | 40 | 1,024 | 71.339 | 70.662 | 17 | 60.24 |
| LUN4 | 52 | 1,024 | 70.463 | 66.287 | 17 | 60.24 |

B averaged 0.994 successful source transfers per negotiated session and D averaged 22.756. Source selection p95 fell from 7.396 ms to 0.024 ms. B had 37 successful source transfers start outside scheduled windows and A had 34. C and D had zero. This is a check of transfer starts, not a requirement to abort an in-flight transfer at close.

| Downlink | Used through pass | ACKs per pass | ACK occupancy | Last ACK, seconds from plan start | Last MOC file, seconds from release |
|---|---:|---:|---:|---:|---:|
| LEO-0 → Wallops | 29 | 35.31 | 56.53% | 393.329 | MOC1 398.395 |
| LEO-180 → Australia | 21 | 48.76 | 55.05% | 285.072 | MOC2 288.782 |
| LEO-0 → Japan | 22 | 46.55 | 57.56% | 292.272 | MOC3 301.057 |
| Lunar polar → Alaska | 10 | 102.40 | 15.93% | 221.877 | MOC4 235.428 |

LEO-0 to Wallops used 29 short openings totaling 26.575 s. Its 8,525,475 wire bytes consumed 2.57% of nominal capacity. The last five passes carried 129, 22, 28, 11 and 15 acknowledged transfers. The 28th pass had 228.897 ms p95 ACK time. These measurements show sensitivity to durable admission and the short contact schedule. The next diagnostic is to split receiver time into SQLite writer acquisition, commit and checkpoint time at Wallops while preserving FULL synchronization.

## Why the source path changed

The graph dispatcher returned up to 32 eligible row IDs per ready first hop. The sender continued a session only for transit bundles. A local source negotiated again, selected another batch and repeated the scan for almost every subject. Both original builds shared this limitation.

The sender can now take another pre-ranked, locally originated custody subject for exactly the same destination node and service. Each offer gets its own transfer ID, memory reservation, endpoint protection, route and final encoded-length check, retry deadline and custody match. An unavailable workspace ends the batch. The default session limit stays at one.

A second delay happened before the transfer ACK timer started. In the two disk timeouts the longest complete source offer-arm phases were 7.042 and 4.666 seconds, beyond the 3-second session timeout. Arming includes database work and can wait behind local admission. Lock acquisition now uses a short busy timeout. A busy transaction leaves the candidate eligible and the sender can finish collecting pending signals. This cannot bound the cost of a durable commit. The sender rechecks the route and contact **after** the commit so a slow write cannot silently authorize transmission on an obsolete route. An already armed subject remains recoverable on retry.

### Delivery can succeed while custody remains outstanding

The disk baseline delivered every file. Its LUN2 outbox still held one frame with a retry and offer authority. Lunar-EQ-120 recorded nine identity conflicts. A lost custody reply after admission can trigger an encrypted retransmission with a different random IV. A keyless relay sees changed bytes under a previously accepted identity and rejects them. The restart regression reproduces that mechanism independently. A transport ACK alone never releases that custody.

The corrected source saves one protected wire image per eligible pending encrypted subject and revalidates it under the current policy before an exact resend. An accepted disposition or expiration retires the image in the same transaction. See [storage and key rotation](../../storage-and-transports.md#protected-source-retries) for capacity, migration and clockless bundle limitations. This keeps conflict checks at keyless relays intact.

## Method and interpretation

* Local Ubuntu under WSL, 20 separate Rust BPNode processes over loopback, fixed coverage routes. Each of the four sources injects 1,024 distinct 8,192-byte subjects for its own MOC. The 72-hour plan runs at 600×. The contact clock starts one second after release. The supervisor checks delivery and drain through about 444 seconds. Only disposable hosts use a 600-second source lifetime.
* All builds use the same release profile and TCPCL-only feature set, 384 KiB of transfer workspace per node, 32,768 pages per database, seven days of replay history, a 32-subject session cap, 5 ms worker pacing, a 3-second session deadline and 5-second custody retry. The supervisor injects the precompiled hosts. Its raw `tcpcl_only` switch concerns the unused compile path. Each trial starts with fresh stores and a release within 10 ms of the target phase. Trials are sequential.
* Disk uses the WSL Linux filesystem. The storage control moves the whole run directory, including databases, logs and output, to Linux tmpfs. SQLite retains WAL and FULL synchronization in both cases. The control removes persistent-media durability and changes filesystem overhead. It is a diagnostic comparison, unsuitable as a deployment or crash-recovery test.
* [Timing probes](trace.py) run only in staged copies. SHA-256 over the wire identifies the same transfer on the same directed link. For repeated bytes, only a single peer interval within the sender span with 1 ms timestamp tolerance is paired. Durations use monotonic clocks. Start times use the common host wall clock. The sender measurement wraps TCPCL send through final transfer ACK, including any interleaved duplex handling. It excludes negotiation, pre-send arming and subsequent custody waits. The receiver interval covers admission, validation and applicable SQLite work. It cannot isolate fsync. Residuals include scheduling, ACK processing and tracing overhead. Pooled percentiles use nearest rank over individual successful transfers. The receiver share divides total paired admission time by total paired ACK time.
* [Contacts](windows.csv) use start-inclusive, end-exclusive intervals relative to plan start. One successful ACK counts once at transfer start. Starts outside contact windows stay visible in [links](links.csv). ACK occupancy sums the portions of those spans before contact close, divided by scheduled open time. Per-pass means include empty openings up to the last used one. Modeled volume compares BP wire bytes with the plan's nominal 100 Mbit/s capacity. The loopback experiment does not emulate RF propagation or rate limiting. Neither percentage measures RF utilization.
* [Runs](runs.csv) and [source summaries](sources.csv) keep timeouts visible. The last complete sample provides timeout CPU and elapsed estimates. CPU is summed process time. Last delivery times use the supervisor's file observations and include sampling delay. [Database inventory](custody.csv) covers the inbox and outbox of every node. Pending frames, retry deadlines, staged handoffs, offer authorizations and protected images overlap. Do not add these counts. Blank fields indicate unavailable instrumentation or an absent table.

## Replay and verify

Use the revision containing this report, stable Rust, Linux, Python 3, GNU patch and local history containing [a89d78d](https://github.com/banderson777/bpsec-bplib-rust/commit/a89d78d32171c4cda01d964339aa3a0d8dcde6ba). Allow several GiB of scratch disk and at least 450,000 KiB free on /dev/shm for the controls. Keep raw logs, stores and test keys private.

```bash
report=docs/validation/2026-12-11-source-ack
bash "$report/replay.sh"                    # Full sequence
bash "$report/replay.sh" final final-control # Corrected build only
```

[Replay](replay.sh) uses the existing fixed-phase supervisor. It reconstructs the two intermediate builds in disposable copies with [batch.patch](batch.patch) and [scheduler.patch](scheduler.patch). Both deltas run backwards from the pinned corrected tree at `f813b43`. The measured Rust application and changed library sources were compared byte for byte after reconstruction and instrumentation. Run from this revision because later source edits can invalidate the patches.

[Analysis](analyze.py) writes aggregate evidence to the printed scratch directory's audit folder. It returns a failure after recording any timed-out disk trial. The full replay therefore need not exit successfully to retain diagnostic data. A corrected build must finish, verify every expected byte and destination, show no rejected transfers, release all charged workspace and leave every retention count at zero after shutdown. Timeouts never qualify as passes.

## Deadlock and recovery checks

Run `python3 docs/validation/2026-12-11-source-ack/watchdog.py` from the repository root. The [watchdog](watchdog.py) runs each test in a fresh process with a 15-second outer deadline, verifies that exactly one test passed and reports the longest observed duration in seconds. All 333 executions completed.

| Test path | Repetitions | Longest run, s | Progress condition |
|---|---:|---:|---|
| Crossed TCPCL offers | 100 | 0.008 | At 64 KiB both sides refuse unavailable reverse data without waiting on their own outbound leases. At 128 KiB both commit and acknowledge. All charges return to zero. |
| Blocked graph receivers | 100 | 0.040 | Four receivers unblock when the last-joined dispatcher drops its senders. Stop signals precede all joins, with both zero and maximum pacing. |
| Reservation wakeup | 100 | 0.006 | An unrelated release cannot grant the wrong outbound permit. The qualifying release wakes the waiter. |
| Writer contention | 10 | 0.129 | A held writer causes bounded deferral without granting a phantom peer or advancing the retry. The offer succeeds after unlocking. |
| Withheld custody reply | 3 | 4.596 | The peer keeps the socket open after ACK. The sender times out, retains custody through refusal, wrong and stale signals, then processes segmented acceptance before the last transfer ACK. |
| Inbound data during outbound ACK wait | 20 | 0.431 | A peer withholds its ACK until it verifies committed reverse data through an independent SQLite reader. |

The first full suite exposed a direct-call test that bypassed the durable retry deadline. The corrected test rechecks the stored deadline against the DTN clock with a monotonic watchdog. It rejects a premature send as a substitute for an actual peer response. A separate TCPCL-only run exceeded its socket deadline during the reverse-data fixture. The fixture now opens its independent inbox before negotiation as native ingress does. The precise cause of that individual timeout was not instrumented. The socket deadlines are unchanged.

Review covered worker shutdown, SQLite and memory acquisition order, and duplex ACK waits. Graph dispatch publishes row IDs after releasing its read snapshot. Memory waits release the allocator mutex. Partial transfers never wait for growth, and outbound duplex processing cannot sleep on its own reservation. Session I/O has a deadline. No deadlock occurred in the exercised cases. This does not prove freedom from every possible interleaving, unbounded OS I/O, or starvation if peers continually contend for insufficient capacity. A resource refusal still requires a later successful retry.

The default `cargo test --locked --all-targets` run passed 171 tests with four ignored harnesses. The TCPCL-only host custody, memory and native application run passed 76 tests with two ignored. Core-only, STCP-only and TCPCL-only all-target checks passed, as did formatting and three geometry tests. Native cFS passed STCP Software Bus delivery and queue release, plus protected C BPNode to Rust TCPCL delivery and replay retention. The constellation harness ran separately. HDTN and historical SQLite upgrade harnesses were outside this comparison.
