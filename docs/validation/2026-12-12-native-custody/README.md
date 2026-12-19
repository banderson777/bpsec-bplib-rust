# SQLite custody operations on GitHub-hosted Ubuntu

**All eight trials passed.** All 32,768 payloads were correct, with exactly 1,024 deliveries per MOC per trial. All 320 queue checks were clean, with zero outstanding custody. Every trial used the same normalized contact and payload signature. All 16,384 successful ACK spans on the two traced links matched peer admissions. No transfer ACK failures were recorded. The most consistent result across jobs was lower mean CPU consumption. Contact timing still dominates the variation in end-to-end performance.

| Comparison | Baseline drain s | Candidate drain s | Change | Baseline CPU s | Candidate CPU s | Change |
|---|---:|---:|---:|---:|---:|---:|
| SQLite only | 53.5135 | 48.0740 | −10.16% | 68.825 | 64.540 | −6.23% |
| SQLite and dispatch guard | 73.5185 | 71.5985 | −2.61% | 73.985 | 69.070 | −6.64% |

These are arithmetic means of two runs per build per job. The baseline itself differed by 20.005 s across VMs. Neither the difference between jobs nor a single contact measures the effect of the dispatch fix. The two observations per build cannot establish a guaranteed acceleration or a confidence interval useful for deployment planning.

## Final comparison

The candidate took **8.244 s longer** in the first pair and **12.084 s less** in the reversed pair. On LEO-0 → Wallops both candidate runs had lower offer, acceptance and ACK p95 than either baseline run. The mean Wallops offer fell from 1,115 to 604 µs and the mean acceptance from 1,074 to 468 µs. Most of that difference occurred inside the WAL commit. Disk variation therefore limits how much of the change can be attributed to SQL preparation. The aggregate regression proves atomicity. Wallops recorded one commit per successful offer and one per acceptance in this workload, so these trials do not measure the savings from aggregating several matches in one transaction.

**Japan constrained the slow candidate trial.** In B1 the first two Japan windows carried 134 transfers combined, compared with 427 in B2. Admission p95 was 5.019 ms versus 2.053 ms, with ACK p95 of 7.100 ms versus 2.592 ms. B1 had one unsuccessful offer call on that lane and no failed transfer ACK. It needed a sixth contact for the last 87 bundles. A2 also needed six contacts, with 25 left for the last one. The per-operation timings cannot by themselves identify the cause of the unsuccessful offer. MOC3 was last in both candidate runs. Inspect receiver admission and shared storage on that lane before increasing session or retry limits.

The following worker tables average over **successful calls** in each build. Writer, WAL and checkpoint columns give microseconds per outer operation including zeros. The acceptance span runs the in-session matching and release logic. It excludes subsequent scanning for delayed offers.

| Trial | Drain s | Bundles/s | CPU s | Last delivery s | Wallops passes | Japan passes | Wallops ACK p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| A1 | 69.851 | 58.639 | 70.81 | 69.274 | 5 | 5 | 2.32 |
| B1 | 78.095 | 52.449 | 72.15 | 77.383 | 5 | 6 | 1.82 |
| B2 | 65.102 | 62.917 | 65.99 | 64.042 | 4 | 5 | 2.048 |
| A2 | 77.186 | 53.067 | 77.16 | 77.182 | 5 | 6 | 2.901 |

| Wallops operation | Calls | Commits | Mean µs | Writer µs | WAL commit µs | Checkpoint µs |
|---|---:|---:|---:|---:|---:|---:|
| A offer | 2049 | 2049 | 1115.17 | 6.96 | 1016.26 | 11.39 |
| B offer | 2048 | 2048 | 603.97 | 3.33 | 531.92 | 17.48 |
| A acceptance | 2048 | 2048 | 1073.64 | 10.12 | 954.36 | 16.19 |
| B acceptance | 2048 | 2048 | 467.69 | 5.95 | 401.75 | 11.40 |

[Environment](final/environment.txt) · [Signatures](final/conditions.csv) · [Trials](final/runs.csv) · [Nodes](final/nodes.csv) · [Storage audit](final/custody.csv) · [Worker costs](final/costs.csv) · [SQLite](final/sqlite.csv) · [Lanes](final/lanes.csv) · [Passes](final/passes.csv) · [Intervals](final/periods.csv) · [Sources](final/sources.csv) · [Links](final/links.csv) · [Windows](final/windows.csv)

### Per-node resource use on the final runner

Each column averages two runs. RSS, on-disk queue footprint and queue depth are means of sampled peaks. The [full node records](final/nodes.csv) also include transfer counts, throughput, ACK tails, workspace and CPU utilization. The cloud nodes consumed the most CPU. Cloud-1 averaged 11.49 CPU seconds before and 9.46 after, while Cloud-2 averaged 11.10 and 10.12. Those totals do not establish CPU saturation.

| Node | A CPU s | B CPU s | A RSS MiB | B RSS MiB | A DB MiB | B DB MiB | A peak queue | B peak queue |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| LUN1 | 4.86 | 4.97 | 16.61 | 16.76 | 12.95 | 13.02 | 1002.50 | 1003.00 |
| LUN2 | 4.97 | 4.86 | 16.48 | 16.80 | 12.87 | 13.08 | 988.00 | 1006.00 |
| LUN3 | 4.86 | 4.99 | 16.05 | 16.75 | 12.94 | 13.10 | 1005.00 | 1008.50 |
| LUN4 | 5.04 | 4.89 | 16.20 | 16.58 | 12.98 | 13.14 | 1008.00 | 1002.00 |
| Lunar-EQ-0 | 1.92 | 1.79 | 15.46 | 15.62 | 12.77 | 12.99 | 327.00 | 345.50 |
| Lunar-EQ-120 | 1.89 | 1.83 | 13.63 | 12.96 | 11.47 | 11.64 | 149.00 | 127.50 |
| Lunar-EQ-240 | 2.01 | 1.93 | 14.05 | 14.86 | 11.21 | 11.67 | 141.00 | 169.50 |
| Lunar-polar | 2.21 | 2.12 | 13.82 | 13.74 | 14.37 | 14.58 | 493.00 | 532.00 |
| LEO-0 | 4.58 | 4.13 | 18.21 | 18.60 | 16.94 | 16.09 | 652.50 | 559.00 |
| LEO-180 | 2.50 | 2.29 | 15.43 | 15.62 | 12.95 | 12.71 | 419.50 | 387.50 |
| Alaska | 1.94 | 1.85 | 13.00 | 12.77 | 12.18 | 12.37 | 6.00 | 7.50 |
| Wallops | 1.83 | 1.70 | 12.54 | 12.42 | 11.79 | 11.32 | 4.00 | 3.50 |
| Australia | 1.89 | 1.76 | 12.59 | 12.43 | 11.48 | 11.33 | 7.00 | 13.00 |
| Japan | 1.84 | 1.74 | 12.28 | 12.40 | 10.80 | 10.76 | 3.00 | 4.50 |
| Cloud-1 | 11.49 | 9.46 | 27.97 | 27.62 | 13.47 | 12.97 | 432.50 | 447.50 |
| Cloud-2 | 11.09 | 10.12 | 29.62 | 28.71 | 16.46 | 16.85 | 665.00 | 509.00 |
| MOC1 | 2.27 | 2.20 | 14.46 | 14.46 | 9.31 | 9.46 | 267.00 | 118.50 |
| MOC2 | 2.21 | 2.12 | 14.39 | 14.52 | 9.01 | 9.25 | 154.50 | 70.50 |
| MOC3 | 2.12 | 2.08 | 14.50 | 14.45 | 9.26 | 9.04 | 117.00 | 75.50 |
| MOC4 | 2.46 | 2.23 | 14.61 | 14.51 | 9.39 | 9.07 | 325.00 | 254.00 |

## SQLite-only comparison

The candidate drained sooner in both pairs. A1 required four Wallops openings, while the other three trials used three. A2 and both candidates finished delivery at approximately 44 s. Emptying the remaining custody queues and observing that state took a further 2.16–6.46 s in those three trials. The difference between last delivery and final drain is why both outcomes are measured.

| Trial | Drain s | Bundles/s | CPU s | Last delivery s | Wallops passes | Japan passes | Wallops ACK p95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| A1 | 57.119 | 71.71 | 69.74 | 55.925 | 4 | 3 | 1.686 |
| B1 | 50.255 | 81.504 | 66.1 | 43.794 | 3 | 3 | 1.617 |
| B2 | 45.893 | 89.251 | 62.98 | 43.733 | 3 | 3 | 1.764 |
| A2 | 49.908 | 82.071 | 67.91 | 43.693 | 3 | 3 | 1.665 |

| Wallops operation | Calls | Commits | Mean µs | Writer µs | WAL commit µs | Checkpoint µs |
|---|---:|---:|---:|---:|---:|---:|
| A offer | 2048 | 2048 | 492.17 | 3.07 | 407.48 | 3.67 |
| B offer | 2048 | 2048 | 296.91 | 3.32 | 240.15 | 1.86 |
| A acceptance | 2048 | 2048 | 427.84 | 6.55 | 325.10 | 8.78 |
| B acceptance | 2048 | 2048 | 315.98 | 5.88 | 248.61 | 12.46 |

[Environment](control/environment.txt) · [Signatures](control/conditions.csv) · [Trials](control/runs.csv) · [Nodes](control/nodes.csv) · [Storage audit](control/custody.csv) · [Worker costs](control/costs.csv) · [SQLite](control/sqlite.csv) · [Lanes](control/lanes.csv) · [Passes](control/passes.csv) · [Intervals](control/periods.csv) · [Sources](control/sources.csv) · [Links](control/links.csv) · [Windows](control/windows.csv)

## What changed

[The store](../../../src/host_custody.rs) now prepares and reuses the retry, protected-wire conflict, peer authorization, pending and release statements. The offer path obtains the prepared statements before acquiring the WAL writer. It still compares the exact frame under the lock, checks the retry deadline, pins any protected representation, records the authorized peer and commits before sending. A busy writer or conflicting wire image cannot grant a new offer.

[The TCPCL sender](../../../examples/cfs_bpnode_app.rs) releases the accepted members of one in-session aggregate custody signal in one transaction. It keeps the singleton path allocation-free for receipt collection. It checks disposition, sequence and destination scope, then uses ID and SHA-256 digest to guard every retirement. The frame and its retry, protected image and peer rows change together. An error rolls back the group before in-memory offer state advances. Delayed or out-of-session matches still use the existing durable lookup. No coalescing across separate signals, new waiting interval, schema migration, wire change or reduction in durability was introduced.

## Method and acceptance

Both comparisons used standard GitHub-hosted x64 Ubuntu 24.04 VMs in the public repository. Each job ran two builds on **one** VM in A1, B1, B2, A2 order. Treat the two jobs separately. A was the published single-copy implementation at [30d2de1](https://github.com/banderson777/bpsec-bplib-rust/commit/30d2de1001f73e6049d78aca64f575a98fdf145e). The [first job](https://github.com/banderson777/bpsec-bplib-rust/actions/runs/49002290564) used B at 6203bf9 with only the custody optimization. The [second job](https://github.com/banderson777/bpsec-bplib-rust/actions/runs/49003013726) used B at e3edfb8 with the dispatch guard correction as well. The public workflow restricts execution to the public repository. No private runner job is needed.

* Each arm used its own Cargo target directory and the same locked dependencies, release flags, TCPCL-only host, SQLite build and probes. A local build check with a shared target directory linked the baseline library into the candidate and failed compilation. No trial used that configuration. One binary per arm ran twice. Compare their hashes and the normalized plan and delivery signature in the conditions tables.
* Each trial used fresh disk-backed WAL databases with FULL synchronization, 32,768 pages per queue, 604,800 s replay retention, 393,216 bytes of shared transfer workspace per process, 5 ms worker pacing, a 3 s TCPCL timeout, 5 s custody retry and at most 32 bundles per session. The test-only lifetime was 600 s. Deployment defaults are unchanged.
* Each of four sources offered 1,024 deterministic 8,192-byte payloads, 32 MiB per trial. Twenty Rust native worker processes used TCPCLv4 over IPv4 loopback with dynamic ports. The BCB source and paired MOC shared deterministic lab-only keys. No TLS, cFE executive, C peer, physical satellite, WAN emulator, induced packet loss or link shaper was present in these performance runs.
* The [coverage graph](../../../examples/constellation/geometry.py) routes LUN1 via lunar EQ-0, LEO-0, Wallops and Cloud-1 to MOC1. LUN2 uses EQ-120, LEO-180, Australia and Cloud-2. LUN3 uses EQ-240, LEO-0, Japan and Cloud-1. LUN4 uses the polar orbiter, Alaska and Cloud-2. Each MOC returns custody signals to its cloud node. The 72 h schedule at 600× spans 432 s plus 12 s drain allowance. The graph uses contact capacity and one-way light time for routing. The sockets experience local host timing. Traffic starts one second before plan origin within a 10 ms tolerance.
* The supervisor checks all expected filenames, destination, sequence and exact bytes after decryption and waits for drain. A second reader checks the payloads again and uses SQLite quick_check plus counts of pending payloads, retries, handoffs, peer offers and protected images in **both** queues at each node. Every count must be zero. Replay records may remain. Current workspace reservations and rejected complete ingress must be zero. The post-download verifier checks the CSV records independently. Raw keys, queues and payloads stay on the ephemeral runner.
* Drain time runs from release through the first observation of completed delivery and empty custody queues. The supervisor polls at about 200 ms. CPU is the sum of process CPU seconds. RSS, SQLite file sizes and queue depths are sampled peaks. Workspaces exclude SQLite caches and process runtime. Do not add p95 values or treat overlapping sender and receiver work as separate elapsed intervals.

## Worker timing

The scratch-only [probe](probe.py) takes thread-local snapshots in the instrumented bundled SQLite library. LEO-0 measures offer preparation and durable arming, then in-session custody signal processing on the Wallops and Japan lanes. Each successful call contributes an elapsed duration, a count and duration of write-transaction begins, WAL frame commits including synchronization, and checkpoints. Begin timings include bookkeeping and contention. They are not a direct measure of time blocked on a lock. A zero checkpoint p95 across calls is expected when fewer than 5% of operations run a checkpoint. The lane spans also include trace emission. The cost table excludes emission of the final worker record. The SQLite trace itself adds overhead in both arms.

## Repeat or audit

Run at the desired candidate revision in a full Linux clone with Rust, Python 3, Git, Bash, GNU tools, OpenSSL development files, pkg-config and a C compiler. The launcher builds committed HEAD. Use a new private directory on local disk. Avoid live workloads sharing the volume during measurement.

The launcher exports the complete source tree for each revision. Both builds disable default features and use TCPCL as their only transport. The baseline at `30d2de1` uses `tcpcl`. The candidate uses `software,tcpcl` to enable the software provider for the test keys. The hosted comparison also runs on pull requests to `main` that change this launcher, its workflow or a Cargo manifest.

```sh
study=docs/validation/2026-12-12-native-custody
cargo fetch --locked
work=$(mktemp -d "$HOME/custody.XXXXXXXX")
bash "$study/replay.sh" "$work"
bash "$study/replay.sh" --audit-only "$work"
python3 -B "$study/test_analysis.py" -v
python3 -B "$study/verify.py" "$study/control"
python3 -B "$study/verify.py" --historical "$study/final"
```

For hosted replay select **Native SQLite custody comparison** in public GitHub Actions and run it manually. The [workflow](../../../.github/workflows/native-custody.yml) checks the aggregate regressions before the four trials. Only environment data and summary CSVs are uploaded. The raw-data audit needs an intact local trial directory. The independent CSV checker runs on either archived directory without raw data. The archived evidence remains available after the seven-day Actions artifact retention period.

The current verifier reconciles each directed link's acknowledged transfers with starts in its scheduled windows. New candidate runs fail on any start outside a window. The pinned baseline reports violations as warnings. The archived final comparison predates this check and has one LUN2 start outside contact in B1. Use `--historical` only to read pre-fix evidence. Run #22 had a similar LUN3 → Lunar-EQ-240 start in B2. The timestamps measure entry to the send operation, so they cannot establish the exact wire time. The native sender now checks the selected first hop's remaining serialization capacity at its first TCPCL write. An ACK may arrive after closure.

In new `nodes.csv` reports, `deferred_starts` counts attempts stopped before the first transfer byte. These attempts are excluded from successful ACK counts, ACK latency and `ack_errors`.

## First-hop admission timing

New replays write `audit/admissions.csv`. Run
`python3 -B "$study/verify.py" --require-admissions "$work/audit"` to check a
downloaded comparison. The ordinary verifier also checks this table when present.
It reconciles aggregate counts and durations with the individual source/contact
groups and checks that the slowest ACKs fit within their parent group's totals.
Runs through #24 predate the probe and cannot provide this breakdown.

For each LUN → orbiter hop, the benchmark records thread-local SQLite counter
deltas across one `admit_tcpcl_wire` call. It checks every snapshot against the
receiver's commit span, including failures. The directed ACK join uses the wire
digest and time containment with 1 ms skew tolerance. A retry cannot reuse a
receiver sample. Only successful, uniquely matched pairs contribute durations.
Raw times, wire digests and individual records stay in the private run directory.
Both host archives undergo a two-connection contention, commit and checkpoint test.
The production SQLite build, busy timeout, FULL synchronization and ACK path are unchanged.

* Select one trial, a source or `pooled`, and either `contact=all` or a numbered
  contact. Contact membership uses the sender's start in the
  half-open window. Durations include the entire ACK even if it ends after close.
* `acked` and `paired` show coverage. `samples` counts the selected pairs, either
  all or the slowest 5% by **ACK** duration, rounded up within that group.
  The cohorts overlap. Each `*_us` is a sum. Divide by `samples` for a mean
  including zero-cost admissions. `*_calls` counts invocations and
  `*_admissions` counts affected pairs. Percentiles are in milliseconds.
* `busy` times busy-handler callbacks inside `writer` (write-transaction begin).
  It includes retry sleeps and scheduling delays. A slow begin alone cannot
  establish contention. `sync` times WAL file sync calls inside `commit`
  (committing WAL frames), including header and padded writes. Checkpoints
  are measured separately. These nested times must not be added to their parents.
* Compare busy and sync totals for the **same** slow ACKs, especially contact 2.
  `admission` also includes non-database work. `residual` is ACK time outside
  admission, including transport, scheduling and trace overhead. Subtracting
  independent p95 values cannot recover the p95 of a difference. Use disk-backed
  trials for storage conclusions. A tmpfs replay only tests the measurement path.

## Writer ownership and staggered source openings

The optional experiment below builds both revisions once and uses those same
two binaries for eight disk-backed trials. Start from a private, empty directory
on Linux with the locked dependencies available. The normal hosted comparison
keeps its original probes, schedule and artifact format.

```sh
study=docs/validation/2026-12-12-native-custody
work=$(mktemp -d "$HOME/writer-study.XXXXXXXX")
bash "$study/replay.sh" --writers --build-only "$work"
python3 -B "$study/writer_study.py" "$work" --count 512 --gap-ms 800
python3 -B "$study/writer_study.py" "$work" --count 512 --gap-ms 800 --audit-only
```

The default is 4,096 bundles per trial. The smaller WSL workload above retains
the 600× time scale, 8 KiB payloads, 32-bundle session limit and 72-hour plan.
Use enough traffic to exercise contact 2 on all four lanes. A missing lane or
an unmatched successful second-contact ACK fails the audit. Use a fresh
directory for a new run.

### Hosted writer study

In **Native SQLite custody comparison**, select **Run workflow** and enable
`writer_study`. This opt-in job checks that the runner's temporary directory
is on ext4, builds the two instrumented binaries once and runs eight trials
with 8 KiB application payloads followed by eight with 16 KiB. Each trial
uses 4,096 bundles, 1,024 per source. The second series doubles payload size
while keeping the session and memory limits unchanged. The audit independently
reconstructs every payload and checks its destination and SHA-256 digest.

For the same workload locally, use a fresh build as above and run both
commands in order against that directory.

```sh
python3 -B "$study/writer_study.py" "$work" --count 4096 --gap-ms 800 --payload-bytes 8192
python3 -B "$study/writer_study.py" "$work" --count 4096 --gap-ms 800 --payload-bytes 16384
```

The `writer-audit` artifact separates results into `writer-audit/` and
`writer-audit-16384/` alongside environment metadata and host binary hashes.
Each `trials.csv` identifies its payload size in bytes. To verify a series again,
pass its original arguments with `--audit-only` in the private build directory.
Compare opening schedules within each size first. The fixed order across
sizes leaves possible time and disk effects in any size comparison.

### Contact schedule

Only the second LUN → orbiter windows move. In the synchronized runs all open
at 12.575 s. An 800 ms step delays the four openings by 0, 800, 1,600 and
2,400 ms, then reverses the assignments in the other block. Each close moves
by the same amount as its opening. This is a synthetic contact plan for
diagnosis. All other windows, propagation delays, rates and payloads stay
fixed. The first block runs baseline then candidate with synchronized openings,
then candidate and baseline with staggered openings. The second block reverses that order. Inspect each
pair and sample count before interpreting pooled results. Staggering can
change which transfers fit and how much downstream traffic is active.

### Reading the private audit

The scratch SQLite build records monotonic intervals from successful WAL
writer acquisition until immediately before unlock on each orbiter inbox.
The receiving worker tags admissions. The handoff worker tags retirement
of copied rows and replay-history cleanup separately. The outbox has a
different WAL and cannot own the inbox lock. Unclassified work, including
startup, stays under `other`. No writer timeout, transaction, synchronization
setting or ACK ordering changes. Tracing itself has overhead.

Only share aggregate CSVs, build fingerprints and environment metadata. Keep raw logs, keys,
database files, timestamps, per-admission identifiers and wire digests private.

* `trials.csv` gives delivery, coverage, failed attempt and contact counts.
  `outside` includes successful and failed transfer starts on all links.
  An out-of-window candidate start fails the audit.
  `contact2_failed` counts failed source ACKs starting in the second window.
  `arm_errors` counts unsuccessful source custody offer setup calls.
  `failed-acks.csv` identifies affected links when an attempt fails. A later
  successful retry can drain custody. Failed attempts do not enter timing means.
* `writers.csv` counts lock intervals per orbiter and owner. The audit reconciles
  intervals emitting WAL frames against successful inbox commits in this workload.
  Frame bytes count data sent through the WAL frame writer, excluding the WAL header.
* `overlap.csv` groups matched ACKs by trial, source and contact. `contact2.csv`
  pools both repetitions per build and step and ranks their combined slowest 5%.
  Divide `*_us` by `samples` to get mean microseconds per matched ACK.
* `handoff.csv` splits matched second-contact ACKs within each trial by
  whether admission missed the inbox lock while handoff held it. Each ACK
  appears once, even after repeated misses. Empty groups are omitted.
* `intersections.csv` further splits these groups by whether any WAL sync
  overlapped another orbiter's admission sync. Compare `sync_us / sync_calls`
  within the `handoff_miss=0` rows, then compare busy time and handoff lock
  coverage between the two schedules. Longer syncs have more opportunity to
  overlap. The group means alone cannot identify a storage bottleneck.
* `handoff_misses` counts failed WAL write lock attempts sampled while a
  handoff held that same inbox lock. A release before the sample can leave a
  miss unresolved. `handoff_busy_us` is the intersection of busy callbacks
  with that owner's lock intervals. `busy_uncovered_us` includes backoff after
  release and gaps in observation. `handoff_prelock_us` covers overlap before
  the admission's first acquisition, including time outside callbacks.
* `peer_hold_us` measures how much of the admission's inbox writer interval
  coincided with any inbox writer on another orbiter. Divide by `hold_us`.
  `peer_sync_us` intersects admission WAL syncs with the union of concurrent
  admission syncs on other orbiters on this host. Divide by `sync_us` for
  the share. Temporal overlap alone cannot establish device contention.
  These intersecting durations are already included in the outer timings.

## Additional local regression evidence

See the [test register](../../../TEST-CASES.md), [case timings](cases.csv) and [supervised checks](native.csv). The default release suite passed 182 cases with four delegated. TCPCL with handoff batching passed 84 with two delegated. Those counts overlap. Nine supervised checks passed, including 333 watchdog repetitions, old WAL recovery, cFE and C interoperability. The live HDTN harness was outside these runs.

A serial handover test once observed a socket to the previous peer during the expected gap. The original test passed on immediate replay. It now waits for the exact plan digest and checks the DTN clock before injection. Ten consecutive runs passed with the original negative socket assertions. The initial cause remains unproven. Separately, an extracted duplicate dispatch blocked for three seconds because a failed insertion constructed a temporary guard whose destructor tried to lock the same mutex. The fix creates a guard only on successful insertion. A child-process regression checks both prompt refusal and preservation of the first owner.

A separate local retention test observed an outbox receipt 618 ms earlier than the inbox receipt. Production retains the earlier timestamp. The test now seeds an older inbox receipt after checking that admission generated a timestamp. It verifies that exact value survives restart and handoff. This fixture adjustment followed the hosted tests and does not change the measured worker code.
