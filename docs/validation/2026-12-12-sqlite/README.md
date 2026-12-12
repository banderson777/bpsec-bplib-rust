# SQLite transactions and checkpoint latency in the 20-node scenario

**Keep the standard checkpoint policy and single-row native handoff by default.** All eight audited trials delivered 4,096 byte-exact files to the correct MOCs (1,024 each). All 320 database inventories had zero pending records, retries, staged handoffs, offers and retained protected frames. Each database passed `PRAGMA quick_check`. No trial stalled through the deadline. The slowest finished only about nine seconds before it.

For subsequent changes to transit admission see the [node study](../2026-12-12-node/README.md). The replay script restores the original admission path for the measured variants.

## Measured results

Each row is one traced release build, run once on disk and once with the complete run directory in tmpfs. CPU is the sum of the 20 processes. The three p95 columns below are disk measurements in milliseconds. Parentheses give the label used in the CSV files.

| Native handoff and WAL policy | Disk drain s | Disk CPU s | tmpfs drain s | WAL commit p95 | Checkpoint p95 | Source ACK p95 |
|---|---:|---:|---:|---:|---:|---:|
| Published single row, stock (`published`) | 247.949 | 244.01 | 51.111 | 15.742 | 29.712 | 35.056 |
| Batch, 1,000/2,048 pages (`optimized`) | 284.061 | 307.33 | 72.130 | 28.725 | 48.580 | 61.290 |
| Batch, 512/768 pages (`tuned`) | 379.891 | 320.01 | 61.929 | 31.280 | 56.213 | 63.112 |
| Batch, stock (`batch`) | 435.323 | 392.15 | 79.342 | 39.775 | 78.903 | 68.601 |

The stock-policy batch run cut observed disk commits from 110,362 to 100,183 (9.2%) and checkpoints from 2,202 to 2,011. It still took 75.6% longer. Writer acquisition p95 rose from 8.655 to 18.591 ms. There were 440 nonzero writer-start results versus 185, with no failed measured WAL commits or checkpoints. One failed ACK and an extra successful ACK were recorded at the sources. Transport attempts can exceed distinct file count.

The matched peer admission spans accounted for 93.71% of cumulative source ACK time in the disk batch run. Admission includes more than SQLite's WAL write. The p95 admission span was 66.243 ms while p95 selection was 0.027 ms. LEO-0 delivered 33.03 subjects per used Wallops pass across 31 passes versus 56.89 across 18 for the published build, with similar ACK occupancy (56.39% versus 54.17%). MOC1 finished last. All four MOCs had their files by 44.693 s in the batch tmpfs run, but custody drain took until 79.342 s.

Raising the socket checkpoint threshold reduced total measured checkpoint work on disk from 25.205 to 22.688 summed seconds but increased the p95, and the peak sampled per-node SQLite footprint rose from 17,558 to 34,939 KiB. Neither experimental threshold improved the disk drain time over the published build. Future work should isolate durable peer admission and writer contention on a stable host with ample free space before changing synchronization or timers.

### Isolated queue control

[Four alternating tests](handoff.csv) moved 192 pre-staged 8,320-byte subjects on disk with no concurrent reader or sender. The [test](handoff.rs) times the whole queue copy, then verifies ordering, content, receipt timestamps and empty queues. Its p95 charges the full call duration to each copied row. It does not divide latency by batch size.

| Build order | Copy calls | Queue drain in ms | p95 copy in ms |
|---|---:|---:|---:|
| Published | 192 | 1,399.023 | 38.926 |
| Batch | 64 | 454.373 | 20.129 |
| Batch | 64 | 449.904 | 11.331 |
| Published | 192 | 1,248.395 | 8.592 |

Mean backlog drain fell 65.8% from 1,323.709 to 452.139 ms. This measures the benefit of sharing durable transactions when work is waiting. It does not predict end-to-end improvement in a contact-limited network.

## What changed

By default the single native handoff worker makes two durable commits per queued item, even with a backlog. With the Cargo feature `handoff-batching` it takes an immediately available FIFO prefix of up to eight rows. There is no wait to assemble a group. The byte ceiling for batching is the smaller of 64 KiB and one third of the budget's single-frame wire allowance. At 384 KiB this fits three of the scenario's data frames. A larger first item can still progress under its usual single-frame reservation. The worker reuses prepared statements and copies receipt times under the same inbox snapshot as each frame.

One outbox transaction admits the prefix and preserves the original receipt baselines. Only after it commits does a separate inbox transaction retire the exact versions copied. A refreshed signal remains queued. A failed inbox retirement replays the same identities. A later conflicting identity or full outbox rolls back the group and permits one attempt at the head alone. Other database errors propagate. The single-item APIs still process one row. No transaction waits on the other database's writer or on a new memory reservation in this copy path.

Both builds preserve FULL synchronization and SQLite's standard 1,000-page WAL auto-checkpoint. The [experiment patch](checkpoint-experiment.patch) runs only in disposable replay copies. The two values are the maintenance and socket thresholds, respectively. Both experiments space successive passive attempts on each connection by 256 pages until a detected WAL reset. Neither threshold limits WAL size when a reader pins a snapshot. No production checkpoint hooks, extra threads, database migrations, changes to the page cap or custody timer changes are required.

## Measurement

The [published build](https://github.com/banderson777/bpsec-bplib-rust/commit/f813b43cab19c50d55a88ed8747e3af0a4b49101) runs first on disk. The larger-threshold prototype runs first on tmpfs. The last two variants each run on disk followed by tmpfs. These are sequential local Ubuntu WSL tests of 20 Rust processes on loopback, with fresh databases and test keys for each run. The [preceding workload](../2026-12-11-source-ack/README.md) fixes four sources, four destinations, 1,024 distinct 8 KiB payloads per source, coverage routing, 72 simulated hours at 600×, 384 KiB of transfer workspace per node, 32 subjects per session and a 600-second test lifetime. The supervisor allows about 444 seconds for delivery and drain. The tmpfs control includes all fixture files and logs. It cannot test power-loss durability.

[SQLite probes](probe.py) wrap three operations in a **disposable copy** of the locked bundled SQLite amalgamation. No changes go into the Cargo registry, the shipped library or the dependency versions. Monotonic durations in microseconds cover the following work.

| Phase | Measured operation | Interpretation |
|---|---|---|
| writer | Write requests entering the slower B-tree transaction-start path | Includes acquisition and busy-handler delays. Some fast paths bypass it. |
| commit | WAL frame writes with the commit flag | Includes applicable WAL synchronization. Excludes SQL preparation, earlier spills and later checkpoints. |
| checkpoint | SQLite's inner WAL checkpoint call | Includes partial work and shutdown checkpoints. Excludes attempts that never entered this function. |

[SQLite results](sqlite.csv) include startup through process exit. Percentiles are nearest rank over successful calls. Errors count nonzero return codes separately and can include recoverable contention. Totals sum overlapping work across processes and threads. They cannot be added to obtain drain time. [Source ACKs](sources.csv) use paired link and wire-digest measurements, including peer admission. [Windows](windows.csv) and [links](links.csv) show acknowledged starts and occupancy. [Run summaries](runs.csv) include CPU seconds, clock divergence and peak sampled database footprint. [Custody](custody.csv) counts five overlapping forms of retained work independently in all inboxes and outboxes. The verifier also checks file contents, destinations, admission errors, peak workspace and post-shutdown reservations.

SQLite and Rust share stderr. The [analyzer](analyze.py) separates complete SQLite records inserted between Rust fields before interpreting the Rust events. A preliminary set lost its raw evidence when WSL restarted after I/O errors and is excluded. A separate baseline attempt stopped at the original one-second clock guard after roughly 45 seconds. For all eight retained trials the supervisor records the peak absolute difference between elapsed wall and monotonic time and aborts above ten seconds. The disk baseline reached 0.408 s and the disk batch trial 7.243 s. The contact plan uses wall time and elapsed durations use monotonic time. The trials were sequential, Windows free space was limited and dropped below 100 MB during later regression testing, and WSL commands intermittently timed out. Timing probes also add logging overhead. These differences limit causal attribution. The results justify keeping batching optional. They do not establish the performance of native Linux or flight storage.

## Regression coverage

The measured batching path was placed behind the feature after timing. The standard worker selects one row and shares the revised helper for receipt snapshots and transaction handling. The published baseline predates that refactoring. The feature-selection test exercises both choices, and the independent store tests cover FIFO limits, partial memory availability, page exhaustion, conflicting identities, a concurrent signal refresh and interruption between durable commits. The default release suite passed 176 tests with four harness-dependent tests ignored. The TCPCL-only batching suite passed 81 with two ignored. Both old-database tests ran separately through the upgrade harness. The constellation worker ran in the scenario. The separate HDTN setup was not run. All 333 repetitions in the [watchdog](../2026-12-11-source-ack/watchdog.py) passed, including crossed offers, worker shutdown, bounded writer contention and simultaneous ingress while awaiting an ACK. The native cFS STCP check and protected C BPNode to Rust cFS TCPCL check also passed. These tests exercise known blocking paths without proving that every scheduling order is safe.

## Reproduction

Run from this revision in a Linux checkout containing `f813b43`. Use the locked Cargo dependencies, Python 3, Bash, GNU patch and GNU tools. Provide several GiB of scratch disk plus at least 450,000 KiB free on /dev/shm. Keep the printed scratch directory private. Only aggregate evidence belongs in source control.

```bash
cargo fetch --locked
bash docs/validation/2026-12-12-sqlite/replay.sh
cargo test --locked --release --all-targets
cargo test --locked --release --no-default-features --features tcpcl,handoff-batching \
  --test host_custody --test memory --example cfs_bpnode_app
bash examples/check_sqlite_upgrade.sh
python3 docs/validation/2026-12-11-source-ack/watchdog.py
```

[Replay](replay.sh) stages the same supervisor and TCPCL-only release build for each revision. It changes only the SQLite source location in each temporary lockfile to use the instrumented version. The eight trials run sequentially. Look in the printed directory for `audit/` and `handoff.csv`. A timeout fails the audit. The working copy and private raw results remain separate.
