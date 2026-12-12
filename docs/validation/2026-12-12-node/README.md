# Single-node transit admission

The default Rust BPNode now keeps the full subject once inside an inbox transaction. Previously it stored the frame in both `records` and `report_handoff` and cleared the first copy before committing. During that transaction the database had to accommodate both copies. The new path binds the complete frame digest and receipt time to the ID in `records` with a NULL payload and stages the full payload in `report_handoff`. This applies to transit custody. Normal local delivery still stores a pending payload.

The outgoing sequence, optional authenticated fingerprint, receipt, staged acceptance and forwarding work commit atomically. A new connection-local trigger dates records inserted already released in queues with replay tracking, including previously migrated queues reopened with indefinite retention. A transit release date in that table tracks local queue history. It does not grant downstream custody release. The handoff remains durable through the outbox commit. Existing offer matching, expiry, replay checks, FULL synchronization, checkpoint policy, routing, contact timing and single-item handoffs are unchanged.

See the [subsequent matched 20-node runs](../2026-12-12-node-load/README.md) for the measured impact on CPU, memory, contact utilization and end-to-end drain.

## Isolated measurements

The [raw results](admission.csv) are from Ubuntu under WSL, using the SQLite WAL on the Linux filesystem. Each trial opened a new inbox with a 32,768-page ceiling and a 604,800-second replay interval. The [fixture](admission.rs) submits 192 distinct already authenticated subjects, including their 16-byte local IDs, and requests a durable transit sequence per subject. It uses the duplex path with no queued reply. It verifies every staged frame in order after closing the writer, and checks that all 192 replay rows have receipt and transit retention records. The timer covers sequence allocation through commit, excluding setup and verification.

| Frame | Before, two runs in ms | After, two runs in ms | Mean elapsed change | Before write bytes | After write bytes | Write reduction |
|---|---|---|---:|---:|---:|---:|
| 8,320 B | 1,729.913 / 690.641 | 448.864 / 591.772 | −57.0% | 13,407,104 | 11,316,632 | 15.6% |
| 65,536 B | 572.018 / 822.797 | 483.684 / 588.161 | −23.2% | 47,856,656 | 33,794,552 | 29.4% |

Order was before, after, after, before at each size. Write counts repeated exactly within each size and build. They measure Linux `/proc/self/io` **wchar** during admission, including WAL writes and any checkpoints inside the measured interval. They exclude final connection close. Physical storage writes, media lifetime and link throughput cannot be inferred from this counter. Elapsed times varied considerably and only two trials per build were timed. This test excludes cryptography, source pacing, a contending outbox consumer and link effects. Treat elapsed changes as observations on this host.

## Correctness checks

* The 256 KiB page-ceiling test fits one full subject under a 128-page, 4 KiB/page limit, reopens the queue, rejects a conflicting retry and forwards the original bytes once with their receipt time.
* An injected failure staging the subject after the acceptance checks that no reply, sequence, fingerprint, receipt, release date or replay entry commits. A subsequent retry succeeds. Another test reopens a migrated database with retention disabled and verifies the transit date and retry checks after re-enabling it.
* The default release suite passed 179 tests with four harness-dependent cases ignored. The TCPCL-only selection with optional handoff batching passed 81 with two ignored. The SQLite upgrade harness separately passed both legacy WAL cases. Both native cFS STCP and protected C-to-Rust TCPCL checks passed, as did all 333 [watchdog repetitions](../2026-12-11-source-ack/watchdog.py). HDTN was outside this run.
* A [20-node coverage smoke test](nodes.csv) used 12 unique 8,192-byte payloads per source, 393,216 bytes of transfer workspace per node, 8,192 pages per database and the supervisor's default single-transfer sessions. All four MOCs received their 12 exact payloads. The run drained in 12.353 s. All 40 database images passed `quick_check` with zero pending payloads, staged handoffs, retries, offers and protected retry images. Every node ended with zero workspace charged. This is a functional check. The [earlier 4,096-bundle comparison](../2026-12-12-sqlite/README.md) predates this change.

## Reproduce

Use a Linux checkout with Bash, GNU patch, Cargo and Python 3. Run from the repository root. The [replay script](replay.sh) creates temporary source copies under the home directory, applies [the previous admission implementation](before.patch) only to the baseline and runs both with the same locked dependencies and release profile. Keep the private run directory printed to stderr separate from the CSV results.

```sh
cargo fetch --locked
bash docs/validation/2026-12-12-node/replay.sh > admission-repeat.csv
cargo test --locked --release --all-targets
cargo test --locked --release --no-default-features --features tcpcl,handoff-batching \
  --test host_custody --test memory --example cfs_bpnode_app
bash examples/check_sqlite_upgrade.sh
python3 docs/validation/2026-12-11-source-ack/watchdog.py
```

See the [user manual](../../user-manual.md#validate-and-roll-back) for the coverage command and the [native integration setup](../../storage-and-transports.md) for cFE prerequisites.
