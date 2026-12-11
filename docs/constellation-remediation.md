# Constellation peer-review remediation

## Storage upgrade and cross-version recovery

The locked build uses rusqlite 0.41.1 with its bundled SQLite library and checked unsigned-integer conversions. libsqlite3-sys 0.39.1 supplies SQLite 3.54.1. The rusqlite dependency requires Rust 1.89 or later. BPNode retains its signed SQLite INTEGER representation, queue schema and WAL durability settings. These releases address the local database/WAL advisory identified in the [original review](constellation-review.md). [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)

From the repository root, run `bash examples/check_sqlite_upgrade.sh`. The script extracts revision `6660fa6`, builds it with its own lockfile, and exercises its published storage APIs. It creates two databases, then terminates the writer with both handles open. The script verifies that both WALs contain data before starting the upgraded reader. It uses new temporary directories and prints the recovered database location.

The SQLite 3.46.0 writer leaves a pending downstream offer, an armed retry, a released replay identity and an inbox-to-outbox handoff. The SQLite 3.54.1 reader checks the preserved sequence counter, exact retry boundary, offer ownership and payload bytes. It decodes a matching custody acceptance, releases the associated frame, flushes the pending handoff and retries the prior replay identity. A second copy of the old outbound database and its WAL is opened by the native TCPCL sender. The peer verifies the exact retransmitted bytes. A transport acknowledgment and a CCS for the wrong sequence both leave the frame pending; the matching CCS clears the retry and offer. Both integrity checks must report `ok`. Both stores must have zero pending frames, retries, handoffs and offer records. The native multi-contact regressions separately exercise late and wrong-peer signals.

## Changes to routing, expiry, collection and injection

1. CGR now accounts for locally rewritten forwarding blocks and the source's encoded BCB/payload overhead. The sizing function shares the BCB encoder's header layout. It needs no encryption operation or nonce to predict the length of the AES-GCM ciphertext. The sender checks the current route using the final BP bytes before recording an offer. The regression tests CBOR length boundaries and proves that a path one byte too small loses to a feasible alternate.
2. During a blackout, expiry scans bounded pages of 32 pending sequence IDs. It retains a cursor, loads one payload at a time, advances past live subjects, and yields between pages. It resumes a completed pass after 100 ms, independently of route-file polling. A regression introduces 192 expiring subjects behind 42 live ones and verifies replay retention and offer cleanup. An expiry report is queued only if the same transaction retires its subject, so a concurrent custody acceptance can win cleanly.
3. A shared graph scheduler distributes work to independent contact senders. Each service-order scan distributes at most the configured burst of row IDs per ready contact. Busy contacts keep their own TCPCL session, and a sender rechecks the frame and live route before transmitting. The control benchmark uses the same 128-frame SQLite queue and four-contact plan for both algorithms; it checks identical first-frame selection. Independent selection visits 385 candidates; shared selection visits 128. Run `cargo test --release --locked --example cfs_bpnode_app shared_selection -- --nocapture` to compare selection times on another host.
4. The standalone report listener uses four bounded session workers with backpressure, a 30-second I/O budget and a five-minute overall session limit. Its regression keeps one negotiated peer idle while another commits a complete report and receives its acknowledgment.
5. The legacy lunar file injector reads at most the maximum frame payload budget plus one sentinel byte, including for non-regular files. The store still checks the size of the encoded bundle with its ID and headers. The regression checks the exact input boundary and the number of bytes consumed from an oversized stream.

## Reproduce validation

```sh
bash examples/check_sqlite_upgrade.sh
cargo audit
cargo test --locked --all-targets
cargo test --locked --doc
python3 examples/constellation/test_geometry.py
python3 examples/constellation/scenario.py "$HOME/bpnode-after-coverage"
python3 examples/constellation/scenario.py --redundant --hours 12 "$HOME/bpnode-after-redundant"
python3 examples/constellation/scenario.py --count 64 "$HOME/bpnode-after-load"
python3 examples/constellation/scenario.py --session-bundles 4 "$HOME/bpnode-after-burst"
```

Use fresh directories for these commands. The [constellation guide](../examples/constellation/README.md) defines the orbit geometry, source/MOC pairings and resource counters. The [native cFE runbook](c-rust-parity.md#concurrent-native-contacts) builds and loads the module for the separate TCPCL concurrency and handover tests.

## Post-upgrade results

All 20 nodes ran the optimized Rust BPNode workers in separate local WSL2 processes. All four workload profiles verified every application payload at the assigned MOC. All nodes ended with zero retained payloads, custody retries, staged handoffs and outstanding offers. The per-node counters recorded zero rejected complete transfers.

| Profile | Verified ADUs | Drain, seconds | Batch-to-delivery p95, seconds | Outstanding custody |
|---|---:|---:|---:|---:|
| Coverage | 48 | 20.390 | 20.389 | 0 |
| Redundant CGR | 48 | 11.266 | 11.265 | 0 |
| Higher load | 256 | 32.262 | 27.836 | 0 |
| Coverage, up to four transfers per session | 48 | 16.269 | 16.042 | 0 |

The [80 per-node measurements](constellation-remediation-nodes.csv) include transfer counts, throughput, ACK and queue-selection p95, CPU, peak RSS, SQLite footprint and queue depth. The standalone queue benchmark reduced candidate inspections by 67%; one optimized run took 1.67 ms for the independent scans and 0.58 ms for the shared scan. The full 256-bundle coverage run took 32.262 s, compared with 27.546 s in the original single-run sample. Contact timing, host contention and durable storage are part of these results. A repeatable end-to-end speedup has not been established.

The locked test suite passed 138 automatically selected tests, plus the explicitly invoked old-database and geometry regressions. Three separate cFE-hosted tests passed for concurrent contacts and timed handover. The live external HDTN fixture was outside this all-Rust run. Cargo Audit found zero advisories against the upgraded lockfile. Valgrind found zero definitely or indirectly lost bytes in the core library tests; the previously reported conditional uninitialized-value diagnostic in the system OpenSSL GCM path remains unresolved.

## Open first-hop check under the 256-bundle workload

Four pairs compared the previous graph dispatcher at `d7ee870` with the open-first-hop check on one 12-logical-CPU WSL2 Ubuntu host. Both locked release builds ran the same 20 native Rust workers and geometry. Each run started with fresh SQLite queues and released four batches of 64 × 8,192-byte payloads one second before the plan epoch. The supervisor required all workers to be ready and release to be within 10 ms of target. Both builds used identical source payloads, test keys, routing, TCPCL session limit of one transfer, 5 ms worker pacing and a 5 s custody retry. The 30-hour contact plan ran at 1,500× scale. The build running first alternated between pairs.

| Pair | Prior drain (s) | Updated drain (s) | Prior CPU (s) | Updated CPU (s) | Last Wallops pass (prior / updated) |
|---:|---:|---:|---:|---:|---|
| 1 | 32.310 | 32.276 | 119.03 | 59.89 | 6 / 6 |
| 2 | 27.254 | 20.925 | 94.86 | 41.80 | 5 / 4 |
| 3 | 22.128 | 21.272 | 80.22 | 40.84 | 4 / 4 |
| 4 | 26.636 | 21.823 | 92.86 | 44.30 | 5 / 4 |

Median aggregate process CPU across the 20 nodes went from 93.86 to 43.05 CPU-seconds (-54.1%). For the four lunar sources it went from 40.02 to 7.35 CPU-seconds (-81.6%). Median batch-to-drain elapsed time went from 26.945 to 21.547 s (-20.0%). CPU is summed node process time from submission through drain. Drain is elapsed time to the supervisor observing all payloads and empty custody inventories, including scheduled contact gaps. The roughly 200 ms observation interval and short Wallops windows limit timing precision. These four local pairs establish the observed effect for this workload.

All eight runs delivered 64 byte-identical payloads to each of four MOCs and recorded zero rejected complete transfers. After shutdown, independent queries of both databases at each of 20 nodes verified zero retained payloads, custody retries, staged handoffs and outstanding offers in every run.

The `graph_dispatch_waits_for_a_ready_open_first_hop` regression uses three durable bundles. It checks that a reverse or unconfigured link cannot trigger a scan, a busy or closed contact visits zero candidates, and the next opening selects the pending row. The existing protected-size boundary, outage expiry and concurrent handover tests also passed.
