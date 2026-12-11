# Rust BPNode peer review and twenty-node measurements

Reviewed revision `6660fa6ae274ddd0d39721c9a63a6214520962a7` on 2026-12-11. The review covered the Rust protocol library, host programs, native BPNode integration, scenario utilities, tests, and the locked dependencies. The 20-node scenario adds instrumentation to a test host and uses the published worker implementation. The independent native cFE tests cover the flight-module boundary.

The six findings below describe the reviewed revision. The [remediation and post-upgrade results](constellation-remediation.md) document their fixes and regression coverage.

## Findings in priority order

1. **Remediate the affected bundled SQLite dependency before deployment to a shared storage environment.** RustSec reports that the locked libsqlite3-sys 0.30.1 is affected by CVE-2026-119375. The Rust package explicitly enables bundled SQLite, and its custody store uses WAL. The advisory concerns opening a database and WAL that a less-trusted party could have supplied. Bundle reception alone does not establish that access. Upgrade rusqlite to a compatible release resolving libsqlite3-sys 0.39.0 or newer, then verify restart, custody drain and throughput against existing queue files. The published commit still contains the affected dependency. [Cargo configuration](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/Cargo.toml) · [Custody store](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/src/host_custody.rs#L35-L61) · [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0459.html)
2. **CGR can admit a transfer that exceeds the remaining planned contact capacity.** The search receives the stored bundle length. Forwarding-block changes and source BCB protection can enlarge the wire image after the last route selection. A narrow window near its end can therefore qualify in the planner even though the transmitted bundle cannot finish at the advertised rate. Use the final encoded size or a conservative upper bound, and add a boundary test where plaintext fits but the protected bundle exceeds the window by one byte. This is a code finding; these loopback runs use ample bandwidth. [Route selection](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/examples/cfs_bpnode_app.rs#L379-L397) · [Final wire preparation](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/examples/cfs_bpnode_app.rs#L1300-L1363)
3. **A graph-mode expiry backlog can drain as slowly as one bundle per second.** Already-expired frames have no feasible graph route. The maintenance path selects a single expired frame each time the plan is polled and the poll is gated to at most once per second. Size the cleanup budget independently of plan reload and test sustained expiry during a blackout. Replay records and durable custody must retain their existing semantics. [Expiry selection](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/examples/cfs_bpnode_app.rs#L400-L429) · [Maintenance loop](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/examples/cfs_bpnode_app.rs#L1847-L1866)
4. **Selecting a next hop can repeatedly scan and decode the same queue.** Each active egress worker reads candidates in scheduling order and invokes the per-bundle graph search to decide whether it owns the next transfer. That work grows with backlog and the number of contacts. Instrument queue selection separately from TCPCL ACK and benchmark a per-destination index or a shared scheduler before changing production timing. The job observed CPU and queue depth, without profiling this function's individual CPU cost. [Queue selection](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/src/host_custody.rs#L286-L316) · [Egress workers](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/examples/cfs_bpnode_app.rs#L1903-L1925)
5. **The standalone report collector services sessions serially.** It returns to the accept loop only after the current session ends. A persistent, otherwise valid report sender can delay a second sender for longer than one transfer timeout because the read deadline is renewed for each transfer. Use a bounded worker pool or a total session budget and test two concurrent collectors' clients. The native BPNode ingress uses a different worker path. [Report listener](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/src/report_archive.rs#L206-L248)
6. **The legacy lunar host's file injector allocates the entire input before enforcing its store limit.** A large local input can consume substantially more memory than the configured maximum frame. Bound the read before encoding the bundle, as the custody-node CLI already does. The twenty-node production-worker fixture used bounded ADUs. [Lunar injector](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/src/bin/lunar_node.rs) · [Bounded CLI](https://github.com/banderson777/bpsec-bplib-rust/blob/6660fa6ae274ddd0d39721c9a63a6214520962a7/src/bin/custody_node.rs#L18-L31)

## Review checks and limits

The protocol review traced BPv7/CBOR decoding, block CRCs, BIB/BCB policy and verification, TCPCL framing and deadlines, TLS peer identity binding, custody retry/release, filesystem and SQLite retention, pause handling and report admission. The integration review traced cFE interfaces, sender and listener startup/shutdown, plan reload, first-hop policy, software-bus delivery, and existing test coverage. This was a code and behavior review. It does not establish full standards equivalence, absence of defects, hardware timing or certified cryptographic operation.

* The locked Rust suite passed 132 tests. Two entries are opt-in: the live HDTN interoperability fixture and the single-process constellation host launched repeatedly by the supervisor. HDTN was outside this all-Rust scenario. Formatting and documentation tests passed.
* Three native cFE integration tests passed, including the two-orbiter reroute, the four-MOC timed handover and slow-contact isolation. Three independent geometry tests passed. The full Clippy run produced 15 diagnostic messages, primarily complexity and style. The 12 previously tracked Python utilities also parsed and compiled.
* Cargo Audit checked the locked Rust dependency graph against RustSec snapshot `9af89d8dc` (1,641 advisories) and returned the one SQLite finding above. System OpenSSL is outside Cargo Audit's dependency coverage.
* Valgrind ran all 36 core library tests. All tests passed, with zero definitely or indirectly lost bytes. With default system OpenSSL dispatch, Memcheck reported 49 instances of one conditional use of uninitialized data in libcrypto during GCM decryption. With OpenSSL CPU-specific acceleration disabled for comparison, it reported zero errors. Both runs showed 48 possibly lost bytes and 544 still reachable. The origin of the default-path report remains unresolved. These checks did not instrument all 20 processes or establish the absence of leaks in the flight runtime.

## Constellation results

Local Ubuntu 22.04 under WSL2, 12 logical processors visible, optimized Rust 1.98.0 build, separate host processes, SQLite queues and loopback TCPCL. Each source sends 8,192-byte ADUs to its paired MOC. Reported transfer rates include waiting for contacts and protocol overhead. This is a functional and resource benchmark of Rust workers on this host.

### Coverage run

48 of 48 verified deliveries, 0 outstanding after drain. Elapsed 13.082 s. Batch-to-MOC observation p95 12.859 s.

| Node | RX | TX | RX KiB/s | TX KiB/s | ACK p95 ms | CPU s | Peak RSS MiB | Peak DB KiB | Peak queue |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LUN1 | 0 | 12 | 0.0 | 7.45 | 16.735 | 1.03 | 10.08 | 1134 | 12 |
| LUN2 | 0 | 12 | 0.0 | 7.45 | 12.441 | 1.03 | 10.24 | 1134 | 12 |
| LUN3 | 0 | 12 | 0.0 | 7.45 | 19.348 | 1.04 | 9.64 | 1134 | 12 |
| LUN4 | 0 | 12 | 0.0 | 7.45 | 13.374 | 1.04 | 10.16 | 1134 | 12 |
| Lunar-EQ-0 | 12 | 12 | 7.45 | 7.45 | 5.077 | 0.8 | 8.12 | 1858 | 12 |
| Lunar-EQ-120 | 12 | 12 | 7.45 | 7.45 | 4.661 | 0.78 | 8.09 | 1858 | 12 |
| Lunar-EQ-240 | 12 | 12 | 7.45 | 7.45 | 14.263 | 0.79 | 7.96 | 1850 | 2 |
| Lunar-polar | 12 | 12 | 7.45 | 7.45 | 11.717 | 1.08 | 8.4 | 1858 | 12 |
| LEO-0 | 24 | 24 | 14.91 | 14.91 | 12.128 | 1.24 | 8.6 | 3407 | 24 |
| LEO-180 | 12 | 12 | 7.45 | 7.45 | 17.138 | 0.9 | 8.22 | 1858 | 12 |
| Alaska | 12 | 12 | 7.45 | 7.45 | 10.134 | 0.78 | 8.3 | 1854 | 1 |
| Wallops | 12 | 12 | 7.45 | 7.45 | 14.063 | 0.77 | 7.8 | 1850 | 1 |
| Australia | 12 | 12 | 7.45 | 7.45 | 9.187 | 0.77 | 8.21 | 1854 | 1 |
| Japan | 12 | 12 | 7.45 | 7.45 | 9.591 | 0.77 | 8.18 | 1875 | 0 |
| Cloud-1 | 48 | 24 | 15.03 | 14.91 | 15.859 | 0.98 | 9.09 | 3472 | 2 |
| Cloud-2 | 48 | 24 | 15.03 | 14.91 | 17.153 | 1.0 | 8.64 | 3444 | 5 |
| MOC1 | 12 | 12 | 7.45 | 0.06 | 18.252 | 2.01 | 10.44 | 1416 | 2 |
| MOC2 | 12 | 12 | 7.45 | 0.06 | 17.183 | 1.98 | 10.2 | 1416 | 2 |
| MOC3 | 12 | 12 | 7.45 | 0.06 | 11.489 | 1.97 | 9.99 | 1416 | 2 |
| MOC4 | 12 | 12 | 7.45 | 0.06 | 27.174 | 2.0 | 10.33 | 1416 | 2 |

### Redundant run

48 of 48 verified deliveries, 0 outstanding after drain. Elapsed 7.211 s. Batch-to-MOC observation p95 7.211 s.

| Node | RX | TX | RX KiB/s | TX KiB/s | ACK p95 ms | CPU s | Peak RSS MiB | Peak DB KiB | Peak queue |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LUN1 | 0 | 12 | 0.0 | 13.52 | 9.127 | 2.21 | 10.61 | 1134 | 12 |
| LUN2 | 0 | 12 | 0.0 | 13.52 | 16.148 | 1.76 | 10.3 | 1134 | 12 |
| LUN3 | 0 | 12 | 0.0 | 13.52 | 9.83 | 1.76 | 10.28 | 1134 | 12 |
| LUN4 | 0 | 12 | 0.0 | 13.52 | 9.656 | 0.82 | 9.8 | 1134 | 12 |
| Lunar-EQ-0 | 12 | 12 | 13.52 | 13.52 | 6.245 | 0.6 | 8.12 | 1858 | 12 |
| Lunar-EQ-120 | 12 | 12 | 13.52 | 13.52 | 15.198 | 0.59 | 8.12 | 1858 | 12 |
| Lunar-EQ-240 | 12 | 12 | 13.52 | 13.52 | 57.143 | 0.58 | 8.26 | 1858 | 12 |
| Lunar-polar | 12 | 12 | 13.52 | 13.52 | 58.158 | 0.67 | 8.28 | 1858 | 12 |
| LEO-0 | 0 | 0 | 0.0 | 0.0 | — | 0.57 | 7.43 | 305 | 0 |
| LEO-180 | 48 | 48 | 54.09 | 54.1 | 12.185 | 1.48 | 10.46 | 6630 | 43 |
| Alaska | 0 | 0 | 0.0 | 0.0 | — | 0.49 | 7.36 | 305 | 0 |
| Wallops | 19 | 19 | 21.41 | 21.41 | 11.486 | 0.6 | 7.74 | 2816 | 2 |
| Australia | 22 | 22 | 24.8 | 24.79 | 9.438 | 0.63 | 7.9 | 3166 | 2 |
| Japan | 7 | 7 | 7.89 | 7.89 | 4.434 | 0.54 | 8.04 | 1227 | 0 |
| Cloud-1 | 48 | 24 | 27.27 | 27.05 | 26.035 | 0.68 | 8.39 | 3416 | 1 |
| Cloud-2 | 48 | 24 | 27.27 | 27.05 | 9.887 | 0.64 | 8.56 | 3436 | 2 |
| MOC1 | 12 | 12 | 13.52 | 0.11 | 48.839 | 1.21 | 10.29 | 1416 | 0 |
| MOC2 | 12 | 12 | 13.52 | 0.11 | 18.901 | 1.15 | 10.24 | 1416 | 2 |
| MOC3 | 12 | 12 | 13.52 | 0.11 | 20.162 | 1.15 | 10.36 | 1416 | 2 |
| MOC4 | 12 | 12 | 13.52 | 0.11 | 14.016 | 1.18 | 10.46 | 1416 | 2 |

### Load run

256 of 256 verified deliveries, 0 outstanding after drain. Elapsed 27.546 s. Batch-to-MOC observation p95 22.125 s.

| Node | RX | TX | RX KiB/s | TX KiB/s | ACK p95 ms | CPU s | Peak RSS MiB | Peak DB KiB | Peak queue |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| LUN1 | 0 | 64 | 0.0 | 18.88 | 6.919 | 4.75 | 10.85 | 4832 | 64 |
| LUN2 | 0 | 64 | 0.0 | 18.88 | 7.96 | 4.7 | 10.99 | 4832 | 64 |
| LUN3 | 0 | 64 | 0.0 | 18.88 | 9.473 | 4.72 | 10.94 | 4832 | 64 |
| LUN4 | 0 | 64 | 0.0 | 18.88 | 8.795 | 4.86 | 10.89 | 4832 | 64 |
| Lunar-EQ-0 | 64 | 64 | 18.88 | 18.88 | 7.05 | 2.19 | 8.41 | 8487 | 38 |
| Lunar-EQ-120 | 64 | 64 | 18.88 | 18.88 | 7.276 | 2.01 | 8.6 | 8391 | 26 |
| Lunar-EQ-240 | 64 | 64 | 18.88 | 18.88 | 6.872 | 1.94 | 8.04 | 8331 | 3 |
| Lunar-polar | 64 | 64 | 18.88 | 18.88 | 13.781 | 2.8 | 8.84 | 8703 | 64 |
| LEO-0 | 128 | 128 | 37.76 | 37.77 | 10.474 | 6.04 | 9.74 | 8951 | 78 |
| LEO-180 | 64 | 64 | 18.88 | 18.88 | 13.482 | 2.77 | 8.71 | 8535 | 44 |
| Alaska | 64 | 64 | 18.88 | 18.88 | 11.456 | 1.95 | 8.02 | 8428 | 6 |
| Wallops | 64 | 64 | 18.89 | 18.88 | 8.014 | 1.94 | 8.27 | 8235 | 3 |
| Australia | 64 | 64 | 18.88 | 18.88 | 12.961 | 1.98 | 8.27 | 8363 | 3 |
| Japan | 64 | 64 | 18.88 | 18.88 | 12.865 | 1.95 | 8.16 | 8195 | 3 |
| Cloud-1 | 256 | 128 | 38.08 | 37.77 | 22.202 | 2.67 | 9.61 | 8403 | 7 |
| Cloud-2 | 256 | 128 | 38.08 | 37.77 | 17.67 | 2.63 | 9.52 | 8407 | 6 |
| MOC1 | 64 | 64 | 18.89 | 0.15 | 16.158 | 4.74 | 10.23 | 6059 | 3 |
| MOC2 | 64 | 64 | 18.88 | 0.15 | 19.481 | 4.76 | 10.38 | 5869 | 2 |
| MOC3 | 64 | 64 | 18.88 | 0.15 | 17.998 | 4.76 | 10.25 | 6059 | 6 |
| MOC4 | 64 | 64 | 18.89 | 0.15 | 12.9 | 4.74 | 10.48 | 5882 | 4 |

## Interpretation

In the 256-bundle coverage run, equatorial LEO-0 forwarded 128 data bundles and had the largest sampled queue (78). Its peak SQLite file footprint was about 8.7 MiB, including WAL and SHM, and it used 6.04 process CPU seconds over the 27.546-second run. The largest per-node p95 outbound ACK was 22.202 ms at Cloud-1. These observations locate the backlog and ACK delay at different nodes. Contact gaps, shared-host scheduling, durable writes and peer admission all contribute to the measured times. The test did not establish link saturation or a hardware sizing requirement.

In the 48-bundle redundant run, CGR sent all 48 via LEO-180. LEO-0 and Alaska were available roles with no selected transfers. In the coverage run every node carried traffic, including Alaska through its direct polar lunar downlink. The redundant run drained in 7.211 s versus 13.082 s for coverage. These are single-run measurements with different allowed paths and plan horizons. They establish feasibility and illustrate route concentration, rather than a repeatable percentage improvement.

The [reproduction instructions and metric definitions](../examples/constellation/README.md) describe the orbit assumptions, acceleration, source pairs, contact model and outputs.
