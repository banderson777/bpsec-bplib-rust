# Twenty-node Rust BPNode constellation test

Use the [BPNode user manual](../../docs/user-manual.md) to select resource limits and evaluate network changes independently.

See the [4,096-bundle comparison](../../docs/validation/2026-12-12-node-load/README.md) and the [test case register](../../TEST-CASES.md) for the fixed-phase workload, per-node results and test environment.

The [Wallops tracing runbook](../../docs/validation/2026-12-12-wallops/README.md) repeats two disk pairs in opposite order and accounts for overlapping custody work.

Run from the Rust repository on Linux with Cargo, Python 3 and the project's normal build dependencies. Each invocation needs a new output directory.

```sh
python3 examples/constellation/test_geometry.py
python3 examples/constellation/scenario.py "$HOME/dtn-20-coverage"
python3 examples/constellation/scenario.py --redundant --hours 12 "$HOME/dtn-20-cgr"
python3 examples/constellation/scenario.py --count 64 "$HOME/dtn-20-load"
```

Set `--memory-bytes 393216` for a 384 KiB [transfer budget](../../docs/storage-and-transports.md#native-bpnode-transfer-memory) per node. The minimum is 65,536 bytes. Each enabled worker reports peak and current reservations in bytes and the counts of capacity waits and denied attempts in `memory.csv` and `result.json`. The worker also checks for lingering waiters or bulk send reservations at shutdown. The supervisor checks the peak against the budget and requires zero active reservations at shutdown. RSS is sampled separately. A source retries temporary admission pressure for up to five seconds per payload before failing the test. For 4,096 bundles use the [paired replay](../../docs/validation/2026-12-11-memory/README.md), which extends the test payload lifetime for both builds.

Use `--tcpcl-only` for a host compiled without STCP or Pause. Set `--db-max-pages 8192 --replay-seconds 604800` to exercise [bounded queues](../../docs/storage-and-transports.md). These optional flags apply to every worker and appear in `result.json`. The supervisor ignores ambient BPNode settings. Contact acceleration does not accelerate replay protection.

The supervisor starts 20 optimized Rust processes with independent queues and TCPCL listeners. Each invokes the native Rust BPNode ingress and egress entry points. At each MOC the Rust delivery callback saves authenticated payloads. Python computes the contact plan, supplies configuration, observes resources and verifies every byte. The cloud and MOC roles run locally. These runs exercise the Rust worker layer on a Linux host. The separate native cFE regression exercises the loadable flight module.

The three lunar equatorial orbiters have initial arguments of latitude of 0°, 120° and 240°. A fourth orbiter flies at 90° inclination. The lunar altitude is 300 km. The two Earth orbiters are equatorial at 1,900 km altitude with initial arguments 0° and 180°. The spherical model uses circular two-body motion, a rotating Earth, a fixed Earth–Moon axis, a zero-degree elevation mask, and line-of-sight obstruction by either body. It samples every 15 simulated seconds and retains intervals bounded by visible samples. It omits lunar libration, operational elevation masks, terrain, RF and weather. The default clock runs 1,500 simulated seconds per host second. Contact times and modeled light times are scaled. TCP sockets use actual loopback timing. The 100 Mbit/s rate is a planner input; there is no link-rate shaper.

The coverage profile authorizes four paths to test every role. LUN1 crosses lunar EQ-0, LEO-0 and Wallops. LUN2 crosses EQ-120, LEO-180 and Australia. LUN3 crosses EQ-240, LEO-0 and Japan. LUN4 uses the polar lunar relay and a direct lunar downlink to Alaska. The two cloud nodes forward to the four source-matched MOCs. The modeled Alaska site at 64.9°N is outside both equatorial LEO footprints. Even at the geometric horizon their maximum latitude is about 39.6°. The Alaska path is explicit in the plan. The redundant profile gives each source every visible lunar orbiter, both Earth relays and their visible ground contacts, plus the polar-to-Alaska option. Ground stations may use either cloud according to final destination. CGR can leave a node idle.

Each source offers a burst of uniquely identified payloads with its own endpoint key. Checks require the expected files at the correct MOCs, exact bytes, no rejected complete ingress transfer, successful process exit and empty payload, retry, handoff and outstanding-offer inventories at every node. Coverage mode additionally requires traffic at every node. The test retains application and transport artifacts in the output directory, including ephemeral per-pair lab keys. Use the result JSON and sampled CSV to share measurements.

`result.json` records every delivered payload digest, observation time and per-node totals. `samples.csv` records CPU seconds, resident bytes, the sum of SQLite database/WAL/SHM file lengths, and outstanding rows. Sampling runs approximately every 200 ms plus collection time. Peaks can fall between samples. RX/TX are completed native ingress and acknowledged egress transfers, including separately routed custody signals. Duplex replies sent inline do not pass every outbound data counter. Rates use the full injection-to-drain interval, including contact gaps; they describe this workload, not link capacity. The ACK statistic is the nearest-rank p95 of successful outbound transfer timings, in milliseconds. The separate `queue_select_p95_ms` metric measures successful shared-dispatch passes, including empty polls. Use `--session-bundles 4` to exercise multi-transfer sessions. The accepted range is 1 through 32. Delivery observation time starts at batch submission and includes sampling delay.

See the [peer review and measured results](../../docs/constellation-review.md).

The [higher-load runbook](../../docs/validation/2026-12-11-higher-load/README.md) reproduces the five 256–1,024-bundle runs and includes the per-node measurements, payload manifests and final custody inventories. The [TCPCL batching comparison](../../docs/validation/2026-12-11-session-batching/README.md) measures Wallops arrivals per contact and end-to-end custody drain with session limits of one and four.

See the [event-driven scheduling comparison](../../docs/validation/2026-12-11-worker-events/README.md) for the 64-bundle fixed-phase baseline, CPU usage by node, ACK timing and verified custody inventories.

See the [memory-aware scheduling comparison](../../docs/validation/2026-12-11-backpressure/README.md) for three matched 128 KiB pressure trials per build, the 384 KiB load sweep, and per-node memory, custody and timing results.

For the follow-up, use the [source ACK and contact comparison](../../docs/validation/2026-12-11-source-ack/README.md). It includes the alternating build order, exact release phase, disk and memory-backed controls, per-window data and an independent audit of 40 SQLite databases. Its 600-second fixture lifetime is confined to the disposable hosts. The regular scenario keeps its original lifetime.

The [SQLite latency comparison](../../docs/validation/2026-12-12-sqlite/README.md) measures WAL write, checkpoint and writer acquisition time in disposable hosts. It includes a reverse-order tmpfs control and independent checks of all 40 databases per trial.
