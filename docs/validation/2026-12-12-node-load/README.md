# Single-copy admission under a 4,096-bundle load

All four trials delivered every subject byte-for-byte to its assigned destination and cleared all custody work. The new node used **8.5% less aggregate CPU time on disk**, while disk drain took **16.3% longer**. In the memory-backed control both CPU time and drain time fell. Keep these observations separate when deciding how to size a node or schedule a contact.

The [follow-up investigation](../2026-12-12-wallops/README.md) reconstructs the original Wallops passes and compares two more disk pairs with reversed order and directed custody timing.

## Results

Each row covers 20 Rust processes and 1,024 distinct deliveries to each of four MOCs. Relative schedules, endpoint workload and final file digests matched across all four runs. Results appear in execution order.

| Test | Storage and admission | Drain s | Bundles/s | CPU s | Highest RSS MiB | Highest SQLite KiB | Delivered | Custody left |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| D1 | Disk, previous | 299.978 | 13.654 | 302.94 | 26.80 | 17,638 | 4,096 | 0 |
| D2 | Disk, single copy | 348.945 | 11.738 | 277.08 | 23.18 | 20,700 | 4,096 | 0 |
| M2 | tmpfs, single copy | 51.807 | 79.063 | 118.19 | 30.49 | 21,621 | 4,096 | 0 |
| M1 | tmpfs, previous | 64.414 | 63.589 | 188.87 | 29.74 | 21,297 | 4,096 | 0 |

**Functional outcome.** All 16,384 expected files matched. Each of the 160 inbox and outbox images passed SQLite `quick_check`. Each had zero pending subjects, retries, handoffs, outstanding offers and protected retry images. There were no rejected complete transfers, transfer workspace denials, capacity waits or outstanding reservations at shutdown. Disk traces recorded one failed outbound ACK operation before and two after the change. Transport retries can increase observed transfer counts. This audit verifies the final file set and durable state. It does not count every possible repeated callback to a single file name.

**What limited disk delivery.** MOC1 finished last in both disk runs. LEO-0 sent 1,024 bundles to Wallops over 21 then 25 active passes. Average deliveries per used pass fell from 48.76 to 40.96. ACK occupancy fell from 58.16% to 53.62%. Its last acknowledged Wallops transfer moved from 284.520 s to 338.410 s. On the same relay, the Japan link used 21 passes in both runs and finished within 0.14 s of its previous time. LEO-0's sampled queue peak rose from 732 to 906, and its SQLite footprint rose from 17,638 to 20,700 KiB. Its checkpoint p95 rose from 51.786 to 78.294 ms. These results localize the longest delay to the Wallops path. They do not identify one cause for the lost capacity.

**CPU and latency.** The four lunar sources used 116.95 then 103.93 CPU seconds. LUN1 had the highest individual CPU time in both disk runs. Pooled source ACK p95 improved from 61.500 to 55.645 ms and peer admission p95 from 60.342 to 53.177 ms. Across the network, disk WAL commit p95 changed from 27.393 to 27.090 ms, checkpoint p95 from 54.046 to 60.043 ms and nonzero writer-start results from 357 to 426. No measured WAL commit or checkpoint returned an error. Cloud-2 reached the same peak transfer charge of 167,264 bytes in both disk trials. This evidence does not support increasing the transfer budget to fix the delay.

**Storage control.** With all fixture files on tmpfs, drain fell 19.6% and aggregate CPU fell 37.4%. The optimized control delivered its last file by 36.508 s and drained at 51.807 s. The remaining time illustrates why the supervisor waits for custody. Memory-backed storage changes log, payload and database I/O together and has no power-loss durability.

## Node measurements

Disk values below use previous → single copy. RX and TX are the optimized run's completed inbound and acknowledged outbound transfers, including control traffic as counted by the workers. They are not counts of unique user payloads. Peak RSS and database footprint are independent sampled maxima. The [complete node table](nodes.csv) includes both storage types, bytes and KiB/s, CPU utilization relative to one core, peak and final workspace, denied requests, wait counts, ACK and selection p95, ACK errors, queue peaks and rejected ingress.

| Node | CPU s | Peak RSS MiB | SQLite KiB | Peak pending | ACK p95 ms | RX / TX after |
|---|---:|---:|---:|---:|---:|---:|
| LUN1 | 29.67 → 26.64 | 16.06 → 15.55 | 13205 → 13237 | 1023 → 1019 | 60.913 → 58.03 | 0 / 1024 |
| LUN2 | 28.74 → 25.84 | 15.1 → 15.95 | 14187 → 14018 | 1017 → 1017 | 59.64 → 59.832 | 0 / 1024 |
| LUN3 | 29.09 → 25.73 | 15.58 → 15.96 | 13265 → 13934 | 1022 → 1016 | 60.234 → 55.585 | 0 / 1024 |
| LUN4 | 29.45 → 25.72 | 15.88 → 15.3 | 13145 → 13563 | 1020 → 1016 | 66.668 → 50.512 | 0 / 1024 |
| Lunar-EQ-0 | 9.16 → 8.59 | 12.37 → 12.98 | 10489 → 10649 | 131 → 166 | 62.202 → 69.036 | 1024 / 1024 |
| Lunar-EQ-120 | 9.74 → 8.88 | 12.36 → 12.7 | 10347 → 11051 | 69 → 150 | 58.84 → 53.649 | 1024 / 1024 |
| Lunar-EQ-240 | 9.58 → 8.93 | 12.39 → 12.43 | 10599 → 10426 | 70 → 96 | 58.957 → 65.695 | 1024 / 1024 |
| Lunar-polar | 11.12 → 10.52 | 12.54 → 13.21 | 13848 → 14736 | 450 → 580 | 61.924 → 63.644 | 1024 / 1024 |
| LEO-0 | 20.06 → 18.58 | 15.28 → 14.52 | 17638 → 20700 | 732 → 906 | 36.156 → 43.344 | 2050 / 2048 |
| LEO-180 | 11.72 → 10.72 | 12.88 → 13.79 | 11044 → 11956 | 226 → 297 | 39.256 → 32.011 | 1024 / 1024 |
| Alaska | 8.87 → 8.59 | 11.95 → 11.75 | 10102 → 10467 | 26 → 16 | 66.595 → 66.449 | 1024 / 1024 |
| Wallops | 7.69 → 7.31 | 11.12 → 11.2 | 9899 → 9618 | 10 → 6 | 28.089 → 29.426 | 1024 / 1024 |
| Australia | 8.42 → 7.48 | 11.68 → 11.13 | 10590 → 10464 | 13 → 8 | 51.371 → 36.058 | 1024 / 1024 |
| Japan | 8.05 → 7.22 | 11.46 → 11.45 | 9779 → 9915 | 8 → 8 | 55.485 → 48.132 | 1024 / 1024 |
| Cloud-1 | 19.5 → 18.43 | 17.25 → 18.46 | 11672 → 11237 | 133 → 198 | 61.877 → 51.256 | 4096 / 2048 |
| Cloud-2 | 22.28 → 20.46 | 26.8 → 23.18 | 16863 → 17256 | 631 → 775 | 51.125 → 60.719 | 4096 / 2048 |
| MOC1 | 10.04 → 9.83 | 12.79 → 12.95 | 9990 → 9636 | 16 → 14 | 74.501 → 62.632 | 1024 / 1024 |
| MOC2 | 10.27 → 9.63 | 13.02 → 12.8 | 9733 → 10268 | 56 → 30 | 92.811 → 98.054 | 1024 / 1024 |
| MOC3 | 9.56 → 8.92 | 13.06 → 13.34 | 9697 → 9587 | 23 → 26 | 68.729 → 72.174 | 1024 / 1024 |
| MOC4 | 9.93 → 9.06 | 13.28 → 13.0 | 9712 → 9781 | 98 → 62 | 69.388 → 74.759 | 1024 / 1024 |

## Conditions and method

* The [test register](../../../TEST-CASES.md) and [environment](environment.txt) describe the WSL2 guest, processor, software and native tests. These were local Linux Rust worker processes running the native entry points. No loadable cFE module or external cloud service was in the measured path. One process per role shared the guest CPU, RAM and storage. No CPU pinning, link rate shaper, artificial packet-loss process or real satellite delay was used.
* Both builds used the locked TCPCL-only release configuration, with one handoff per worker pass, automatic 1,000-page WAL checkpoints and FULL synchronization. The previous arm reverses only [the node admission changes](../2026-12-12-node/before.patch), retaining the same other pending Rust changes as the new arm. It is distinct from an unmodified checkout of `f813b43`. Execution used prebuilt binaries. The generic supervisor's private `tcpcl_only` field defaults to false when its compiler is bypassed. The actual [build script](replay.sh) selects TCPCL alone. [Conditions](conditions.csv) include binary hashes and normalized route and delivery signatures.
* Four source bursts start one real second before the planned epoch, subject to a 10 ms release guard. Each sends 1,024 unique 8,192-byte payloads with source and sequence fields followed by deterministic data, totaling 32 MiB per trial. AES-256-GCM BCB protects each source/MOC pair with reproducible lab-only keys. The graph uses TCPCLv4 over local TCP with dynamically assigned loopback ports, duplex transit custody and local custody at the destinations. The fixture configures no TLS.
* The [geometry model](../../../examples/constellation/geometry.py) uses three equatorial lunar relays at 120° spacing and one polar relay at 300 km altitude, two opposite equatorial Earth relays at 1,900 km and rotating ground sites. Visibility is sampled every 15 simulated seconds. The 72-hour plan at 600× lasts 432 real seconds plus a 12 s drain allowance. The 100 Mbit/s rate and scaled light time are routing inputs. Earth and Moon occultation close contacts. No terrain, RF margins, weather or physical loss model is present.
* Coverage paths are LUN1 → lunar EQ-0 → LEO-0 → Wallops → Cloud-1 → MOC1, LUN2 → lunar EQ-120 → LEO-180 → Australia → Cloud-2 → MOC2, LUN3 → lunar EQ-240 → LEO-0 → Japan → Cloud-1 → MOC3, and LUN4 → polar relay → Alaska → Cloud-2 → MOC4. This tests every role. It does not inject an extra unscheduled downlink failure.
* Each process used 393,216 bytes of transfer workspace, 32,768 pages per SQLite image, 604,800 s replay retention, 5 ms pacing, 3,000 ms TCPCL timeout, 5,000 ms custody retry and up to 32 subjects per session. The test-only bundle lifetime was 600 seconds. No production settings changed. All stores and run directories started fresh.
* CPU seconds come from the change in Linux process user and system ticks between release and drain. RSS and total SQLite, WAL and shared-memory file lengths were sampled approximately every 200 ms plus polling overhead. Sampling can miss brief peaks. Throughput uses the complete drain duration including contact gaps. ACK p95 uses successful outbound operations. The [analyzer](summarize.py) rejoins C probe records interleaved with Rust output before calculating nearest-rank percentiles. WAL writes and checkpoints measure only the [instrumented SQLite operations](../2026-12-12-sqlite/README.md#measurement).
* The two disk trials ran in previous/new order and the controls reversed that order. Each condition ran once. Peak absolute differences between elapsed wall and monotonic time were 5.304, 6.068, 0.602 and 1.209 seconds, respectively, inside the 10 s guard. This drift matters for timed contacts. Host scheduling, probe overhead, virtual disk behavior and differing retry counts limit causal attribution. A follow-up should alternate several disk pairs on a stable Linux host and correlate LEO-0 writer and checkpoint latency with each Wallops pass before changing defaults.

## Reproduce and inspect

Run from this revision on Linux with Cargo, Bash, GNU patch, Python 3, cached locked crates, several GiB of free disk and at least 450,000 KiB free in `/dev/shm`. Start with an empty private directory. The replay uses the preceding SQLite report's build and control setup. The audit fails if an expected delivery, database, relative plan, workspace check or custody inventory differs.

```sh
cargo fetch --locked
work=$(mktemp -d "$HOME/bpnode-load.XXXXXXXX")
bash docs/validation/2026-12-12-node-load/replay.sh "$work"
cat "$work/audit/runs.csv"
```

Only share sanitized aggregate results. Keep the raw queues, test keys, payloads and logs private. [Runs](runs.csv) · [Nodes](nodes.csv) · [Per-database custody](custody.csv) · [Source ACKs](sources.csv) · [Directed links](links.csv) · [Contact windows](windows.csv) · [SQLite phases](sqlite.csv)
