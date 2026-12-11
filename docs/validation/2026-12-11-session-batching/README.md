# TCPCL session limits at 1,024 bundles

Four alternating pairs on the same WSL2 Linux host compared a maximum of one and four transfers per TCPCL session at all 20 Rust nodes. Each run used the same locked release binary, fresh private databases, coverage routes, 72 simulated hours at 1,500× scale, worker pacing, custody settings, pairwise endpoint protection and fixed release phase relative to the contact plan. Each of four sources sent a burst of 256 unique 8,192-byte payloads. The normalized directed contact plans and application payload digests were identical across the eight completed runs.

| Pair | Drain with one (s) | Drain with four (s) | Wallops passes with one | Wallops passes with four | Last MOC with one | Last MOC with four |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 103.163 | 79.555 | 19 | 14 | 1 | 1 |
| 2 | 124.939 | 79.93 | 23 | 14 | 1 | 1 |
| 3 | 124.86 | 71.718 | 23 | 12 | 1 | 4 |
| 4 | 91.66 | 71.911 | 17 | 11 | 1 | 4 |

Median drain went from 114.011 to 75.733 seconds (-33.6%). The four-transfer limit finished sooner in all four pairs. Elapsed time starts when the four batches are released and includes waiting for the scheduled links and durable custody clearance at every node.

Wallops received 256 data bundles per run. Across four runs with each setting it received 12.49 versus 20.08 bundles per scheduled pass through the last transfer. This measure includes empty and partially used windows. In a separate comparison of the same numbered windows in each pair with an estimated 32 or more bundles queued for Wallops at both openings, the means were 13.71 and 22.71 bundles across 35 matched passes. The four-transfer configuration delivered more in 29 of these passes, tied in 1 and delivered fewer in 5. Backlog is estimated from completed Lunar-EQ-0 transfer counts and earlier Wallops arrivals, sampled approximately every 200 ms. Windows last 0.36–0.37 host seconds and recur about every 5.46 seconds. Transfers counted at the first sample after closure belong to that pass.

LEO-0 serves both Wallops and Japan and sent 512 acknowledged data transfers per run. Its median number of successful outbound negotiations was 517.0 with one and 137.5 with four. This corresponds to 0.99 and 3.73 acknowledged transfers per negotiation pooled across the four runs. Each successive transit bundle is still checked against the current contact and wire capacity. A sender may use fewer than four transfers.

All eight runs delivered all 1,024 expected application payloads. Each MOC received its assigned 256 byte-identical files. Each of the 320 post-shutdown database inventories showed zero retained frames, custody retries, staged handoffs and outstanding offers. All node rejection counters were zero. Two launches were repeated before any source submitted a payload. One node failed its startup assertion and one launch missed the release-phase tolerance. The run labels and before-injection exclusions are recorded in the summary JSON.

## Repeat on Linux

Use a Linux checkout with Git history, GNU tar, Python 3 and the normal Rust project build prerequisites. From the repository root, run the following command with a new output directory on a local filesystem.

```bash
bash docs/validation/2026-12-11-session-batching/replay/run.sh "$PWD" "$HOME/bpnode-session-comparison"
```

The script extracts the [tested revision](https://github.com/banderson777/bpsec-bplib-rust/commit/8f86129a3329b9c366881482106ec5dd5099a13c) and builds one optimized worker executable with the locked dependencies. The supervisor starts 20 processes and releases the four source batches one second before the plan epoch, with a 10 ms tolerance. The run order is one/four, four/one, one/four, four/one. The only experimental setting changed between paired runs is `RUST_BPNODE_TCPCL_SESSION_BUNDLES`. Timing includes contact gaps and the final custody drain on this WSL2 host.

The verifier reads each MOC's delivered files and both SQLite databases at every node. It writes the comparison tables, manifests and report in the new directory's `evidence/` folder. Per-node working directories contain the raw databases, synthetic endpoint key files and logs.

## Published measurements

| File | Contents |
|---|---|
| [Runs](runs.csv) and [summary](summary.json) | Per-run settings, MOC delivery times, drain, pooled and paired comparisons, and pre-injection exclusions. |
| [Wallops passes](wallops-passes.csv) and [matched backlogged passes](matched-backlogged-passes.csv) | Received bundle counts by scheduled contact and the 35 comparable windows used for the backlog analysis. |
| [TCPCL sessions](sessions.csv) | Successful outbound negotiations and acknowledged transfers by node. LEO-0 totals include both ground-station destinations. |
| [Nodes](nodes.csv) and [lanes](lanes.csv) | Per-node resource and traffic measurements and per-route delivery timelines. |
| [Custody inventories](custody.csv) | All four retention counts for both databases at every node after each run. |
| [Environment](environment.txt) and [executable digest](build.sha256) | Host, tested revision, build tools and worker binary SHA-256. |

Each run directory contains its directed contact plan, release-phase measurement, per-node transfer counters, resource samples and delivery manifest with payload digests. The original run directories are [one1](one1/), [four1](four1/), [four2](four2/), [one2](one2/), [one3](one3/), [four3](four3/), [four4](four4/) and [one4](one4/).
