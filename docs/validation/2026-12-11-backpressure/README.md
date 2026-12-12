# Memory-aware scheduling under timed contact plans

The strongest effect was at **128 KiB per node**. Across three runs per build, median injection-to-drain time fell from 62.019 to 17.258 seconds (72.2%) and median worker CPU from 16.26 to 6.53 core-seconds (59.8%). In the six pressure trials every MOC received 32 correct files per run. The baseline logged 654 resource refusals at senders across its three runs. The updated build logged none. It made 44 bounded capacity waits with no denied reservations.

## Results

Each row compares the [published memory budget](https://github.com/banderson777/bpsec-bplib-rust/commit/a89d78d32171c4cda01d964339aa3a0d8dcde6ba) with the same budget plus the scheduler in this checkout. Throughput includes contact gaps and custody drain. The 128-bundle row uses per-metric medians. Larger loads were measured once per version.

| Bundles | Budget per node | Drain seconds | Bundles/s | CPU seconds | Peak sampled sum of RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 128 | 128 KiB | 62.019 → 17.258 | 2.064 → 7.417 | 16.26 → 6.53 | 228.48 → 227.19 |
| 256 | 384 KiB | 22.469 → 25.472 | 11.393 → 10.050 | 14.61 → 14.30 | 231.35 → 230.95 |
| 1,024 | 384 KiB | 74.967 → 73.499 | 13.659 → 13.932 | 60.77 → 51.54 | 247.41 → 243.37 |
| 4,096 | 384 KiB | 247.679 → 320.468 | 16.538 → 12.781 | 277.00 → 282.72 | 271.45 → 271.94 |

[All twelve trials](performance.csv) · [Pressure medians](pressure-medians.csv) · [Node-level counters](nodes.csv) · [Ground contact samples](stations.csv) · [Custody inventories](custody.csv)

### Where the time went

* **Pressure** — Baseline durations were 50.957, 63.840 and 62.019 seconds. After scheduling changes they were 17.258, 15.768 and 20.157 seconds. Baseline workers recorded 16,118 denied requests, of which 16,051 came from Cloud-1 and Cloud-2. These counters include local queue work and repeated attempts. Refusal logs only count sender messages that explicitly reported TCPCL reason 2. A wait can avoid a refusal or a failed allocation. It does not imply a dropped bundle.
* **256 bundles** — Drain took 3.003 seconds longer. Australia received its last four transfers during the fourth LEO-180 contact. It finished in the third contact before the change. MOC2 finished last in the updated run. Neither version recorded memory denials. The later contact explains the tail, but this comparison cannot attribute the missed window to the scheduler.
* **1,024 bundles** — Drain fell 2.0% and measured CPU fell 15.2%. The updated run recorded no capacity waits.
* **4,096 bundles** — Drain took 72.789 seconds longer (29.4%). At roughly 241 seconds the polar relay still had 42 bundles for MOC4 after its 233.6–237.5 s Alaska window. The next opening was at 311.3 s, followed by a longer contact starting at 316.075 s. MOC4 completed at 319.774 s. MOCs 1–3 had all finished by 289.253 s. This explains the last wait. There was also a broader slowdown. Source p95 TCPCL transfer ACK times rose from 22.8–25.5 ms to 25.1–31.4 ms. These measure transport ACKs, not custody latency. No capacity waits or denials were recorded at this load. The [follow-up trace](../2026-12-11-source-ack/README.md) separates receiver admission from the remaining ACK time on fresh runs. The original runs lacked that probe.
* **Retries** — Australia recorded 1,025 completed inbound transfers and 1,024 outbound in the updated 4,096 run. LEO-180 logged two offers of the same ID and then acceptance, consistent with one retransmission. Other nodes also logged repeated offers. Distinct delivery and clean custody drain are the acceptance criteria. Link-level exactly-once delivery is not claimed.

The largest simultaneous charge at 4,096 fell from 267,432 to 166,988 bytes, while aggregate peak RSS barely changed. The measured benefit is reduced transfer workspace and much faster recovery under the tighter budget. The data do not support a general speedup. The [alternating-order replay](../2026-12-11-source-ack/README.md) compares per-contact arrivals and ACK delays. This earlier replay uses two reverse patches to reconstruct the measured scheduler before the source batching and retry fixes.

### Admission and retention

The [scheduler](../../storage-and-transports.md#memory-aware-scheduling-and-backpressure) leaves room for concurrent receive and queue work. An outbound worker frees its frame after TCPCL acknowledgment even if a custody signal is outstanding. The durable subject stays in SQLite. The next frame can use that released space. Fresh transfers can wait briefly for capacity, while partial assembly growth still fails immediately under pressure. Neither a wait nor a transfer refusal releases accepted custody.

Each build sent 5,760 distinct 8,192-byte payloads. The verifier regenerates every expected byte, compares file names, destination and SHA-256, checks final reservation counts, and queries the inbox and outbox at all 20 nodes after shutdown. Across 12 runs that is 11,520 validated payloads and 480 database inventories. All had zero pending frames, custody retry rows, handoffs and outstanding peer offers. Released replay identities remain intentional. The receiver saves one filename per source sequence. These checks cannot exclude a repeat callback writing an identical file.

### Reproduce the comparison

Run from a Linux checkout containing the baseline commit. Keep the temporary directories private because they include test keys. The [replay script](replay.sh) builds two optimized hosts, applies identical fixture settings and writes only summary CSVs to its audit directory. The [verifier](verify.py) can also recheck completed raw runs.

```sh
bash docs/validation/2026-12-11-backpressure/replay.sh
```

* Ubuntu on local WSL2, 20 independent Rust BPNode hosts per trial using SQLite and loopback TCPCL. The cloud nodes are local roles. Native flight entry points run outside the cFE scheduler during these measurements.
* Both builds use TCPCL only, without Pause or STCP. The supervisor injects the prebuilt executable. Its raw compile flag remains false. The same fixed keys, phase within 10 ms, coverage routes, 5 ms worker pacing, 5 s custody retry, 32-bundle session maximum, 32,768 pages per database and 604,800 s replay horizon apply in every trial.
* All trials use the same 72-hour plan with acceleration of 1,500× except 600× at 4,096. The staged source lifetime is 600 s to allow for long drains without changing production expiry. The 128-bundle case uses a longer horizon and fixed release phase compared with the earlier pressure experiment. Compare only within the pairs here.
* The two builds each ran in the order 128, 256, 128, 1,024, 128, 4,096. Baseline completed first. No scenarios overlapped. Some development checks and test compilations overlapped baseline runs. This local comparison is sensitive to host load and contact timing. Repeat the normal loads before concluding there is a general throughput change.
* RSS is the maximum sum over complete sampling sweeps. It includes shared pages, excludes kernel buffers and can miss short peaks. The reservation high-water mark is event-based. A configured workspace budget does not cap process RSS. The supervisor samples roughly every 200 ms plus collection time. A transfer count can appear just after its contact closes. The station table uses the latest window opening before each sample.

### Regression checks

The default `cargo test --locked --all-targets` suite passed 166 tests with four ignored. The memory suite also passed with each of the seven nondefault feature combinations, including no transports. The 10 default memory tests cover admission races, capacity overflow, timeout, STCP retry, TCPCL partial transfer refusal, wakeup before refusal, handoff retention and control headroom. Native tests verify short-frame selection while bulk is deferred and three offers over a one-frame workspace with an interrupted custody exchange.

With a 384 KiB budget and Pause omitted, native cFE tests passed for STCP-only Software Bus delivery and queue release, plus protected TCPCL-only delivery from C BPNode into Rust cFS with replay retention.
