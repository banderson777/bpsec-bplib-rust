# Why the Wallops path took four extra passes

**The 16.3% slowdown did not repeat consistently.** In the original comparison, 87 subjects still needed the LEO-0 → Wallops link after the previous build had finished. Carrying them required four extra contact windows. In both new pairs, single-copy admission used less node CPU. Its end-to-end drain time was essentially unchanged in the first pair and substantially shorter in the reverse pair. These measurements support retaining the single-copy path. They do not establish a guaranteed speedup or isolate a particular SQLite checkpoint as the cause.

## Results in execution order

| Run | Build | Drain s | Bundles/s | CPU s | Last MOC | Wallops passes | Japan passes | Max clock drift s |
|---|---|---:|---:|---:|---|---:|---:|---:|
| A1 | Previous | 293.957 | 13.934 | 260.19 | MOC1 | 21 | 19 | 5.584 |
| B1 | Single copy | 294.454 | 13.91 | 214.31 | MOC1 | 21 | 14 | 5.581 |
| B2 | Single copy | 210.289 | 19.478 | 183.99 | MOC1 | 15 | 12 | 3.898 |
| A2 | Previous | 308.764 | 13.266 | 216.82 | MOC1 | 22 | 14 | 6.185 |

The first pair changed by **+0.497 s (+0.17%)** and the second by **−98.475 s (−31.89%)**, comparing single copy with previous within each pair. The two runs of the same B executable differed by 84.165 s, exceeding the original 48.967 s difference. The mean drain times were 301.36 s for A and 252.37 s for B. Two observations per build cannot separate the effect of code from host variation. Aggregate CPU time fell 17.6% and 15.1% within the two pairs.

All four trials delivered exactly 1,024 files to each MOC, **16,384 verified payloads** in total. All 160 databases passed `quick_check` after shutdown. Pending subjects, retry rows, staged handoffs, outstanding offers and protected retry images were each zero in every queue. All 80 node records show no rejected complete ingress or outstanding workspace reservations. No capacity waits or denials occurred. The normalized contact plans and payload digests matched across runs. Offers can be deferred or expire at contact closure before transmission. No Wallops or Japan transfer ACK failed in the four repeats.

![Cumulative Wallops transfers in the original comparison and the two disk repeats](wallops.svg)

## Where the time went

MOC1 was last in every repeat. The fastest trial, B2, needed 15 Wallops openings. A2 needed 22. Contact duration and frequency are fixed. What changed was the number of successful transfers per opportunity. The same B binary sent 401 subjects in the first eight openings of B1 and 499 in B2. LEO-0 outbox WAL commit p95 dropped from 13.439 to 11.275 ms between those two trials. Wallops inbox commit p95 dropped from 12.173 to 10.471 ms. The independent Japan lane also finished sooner, suggesting shared host or relay effects.

The tables use the Wallops direction only. Offer errors are unsuccessful calls to arm local custody before sending. They do not represent lost payloads. The custody signal (CCS) application span includes matching the disposition to current offers and releasing matching state. All 4,096 successful Wallops ACKs across the repeats paired with receiver operations.

| Run | ACK p95 ms | Admission p95 ms | Offer p95 ms | Offer errors / calls | CCS apply p95 ms | Matched / ACKs |
|---|---:|---:|---:|---:|---:|---:|
| A1 | 29.47 | 28.285 | 14.702 | 15 / 1046 | 17.555 | 1024 / 1024 |
| B1 | 24.541 | 23.673 | 12.488 | 0 / 1034 | 12.992 | 1024 / 1024 |
| B2 | 17.755 | 16.868 | 10.767 | 0 / 1026 | 11.85 | 1024 / 1024 |
| A2 | 26.283 | 25.606 | 13.313 | 1 / 1030 | 13.53 | 1024 / 1024 |

**Share of available contact time.** The measured ACK interval includes multiple operations that can run at once. “Both” is simultaneous Wallops admission and LEO-0 processing of a previous custody signal. “Other ACK” is time inside the send and ACK call outside both measured operations. “Other” is time outside all the listed intervals, including idle time. Rounding may affect totals.

| Run | Available s | Offers | ACK with admission only | ACK with both | ACK with CCS only | Other ACK | Final CCS wait | Negotiate | Other |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A1 | 19.225 | 32.7% | 18.4% | 35.2% | 1.2% | 1.4% | 0.7% | 0.1% | 10.2% |
| B1 | 19.225 | 31.1% | 16.7% | 38.5% | 1.5% | 1.4% | 0.6% | 0.1% | 10.2% |
| B2 | 13.725 | 32.0% | 16.4% | 34.2% | 0.9% | 1.7% | 0.6% | 0.1% | 14.0% |
| A2 | 20.15 | 34.5% | 18.5% | 33.8% | 1.3% | 1.4% | 0.7% | 0.1% | 9.6% |

Durably arming an offer used 31–35% of the available time. Wallops admission and processing an earlier CCS overlapped for 34–39%. The final wait for CCS took under 1%, and negotiation about 0.1%. Adding the admission and CCS times together would overstate their cost. The probe measures elapsed operations, not active CPU or disk service time.

**Next investigation.** Prioritize the LEO-0 outbox writer and Wallops admission. Trace how long each writer waits for a lock, commits its WAL frames and handles any checkpoint, keyed to the same contact and thread. Repeat on dedicated Linux storage. Keep the durable offer before send and require verified acceptance before custody release. Neither lengthening the final custody wait nor raising the memory limit addresses the measured bottleneck.

## Reconstructing the original 16.3% slowdown

The [earlier comparison](../2026-12-12-node-load/README.md) measured 299.978 s before and 348.945 s after. The last LEO-0 → Wallops ACK moved from 284.520 to 338.410 s after the plan epoch, a 53.890 s shift. The comparable LEO-0 → Japan ACK shifted only 0.135 s. MOC1 finished last both times. Its last file arrived 49.695 s later, and final drain moved 48.967 s. These intervals have different start or end events and should not be summed.

The original disk logs allowed every successful Wallops ACK to be matched to its peer admission by wire digest. The previous single-copy run led by nine subjects at contact 8. It fell 87 behind by contact 21. The remaining 87 took four more passes, carrying 32, 34, 6 and 15. The same relay's Japan lane took 21 passes in both builds. Short contact windows amplified a modest difference in work per transfer into nearly a minute of waiting for future windows.

| Original Wallops measure | Previous | Single copy |
|---|---:|---:|
| ACK starts in contacts 1–8 | 326 | 335 |
| ACK starts in contacts 9–21 | 698 | 602 |
| Available time in contacts 9–21 | 11.900 s | 11.900 s |
| Inside ACK spans per successful start, contacts 9–21 | 10.441 ms | 11.171 ms |
| Outside ACK spans per successful start, contacts 9–21 | 6.608 ms | 8.596 ms |
| Whole-run ACK p95 | 28.039 ms | 36.034 ms |
| Whole-run Wallops admission p95 | 27.225 ms | 33.458 ms |
| Median time to first successful start, contacts 9–21 | 8.713 ms | 11.250 ms |

The extra 2.718 ms of window time per successful start in contacts 9–21 splits into 0.730 ms inside ACK spans and **1.988 ms outside**. The second component accounts for about 73% of the difference. It includes offer writes, session work, scheduling gaps and any idle time. It is not a measurement of any one operation. Inbound commit starts for the Wallops path were already ahead of outbound starts at each of these openings. These counts include possible replays and cannot identify exact eligibility. The evidence points away from simple upstream starvation.

Of 1,024 matched ACKs per original arm, total Wallops admission time increased from 10.639 to 12.012 s. The receiving operation includes protocol processing and durable admission. The [original SQLite counters](../2026-12-12-node-load/sqlite.csv) also show LEO-0 outbox commit p95 increasing from 19.899 to 23.057 ms, LEO-0 inbox checkpoint p95 from 33.440 to 74.646 ms and Wallops inbox commit p95 from 14.672 to 15.982 ms. These are whole-queue measurements across concurrent workers. The original traces did not time an individual sender's offer or its application of a custody signal, so they cannot assign the entire delay to SQLite or to the single-copy change.

[Original per-contact reconstruction](previous-passes.csv) · [Original lane totals](previous-lanes.csv) · [Equal-window comparison](previous-periods.csv)

## Conditions and clocks

* A is the [pre-optimization admission path](../2026-12-12-node/before.patch). B is single-copy transit admission from [b0bd764](https://github.com/banderson777/bpsec-bplib-rust/commit/b0bd764685d12f3783a5e7d933898bb8e9bb6797). Both keep the same single-row handoffs, FULL synchronization, 1,000-page automatic checkpoints and normal reservation policy. The only added code is in the validation tooling. Probes run in disposable source copies. The binary for each arm is built once and reused. The A–B then B–A order balances a linear trend across the four runs. It cannot eliminate changes in host scheduling, thermal state or storage latency.
* These are local WSL2 Linux ext4 runs using the [previous fixed-phase setup](../2026-12-12-node-load/README.md#conditions-and-method). Each trial starts with fresh stores. Twenty TCPCL-only Rust release processes share the host. Each lunar source injects 1,024 deterministic 8,192-byte payloads with pairwise AES-256-GCM BCB. The model uses 72 hours at 600×, 100 Mbit/s planned links, real loopback sockets, 5 ms pacing, 3 s session timeout, 5 s retry interval, up to 32 subjects per session, 384 KiB of transfer workspace, 32,768 SQLite pages per database, 604,800 s replay retention and a 600 s test lifetime. No link shaper or physical RF delays are imposed. The 444 s supervisor deadline is unchanged.
* LEO-0 serves Wallops (MOC1) and Japan (MOC3). Its lanes have different schedules and downstream peers. Japan is a comparison on a shared relay, not an identical link. The graph draws separate directed windows. An unused opening counts through the last successful start. A contact lasts roughly 0.9 s on the Wallops lane and the next opportunity arrives about 13.7 s later.
* `ACK_SPAN` records a wall-clock start, a monotonic duration, a scoped peer ID and a hash of the actual forwarded bytes. The analyzer joins successful sender calls with a unique unused successful peer admission of the same digest inside the call, allowing 1 ms placement uncertainty. It rejects an admission duration longer than the ACK and fails below 98% match coverage. Timing probes are inside the test processes and add overhead, so the original results are analyzed separately.
* A local offer (`arm`) includes committing retry and peer authority before transmission. `ccs_apply` matches an incoming custody signal to the current session's offers. `ccs_transit` checks applicable other retained transit offers. A sender can handle a preceding signal while awaiting the next ACK. The final response wait can also include signal handling. A TCPCL ACK alone does not release custody.
* Each pass is a half-open interval. The [analyzer](analyze.py) clips operations at both edges and partitions their **union**. Inside an ACK span, the four categories are receiver admission alone, simultaneous admission and custody handling, custody handling alone, and residual ACK time. Outside these spans the ordering is offer, final custody wait, negotiation, then unassigned time. Unassigned time includes dialing, scheduling, work without probes and idle capacity. A duration crossing the edge occupies only its intersection with the pass. Individual p95 values use full successful operations assigned by start. Per-start window allocations are descriptive, not independent latency estimates.
* The older ACK-only calculation summed clipped durations from starts inside each window. In the original optimized pass 7 this gave 101.16% because recorded starts and durations use different clocks. The new interval union caps each pass at its length. Older traces have no custody and offer spans. Empty phase cells mean unavailable. In those rows `peer_only_ms` and `ack_other_ms` mean time with and without measured peer admission, regardless of any unmeasured sender activity. Wall-clock variation still limits submillisecond attribution.

## Reproduce and audit

Run on Linux in a checkout containing the locked dependencies, GNU patch, Bash and Python 3. Use an empty directory with several GiB of free space. Keep raw logs, inputs, keys, queues and delivery folders private.

```sh
cargo fetch --locked
report=docs/validation/2026-12-12-wallops
python3 -B "$report/test_analysis.py" -v
work=$(mktemp -d "$HOME/wallops.XXXXXXXX")
bash "$report/replay.sh" "$work"
cat "$work/audit/runs.csv"
cat "$work/audit/lanes.csv"
```

[Replay](replay.sh) stages the locked hosts and [additional probes](link_probe.py), runs the four trials serially and audits each before the next. An edit to the launcher during the recorded run interrupted the shell after all four individual audits. The final aggregation was rerun from the original trial directories. A further full pass using `bash "$report/replay.sh" --audit-only "$work"` reproduced every aggregate CSV byte-for-byte. Use this option on a completed run to repeat verification independently.

The original two-arm trace analysis can be regenerated with `python3 "$report/analyze.py" "$original_work" --historical` if the earlier private directory is available. To redraw the figure, place the new and historical pass CSVs together and run `python3 "$report/chart.py" "$report"` against that directory. The checked-in plot uses the published aggregates.

## Regression results

All seven offline analysis cases, three geometry cases and 333 watchdog repetitions passed. The default release suite passed 179 tests with four harness-dependent cases ignored. The TCPCL batching selection passed 81 with two ignored. The constellation worker ran separately in all 80 node instances. The legacy WAL upgrade and live HDTN harnesses were outside this timing repeat. See the [test register](../../../TEST-CASES.md#alternating-disk-comparison-and-trace-validation) for the cases, earlier external checks and prerequisites.

[Environment](environment.txt) · [Build and workload signatures](conditions.csv) · [Trial outcomes](runs.csv) · [Per-node results](nodes.csv) · [Database inventories](custody.csv) · [SQLite timings](sqlite.csv) · [Source ACKs](sources.csv) · [Whole graph](links.csv) · [Graph windows](windows.csv) · [Traced lanes](lanes.csv) · [Pass intervals](passes.csv) · [Period totals](periods.csv)
