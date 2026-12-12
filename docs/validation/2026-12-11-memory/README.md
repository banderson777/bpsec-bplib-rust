# Node-wide transfer memory under load

All four MOCs received every expected 8,192-byte payload. Both builds delivered 5,376 bundles apiece. An additional pressure run delivered 128. Across the seven trials, the final 280 SQLite inventories contained no pending frames, retries, report handoffs or outstanding custody offers. Released replay identities are retained intentionally. All 80 instrumented node instances ended with zero charged bytes.

## Paired results

The left value is the event-driven baseline at `91476ca`. The right value is the updated Rust worker with **393,216 bytes (384 KiB) per node**. Lower drain and CPU seconds are better. Throughput includes idle contact gaps.

| Total | Per MOC | Drain seconds | Bundles/s | CPU seconds | Peak sum of RSS, MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 256 | 64 | 18.737 → 23.257 | 13.663 → 11.007 | 19.74 → 11.42 | 230.75 → 230.85 |
| 1,024 | 256 | 78.019 → 76.815 | 13.125 → 13.331 | 62.58 → 53.39 | 241.95 → 246.20 |
| 4,096 | 1,024 | 329.717 → 329.822 | 12.423 → 12.419 | 353.66 → 336.50 | 264.77 → 269.35 |

* At 4,096 bundles, drain differed by 105 ms, less than one supervisor sampling interval. CPU time was 4.85% lower in this pair. LUN1–4 together used 167.84 CPU seconds with limits, nearly half the total. MOC1 on the Wallops route finished last in both builds. Cloud-2 had the highest simultaneous transfer charge, 234,064 bytes (59.5% of budget), and highest individual sampled RSS (20.82 MiB).
* At 256 bundles the final eight Australia arrivals were sampled 21.24 seconds into the plan on the fourth LEO-180 contact. Baseline Australia finished on contact three. MOC2 finished last in both cases. The extra contact explains the timing difference. The data do not establish why those transfers missed the earlier window.
* One pair at each load cannot establish a repeatable speedup. No budget requests were denied in these three limited runs. CPU varied, and sampled RSS rose slightly. The change bounds concurrent transfer work. It does **not** demonstrate lower process memory use. A small test compilation overlapped part of the limited 4,096 run. Host scheduling and tracing can affect timing.
* Link totals include control traffic and retries. In the 4,096 baseline, Lunar-EQ-120 recorded 1,025 outbound transfers and LEO-180 recorded 1,025 inbound. MOC2 received all 1,024 distinct expected files. The previous batching analysis assumes exactly one upstream transfer per payload and stopped on that extra transfer. This audit compares the full destination file sets, contents and digests independently, and retains actual transport counts. It does not prove the absence of repeated callback invocations for the same filename.

[Performance](performance.csv) · [Per-node counters, CPU, ACK and queue timings](nodes.csv) · [Final database inventories](custody.csv)

## Pressure and recovery

A separate run with **131,072 bytes (128 KiB)** at each node delivered 32 bundles per MOC in 67.226 seconds. The maximum charge was 100,352 bytes. Of 4,174 reservation denials, 3,474 were on Cloud-1 and 650 on Cloud-2. Senders logged 309 TCPCL reason-2 refusals. Denials count attempts, including internal queue work, and can recur for one bundle. No complete ingress was rejected at the application layer. Every delivery and custody check passed. This was a recovery test with a different volume and horizon, overlapping part of the build matrix. Do not compare its throughput directly with the paired runs.

For this workload start with 384 KiB, then profile the busiest node under simultaneous contacts. The tighter setting showed a risk of repeated refusals and longer delivery tails. The next useful experiment is to limit simultaneous cloud offers under pressure and wake blocked work on reservation release. Preserve spare capacity for small custody messages.

[Pressure totals](pressure/performance.csv) · [Per-node charges and denials](pressure/nodes.csv) · [Final database inventories](pressure/custody.csv) · [Configuration and scope](../../storage-and-transports.md#native-bpnode-transfer-memory)

## Reproduce

Run in a Linux checkout with the historical commit available. The script uses a new temporary directory, builds both hosts and runs the six fixed-phase trials sequentially. Allow roughly 16 minutes plus build time on a similar machine. Keep raw lab directories private because they contain fixture keys. The verifier emits only summary CSVs.

```sh
report=docs/validation/2026-12-11-memory
bash "$report/replay.sh"
# Separate 128 KiB pressure test with the normal lifetime and 30-hour plan.
d=$(mktemp -d)
python3 examples/constellation/scenario.py --tcpcl-only --count 32 --session-bundles 32 \
  --memory-bytes 131072 --db-max-pages 32768 --replay-seconds 604800 "$d/pressure_128"
python3 "$report/verify.py" "$d" "$d/audit" pressure_128
cargo test --locked --test memory
```

The pressure case is timing-sensitive. A slow host may exhaust the contact horizon. The six focused Rust tests exercise concurrent access, overflow, invalid startup, retained handoffs, partial TCPCL reassembly refusal and STCP retry with a durable sender. They provide deterministic failure coverage even when a live run does not exhaust the budget.

### Test controls

* Local Ubuntu on WSL2, 20 independent Rust processes, TCP loopback and real SQLite. The cloud nodes are local roles. The host exercises native BPNode worker entry points outside cFE. Each run uses new queues and the same coverage paths, endpoint protection, 5 ms pacing, 5 s custody retry, up to 32 bundles per session, 32,768 pages per database and a 604,800 s replay policy.
* Both optimized paired hosts compile TCPCL only, with Pause and STCP omitted. The batching driver injects prebuilt executables, so its supervisor compile flag reads false in the raw paired JSON. The replay script records the actual Cargo flags. A test-only edit in both temporary trees extends the 300 s fixture lifetime to 600 s because the largest trial exceeds five minutes. Production expiry is unchanged. The fixture gained a bounded retry on transient source admission after the paired runs. The paired runs had no denials. The pressure run exercised the updated fixture.
* The 72-hour plan is accelerated 1,500× at 256 and 1,024, and 600× at 4,096. Compare builds within each row. A shared fixed-phase driver injects one second before plan start using repeatable lab keys. Baseline ran in ascending load order, limited in descending order. No simultaneous paired scenarios. Each load is a single observation per build.
* CPU seconds sum process CPU deltas over the injection-to-drain interval. Mean cores divide that total by elapsed time. The peak RSS sum uses complete twenty-process sampling sweeps roughly 200 ms apart plus collection time. It counts shared pages in multiple processes, and misses short-lived peaks. Transfer charges are event-based high-water marks. Blank budget columns mean accounting was unavailable.
* [The verifier](verify.py) checks every expected MOC file and its SHA-256 against a regenerated payload, exact file sets, complete-ingress rejection counts, shutdown accounting and read-only queries of both databases at each node. [Replay script](replay.sh).

## Companion regression results

`bash examples/check_build_features.sh` completed all eight combinations. The 968 passing executions include repeated tests across builds. The default suite had 161 passes and four ignored tests. Each count below excludes filtered subprocess invocations.

| Cargo features | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Default | 161 | 0 | 4 |
| STCP + TCPCL | 158 | 0 | 4 |
| STCP | 103 | 0 | 1 |
| STCP + Pause | 106 | 0 | 1 |
| TCPCL | 141 | 0 | 4 |
| TCPCL + Pause | 144 | 0 | 4 |
| No transports or Pause | 76 | 0 | 1 |
| Pause only | 79 | 0 | 1 |

The three geometry tests passed. CLI checks rejected a below-minimum setting, a platform overflow and a payload too large for the selected budget. Re-running the independent verifier reproduced all six saved CSV files byte for byte. Formatting and whitespace checks passed.

With `RUST_BPNODE_MEMORY_BYTES=393216` and Pause omitted, `examples/check_cfs_bpnode.sh` passed on native cFE with STCP only, including exact Software Bus delivery and queue release. With TCPCL only, `examples/check_cfs_bpnode_legacy_source.sh` delivered a protected packet from C BPNode to Rust cFS and retained the replay identity.
