# Rust BPNode efficiency review — December 11, 2026

The 20-node network needed less processor time to deliver the same traffic. Median time to drain barely changed: the last MOC still waited for a scheduled Wallops contact. Use the smaller build where flash is scarce. Use network measurements, not codec throughput alone, when sizing the mission.

## Measured outcomes

Baseline `e7d0909`, compared with the changes in this review. Local Ubuntu WSL2, x86-64 Intel i5-1235U, Rust 1.98.0. Independent Rust node processes, Linux loopback TCPCL, SQLite WAL with synchronous FULL. The constellation host exercises native Rust ingress, egress and delivery; it does not include the cFE scheduler, a real RF channel or flight hardware. The native cFE module was tested separately.

| Median of three runs per build | Baseline | Revised release |
| --- | ---: | ---: |
| 20-node CPU, seconds per run | 64.30 | 39.50 |
| Four MOCs combined, CPU seconds | 22.31 | 7.97 |
| Process CPU seconds / elapsed second, all nodes | 2.262 | 1.485 |
| Highest sampled RSS of any one node, MiB | 11.77 | 11.78 |
| Drain, seconds | 26.894 | 26.904 |
| Wallops pass carrying the last MOC1 traffic | 5 | 5 |

Each run sent 64 distinct 8,192-byte ADUs from each of four sources, at one bundle per TCPCL session, with a 72-hour contact plan accelerated 1,500 times. Execution order: base_1, base_2, new_1, new_2, base_3, new_3. The median aggregate CPU reduction was 38.6%; normalizing each run for the different durations gives a 34.4% reduction in median CPU rate. In the nearly equal 26.9-second runs the four MOCs saved 14.34 CPU seconds. These changes were tested together, so the individual contribution of each change is unknown.

All 1,536 payloads matched the expected names, destinations, content and SHA-256. No rejected ingress. Across 240 final database checks there were zero retained frames, retry deadlines, report handoffs or outstanding offer records. Replay metadata remains by design. End-to-end drain ranged from 21.991 to 43.055 seconds before and 21.305 to 27.237 after. MOC1 finished last in all six runs. Three repetitions are insufficient to claim a reduction in drain time or a change in RSS. RSS is sampled and includes shared pages; process peaks do not equal a concurrent machine peak. SQLite figures include database, WAL and shared-memory file lengths, not physical writes.

[Runs](runs.csv) · [Per-node CPU, ACKs, queue and memory](nodes.csv) · [Database checks](custody.csv) · [Contacts](passes.csv) · [Paths](lanes.csv)

## Codec and stress results

The [code review](review.md) describes changes, boundaries and remaining bottlenecks. For an 8,192-byte payload, median encode + decode throughput rose from 89.56 to 194.92 MiB/s for X25 and from 91.89 to 230.36 MiB/s for CRC32C. Each of five samples processes 16 MiB of payload. These are in-process codec measurements, excluding security, storage and transport. See [baseline](base-codec.csv), [release](release-isolated.csv) and [compact](compact-isolated.csv).

With four bundles per TCPCL session the revised release delivered 1,024/1,024 in 106.462 s, 256 verified at each MOC, with no outstanding custody or rejected ingress. LEO-0 peaked at 177 queued. Japan still had 93 deliveries to receive when the upstream leg finished; MOC3 finished last on Japan pass 20, after Wallops pass 18. The limiting contact can change with load. [Run](heavy-runs.csv) · [Nodes](heavy-nodes.csv) · [Checks](heavy-custody.csv) · [Contacts](heavy-passes.csv) · [Paths](heavy-lanes.csv)

The subsequent unmodified baseline **did not drain** within the plan. At the last sample (184.865 s), MOC1 had 234 files and each other MOC had 256. LEO-0 retained 22 frames, with no outstanding offers, handoffs or retry deadlines. These were undelivered at cutoff, not proven lost. Do not infer a speedup from this unmatched pair or count the timeout as a success. [Last sample](timeout-last-sample.csv) · [Database inventory](timeout-inventory.csv)

## Deployment measurements

The comparison runs and this first size table precede the optional Pause split. Bytes on disk, same native Linux build flags, without test-only smoke defines. Stripped release is a copy processed by `strip --strip-unneeded`. These are the linked files, excluding the cFE core, dynamic dependencies, mission tables and databases. The Rust `.a` archive is a build input.

| File | Dev | Release | Stripped release | Compact |
| --- | ---: | ---: | ---: | ---: |
| rust_bpnode_app.so | 43,636,232 | 10,909,488 | 5,498,984 | 2,094,432 |
| custody_node | — | 2,910,392 | 2,563,520 | 1,600,504 |
| lunar_node | — | 2,883,592 | 2,548,152 | 1,601,784 |

The normal release host binaries grew slightly from the original 2,895,656 and 2,868,320 bytes. The compact option is what reduces file size. The compact native module is 61.9% smaller than an already stripped release. File size does not measure working memory.

The makefile previously selected `debug` even if a release archive existed. `BPNODE_PROFILE=compact` uses size optimization, thin LTO, one codegen unit, stripping and a GNU-compatible linker export list. Restricting exports lets the linker discard unused library code and avoids publishing SQLite internals to other apps. All 28 `RustBpNode_*` exports matched across the three non-smoke modules. The smoke entry point is exported when compiled. Preserve a symbolized build for diagnostics. The existing dev default, ordinary release settings, ABI, database format, worker pacing, TLS and BPSec policy are unchanged.

## Final compact builds and Pause exclusion

[Build options](../../pause-bundles.md#compile-time-selection) distinguish omitting the experimental protocol from disabling its runtime policy. The feature remains on by default. The compiler lists `src/pause.rs` only for the capable library. Minimal hosts reject Pause configuration before starting. A small error message mentioning Pause is intentional.

| Linked file, bytes | With Pause | Without Pause | Saved |
| --- | ---: | ---: | ---: |
| custody_node | 1,600,888 | 1,533,560 | 67,328 |
| lunar_node | 1,601,912 | 1,551,224 | 50,688 |
| rust_bpnode_app.so | 2,094,432 | 2,094,432 | 0 |

The standalone cFE BPNode uses ordinary custody. Its compact link already discards unused Pause support; both modules export 28 `RustBpNode_*` symbols. The separate STCP relay can originate Pause notifications. Do not project the host savings onto that module.

Both feature configurations delivered 256/256 with all four MOCs correct and all 80 final database checks clear across the two runs. Drain times of 38.108 s (default) and 49.206 s (minimal) represent different final contact passes (7 and 9). One trial each does not isolate a feature cost. [Runs](features-runs.csv) · [Nodes](features-nodes.csv) · [Checks](features-custody.csv) · [Contacts](features-passes.csv) · [Paths](features-lanes.csv)

- The final all-target matrix passed 141 tests without Pause and 144 with it, excluding nested child output. Four harness entries per build are intentionally ignored. The constellation host ran separately; both old-WAL tests passed separately during the optimization review. Live HDTN was not repeated. Clippy completed with 11 style/complexity diagnostics per configuration.
- One earlier default run failed the combined worker startup assertion in the lost-downlink test. The cause remains unresolved. The child now identifies which direction failed, reports bind/inbox errors, and preserves CGR stderr in failure output. All three concurrent-contact tests passed 20 consecutive rounds without changing timeouts or retrying failed cases.
- Both final compact native modules passed cFE durable transport, exact Software Bus delivery, restart telemetry and queue release. A separate host check sent an 8,192-byte file in each direction between minimal and default `custody_node` builds without a Pause policy. Both sources recovered from initial connection refusal, released the frame and retained the receipt. Each sink held the exact ID and payload. This checks ordinary custody, not Pause negotiation.

## Repeat on Linux

```sh
bash examples/check_build_features.sh
cargo run --locked --release --example codec_cost
cargo run --locked --profile compact --example codec_cost
for pause in 0 1; do
  BPNODE_PROFILE=compact BPNODE_PAUSE=$pause bash examples/check_cfs_bpnode.sh "$CORE" "$CFE_FLAGS" "$ELF2CFETBL"
done
```

Set the three native paths as described in the [BPNode instructions](../../../README.md#rust-bpnode-flight-interface-prototype). For size checks, rebuild outside the smoke script without its test defines and measure the linked files with `stat -c '%n %s'`. Use separate output directories or copy each variant before rebuilding.

To repeat a controlled network trial from the repository root, use the [fixed-phase replay](../2026-12-11-session-batching/replay/) with a fresh scratch directory. The host is a release-mode test executable, not the stripped module. For this historical comparison at `efd6a14`, add `--no-default-features` for minimal. With [selectable transports](../../storage-and-transports.md), use `--no-default-features --features stcp,tcpcl` instead. For the heavy run retain 1,024 in the script, use `node_1:4` for session.py and `node_1:1024` for verify.py. Test keys are deterministic fixtures only.

```sh
run=$(mktemp -d)
replay=docs/validation/2026-12-11-session-batching/replay
mkdir -p "$run/source/examples"
cp -r examples/constellation "$run/source/examples/"
sed 's/1024,/256,/' "$replay/session.py" > "$run/session.py"
cp "$replay/verify.py" "$run/"
cargo test --locked --release --example cfs_bpnode_app --no-run --message-format=json > "$run/build.jsonl"
python3 - "$run" <<'PY'
import json, pathlib, shutil, sys
root = pathlib.Path(sys.argv[1])
items = map(json.loads, (root / 'build.jsonl').read_text().splitlines())
host, = [i['executable'] for i in items if i.get('executable') and i['target']['name'] == 'cfs_bpnode_app']
shutil.copy2(host, root / 'node-host')
PY
python3 "$run/session.py" node_1:1
python3 "$run/verify.py" "$run" "$run/evidence" node_1:256
```
