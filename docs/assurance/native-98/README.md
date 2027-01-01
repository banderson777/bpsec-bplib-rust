<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust native secure EPP, custody and forwarding qualification

On 2027-01-01 the AlmaLinux campaign demonstrated **57 new source
conditions** across 276 linked BPNode modules. Coverage increased in **265 modules**,
including all 240 with EPP or LTP. Each module with either transport gained
13–47 demonstrated conditions. Final native coverage across all modules
ranges from **8.407% to 20.378%**.
All 336 new three-payload transfers completed on both hosts.
Three LTP cases needed another attempt. See [exceptions and repeatability](#exceptions-and-repeatability)
before interpreting those successes.

Flight code, security validation, storage durability and timers are unchanged.
The [C BSL report](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-98)
covers variant processing and policy evaluation.

## Native MC/DC by flight build

The [per-module results](burst.csv) start with the [configuration and restart
baseline](recovery.csv) acquired on the same linked binaries in this run.
Each of 138 configurations has a default and a delivery wrapper. No score
combines witnesses across builds, wrappers, campaigns or hosts.

| Configuration, default wrapper | Before | After | Eligible | Gain |
|---|---:|---:|---:|---:|
| compact-pause-software-stcp | 84 | 84 | 946 | 0 |
| compact-pause-software-tcpcl | 102 | 105 | 1,249 | 3 |
| compact-epp-software-stcp | 155 | 170 | 1,172 | 15 |
| compact-ltp-software-stcp | 222 | 264 | 1,470 | 42 |
| release-epp-ltp-software-spp-stcp | 267 | 313 | 1,536 | 46 |
| compact-epp-ltp-pause-software-spp-stcp-tcpcl | 286 | 333 | 1,882 | 47 |

The [57 new source operands](new-burst.csv) include 34 in secure EPP,
eight in host custody, one in core custody, five each in egress and LTP
and one each in the cFS application, native packet handling, worker events
and the writer queue. All 144 LTP modules improved by 42–47 conditions.
Eleven stream-only modules gained none. **835–1,552 conditions remain
open per module**. All 276 module hashes match the [previous acquisition](../native-97/recovery.csv).
The same-run baseline ranges from 8.086% to 17.448%.

Across repeated builds, [7,927 additional condition instances](burst-attribution.csv)
break down into 3,974 demonstrated by configuration checks alone, 3,617 by
live transfers alone, 192 by either and 144 requiring both. This sum counts
each module separately.

The [file breakdown](burst-by-file.csv) and [operand ledger](burst-effects.csv.gz)
preserve the open conditions for each module. The ledger records the two
witness vectors for each demonstrated operand. A dash marks an operand
skipped during short-circuit evaluation. The complete-input subset is
reported separately. A source condition can occur in many binaries.
Neither the instrumented modules nor the workspace percentages establish
independent Class A/B acceptance.

## Flight-critical tests

The [driver](forward.py) loads each linked BPNode wrapper through its
native ABI. It runs 6–107 [configuration checks](burst-controls.csv) per
wrapper, depending on compiled transports. Each host recorded 17,844
outcomes, with 288 expected accepts and 17,556 expected rejects. Cases
exercise route and address selection, upstream and downstream key placement,
packet and stream policy conflicts, group limits, invalid lifetimes,
endpoint identities, LTP engines, pacing and the transmit window.

| Transfer | Per host | Checks |
|---|---:|---|
| Direct secure EPP | 192 | Reject an oversized protected frame and incorrect source or destination IDs. Admit three records individually over a protected source-to-destination hop. |
| LTP over UDP via a relay | 144 | Reject an admission group whose second frame exceeds the protected size limit. Then admit three records together, forward them without an endpoint key on the relay and release custody at both hops. |

The source checks the SQLite store through a second, read-only connection.
It requires zero rows and zero retained frames after rejection before
sending valid records. This demonstrates atomic rejection of the group.
It does not simulate power loss inside a transaction. Each transfer
carries the same three distinct payloads of 1, 1,792 and 247 bytes. The
sink defers its first callback, verifies the digests of all three original
payloads in any order and requires an empty delivery poll. The test checks
retained history and zero pending state in both stores of every node
before and after shutdown.

Packet links use hop integrity keys and endpoint-only payload confidentiality.
Custody retry, LTP checkpoint and report timers remain at one second.
The LTP test uses 512-byte segments, a two-session window, 4 Mbps configured
pacing, admission and release groups of three and up to three custody replies
per batch with a 2 ms wait. These are correctness tests on loopback.
Their timings do not characterize link capacity.

The [inventory](burst-inventory.csv) covers 1,092 workers per host, including
276 configuration runs, 384 EPP endpoints and 432 LTP participants.
The [verifier](burst_ledger.py) checks each [AlmaLinux](burst.json.gz)
and [WSL](wsl-burst.json.gz) record against the linked module digest, enabled
sites, expected outcomes, valid decision vectors and custody checks.
Only AlmaLinux observations earn native MC/DC credit.
[Six negative controls](test_burst.py) challenge these checks.

## Full AlmaLinux qualification

| Evidence | Result |
|---|---|
| [Workspace](run/tests.csv), [serial](run/serial.csv), [other runs](run/runs.csv) | Two ordinary runs and a serial run passed 653 active tests each. The logs contain 658 success events including nested invocations. All 44 minimal and three documentation tests passed. |
| [Mission drivers](run/missions.json) | Five normally ignored cases passed via their drivers. T264 covers HDTN signed custody, T074 and T328 upgrades, T030 mixed C/Rust EPP and T003 the TCPCL constellation. |
| [Clippy](run/clippy.csv) and [standalone](run/cli-repeats.sha256) | Zero findings with warnings denied. Ten CLI repeat logs recorded. |
| [Ordinary starts](concurrent.csv) and [instrumented starts](native.json.gz) | Each recorded 588 ready decisions and 408 expected refusals. The 996 ordinary starts had zero sync warnings and 446 overlapped another process. |
| [Startup controls](paired.csv), [delays](delay-trials.csv) and [faults](faults.json.gz) | 80 concurrent pairs, 50 additional LTP starts, 50 writer holds, 48 delayed observations and six fault and recovery cases. No current shim warnings at 450 ms per sync. |
| [Stress](stress.csv), [reduced load](quiet.csv), [pacing](pacing.csv) and [signals](signal-outcomes.csv) | 250 stress, 75 reduced-load, 112 pacing and 390 signal observations passed. All [five deliberate changes](mutations.json) were detected and the restored controls passed. |
| Native transfers | 1,680 original transfers, 720 [forwarding cases](transfers.csv), 720 [restart cases](restart-inventory.csv) and 336 [new transfers](burst-inventory.csv) completed on AlmaLinux. WSL replayed the latter three sets, 1,776 transfers. |

The workspace [primary and both confirmations](audit.csv) demonstrated
2,267 of 2,324 conditions across 2,038 decisions. Of these, 1,602 had
complete inputs and 665 used short-circuit reasoning. The repeat demonstrated
2,265 (1,601 and 664). It missed the retry-true paths at
[egress decisions 632 and 635](changes.csv). The verifier requires the
observed difference and compares the primary with the two confirmations
for the 57 primary dispositions. Neither the workspace percentages
(97.46–97.55%) nor their dispositions apply to the native modules.

## Exceptions and repeatability

* **LTP completion.** Three [initial attempts](incomplete.csv) ended
  before the observer recorded a complete group and sampled all custody
  stores. The parent checks both worker liveness and a six-second deadline.
  These logs do not distinguish an early exit from a timeout. The same
  modules passed unchanged. A [diagnostic wrapper](observe.py) records
  worker status on subsequent failures. In a separate [repeat](ltp-repeat.csv)
  after the main build load subsided, all ten trials per affected image
  passed with the same ports, settings and time limits. Across 30 groups
  elapsed times ranged from 460.688 to 956.538 ms, averaging 579.009 ms,
  including worker startup and shutdown. One-minute load averages ranged
  from 3.33 to 4.46. These [records](ltp-repeat.json.gz) earn no additional
  credit. Intermittent failure under contention remains an open risk.
* **Concurrent cFE starts.** In the [first 80 pairs](initial-pairs.json.gz),
  Linux reported `Text file busy` before the compact TCPCL delivery case
  in trial seven could execute the core. Concurrent staging could leave
  one executable open for writing while a sibling forked. The [updated
  harness](paired.py) closes and hashes both private copies before either
  process launches. All 80 [new pairs](reproductions.json.gz) overlapped
  and passed with the original 12-second observer. The failed launch is
  separate from the 996 ordinary starts.
* **Storage delays.** One [first-series](initial-delays.json.gz) directory
  sync in development TCPCL trial one measured 38.342 ms against a requested
  40 ms and a 39 ms minimum. The full [48 observations](pairs.json.gz) were
  repeated without relaxing the gate. Separately, [35 TCPCL trials](sync/trials.csv)
  passed. All ten current 685 ms cases acknowledged within 750 ms
  ([700.086–719.307 ms, mean 706.820](timing-summary.csv)). All three
  deliberately late 800 ms cases withheld acknowledgments.
* **Interleaved output.** Two [test result lines](excluded-line.txt)
  contained child diagnostics in the initial [repeat](excluded-repeat.sha256)
  and first [confirmation](excluded-confirm1.sha256) attempts. The strict
  parser refused those acquisitions even though the test executables exited
  successfully. Complete new streams passed. Neither rejected stream was
  edited or included in coverage.
* **Early runs.** A preliminary guard applied packet-only peer checks to
  implicit STCP, which can start a worker before connecting. The final
  driver selects EPP or LTP explicitly for those checks. Both hosts started
  the new series over. The [exception inventory](incomplete.csv) includes
  the preliminary startup observations and a separate WSL EPP source startup
  miss in the existing forwarding suite. A blank wrapper means the preliminary
  logger did not record it. Incomplete attempts earned no credit.

## Source identity and reproduction

The [input manifest](source.json.gz) pins 2,955 tracked entries at
[59330af](https://github.com/banderson777/bpsec-bplib-rust/commit/59330af71e73f119107f482f59dbc4e84deecc9b).
Changes through the pre-run public main [0d955d7](https://github.com/banderson777/bpsec-bplib-rust/commit/0d955d7077657c809151e302cdfe4d229493a448)
are documentation and test tooling. The [AlmaLinux](alma.txt) and [WSL](wsl.txt)
source receipts match. [Separate hashes](overlay.sha256) cover the forwarding,
configuration, recovery and repeat drivers. The [WSL builder](build-host.txt) used
Rust 1.96.0 and the AlmaLinux OpenSSL SDK. The [VM linker](link-host.txt)
produced the modules. [WSL interface replay](wsl.csv) matched 276 module
hashes, event counts and ordered interface hashes. Live worker timing and
event order can differ.

The [separate WSL smoke test](wsl-tests.csv) passed 636 tests with five
ignored, using [OpenSSL 3.0.2](wsl-host.txt) without PQ. The full PQ workspace
ran on AlmaLinux 10.3 with Rust 1.100.1, OpenSSL 3.5.10, FIPS enabled and
SELinux enforcing. Host settings do not establish each process's domain.

Verify the evidence from the repository root with Python 3.10 or newer.

```bash
D=docs/assurance/native-98
sha256sum -c "$D/overlay.sha256"
(cd "$D" && sha256sum -c SHA256SUMS)
python3 -OB "$D/test_burst.py"
python3 -B "$D/qualify.py"
```

For a new acquisition follow the [build procedure](../native-95/README.md#verify-and-reproduce)
and [forwarding procedure](../native-96/README.md#source-identity-and-reproduction).
Use the current input pins and overlay. Keep the six batches of 23 archive
pairs and the interface JSON files. Set `IMAGES`, `PROOF` and `OUT` to
the absolute archive, proof and new scratch directories. Reserve loopback
ports 11000–15499, 20000–24499 and 27000–31499. Leave `RUNTIME` unset on AlmaLinux.
For WSL, transfer those exact packages and set `RUNTIME` to the private
AlmaLinux Python 3.12 and loader tree. Run from the repository root.

```bash
set -eu
D=docs/assurance/native-98
for k in {1..6}
do
  pkg="$IMAGES/elf98$k.tgz"
  python3 -B docs/assurance/native-96/paths.py "$pkg" "$PROOF" "$OUT/routed" ${RUNTIME:+"$RUNTIME"}
  python3 -B docs/assurance/native-97/recovery.py "$pkg" "$PROOF" "$OUT/restore" ${RUNTIME:+"$RUNTIME"}
  python3 -B "$D/forward.py" "$pkg" "$PROOF" "$OUT/multi" ${RUNTIME:+"$RUNTIME"}
done
python3 -B docs/assurance/flight-mcdc-94/combine.py "$OUT/multi" "$OUT/burst.json.gz"
python3 -B docs/assurance/flight-mcdc-94/combine.py "$OUT/routed" "$OUT/routed.json.gz"
python3 -B docs/assurance/flight-mcdc-94/combine.py "$OUT/restore" "$OUT/restored.json.gz"
```

For the additional AlmaLinux checks, leave the packages in the test directory
and point `CORE` to the pinned executable and `MODULES` to the two relinked
delay configurations as in the [startup procedure](../boot-sync/README.md).
The workers require the original unprivileged IPC namespace support.

```bash
python3 -B "$D/confirm_ltp.py" "$IMAGES" "$OUT/burst.json.gz" "$OUT/ltp-repeat.json.gz"
python3 -B "$D/paired.py" "$CORE" "$MODULES" "$OUT/reproductions.json.gz"
```

Use separate output directories per host. Keep the WSL results as
`wsl-links.json.gz`, `wsl-restored.json.gz` and `wsl-burst.json.gz`. The drivers resume only
completed wrappers with matching image digests. Retain incomplete runs
separately. [Qualification checks](qualify.py) pin this acquisition,
including its timing exceptions. Review differences in new campaigns
before publishing a separate evidence directory.

Original contributions are available under [Apache 2.0](../../../LICENSE).
Third-party components retain their licenses.
