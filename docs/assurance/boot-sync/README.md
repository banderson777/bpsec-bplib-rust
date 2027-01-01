<!-- SPDX-License-Identifier: Apache-2.0 -->
# cFE startup under delayed durable storage

[Measured revision d92a1d2](https://github.com/banderson777/bpsec-bplib-rust/commit/d92a1d2c1dd8ff11158a19dec96c900b05ca4a97) · [Prior storage work](../concurrent-startup/README.md) · [Class A–D evidence](../README.md) · [Traceability](traces.csv)

**All 996 starts matched their expected outcomes without synchronization warnings.** At 450 ms per real filesystem sync the prior adapter emitted two warnings in each of ten starts. The new adapter emitted none in ten matched starts. Both versions performed ten successful syncs per fresh default database. Both required about 4.7 seconds to accept commands under that delay.

## What operators should wait for

* `CFE_ES_Main entering OPERATIONAL state` means cFE is running. Its control task can service lifecycle requests while the BPNode backend initializes.
* **Wait for `RUST_BPNODE: command pipe ready` before sending BPNode traffic.** It follows the worker join, a nonzero committed startup counter and a final ES run check. An ingress socket binding alone is insufficient.
* The existing software bus pipe has 16 slots shared by its subscriptions. It can fill during startup. The main task does not dequeue commands, publish deliveries or process ADUs before readiness. An early command has no delivery guarantee. Rust transport workers can start during setup as before.
* On a storage failure, check for `Rust BPNode startup counter:` and an application exit. Correct the storage problem before restarting. A stop or restart can wait for an in-progress write to finish. There is no forced cancellation of SQLite.

## Why cFE warned

The previous native Rust adapter ran egress setup, optional ingress setup and durable era reservation on the cFE application task before the first `CFE_ES_RunLoop` call. The core waits separately for the application states `LATE_INIT` and `RUNNING`. The native mission configures `CFE_PLATFORM_ES_STARTUP_SCRIPT_TIMEOUT_MSEC` to 1,000 ms. The ten injected delays alone consume 4,500 ms, so the application missed both milestones. cFE can go operational after warning even when the application has yet to start. The observer has always required a distinct application outcome within 12 seconds.

The [C adapter for Rust BPNode](../../../examples/cfs_bpnode_app.c#L731) now creates one joinable POSIX worker after table validation and software bus subscription. The worker runs the existing Rust functions in their original order. It never calls cFE. The [main task](../../../examples/cfs_bpnode_app.c#L852) services ES control requests and yields for 10 ms between pending checks. A mutex protects completion. The main task joins on success, error and ES shutdown before releasing backend resources. The [readiness gate](../../../examples/cfs_bpnode_app.c#L872) also checks for a stop arriving at completion. The host uses the platform's default pthread stack for this temporary worker. Budget a thread and its stack during initialization and qualify the scheduler and stack on the deployment target.

Only the Rust implementation's C adapter changed in production. The standalone C BPNode, cFE core, storage code and protocol code are unchanged. The [scope verifier](verify_sync.py) compares the two measured source archives, including [storage and timing inputs](unchanged.csv). SQLite still uses WAL with FULL synchronization and the same ten-second writer budget. No startup, observer, contact or retransmission deadline changed. No warning was filtered.

## Matched storage experiment

The [48 traced starts](delay-trials.csv) used synchronized pairs of `dev-epp-ltp-software-tcpcl` and `compact-epp-ltp-pause-software-spp-stcp` in the default ignored-listener case. The [driver](delay_pairs.py) alternates reference and new order. Each process gets a fresh file-backed database. Each [trace](pairs.json.gz) records actual syscalls with the injected delay applied at entry. The [checker](assess_sync.py) verifies their order, target files, durations and return values. A separate read-only connection checks the committed counter before teardown.

| Delay per sync | Adapter | Starts | Warning lines | Decision time in ms, min / mean / max |
|---|---|---:|---:|---:|
| 0 ms | Reference | 10 | 0 | 139.906 / 150.638 / 165.710 |
| 0 ms | Revised | 10 | 0 | 145.254 / 156.604 / 170.401 |
| 40 ms | Reference | 4 | 0 | 544.500 / 548.510 / 553.578 |
| 40 ms | Revised | 4 | 0 | 546.054 / 551.326 / 558.955 |
| 450 ms | Reference | 10 | 20 | 4,623.059 / 4,664.512 / 4,727.350 |
| 450 ms | Revised | 10 | 0 | 4,655.040 / 4,691.207 / 4,799.063 |

With the 450 ms delay, the time to observe **core operational** fell from 2,134.994 / 2,160.726 / 2,181.179 ms to **95.862 / 105.156 / 118.485 ms** (minimum / mean / maximum). Mean application readiness was 26.7 ms later in this sample. This fix keeps the control loop responsive through storage delays. It does not shorten durable writes. Timing includes process scheduling and output delivery on a shared four-vCPU VM. These samples do not establish a worst-case bound.

### Failure and restart

[Six real cFE launches](restarts.csv) exercised the same two configurations. [The test](sync_faults.py) injected one I/O error into the eighth sync, on the WAL during the startup-counter commit. Both applications reported a disk I/O error, refused startup, emitted no ready message and left no counter row. Two successive clean launches against each unchanged directory read back era 1 and then era 2. All six reopened databases reported WAL mode and passed SQLite integrity checks. [Raw fault evidence](faults.json.gz) includes the injected calls. These are software fault tests. They cannot establish power-loss behavior of a particular storage controller.

## Native cFE matrix

The [ELF inventory](modules.csv) covers 138 Rust feature/profile archives and 276 default and delivery wrappers, with [372 relinks](relinked.csv) across all switch selections. The tested Rust archives were reused from the [0f792f7 build](../concurrent-startup/README.md) after checking archive hashes, dependencies, Cargo commands and the source closure. Each changed C wrapper was compiled and linked on AlmaLinux. The [build host](build-host.txt) used Rust 1.96.0 and the [target SDK](link-host.txt). All [276 compiler controls](markers.json.gz) were run again. The [ELF checks](elf_sync.py) inspect the main function's actual worker pointer, worker call targets, ES loop, join and both cleanup paths. The checker follows the x86-64 System V third argument even in stripped modules.

| [Final matrix](concurrent.csv) | Count | Minimum ms | Mean ms | Maximum ms |
|---|---:|---:|---:|---:|
| Ready with era 1 | 588 | 69.999 | 102.592 | 553.718 |
| Intentional rejection | 408 | 60.757 | 71.572 | 112.198 |
| All decisions | 996 | 60.757 | 89.885 | 553.718 |

Two independent processes ran per wave. In the [per-start records](journals.json.gz), 458 observations overlapped another live observation. All 144 expected stream listeners supplied valid loopback ports. Each positive result had exactly one first-era row. Rejected configurations had no outbound database. [Application decisions](boots.csv) and [timing summaries](startup-times.csv) use the same monotonic observation interval and require a live core. [Eighty additional synchronized pairs](paired.csv) covered all eight cases for each affected configuration ten times. All 100 positive and 60 negative results matched, without warnings. [50 additional LTP starts](retry.json.gz) and [50 with a 500 ms writer hold](after-lock.json.gz) passed.

### Acquisition issues and retained evidence

* The first symbol-only inspector stopped after [two successful preflight starts](diagnostics/preflight.json.gz) because compact modules omit local names. The revised inspector uses the actual thread entry address. We restarted from the beginning.
* The [first complete run](diagnostics/combined.json.gz) reported 588 ready and 408 refused with zero warnings. One STCP binding could not pass the [original trace check](diagnostics/combined-images.json.gz). Two ES messages interrupted the worker between `127.` and `0.0.1:34881`. We retained this failed check and its [50 LTP follow-ups](diagnostics/first-ltp.json.gz). The [new observer](observe_boot.py) records the worker stream separately. We repeated all 996 cases with identical module hashes and the original listener checks. Counts above use that full repeat alone.
* In the first workspace acquisition a nested test banner [split a result line](diagnostics/split.txt). The strict test collector rejected the log. We retained the [input digests](diagnostics/diagnostic.sha256) and repeated both full test passes. Neither reconstructed output nor a mix of attempts was used for qualification. Published cFE logs redact the build account while retaining the raw and published digests.

## Full AlmaLinux qualification

The [toolchain record](run/toolchain.txt) identifies AlmaLinux 10.3, Rust 1.100.1, OpenSSL 3.5.10, kernel FIPS flag 1 and SELinux Enforcing. The tests used private IPC namespaces. Host settings alone do not establish cryptographic module certification or execution in a particular SELinux domain.

| Evidence | Observations |
|---|---|
| [Two primary runs](run/runs.csv) and [serial run](run/serial.csv) | Each passed 653 active tests and 658 executions including nested cases. All 44 minimal tests and three documentation tests passed. |
| [External mission drivers](run/missions.json) | HDTN signed custody T264, SQLite upgrade T074 and T328, direct mixed C/Rust EPP T030 and TCPCL constellation T003 passed. |
| [Clippy](run/clippy.csv), [complexity](run/complexity.csv), [LLVM](run/coverage.csv) | Clippy passed with warnings denied. Maximum screened complexity was 15. LLVM recorded 16,689/18,739 mapped lines (89.06%). The preceding run had three more covered lines. |
| [Fault tests](run/faults.csv), [endpoints](run/endpoint.csv), [listeners](run/challenge.csv), [CLI](run/cli-repeats.sha256) | 21 fault trials, four endpoint cases, 52 listener probes and ten CLI repeats passed. |
| [Storage](stress.csv) and [pressure](pressure.csv) | 250/250 passed. One transient forwarding would-block at attempt 48 recovered. No database lock diagnostics. All [75 quieter controls](quiet.csv) passed with neither diagnostic. |
| [TCPCL outcomes](signal-outcomes.csv), [early](early/deadline.csv) and [later](deadline.csv) deadline trials | 390/390 expected custody outcomes including 300 busy-writer retries. All 40 deadline checks and [50 actual writer conflicts](writer.json.gz) passed. |
| [TCPCL sync delays](sync/trials.csv) and [timing](timing-summary.csv) | All 30 setup traces retained nine sync calls. The [first challenge](initial-tcpcl.csv) failed two acceptance checks at 685 ms. The full repeat passed with the same binaries. |
| [Decision effects](audit.csv), [vectors](run/mcdc_vectors.csv), [individual procedures](run/isolated.csv) | Two full probe runs recorded 76,933 and 76,901 events. Both reproduced the same effects. Additional checks included 480 interface vectors, 265 isolated procedures and [30 custody trials](run/trials.csv). |
| [Pacing](pacing.csv) and [mutations](mutations.json) | All 100 isolated pacing trials and all 12 signed chains demonstrated both outcomes of 602.1. Five deliberate mutations failed their checks, and both controls passed. |

[Line-level comparison](line-changes.csv) against the previous identical Rust sources shows four newly missed mapped lines and one gain. Two missed lines and the gain are closing braces. The other misses are the limiter signal send in [host custody](../../../src/host_custody.rs#L2469) and the compare-exchange retry in [LTP session allocation](../../../src/ltp.rs#L202). The separate MC/DC recordings showed no lost primary condition effects. Line and condition coverage answer different questions.

### TCPCL timing exception

**Keep the near-deadline risk open.** The separate T462 stress challenge uses a Rust test executable outside the cFE adapter. It deliberately stalls the first receiver sync by 685 ms, leaving only 65 ms for everything else under the existing 750 ms exchange budget. In the [initial acquisition](diagnostics/first-sync.json.gz), the strict scorer rejected revised trials 8 and 9. Their observed sync durations were 735.620 and 733.481 ms including the injection. The intervals from retry send to sync entry were 29.574 and 18.754 ms. Those two intervals alone summed to 765.194 and 752.235 ms respectively. Admission completed at 777.709 and 771.802 ms on the worker clock. Both receivers reported a timeout and neither sent a late ACK. Both senders observed EOF. The traces establish timing overruns. They cannot separate storage service time from scheduling or tracing overhead.

The [repeat recording](sync/observations.json.gz) used the same 35 cases with unchanged executables, delays and scoring. At 685 ms the revised receiver acknowledged 8/10 initially and 10/10 on repeat, or 18/20 overall. All six revised 800 ms controls across both runs timed out as intended. No timer was extended and no failed row was replaced. The [verifier](verify_sync.py) requires the two original misses as well as the independently scored complete repeat. A passing repeat cannot establish reliable acknowledgments under this level of contention.

## Can both implementations reach 100% MC/DC?

**It is a meaningful target for the reachable decisions of a specified build. The evidence does not yet show 100% for either complete implementation.** For each Boolean condition, a test pair must demonstrate that changing the condition can independently change the decision. A condition compiled out of a binary cannot provide a witness in that binary.

| Scope | Result | Interpretation |
|---|---|---|
| Rust CPU workspace, two [independent acquisitions](audit.csv) | 2,267/2,324 (97.55%) each | The primary denominator includes 57 conditions with engineering dispositions. Neither run borrows results from any other build. |
| Newly added C startup sections, [default](host/default/gate.inc.gcov) | 22/22 GCC condition outcomes | 20 in the gate and 2 in the [worker](host/default/worker.inc.gcov) across eight scenarios. |
| Newly added C startup sections, [delivery](host/delivery/gate.inc.gcov) | 24/24 GCC condition outcomes | 20 in the gate and 4 in the [worker](host/delivery/worker.inc.gcov) across nine scenarios. |
| Independent C BPNode, BPLib and BSL | Whole-program measurement outstanding | The C adapter belongs to the Rust implementation. The mixed mission tests exercise an actual C peer but do not record its independent condition effects. |

The [57-condition ledger](remaining.csv) joins this run's unpaired operands to [earlier build evidence](../remaining-59/dispositions.csv) by condition identifier, expression hash, file and shape. The alternate-build column identifies 31 accelerator, eight CUDA, four Windows, ten plain, two reduced and two single-transport conditions (one STCP and one TCPCL). One condition is constant with both transports enabled. The other 56 are absent according to the primary feature or target settings. The alternate pairs are historical. This campaign ran on Linux CPUs and did not execute Windows or GPU binaries. [The native flight assessment](../flight-57/README.md) further distinguishes other programs and wrapper-specific paths. Engineering dispositions remain subject to review.

The Rust result includes 1,602 effects with complete input vectors and 665 that rely on short-circuit evaluation. Those figures do not claim 2,267 independently verified unique-cause pairs. For a release decision, freeze the executable, compiler, target, enabled features and applicable decision inventory. Retain the raw count, identify any legitimately omitted decisions and independently review each unreachable or coupled case. Repeat on each relevant build. Do not sum mutually exclusive feature builds or count a disposition as a passed test.

For C, instrument the actual BPNode, BPLib and BSL translation units separately, with a compiler that records condition outcomes. Run their unit, fault, integration and mission tests with matching build flags. Retain per-test profiles, reconcile each translation unit with the linked binary, and add missing independent pairs. Report masking and unique-cause evidence separately. Tie the resulting cases to requirements and independently assess instrumentation before Class A/B acceptance. A successful interoperability test or 100% line coverage alone cannot establish MC/DC.

### What the new C measurements cover

The [fixture](control.c) compiles the two changed C sections verbatim under [GCC 14.4.1](host/version.txt) using `--coverage -fcondition-coverage -fprofile-update=atomic`. It runs a real thread and mutex with controlled backend and cFE boundaries. [The checker](verify_sync.py) compares every measured production line with the archived source and recomputes the [counts](control.csv). Only those production sections contribute. Fixture-only assertions, unchanged parts of the wrapper, dependent Rust code and the separate C stack are outside this measurement.

[Default](host/default/vectors.txt) and [delivery](host/delivery/vectors.txt) rows give scenario number, era attempts, exit count, exit code, ingress cleanup count and permission to dispatch. The fixture also asserts egress cleanup after the worker has quiesced. Scenario 0 succeeds. Scenarios 1–4 reject creation, egress, ingress (delivery only) or counter commit. Scenario 5 stops while work is pending, 6 fails a scheduler yield, 7 stops at completion and 8 reports a join error after a real join. These controlled callbacks complement the live storage and restart tests. They do not simulate a kernel leaving an unjoinable worker running.

## Reproduce the checks

Use Python 3.10 or newer from a full Git clone or unpacked offline package. The evidence verifier regenerates the derived ledgers and tests rejection of missing observations, clock violations, counter reuse, changed modules, missing joins, missing commits and hidden warnings.

```bash
d=docs/assurance/boot-sync
python3 -B "$d/verify_sync.py"
python3 -B -m unittest discover -s "$d" -p test_sync.py
(cd "$d" && sha256sum -c SHA256SUMS)
```

To exercise just the C lifecycle gates with GCC and gcov 14, use a clean output directory and the [host script](control.sh). Run from the source root.

```bash
bash docs/assurance/boot-sync/control.sh /var/tmp/cfe-control
```

For the full campaign, start with the [mission prerequisites](../tcpcl-admission/README.md#reproduce), locked Cargo dependencies, a full Git history including the old SQLite writer, installed native cFE and built HDTN. Enable unprivileged user and IPC namespaces for the test account. Use GNU build tools and a version of strace supporting syscall injection, delays and kill-on-exit. Use fresh directories on a file-backed filesystem with space for multiple Cargo targets. Keep all databases, test keys, SDK files and executable archives private.

On the Rust build host, use Rust 1.96.0 and matching AlmaLinux OpenSSL development files. The [build recipe](gatebuild.sh) rebuilds all 138 archives and 276 compilation controls from scratch. The reference source is needed to compile its C adapter against the same archives.

```bash
d=docs/assurance/boot-sync
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/gatebuild.sh" /var/tmp/cfe-new
mkdir /var/tmp/cfe-old
git archive --format=tar 0f792f7b56a0909688a250193a2d96aadc034a02 >/var/tmp/cfe-old/source.tar
unset OPENSSL_DIR
```

Transfer the two source archives into separate input directories on AlmaLinux. Include `build-host.txt` and the four `alma91p*.tgz` packages in the new input directory. Run the [startup matrix](startup.sh) and [workspace suite](qualify.sh) from a checkout containing this report. The separate TCPCL deadline comparison uses the historical pre-coalescing baseline. The [pacing mutation control](../egress-pacing/mutations.py) uses disposable copies on the Rust build host.

```bash
d=docs/assurance/boot-sync
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
bash "$d/startup.sh" /var/tmp/cfe-new /var/tmp/cfe-results /var/tmp/cfe-old
bash "$d/qualify.sh" /var/tmp/cfe-workspace
bash "$d/../tcpcl-retry/compare.sh" /var/tmp/cfe-workspace /var/tmp/cfe-tcpcl
```

On the build host, use the extracted new source after unsetting the target SDK.

```bash
cd /var/tmp/cfe-new/rust
python3 -B docs/assurance/egress-pacing/mutations.py "$PWD" /var/tmp/cfe-mutations
```

The measured campaign overlapped independent jobs and released completed compiler caches on the shared VM. The reproduction recipes run sequentially and keep caches. Keep different Cargo feature builds from replacing the same CLI path during tests. A new measurement will have different timestamps and may have different executable hashes. The historical verifier checks the pinned observations.

Original code and documentation are available under the [Apache License 2.0](../../../LICENSE).
