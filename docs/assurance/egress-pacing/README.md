<!-- SPDX-License-Identifier: Apache-2.0 -->
# Deterministic Rust relay pacing at decision 602.1

[Measured source 29974c0](https://github.com/banderson777/bpsec-bplib-rust/tree/29974c00be3ab69b11eaeb61db8ff09bdaaf23fa) · [Test traceability](traces.csv) · [Assurance index](../README.md)

**T648 exercised both sides of 602.1 in 100 of 100 separate processes.** Both full AlmaLinux acquisitions independently demonstrated **2,267 of 2,324 candidate conditions (97.55%)**. The earlier first acquisition had missed the short delay. The [coverage comparison](changes.csv) shows which witness changed.

## Why an eight-transfer test could miss the short delay

The [pacing decision](../../../examples/support/egress.rs#L340) has one condition, `limited`. Under automatic pacing, a nonempty, limited pass schedules the next pass sooner. The [store](../../../src/host_custody.rs#L2247) reports this flag for a batch that reaches its per-pass limit. Other constraints can also set it, for example when the writer must fall back to the first record.

[T467](../../../examples/support/secure_epp_tests.rs#L2368) transfers eight signed records over raw and encapsulated LTP. The relay can drain part of the queue before all eight records arrive. The total transferred does not tell us whether a single writer pass reached eight. On the [previous build](../tcpcl-admission/audit.csv) the first measurement recorded only `0=0`. Its independent repeat also recorded `1=1`. The original recorder suppresses duplicate observations per thread, so event counts cannot give us the exact batch sizes in the earlier run.

We retained T467. In a [separate comparison](pacing/trials.csv), all twelve T467 executions passed, but trial 3 recorded only the false outcome. The other eleven produced both outcomes. This reproduces the coverage variability with successful transfers. It provides no reason to change the live batch size or delay the first pass.

## What T648 now proves

[The regression test](../../../examples/support/egress.rs#L1330) runs in the standard cFS example suite. It keeps the three writer-selection checks and uses a private child process to isolate global writer turns and the memory budget. It stages all distinct 40-byte frames in private SQLite stores before invoking the real coordinated handoff. It checks every output identity, the output count and an empty next pass. No background worker competes with the staging step.

| Staged records | Moved | Limited | Target | Expected delay after 1 ms of work |
|---:|:---:|:---:|---:|---:|
| 7 | true | false | max(4, 12) ms | 11 ms |
| 8 | true | true | 4 ms | 3 ms |

Only `limited` changes at the pacing call. Automatic mode, work present, pacing, interval and elapsed time stay fixed. The test takes both Booleans from the actual handoff. The [worker](../../../examples/support/egress.rs#L447) still reads `started.elapsed()` at the subtraction point. Supplying elapsed time lazily lets the test assert exact durations without sleeping or depending on CPU scheduling. Production scheduling, custody rules, timers and security checks are unchanged. The in-memory fixture checks batch behavior. The separate storage and transfer tests exercise persistence and authentication.

[Serial and parallel replays](pacing.csv) used one unchanged primary probe executable and a fresh observation file per process. Each of 50 serial and 50 parallel invocations (up to four at once) had to pass and show automatic mode, work present, then `602,1,0` and `602,2,1` in that order. The [isolated procedure ledger](run/isolated.csv) also attributes 602.1 to T648. The [older supplemental control](handoff.sh) ran three times in a separate copy with its elapsed input adapted. No replay, comparison run or supplemental event is added to either full acquisition.

### Would the test detect an incorrect implementation?

[Five single changes](mutations.json) were applied independently to disposable source copies on Ubuntu WSL. Each caused the predicted runtime assertion to fail. The original and restored controls both passed.

| Temporary change | Observed failure |
|---|---|
| Always use short delay | 3 ms instead of 11 ms at seven records |
| Always use long delay | 11 ms instead of 3 ms at eight records |
| Skip elapsed work | 12 ms instead of 11 ms at seven records |
| Lower batch limit to seven | Seven records incorrectly set the flag |
| Raise batch limit to nine | Eight records incorrectly cleared the flag |

## Separate TCP13 test race

The [first attempt](tcp13-incident.txt) on `1aec856` passed T648 but failed the TCP13 parent assertion. The child exited successfully and both offers armed on the first try. A 40 ms sleep could release the SQLite writer before the relay reported contention. We retained the [original log digest](first.sha256) and restarted the qualification on `29974c0`.

[TCP13](../../../examples/cfs_bpnode_app.rs#L4994) now holds the real writer until the sender [observes the busy path](../../../examples/support/transmission.rs#L249). A one-shot, thread-local test hook waits for the peer to verify one pending offer and roll back before continuing. Two-second channel timeouts bound test hangs. They do not control the protocol. All [50 additional trials](writer.json.gz) negotiated once, armed the first offer, saw an arm error, retried successfully and received both acceptances.

## Open TCPCL finding from the extended run

The [supplemental signal ledger](signal-outcomes.csv) records **389 passes and one failure**. The [early series](early/signals.csv) passed 130/130. In the [concurrent series](signals.csv) busy-writer attempt 82 failed after 934 ms of process time. The [transcript](signal-logs.json.gz) records `UnexpectedEof` at [the retry result](../../../examples/cfs_bpnode_app.rs#L8508). The peer had checked the refusal and pending offer and released the lock. The worker joined and the admission count assertion passed. The sender did not observe a successful retry ACK. The subsequent reopen and receiver-result assertions never ran.

The 934 ms includes database setup. This trial lacks operation timestamps, so it cannot establish deadline expiry or attribute the closure to host contention. The 30 traces below are separate trials. A [complete additional series](recovery/signals.csv) on the identical executable after other jobs stopped passed 130/130. The 750 ms exchange and 5 s contact limits remained in effect. This remains an intermittent TCPCL finding, separate from T648 and TCP13. A future investigation should capture the worker return value and admission and ACK timestamps on the failing exchange.

The historical challenge driver returned success after recording a nonzero child exit. The verifier retains the failure explicitly. The new rerun recipe fails on a nonzero child result in either series. A successful offline audit means the record is consistent, including the failure.

## AlmaLinux qualification

The [toolchain record](run/toolchain.txt) identifies AlmaLinux 10.3 x86-64, Rust 1.100.1, OpenSSL 3.5.10, SELinux Enforcing and FIPS flag 1. These describe the host. They do not establish confinement in a particular SELinux domain or validation of a cryptographic module.

| Check | Result |
|---|---|
| [Two workspace passes](run/runs.csv) and [one serial pass](run/serial.csv) | Each had 653 distinct passing cases and five nested executions, or 658 successful executions. Five driver-dependent entries were ignored in each. The doc and minimal suites passed 3 and 44 tests. |
| [External missions](run/missions.json) | All five passed through their drivers. T264 covered HDTN custody, T074 and T328 covered SQLite upgrades, T030 covered C/Rust EPP and T003 covered a 48-bundle TCPCL constellation. |
| [Storage stress](stress.csv) | All 250 passed, comprising 100 concurrent admissions, 100 protected EPP chains and 25 each of writer revalidation and expiry recheck. [EPP attempts 56, 59 and 63](pressure.csv) recovered after 1, 8 and 2 would-block diagnostics respectively. No locked-database diagnostic appeared. The [protected test](../../../examples/support/secure_epp_tests.rs#L165) deliberately injects altered signals to test their rejection. |
| [Quieter comparison](quiet.csv) | All 50 additional EPP and 25 downstream TCPCL cases passed with the same binary after concurrent jobs finished. EPP trials 4, 43 and 47 logged 1, 8 and 3 temporary would-block messages respectively. No database-lock diagnostics appeared. The two series do not establish load as the sole cause. |
| [TCPCL](signals.csv) and [second series](early/signals.csv) | Each ran 100 busy-writer scenarios, 25 dual-role exchanges and five expected late timeouts. See the [open finding](#open-tcpcl-finding-from-the-extended-run) for one failed retry. Both [deadline](deadline.csv) [series](early/deadline.csv) passed 20/20. Four [linked controls](admission/transcript.log) passed. |
| [Timing](timing.csv) | Across 30 traced loopback trials, connect to final ACK send took 97.311 ms minimum, 128.993 ms mean and 147.498 ms maximum. These syscall entry intervals include the refusal and retry, exclude database setup and are specific to this shared VM. The exchange budget remained 750 ms. |
| [Faults](run/faults.csv) and [endpoints](run/endpoint.csv) | 21 fault trials, four endpoints, 10 [CLI repeats](run/cli-repeats.sha256) and 52 [listener checks](run/challenge.csv). |
| [Line coverage](run/coverage.csv) and [complexity](run/complexity.csv) | 16,721 of 18,765 mapped lines (89.11%), including 465/499 in egress. Maximum complexity score 15. [Clippy](run/clippy.csv) passed with warnings denied. |
| [Native cFE starts](boots.csv) | All 996 matched expectation, including 588 ready and 408 deliberate refusals. [138 configurations, 276 modules](modules.csv), 276 [marker controls](markers.json.gz) and 372 [matching relinks](relinked.csv). Another 50 ordinary and 50 writer-contended compact delivery LTP starts passed. |
| [Decision checks](run/mcdc_vectors.csv) | 480 interface vectors across 27 decisions and 106 conditions. The separate [isolated run](run/isolated.csv) covered 265 procedures, with a further 30 [custody trials](run/trials.csv). |

### MC/DC interpretation

| [Acquisition](audit.csv) | Recorded events | Sites | Complete-input effects | Short-circuit effects | Total demonstrated |
|---|---:|---:|---:|---:|---:|
| [Primary](run/decisions.csv) | 76,735 | 2,038 | 1,602 | 665 | 2,267/2,324 |
| [Repeat](repeat/decisions.csv) | 76,792 | 2,038 | 1,602 | 665 | 2,267/2,324 |

The two acquisitions used fresh processes and observation files with the same instrumented build. Neither the site inventory nor the expression identity at 602 changed. The new pair is complete-input evidence for a single condition. [The remaining 57 conditions](../remaining-59/dispositions.csv) match the prior repeat. They receive no coverage credit. See the [build-specific review](../flight-57/README.md) for the engineering dispositions. These host measurements do not establish strict unique-cause coverage for all decisions, tool qualification, or Class A/B acceptance.

## Reproduce

From the Rust repository root, use Python 3.10 or later and either a full clone or the packaged archive to verify the published record. The [verifier](verify_pacing.py) recomputes both scores and checks trial, native image and procedure identities. The previous custody verifier matched the entire old T648 body. The current verifier checks the immutable selector triples and the original short-circuit vectors, then requires the new pacing pair on all three T648 custody replays. The [negative tests](test_pacing.py) reject incomplete runs, reordered outcomes, accidental pooling, incorrect mutation failures and missed writer contention.

```bash
d=docs/assurance/egress-pacing
python3 -B -m unittest discover -s "$d" -p test_pacing.py
(cd "$d" && sha256sum -c SHA256SUMS)
```

For a fast functional check on the measured code, run the following command with the locked Cargo dependencies available. It exercises the delay assertions without the coverage recorder.

```bash
cargo test --offline --locked --features epp,ltp,spp,pq --example cfs_bpnode_app -- \
  --exact egress::resilience_checks::packet_handoff_writer_selection
```

For a fresh acquisition, use a full clone including the old SQLite revision, the [offline dependency and mission prerequisites](../tcpcl-admission/README.md#reproduce), strace, a built C mission, HDTN and enough space for multiple Cargo trees. Set new output paths. [rerun.sh](rerun.sh) archives the exact measured code and checks its SHA-256 before building. It runs the two acquisitions, mission drivers and all pacing controls. The last check requires both full runs and T648 individually to show the pair. Review the new per-process results as timing and backpressure may vary.

```bash
d=docs/assurance/egress-pacing
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash "$d/rerun.sh" /var/tmp/egress-next
```

For the native builds and mutation checks, run the following on Ubuntu WSL with Rust 1.96.0 and the corresponding AlmaLinux SDK. Transfer `source.tar`, `build-host.txt` and the three profile archives privately to an empty input directory on AlmaLinux.

```bash
d=docs/assurance/egress-pacing
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/build.sh" /var/tmp/egress-build
python3 -B "$d/mutations.py" /var/tmp/egress-build/rust /var/tmp/egress-mutations

# From the same checkout on AlmaLinux
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/native.sh" /var/tmp/egress-inputs /var/tmp/egress-native
```

[Build host](build-host.txt) and [link host](link-host.txt) records include matching OpenSSL input hashes. The recipes run sequentially. On the shared VM we overlapped independent phases, transmitted native archives in four batches and released completed build caches to conserve disk space. After the TCP13 interruption we reused the Cargo dependency cache, adjusting the temporary driver's tool location and fresh-cache guard. We rebuilt the changed crates with incremental compilation disabled and used new logs throughout. Earlier trial results and native artifacts are excluded from the final scores.

Original contributions and documentation are available under the [Apache License 2.0](../../../LICENSE).
