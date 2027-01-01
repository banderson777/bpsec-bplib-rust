<!-- SPDX-License-Identifier: Apache-2.0 -->
# Concurrent cFE startup under storage contention

[Measured Rust source](https://github.com/banderson777/bpsec-bplib-rust/tree/0f792f7b56a0909688a250193a2d96aadc034a02) · [Original observations](../tcpcl-retry/README.md#native-cfe-starts) · [Traceability](traces.csv) · [Assurance index](../README.md)

**All 996 first attempts produced the expected application decision on AlmaLinux.** The two previously interrupted configurations also passed 80 synchronized pairs, or 160 additional starts. No ordinary start reported a cFE startup-sync failure. The 12-second observation window, cFE timers, protocol timers and SQLite writer budget are unchanged.

## What went wrong

The [first diagnostic](../tcpcl-retry/interrupted/part2.txt) and [second diagnostic](../tcpcl-retry/interrupted/part3.txt) show the same sequence. The core loaded BPNode, missed both application synchronization milestones and entered its operational state. Neither log contained command-pipe readiness or an explicit application exit before the observer stopped. The old batch driver wrote a result only after both wrappers and all cases for a configuration finished. We can identify the next configurations from their position in the two batches, but the exact wrapper, case and blocked call were lost.

On a new queue, SQLite executed 20 base schema statements in autocommit mode. The initial counter table and its first update also committed separately. The resulting chain of durable filesystem syncs made startup sensitive to storage latency on a shared VM. The default wrappers needed **30 sync calls before readiness**. The controlled comparison below reproduced both missing decisions by delaying real syncs. This proves a sufficient failure mechanism. We cannot infer the original disk latency from the old log tails.

### Changes to durable startup

* [Store::install_schema](../../../src/host_custody.rs#L242) installs all 20 objects in one transaction. A late error rolls back earlier changes. The transaction starts deferred so a fully initialized queue can still open while another connection holds the writer. On a busy upgrade, the first transaction is dropped and one immediate attempt uses only the unused portion of the existing ten-second writer budget. Other errors propagate.
* [Store::advance_boot_era](../../../src/host_custody.rs#L318) creates the counter table and reserves the next era in a single transaction. The caller receives the counter only after commit. A failed update cannot consume an era.
* [T167](../../../src/host_custody.rs#L2532) now induces a late schema-object collision, checks rollback, reopens an initialized database under a writer and forces a rejected boot update before confirming the next value. Its existing simultaneous first opens still verify WAL, FULL synchronization and atomic protected admissions.
* The [source comparison](unchanged.csv) checks the schema and counter SQL, cFE wrappers, TCPCL, TLS, BPSec, deadline stream and lockfile against the previous build. The change retains WAL, FULL synchronization, the configured storage limits and post-commit readiness. No prebuilt databases or memory-backed queues were used in the native tests.

## Measured startup results

The [matrix](boots.csv) covers 138 Rust archives and the default and delivery wrappers for each. The [ELF inventory](modules.csv) and [all 372 relinks](relinked.csv) cover 186 switch selections per wrapper. The build used [Ubuntu WSL](build-host.txt) and the target OpenSSL SDK. We linked on [AlmaLinux](link-host.txt) and checked [276 compilation controls](markers.json.gz).

Two independent batch processes ran at a time. The [per-start ledger](concurrent.csv) shows 336 observations that overlapped another live observation. Loading, linking and teardown take place outside those intervals. [Supervisor records](journals.json.gz) retain individual case identities and output even when a batch fails. Each process had its own working directory, database files, IPC namespace and loopback endpoints. The core reaching `OPERATIONAL` alone never qualifies as an application outcome.

| Untraced matrix | Expected and observed | Minimum ms | Mean ms | Maximum ms |
|---|---:|---:|---:|---:|
| Command pipe ready | 588 | 65.373 | 102.084 | 492.210 |
| Deliberate application refusal | 408 | 52.627 | 70.354 | 175.266 |
| All decisions | 996 | 52.627 | 89.086 | 492.210 |

[Timing definitions and results](startup-times.csv) use the monotonic observer clock from just after process launch until it reads the application decision. The observer separately requires the live operational core. Measurements include scheduling and log delivery. They exclude compiler, linker and fixture preparation time.

### Synchronized tests of both affected configurations

[All 80 pairs](paired.csv) overlapped. Each pair ran `dev-epp-ltp-software-tcpcl` and `compact-epp-ltp-pause-software-spp-stcp` concurrently. We ran the default wrapper's ignored-listener case and the delivery wrapper's idle, orphan, STCP, TCPCL, partial, EPP and LTP cases ten times per configuration. All 100 expected ready states and 60 expected refusals matched. The [raw observations](reproductions.json.gz) show zero synchronization warnings and a maximum decision time of 268.645 ms. These starts do not replace any matrix entry.

### Storage-delay comparison

[Matched controls](delay-trials.csv) used the two default wrappers, a fresh database for every start and the same core and mission flags on both sides. [The driver](delay_pairs.py) used Linux `strace` to delay entry to each `fsync` without changing its return value. The two modules start together. The order of builds alternates across repetitions. [Traces](pairs.json.gz) include syscall durations, raw outcomes and both application and core times. The tracing overhead and background load differ from the untraced matrix.

| Delay per sync | Build | Decisions | Completed syncs per start | Starts with sync warning | Min / mean / max decision time in ms |
|---|---|---:|---:|---:|---|
| None | Previous | 10/10 | 30 | 0 | 141.250 / 159.127 / 178.626 |
| None | Revised | 10/10 | 10 | 0 | 95.879 / 109.817 / 127.735 |
| 40 ms | Previous | 4/4 | 30 | 4 | 1,577.898 / 1,650.311 / 1,746.243 |
| 40 ms | Revised | 4/4 | 10 | 0 | 501.419 / 515.069 / 526.251 |
| 450 ms | Previous | 0/2 | 26 | 2 | Both exceeded the observation window |
| 450 ms | Revised | 2/2 | 10 | 2 | 4,625.141 / 4,629.439 / 4,633.736 |

The unmodified pair stalled on a WAL sync after 26 completed calls in the severe test. The old execution would require at least 13.5 seconds for 30 delays alone. The revised build made ten calls, a two-thirds reduction. **The extreme delay still exceeded cFE's internal synchronization limits.** Eventual application readiness within the 12-second observer window does not satisfy those earlier milestones. A target with long storage stalls needs its own timing qualification. No storage performance guarantee follows from these VM runs.

## Full AlmaLinux qualification

The [host record](run/toolchain.txt) identifies AlmaLinux 10.3, Rust 1.100.1, OpenSSL 3.5.10, SELinux Enforcing and a kernel FIPS flag of 1. These settings do not establish module validation or execution in a specific SELinux domain.

| Check | Result |
|---|---|
| [Two normal runs](run/runs.csv) and [one serial run](run/serial.csv) | 653 active tests and 658 passing executions including nested calls per run. All 44 minimal and 3 documentation tests passed. |
| [Five externally driven cases](run/missions.json) | HDTN custody T264, SQLite upgrade T074 and T328, mixed C/Rust EPP T030 and TCPCL constellation T003 passed. |
| [Native LTP](retry.json.gz) and [with a held writer](after-lock.json.gz) | 50 additional ordinary starts and 50 with a 500 ms writer reservation passed. |
| [Storage stress](stress.csv) | 250/250 passed, including 100 T167 processes. [Protected EPP](pressure.csv) reported one recovered forwarding would-block at attempt 6 and zero database locks. [Quiet controls](quiet.csv) passed 75/75 with neither diagnostic. |
| [TCPCL custody](signal-outcomes.csv) | 390/390 expected outcomes including 300 busy-writer retries. [Early](early/deadline.csv) and [later](deadline.csv) deadline checks passed 40/40. [50 actual writer conflicts](writer.json.gz) recovered. |
| [TCPCL timing](timing.csv) and [matched delays](timing-summary.csv) | All 30 setup traces had 9 sync calls, previously 28. Against the earlier pre-coalescing TCPCL baseline, the revised build acknowledged 10/10 retries at 685 ms and correctly timed out 3/3 at 800 ms. The 750 ms exchange deadline still applies. |
| [Faults](run/faults.csv), [endpoints](run/endpoint.csv), [listeners](run/challenge.csv), [CLI](run/cli-repeats.sha256) | 21 fault trials, four endpoint cases, 52 listener checks and ten reduced CLI repeats passed. |
| [Clippy](run/clippy.csv), [complexity](run/complexity.csv), [LLVM](run/coverage.csv) | Warnings denied. Peak complexity 15. Coverage was 16,692/18,739 mapped lines (89.08%). The source and mapped-line denominator changed. |
| [MC/DC](audit.csv) | Both independent acquisitions demonstrated 2,267/2,324 conditions (97.55%) across 2,038 sites, including 1,602 complete-input and 665 short-circuit effects. Event counts were 76,879 and 76,844. No pooling. |
| [Additional cases](run/mcdc_vectors.csv) | 480 interface vectors for 106 conditions and 27 decisions, [265 isolated procedures](run/isolated.csv) and [30 custody trials](run/trials.csv). |
| [Egress pacing](pacing.csv) | All 100 isolated boundary trials demonstrated 602.1. All 12 signed chains passed, 11 exercising both paths. The [five mutations](mutations.json) failed as intended, and both controls passed. |

The [57 build-specific dispositions](../flight-57/README.md) remain unchanged. These are engineering results and do not establish NASA approval. The whole-tree rustfmt check still reports the same 13 differences as the preceding source after path and line normalization.

### Acquisition issues kept separate

The [initial baseline](diagnostics/baseline.txt) mixed a worker diagnostic into a libtest line. The collector rejected it. We did not count this baseline as a qualification run. During the first serial replay of the revised source, a concurrent reduced-feature build replaced the shared CLI executable. The [timestamps](diagnostics/before.txt) and [binary identities](diagnostics/features.txt) show the selected binary lacked `pause`. [Three standalone tests failed](diagnostics/serial-failure.txt). We retained the [log hashes](diagnostics/logs.sha256), completed the reduced build, replayed the full serial suite and [verified all six CLI cases](diagnostics/confirmed-cli.txt) separately with the [full-feature hash](diagnostics/confirmed.txt).

The first compiler-exclusion check also opened the [site inventory while it was being written](diagnostics/inventory.txt). It stopped on the short inventory. We verified the complete map against the independent build-host hash before rerunning [all exclusions](run/exclusions.csv). The reproduction script orders shared builds and validates the site map before consumers run. The preliminary failures remain distinct from the final acquisitions.

## Reproduce

### Review the evidence offline

Use Python 3.10 or later in a full Rust clone or the unpacked evidence package. The [verifier](verify_concurrent.py) binds source, module, test, clock and decision records. The [negative tests](test_concurrent.py) challenge missing decisions, expired observations, serial substitution, incomplete pairs and failed syncs. Published logs replace the cFE build-account label and retain both original and published digests.

```bash
d=docs/assurance/concurrent-startup
python3 -B "$d/verify_concurrent.py"
python3 -B -m unittest discover -s "$d" -p test_concurrent.py
(cd "$d" && sha256sum -c SHA256SUMS)
```

### Rebuild and rerun

Use the [mission prerequisites](../tcpcl-admission/README.md#reproduce), local locked Cargo dependencies and a full Git history including the legacy SQLite writer. Use fresh directories with room for independent Cargo targets. Keep the target SDK, applications and test databases private. AlmaLinux needs unprivileged user and IPC namespaces, native mission headers, the installed core, GNU tools and `strace` with syscall delay and kill-on-exit support.

On the build host use Rust 1.96.0 and matching AlmaLinux OpenSSL files. [The build script](gatebuild.sh) checks all selections and packages the measured batch membership. The prior build supplies the comparison wrappers.

```bash
d=docs/assurance/concurrent-startup
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/gatebuild.sh" /var/tmp/cfe-new
bash "$d/../tcpcl-retry/build.sh" /var/tmp/cfe-old
unset OPENSSL_DIR
python3 -B "$d/../egress-pacing/mutations.py" /var/tmp/cfe-new/rust /var/tmp/cfe-mutations
```

Transfer the new `source.tar`, `build-host.txt` and four `alma91p*.tgz` files, plus the old `compact.tgz` and `dev.tgz`, into separate input folders on the VM. Run from a checkout containing this report. The [native driver](startup.sh) starts two [independent processes](batch_run.sh) per wave, checks all 996 starts and the additional LTP probes, then runs [synchronized cases](paired_cases.py) and delay comparisons. The [observer](observe_boot.py) uses an unchanged deadline and captures case identity before batch aggregation. Review new timing measurements on their own merits. The historical verifier deliberately requires the published hashes and observations.

```bash
d=docs/assurance/concurrent-startup
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/startup.sh" /var/tmp/cfe-new /var/tmp/cfe-results /var/tmp/cfe-old
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
bash "$d/qualify.sh" /var/tmp/cfe-workspace
bash "$d/../tcpcl-retry/compare.sh" /var/tmp/cfe-workspace /var/tmp/cfe-tcpcl
```

The measured run overlapped independent tasks and released completed build caches to fit a shared VM. The [workspace recipe](qualify.sh) runs sequentially and keeps the caches. Do not run different Cargo feature sets against the same CLI output path concurrently.

Original contributions and documentation are available under the [Apache License 2.0](../../../LICENSE).
