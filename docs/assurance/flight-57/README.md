<!-- SPDX-License-Identifier: Apache-2.0 -->
# Independent engineering check of 57 Rust MC/DC dispositions

31 December 2026 · [Measured revision c0ff28a](https://github.com/banderson777/bpsec-bplib-rust/tree/c0ff28a5b00ed68881ac862dee86612c4f46ef2a) · [Previous source review](../remaining-59/README.md) · [Class A–D evidence](../README.md)

**Hold Class A/B acceptance.** All 57 engineering dispositions have supporting build evidence, with an important qualification about how cFE starts BPNode. One native boot failed unexpectedly. Two qualification tests also failed intermittently. The results below preserve the failures and the successful repeats. Flight source, validation rules and timers were unchanged.

## What the builds establish

The [independent evaluator](native_assessment.py) reconstructs the missing operands from the earlier decision report, enumerates native feature combinations independently of the earlier build generator, checks compiler and object evidence, and compares its classifications against the earlier actions. The evidence covers the repository's native x86-64 Linux cFE build family. No mission-approved spacecraft executable, board or deployment manifest was supplied. This is a separate engineering method within the same development effort. Organizationally independent review, formal waivers, tool qualification and release approval are outstanding.

| Of the original 57 | Native finding | Basis and next check |
|---:|---|---|
| 25 | Six other programs or their support files are absent from the BPNode dependency closure. | Reopen if the mission ships those executables or imports their code. |
| 28 | GPU paths are absent. | Confirm the linked dependency set on the release target. Reassess if GPU features are introduced. |
| 2 | Windows-only storage paths are absent from Linux. | Test the actual target filesystem on a port. |
| 1 | **238.1** is present only without TCPCL. | With ingress enabled, compare idle startup to an orphan TLS setting. Recheck the enabled TLS path separately. |
| 1 | **243.1** is present in the application source for every build. Its available outcomes depend on the two stream features. | Supply both choices of identity, reject partial identity and verify the supported packet paths. |

For a release review, find the six switch digits in the [selection register](register.csv) in order of STCP, TCPCL, LTP, EPP, SPP and PAUSE. One enables a feature. Join `condition` to the [source location and alternate witness](../remaining-59/dispositions.csv). Join `configuration` and `wrapper` to the [actual modules](modules.csv) and [boot outcomes](boots.csv). The [counts](counts.csv) summarize 21,204 assignments, all pending approval.

### Why the wrapper matters

The [cFE entry point](../../../examples/cfs_bpnode_app.c#L804) starts ingress only when `RUST_BPNODE_DELIVERY_MID` is defined. Both wrappers export the Rust ingress function. Only the delivery wrapper calls it from `RustBpNode_AppMain`. This affects 276 assignments per default-wrapper review, covering 90 occurrences of 238.1 and all 186 occurrences of 243.1. A different caller could still use the exported API. Confirm the selected integration and command manifest before accepting deactivation.

* **Default wrapper** — all 138 configurations reached command readiness with a listen address supplied and no inbound database or listener announcement. Startup call sites contain egress only.
* **Delivery wrapper** — the test configuration assigns source 42, destination 43, ADU MID `0x19F0` and delivery MID `0x19F1`. These are laboratory assignments. In the 90 selections without TCPCL, the orphan-CA challenge refused startup and its idle control succeeded. In the other 96, the disabled-TCPCL guard is absent. A refusal in these builds cannot establish coverage of that guard.
* For **243.1**, 48 selections accept both stream choices, 42 refuse both and 96 distinguish one supported choice from one unsupported choice. In supported cases the selected transport created an inbox, reported a bound loopback listener and reached command readiness. Partial identity was refused throughout. The constant outcomes apply only to the identified feature sets.

### Build and boot evidence

The 186 make selections yield 138 distinct Rust feature and profile combinations because SPP implies EPP. The [Rust build host](build-host.txt) used Ubuntu WSL and Rust 1.96.0 with the AlmaLinux OpenSSL development files. [AlmaLinux](link-host.txt) compiled the C wrapper and linked both variants against the native mission flags, then loaded **276 distinct modules** using the actual `core-cpu1` and its startup script. A [second link pass](relinked.csv) invoked the standard make recipe for every selection and wrapper using the corresponding prebuilt Rust archive. All 372 module hashes matched. This tests alias equivalence at link time. The Rust archives are shared by equivalent selections.

The [compiler challenges](markers.json.gz) placed markers at the 44 source sites for the first 55 conditions in disposable copies. Each of the 138 profile-specific checks compiled successfully. The paired positive-control checks diagnosed 243 in every configuration and 238 in exactly the 66 configurations without TCPCL. The measured modules contain no markers. [Per-module evidence](images.json.gz) includes Cargo features, first-party dependencies, profile options, binary hashes, selected ELF symbols, calls within the entry point and extracted boot messages. The package retains the evidence and reconstruction tools. Executables, full system logs and the external C mission SDK are outside the public package.

| Initial cFE boots | Ready | Expected refusal | Unexpected exit |
|---|---:|---:|---:|
| Default wrapper with listen address | 138 | 0 | 0 |
| Delivery wrapper, idle | 138 | 0 | 0 |
| Orphan CA and partial identity | 0 | 276 | 0 |
| STCP and TCPCL identities | 144 | 132 | 0 |
| Direct EPP | 96 | 0 | 0 |
| LTP | 71 | 0 | 1 |
| **Total** | **587** | **408** | **1** |

Each trial used a fresh process, directory, databases and IPC namespace, with one ingress worker. The observer required an explicit BPNode command-ready or application-exit message in addition to the cFE operational state. A refusal was an expected outcome only for a negative control. Each process was stopped after the startup observation. These trials exercise startup behavior. They do not demonstrate sustained delivery or object-level MC/DC. SPP was checked as a build selection, with EPP packet startup, without a separate SPP traffic campaign.

## Release findings

1. **Native LTP startup.** One delivery-enabled `compact-epp-ltp-software-spp-stcp-tcpcl` boot exited after both database files appeared. This configuration covers `compact-111010` and `compact-111110`. The first observer saved the exit and a startup digest but insufficient detail to diagnose the cause. The [50 fresh boots](retry.json.gz) of the identical module all succeeded with new loopback peers. Preserve the original failure and capture complete error and transaction diagnostics on recurrence. The database files alone do not prove a successful boot.
2. **Protected EPP database contention.** The first serial pass recorded 657 successes and a `database is locked` error during [protected ingress](../../../examples/support/secure_epp_tests.rs#L57). The full repeat passed. The same lock recurred on attempt 11 of 25 [focused trials](attempts.json). The intake and egress paths can open the stores concurrently. The contending statement and lock owner were not identified. Instrument database opens and transaction ownership before attributing this to a specific writer. There is no evidence tying the native LTP exit to this lock.
3. **Custody writer deadline.** The [first T647 sequence](first-trials.csv) stopped at the fifth scenario, `over`, with [exit 101](first-error.txt). The [excluded events](first-events.gz) recorded the [writer timeout](../../../examples/support/writer_queue.rs#L46) and queue removal before the [expiry decision](../../../examples/support/secure_epp.rs#L774). The offer has a 100 ms writer budget. The runner did not retain the failing assertion text. A new [30-trial run](run/trials.csv) with the same instrumented binary passed. Investigate scheduling and writer hold time under representative storage load.
4. **Coverage repeatability.** [Decision 602.1](../../../examples/support/egress.rs#L340) selects the delay after a bounded handoff. The eight-record test can drain records in smaller passes. The first acquisition saw only `limited=false`. The separate repeat exercised both values. A [deterministic control](handoff.rs) pre-staged seven or eight records before the real handoff. All three [private event logs](handoff/) showed both effects and the expected pacing. This control was added to a disposable probe copy. It contributes no primary credit.
5. **Build compatibility.** An [excluded pilot](pilot.txt) built against Ubuntu OpenSSL referenced `EC_GROUP_get_curve_GF2m`. AlmaLinux's headers declare `OPENSSL_NO_EC2M`. The native loader rejected the module. All measured Rust archives were rebuilt with the matching SDK. The build checks the compiler configuration and the verifier compares header and library hashes across hosts. No provider, TLS or FIPS setting was changed.

## Full AlmaLinux qualification

[AlmaLinux 10.3](run/toolchain.txt) ran the workspace suite with Rust 1.100.1, SELinux enforcing and kernel FIPS enabled. The host settings do not constitute cryptographic certification. Each measurement has its own trace. The workspace scores below must stay separate from the native builds.

| [Acquisition](audit.csv) | Events | Complete inputs | Short-circuit reasoning | Demonstrated | Open |
|---|---:|---:|---:|---:|---:|
| [Initial](run/decisions.csv) | 76,764 | 1,601 | 665 | 2,266 / 2,324 (97.50%) | 58 |
| [Independent repeat](repeat/decisions.csv) | 76,744 | 1,602 | 665 | 2,267 / 2,324 (97.55%) | 57 |

Only 602.1 changed pairing status. The same 57 conditions were unpaired in both. The repeat used a fresh probe build after the other acquisition jobs finished. Its endpoint reference was initially staged at the wrong path. The comparison and scoring resumed from the retained events after the reference was placed under `summary/`. No events were removed or pooled. Earlier synthetic and marker jobs started before the site file was complete and were restarted on the complete 2,038-site map.

* [Two default runs](run/runs.csv) and the [serial repeat](run/serial.csv) each passed 653 distinct tests plus five nested executions. Three doc tests and 44 minimal-library tests passed. The first serial failure remains in the review.
* All five normally ignored cases passed through the [mission drivers](run/missions.json), including HDTN custody, SQLite upgrade, mixed C/Rust EPP and the 20-node TCPCL run. All 48 digests matched with zero outstanding.
* [265 isolated procedures](run/isolated.csv), [52 listener checks](run/challenge.csv), [21 fault trials](run/faults.csv), [12 storage capability checks](run/capabilities.csv), four endpoint modes and ten CLI repeats passed. [Snapshot checks](run/snapshot.csv) found no diagnostic records in the primary log.
* [LLVM](run/coverage.csv) measured 16,631 of 18,669 lines (89.08%). Peak complexity was 15. Clippy passed with warnings denied. The generated probe copy reported two unused logger helpers in `codec_cost`. The 480 separate interface vectors covered 106 conditions in 27 scoped decisions.
* Previous CUDA and Windows measurements were rechecked against the matching decision map. Neither was rerun or credited to the native Linux modules. [Trace IDs](../remaining-59/traces.csv) retain the existing procedure definitions.

## Reproduce the assessment

Use Python 3.10 or later and a full Git clone with the measured commit or the extracted offline package. Run from the repository root. A passing verifier means the evidence is internally consistent, including recorded failures.

```bash
d=docs/assurance/flight-57
python3 -B "$d/verify_native.py"
python3 -B -m unittest discover -s "$d" -p test_native.py
```

For a fresh workspace campaign, use the [qualification prerequisites](../remaining-59/README.md#reproduce-and-challenge-the-results), an older SQLite writer revision in Git history, and enough space for multiple Cargo caches. The script runs the jobs sequentially. This campaign overlapped independent jobs and released completed caches. Results under contention can vary.

```bash
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash "$d/rerun.sh" /var/tmp/flight-workspace-next
```

For a fresh native assessment, use the recorded x86-64 toolchains, offline dependencies, GNU make and binutils. Supply the matching AlmaLinux SDK with `include/openssl` and `lib64` under `OPENSSL_DIR`. Use a private build directory with at least 25 GiB of working space. The assembly scripts use trusted local inputs. They do not install the test modules into an operational mission.

```bash
# Rust build host
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/build.sh" /var/tmp/flight-build-next
```

Transfer `source.tar`, `build-host.txt` and the `dev.tgz`, `release.tgz` and `compact.tgz` files privately to the AlmaLinux input directory. Retain `markers.json.gz` on the build host. Use the existing local mission core, startup script and native BPNode build flags. Enable user IPC namespaces for the test account.

```bash
# AlmaLinux, from the repository root
d=docs/assurance/flight-57
export CORE_CPU1="$C_BUILD/install/cpu1/core-cpu1"
export CFE_FLAGS="$C_BUILD/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
bash "$d/native.sh" /var/tmp/flight-input-next /var/tmp/flight-results-next
```

The [fresh boot checker](check_boot.py) fails on unexpected exits. Keep new records and failures in a new review. Do not overwrite this campaign. Before acceptance, an authorized reviewer must compare the actual release image, toolchain, hazard and test mappings, resolve the open failures, assess source-to-object correspondence and disposition any deactivated code for the assigned class.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
