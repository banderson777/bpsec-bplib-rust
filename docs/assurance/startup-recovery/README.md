<!-- SPDX-License-Identifier: Apache-2.0 -->
# AlmaLinux Rust startup and custody qualification

31 December 2026 · [Measured source e9a0a4e](https://github.com/banderson777/bpsec-bplib-rust/tree/e9a0a4e9c22a325f52ba9edd480f685639902fc1) · [Prior incidents](../flight-57/README.md#release-findings) · [Test traceability](traces.csv) · [Verification and validation](../README.md)

**All 996 initial cFE boots matched their expected outcomes.** The affected compact LTP module also started 50 times in ordinary conditions and 50 times with an injected database lock. Class A/B approval remains pending. A separate TCPCL test saw an early peer close when the downstream node was handling a custody signal. See [TCPCL timing](#tcpcl-timing) before using these results for a release.

## What changed

Three symptoms had two different mechanisms. Direct EPP also had a separate writer coordination gap during forwarding.

| Finding | Evidence and change | Verification |
|---|---|---|
| First LTP boot could exit before command readiness. Protected EPP could fail in `RustBpNode_StartIngress`. | The handoff worker watches for an inbox file. Creation makes it visible before initialization finishes. Two openers can both take read locks and one can get immediate SQLite BUSY while upgrading to WAL. [Store initialization](../../../src/host_custody.rs#L170) now repeats only the standalone journal mode statement on BUSY. | T167, SEC13 and the [matched native challenge](#native-startup) |
| Protected direct EPP could encounter an occupied SQLite writer after startup. | The [source admission](../../../examples/support/secure_epp.rs#L428) and [verified response](../../../examples/support/secure_epp.rs#L1379) paths used the FIFO for LTP only. Offers and handoffs already used it for both. Direct EPP now takes the same turn for both operations. | T037 checks ownership inside admission. SEC13 checks encrypted forwarding, restart, invalid responses, exact replay, duplicate suppression and drain. |
| The expiry test sometimes timed out before reaching its age check. | T647 started the 100 ms arm budget while a competing connection still had a FULL handoff to commit. [Selection and protection](../../../examples/support/secure_epp.rs#L686) now feed a distinct [timed arm step](../../../examples/support/secure_epp.rs#L760). The test freezes the actual selection, commits the handoff, then arms that same selection. | [T647](../../../examples/support/secure_epp_tests.rs#L2189) covers both sides of the lifetime boundary, a changed baseline in the same clock tick, an unavailable clock and direct EPP. |
| The concurrent stale-selection test had the same timing assumption. | T455 polled queue depth and could miss a waiter or take longer than 100 ms to retire a frame. A test-only rendezvous now orders the competing action after selection and before the production budget. | [T455](../../../examples/support/secure_epp_tests.rs#L2043) covers withdrawal and contact closure for single and staged offers. A separate stalled-writer case deliberately exhausts the real budget. |

### Limits and custody invariants

* WAL initialization uses one monotonic 10 s budget, the existing normal SQLite writer limit. The connection disables SQLite's internal busy wait for this one statement and sleeps 1, 2, 4, 8, 16, then at most 20 ms between attempts, capped by remaining time. It restores the normal handler on success. Other errors propagate and an exhausted open drops the connection. No transaction or record write is replayed. FULL synchronization, page policy and storage caps are unchanged.
* The production offer budget remains 100 ms across queueing and SQLite arm acquisition. If it expires, no datagram, peer association or retry may be published. T455 checks the queue is unblocked for the next writer, the original frame survives reopen, both authority tables are empty, and a subsequent offer succeeds. A call may still defer when the platform is busy. The independent one-second retry checks remain at 999 and 1,000 ms. SEC13 retains its existing accelerated 150 ms retry fixture.
* Signature verification precedes the response writer turn. Reliable LTP reads the DTN clock at the turn. Direct EPP adds elapsed verification and queue time to its supplied timestamp, with saturation. Relay frames remain opaque. Before sending, the arm step rechecks expiry and contact, commits the retry and peer, and pins source ciphertext. The turn ends before socket I/O. No cryptographic policy, FIPS setting or transport validation was relaxed.

## Native startup

The [build host](build-host.txt) was Ubuntu WSL with Rust 1.96.0 and the AlmaLinux OpenSSL SDK. The [link host](link-host.txt) was AlmaLinux 10.3. Startup used the actual `core-cpu1`, native C mission flags, lab startup script and isolated IPC and data directories. The 186 selections resolve to 138 distinct feature/profile combinations. SPP implies EPP. Two C wrappers give 276 distinct [linked images](modules.csv). Each of [372 alias relinks](relinked.csv) matched the corresponding module hash. [Compiler challenges](markers.json.gz) exercised the 44 previous exclusion sites and two positive controls on disposable trees. The booted modules had no instrumentation.

| Compact LTP delivery wrapper | Old ready | Old failed | Revised ready | Revised failed |
|---|---:|---:|---:|---:|
| Additional ordinary starts | 220 | 0 | 50 | 0 |
| Incoming queue reserved for at least 500 ms | 1 | 49 | 50 | 0 |

The [old ordinary boots](before-ltp.json.gz) did not reproduce the incident. The [old lock challenge](before-lock.json.gz) reproduced the exit and both database files, with an explicit packet ingress lock error in all 49 failed boots. The original historical log lacks that message, so the exact cause of that individual exit cannot be proven retrospectively. The [new locked boots](after-lock.json.gz) and [new ordinary boots](retry.json.gz) use the same revised module. Lock time is measured from child launch. Scheduling can postpone actual contention. These are process counts, not a field failure rate.

The [996-case ledger](boots.csv) and [per-image observations](images.json.gz) exclude all retries and injected locks. Command readiness and cFE OPERATIONAL are required for successful starts. A successful negative case requires an application exit under the expected configuration, with the correct database and listener observations. The default wrapper starts egress only. The lab delivery wrapper enables packet and stream ingress.

| Startup case | Ready | Expected refusal | Unexpected |
|---|---:|---:|---:|
| Default wrapper with listen setting | 138 | 0 | 0 |
| Delivery wrapper idle | 138 | 0 | 0 |
| Orphan CA or incomplete TCPCL identity | 0 | 276 | 0 |
| STCP and TCPCL, supported and unsupported | 144 | 132 | 0 |
| Direct EPP | 96 | 0 | 0 |
| LTP | 72 | 0 | 0 |
| **Total** | **588** | **408** | **0** |

## Diagnostic campaigns

On WSL the [diagnostic patch](diagnostic.patch) adds the synchronized first-open check to the original store test and distinguishes the WAL statement from schema initialization. [Sixteen of 60](before-open.gz) lost the upgrade race with SQLite code 5. [All 60](after-open.gz) revised processes passed. An independent execution of [race.sh](race.sh) recorded [27 failures on the old code](replay-before-open.gz) and [zero on the revision](replay-after-open.gz) in another 60 attempts each. The revised test also holds an exclusive lock through a short test budget, checks BUSY, releases it, and verifies handler restoration, WAL, FULL and atomic peer-specific admission on competing connections.

[Intermediate commit 262fd05](https://github.com/banderson777/bpsec-bplib-rust/commit/262fd0553ba647690a9be9ace539b5a86e83e5c8) fixed first open and separated expiry testing. Its [250 attempts](intermediate.csv) include seven zero-exit SEC13 runs with [20 forwarding lock messages](forwarding.csv). The stress observer flags these as failures. A [staged T455 attempt](stress-incident.txt.gz) and a [serial retirement case](serial-incident.txt) still timed out. Qualification of that intermediate build was stopped. Its results contribute no credit to the final build.

| Final AlmaLinux stress procedure | Passed / attempted |
|---|---:|
| T167 concurrent first open, capped lock and protected admission | 100 / 100 |
| SEC13 protected EPP chain and restart | 100 / 100 |
| T455 bounded writer and stale selection | 25 / 25 |
| T647 durable age recheck | 25 / 25 |

The [stress ledger](stress.csv) retains one exit status and hashes per invocation. [Forwarding diagnostics](pressure.csv) show zero SQLite lock messages. Two runs logged transient `operation would block` during forwarding, eight times in attempt 31 and twelve times in attempt 60. Both completed. This message is compatible with bounded writer pressure. The log alone cannot distinguish every possible source of WouldBlock. After the other qualification jobs finished, [50 additional SEC13 runs and 25 downstream TCPCL runs](quiet.csv) using the same executable all passed without SQLite lock or forwarding WouldBlock diagnostics. This comparison did not control for other users of the host.

## TCPCL timing

The [first default attempt](first-incident.txt) on the final revision failed T462 downstream after successful admission when the peer read an unexpected EOF. Its [log digest](first.sha256) is separate from the two complete default passes. The same binary reproduced the [early close](duplex-incident.txt.gz) on the first of [25 isolated attempts](duplex.csv). The next 24 passed.

[The downstream path](../../../examples/cfs_bpnode_app.rs#L2596) opens an outbox and applies a custody signal before the TCPCL acknowledgment. The exchange deadline is renewed only if it has not expired. [T462](../../../examples/cfs_bpnode_app.rs#L8281) allows 750 ms per exchange and 5 s for the contact. In an [alternating diagnostic](deadline.csv), reserving the outbox writer for 1,200 ms produced the same post-admission EOF five times out of five. With immediate release, the first attempt also failed (2,421 ms total process time) and the next four passed (134–156 ms). Process duration includes startup. A delay in this path is sufficient to reproduce the symptom. The cause of the original delay is unconfirmed. Keep the finding open for per-operation timing on the intended storage platform. No failed TCPCL observation is credited as a successful transfer.


## AlmaLinux qualification

The [toolchain](run/toolchain.txt) records AlmaLinux 10.3, FIPS mode 1 and SELinux Enforcing. These host settings do not establish a custom process domain, a validated cryptographic module configuration or flight approval. The workspace used Rust 1.100.1 on AlmaLinux. The cFE static libraries used the separate build host described above.

| Evidence | Result |
|---|---|
| [Two default runs](run/runs.csv) and [one serial run](run/serial.csv) | 658 passed execution events and five ignored per run. The inventory contains 653 distinct active tests, with five additional nested executions. Three doctests and 44 minimal library tests passed separately. |
| [Four external drivers](run/missions.json) | T264 HDTN custody, T074 and T328 SQLite upgrades, T030 mixed C/Rust direct EPP with C peers in four role configurations, T003 TCPCL constellation with 48 bundles. All five ignored cases passed via their drivers. |
| [Fault trials](run/faults.csv), [CLI](run/cli-repeats.sha256), [endpoints](run/endpoint.csv), [listener stress](run/challenge.csv) | 21 fault trials, ten CLI repetitions, four endpoint cases and 52 listener invocations. |
| [Isolated paths](run/isolated.csv), [custody cases](run/trials.csv), [instrumentation checks](run/fixture/) | 265 procedures and 30 independently recorded custody trials. Synthetic checks covered 107 forms, 84 shapes, 1,826 input assignments and 491 distinct events. |
| [LLVM lines](run/coverage.csv), [complexity](run/complexity.csv), [Clippy](run/clippy.csv) | 16,646 of 18,682 mapped lines (89.10%). Secure EPP covered 1,268 of 1,305 and the main host custody file 1,763 of 1,779. Peak complexity was 15. Clippy passed with warnings denied on the original sources. |
| [MC/DC interface vectors](run/mcdc_vectors.csv) | 480 vectors, 106 conditions and 27 decisions. See [the source-level replay](audit.csv) for the broader candidate inventory. |

The [primary](run/decisions.csv) and [repeat](repeat/decisions.csv) recorded 76,577 and 76,526 events. Both demonstrated the same **2,267 of 2,324 candidate conditions (97.55%)**. Each includes 1,602 complete-input pairs and 665 effects supported by short-circuit reasoning. No observation was pooled across runs. The [only changed predicate](changes.csv) was 918, which now selects the appropriate response clock explicitly. Both outcomes were observed in each run. The 57 unpaired conditions match the [previous register](../remaining-59/dispositions.csv). The marker probes check configuration reachability. They do not add runtime credit. The independent [seven/eight-record handoff control](handoff/) reproduced both outcomes of 602 three times.

The discovery map contains 2,038 sites. The Boolean probe does not count all Rust control flow. In particular, the new WAL helper dispatches on SQLite result variants with `match`. T167 tests normal open, real contention, failure and restart. The unchanged condition total leaves branches outside the Boolean inventory for separate review. No new CUDA or Windows run is claimed. Retain the [flight build assessment](../flight-57/README.md) and obtain independent mission-specific review of reachability, timing margin, instrumentation and hazard traceability.

## Reproduce and verify

From a full clone, use Python 3.11 or later and Git. The offline archive includes the pinned source tar. The verifier rejects missing attempts, substituted modules, stale source offsets and unexpected exits. It validates this recorded campaign. New runs can vary and should use separate output directories.

```bash
d=docs/assurance/startup-recovery
python3 -B -m unittest discover -s "$d" -p test_startup.py
(cd "$d" && sha256sum -c SHA256SUMS)
```

For the workspace use the [offline Cargo and mission prerequisites](../remaining-59/README.md#reproduce-and-challenge-the-results), the compiler and LLVM tools in [toolchain.txt](run/toolchain.txt), native C mission, HDTN, the earlier SQLite writer available in Git history, user IPC namespaces and ample temporary disk space. Use dedicated test directories and loopback ports. The scripts preserve authentication, storage policy and timeout settings. The controlled delay driver deliberately elicits timeouts.

```bash
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash "$d/rerun.sh" /var/tmp/qualification-next
```

[rerun.sh](rerun.sh) stops on test failure. The recorded campaign saved the failed TCPCL run and reused its Cargo object cache for a complete two-pass rerun. Only the fresh-output check for that cache was adjusted in a disposable driver. The Rust source, test inventory and assertions were unchanged. [duplex.py](duplex.py) accepts the preserved failed log under `aborted/test1.log` to locate the original test binary. [pressure.py](pressure.py) retains a copy of the measured binary for [quiet.py](quiet.py). The published campaign overlapped independent build and test jobs and released completed Cargo caches. The host is shared. Durations are diagnostic measurements.

On the Ubuntu Rust build host use GNU make, binutils, Rust 1.96.0, matching AlmaLinux OpenSSL headers and libraries, offline dependencies and at least 25 GiB for the working tree. [race.sh](race.sh) exercises a disposable copy with the diagnostic patch. It never changes the measured module sources.

```bash
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/race.sh" /var/tmp/first-open-next
bash "$d/build.sh" /var/tmp/native-build-next
```

Privately transfer `source.tar`, `build-host.txt` and the three profile archives `compact.tgz`, `release.tgz`, `dev.tgz` to AlmaLinux. Retain the marker records on the build host. This campaign streamed four batches of completed configurations to the VM. The reproduction script groups the same configurations by profile. In the AlmaLinux clone, set the two native paths and run the link, startup and contention checks.

```bash
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/native.sh" /var/tmp/native-inputs /var/tmp/native-next
```

For the historical comparison, use the former [source and build recipe](../flight-57/build.sh) with its matching [native recipe](../flight-57/native.sh). Run [lock.py](lock.py) with the same arguments as [repeat_ltp.py](../flight-57/repeat_ltp.py), using a fresh output directory containing the original `data` records. The additional 220 ordinary baseline trials used that repeat driver with the loop count set to 220. Preserve failed logs before trying another run. The public data contains procedure records, diagnostic extracts, hashes and event streams. It excludes executable modules, full private runtime logs and the external mission SDK.

Original code and documentation are available under the [Apache License 2.0](../../../LICENSE).
