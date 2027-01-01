<!-- SPDX-License-Identifier: Apache-2.0 -->
# TCPCL custody retry under storage contention

[Measured source d85a3a5](https://github.com/banderson777/bpsec-bplib-rust/tree/d85a3a5b06c6ceb98890f53d70842d083aa14ff3) · [Trial 82 history](../egress-pacing/README.md#open-tcpcl-finding-from-the-extended-run) · [Test traceability](traces.csv) · [Assurance index](../README.md)

**All 300 ordinary busy-writer retries passed, including trial 82 in three separate series.** The 750 ms exchange deadline and 5 s contact limit are unchanged. The fix removes avoidable waits before the durable release. Storage delays can still exhaust the exchange budget.

## What failed

In the [old concurrent series](../egress-pacing/signals.csv), busy trial 82 failed with `UnexpectedEof` on the retry. The peer had received a resource refusal for transfer 1, confirmed custody was still pending and rolled back its writer lock. The receiver's admission count for transfer 2 was one. The old test unwrapped the sender result before inspecting the worker outcome and persistence after reopen. The original 934 ms was **process time**, including setup before socket creation. It cannot identify a specific slow filesystem operation or prove exactly when that exchange expired.

[The busy case of T462](../../../examples/cfs_bpnode_app.rs#L8332) shares one exchange budget across negotiation, refusal, retry and release. Refusal gives no credit and does not renew the clock. A successful release that finishes after expiry cannot revive the deadline. The receiver can therefore commit locally but be too late to send the final ACK. The new test records refusal and admission times, the worker result, sender result and state after reopening the database, even when the sender fails.

### Reproducing the failure

The active test peer uses the default TCP socket behavior. It sent a 21-byte session header, an eight-byte node ID and four extension-length bytes as three small writes. The retry used a 22-byte header followed by a 58-byte custody signal. TCP can hold a small follow-up write while a prior write is unacknowledged. The receiver waits for the missing bytes. The observed delays are consistent with Nagle buffering and delayed TCP acknowledgements. They should not be confused with the TCPCL transfer ACK that follows admission.

In a [pilot under load](sync/pilot.json.gz), we delayed the receiver's first real `fsync` by 685 ms. The previous binary reproduced the exact trial 82 assertion. The revised receiver reported admission at 732.169 ms, returned the ACK and confirmed no pending offer after reopen. A separate 800 ms injection made the revised receiver report `TimedOut` after durable release. The sender observed EOF, and the offer was no longer pending. This establishes a sufficient mechanism for the original symptom. We cannot reconstruct the original host schedule.

## What changed

| Operation | Earlier writes | Revised writes for T462 |
|---|---|---|
| [SESS_INIT](../../../src/tcpcl.rs#L62), each direction | 21 + 8 + 4 bytes | One 33-byte advertisement. The checked 16-bit local ID length bounds the temporary buffer to 65,560 bytes. |
| [XFER_REFUSE](../../../src/tcpcl.rs#L234) | 2 + 8 bytes | One ten-byte refusal including the transfer ID. |
| [Retry segment](../../../src/tcpcl.rs#L481) | 22 + 58 bytes | One 80-byte segment. The fixed 256-byte staging array also handles the prefix of large segments. Any remaining payload is written directly. |

These are application writes on a transport that accepts the entire buffer. TCP segmentation and TLS records can differ. `write_all` still handles partial progress. The segment staging allocation stays fixed as bundles grow. No sleep, new retry, shorter validation path, TCP option change or timer adjustment is required. The flight active and passive sockets already request TCP_NODELAY. The shared encoder also serves other streams and the loopback peer. A flight link with TCP_NODELAY may see less benefit.

[T501](../../../src/tcpcl.rs#L912) checks byte identity and write counts for both session roles and a refusal. Transfer cases include 1, 58, 233, 234, 235 and 4,096 bytes with full and seven-byte writes. They exercise the exact first-segment boundary and reject incorrect cumulative ACK lengths. T462 still checks a wrong sender, the exact busy refusal, custody before retry and durable retirement. The [timing reader](timing.py) now verifies all ten refusal bytes. The old two-byte-prefix reader stopped on the changed write boundary, so we restarted all 30 timing samples with the updated reader.

## Measured comparison

[Matched trials](sync/trials.csv) alternate the order of old and revised binaries in fresh working directories. [Raw observations](sync/observations.json.gz) include complete child outcomes, short syscall prefixes and application diagnostics. [Timing summary](timing-summary.csv) gives minimum, mean and maximum microseconds for each available interval. Failed attempts stay in the denominator. There is no connect-to-ACK time when the ACK is absent.

| Binary | Added sync delay | ACKs / trials | Writes per exchange | Connect to ACK, min / mean / max (ms) |
|---|---:|---:|---:|---|
| Previous | 0 ms | 6/6 | 14 | 99.789 / 102.897 / 107.331 |
| Revised | 0 ms | 6/6 | 8 | 18.239 / 19.837 / 23.384 |
| Previous | 685 ms | 0/10 | 13 | All ten reproduced the original EOF at the same assertion |
| Revised | 685 ms | 10/10 | 8 | 693.288 / 706.441 / 713.310 |
| Revised | 800 ms | 0/3 | 7 | All three timed out as required, with no ACK |

With no injected delay the mean fell by 83.060 ms. The interval from connect to the first transfer fell from 46.905 to 5.973 ms. The interval from retry to the first sync fell from 45.541 to 4.861 ms. Together these two changes explain about 98% of the observed improvement. At 685 ms the old binary had already spent enough time before the sync to exhaust the 750 ms budget during that call. In the revised build, admission completed within 709.449 ms of the worker starting in all ten delayed successes.

[The driver](sync_trials.py) uses `strace` to delay entry to the first `fsync` per thread. This can delay fixture setup before connect as well. It never substitutes a sync return value. The trace must show the delayed sync **after** the retry write. The worker's monotonic times start immediately before the receiver call. Socket times use syscall entry timestamps and include setup between connect and the worker's start. Neither is a network propagation measurement. The 800 ms cases deliberately exercise failure after expiry. They are counted separately from ordinary qualification.

The [30 additional loaded trials](timing.csv) measured connect-to-ACK intervals of 21.702 ms minimum, 69.009 ms mean and 197.396 ms maximum. The [prior campaign](../egress-pacing/timing.csv) measured 97.311, 128.993 and 147.498 ms respectively. Those two runs had different background workloads. The maximum increased even as the mean fell. Use the alternating trials for the direct comparison.

## Security and timing checks

The [source comparison](security.csv) verifies 22 unchanged files or function bodies between the two pinned builds. These include TLS negotiation policy, the custody store, the deadline stream, peer classification, signal matching, admission and ACK verification. The [release path](../../../examples/cfs_bpnode_app.rs#L2536) still validates the entire signal before checking local offers. SQLite keeps FULL synchronization and atomic peer-scoped release. The [receiver](../../../src/tcpcl.rs#L718) still commits before sending a successful final ACK.

T462 is a plaintext loopback exercise. SEC06 and T503 separately cover TLS identity, downgrade resistance and SAN handling. T089 and T583 cover invalid input and malformed or mismatched custody signals. The [four linked controls](admission/transcript.log) verify rollback across release groups, ordinary error handling, schema classification and exact refusal behavior for a multi-segment transfer. [TCP13](writer.json.gz) exercised 50 genuine writer conflicts and same-connection recoveries.

## AlmaLinux qualification

[Environment](run/toolchain.txt) · [Raw test inventory](run/tests.csv) · [Two workspace runs](run/runs.csv) · [Serial replay](run/serial.csv)

AlmaLinux 10.3 x86-64 used Rust 1.100.1 and OpenSSL 3.5.10. SELinux reported Enforcing and the kernel FIPS flag was 1. Those are host properties. The campaign does not establish confinement in a specific SELinux domain or cryptographic module validation.

| Check | Outcome |
|---|---|
| T462 [early](early/signals.csv), [concurrent](signals.csv) and [repeat](recovery/signals.csv) | All [390 child processes](signal-outcomes.csv) met expectations, including 300 busy-writer refusals followed by successful retries on the same contact, 75 dual-role exchanges and 15 expected timeouts. |
| [Deadline controls](deadline.csv) and [early controls](early/deadline.csv) | Two 20-case series alternated immediate unlock and reserved writers. All 40 passed. |
| Workspace | All three runs had 653 distinct active cases, 658 passing executions including nested calls and five driver-dependent cases. The minimal and documentation runs passed 44 and 3 tests. |
| [External drivers](run/missions.json) | All five passed. HDTN custody T264, SQLite upgrades T074 and T328, C/Rust EPP T030 and the 48-bundle TCPCL constellation T003. |
| [Storage stress](stress.csv) | All 250 passed, covering concurrent admissions, protected EPP chains, writer revalidation and age checks. The [100 EPP trials](pressure.csv) reported no SQLite lock or forwarding would-block diagnostics. |
| [Quiet controls](quiet.csv) | All 75 passed without lock or backpressure diagnostics. |
| [Faults](run/faults.csv), [endpoints](run/endpoint.csv), [CLI](run/cli-repeats.sha256) and [listeners](run/challenge.csv) | 21 fault trials, four endpoint scenarios, ten CLI repeats and 52 listener checks. |
| [Clippy](run/clippy.csv), [complexity](run/complexity.csv) and [line coverage](run/coverage.csv) | Warnings denied. Peak complexity 15. Covered 16,725 of 18,770 mapped lines (89.10%), including 599/611 in TCPCL. |
| [MC/DC acquisitions](audit.csv) | Both demonstrated 2,267/2,324 (97.55%) across 2,038 sites, with 1,602 complete-input effects and 665 using short-circuit reasoning. The primary recorded 76,972 events and the repeat 76,903. No events were pooled. |
| [Additional decision evidence](run/mcdc_vectors.csv) | 480 interface vectors for 106 conditions and 27 decisions. [265 isolated procedures](run/isolated.csv) and [30 custody trials](run/trials.csv). |
| [Egress pacing](pacing.csv) | 100/100 T648 replays demonstrated both sides of 602.1. All 12 signed chains passed and ten reached both paths. The five [mutations](mutations.json) failed on their expected assertions, and both unmodified controls passed. |

The repository-wide rustfmt check still reports the same 13 formatting differences as the earlier source after normalizing paths and line numbers. No unrelated formatting was changed.

Trial 82 took 977, 69 and 40 ms of total process time in the early, concurrent and repeat runs. All three passed. Even a passing process can take longer than the exchange limit because of pre-contact work.

The [57 remaining conditions](../remaining-59/dispositions.csv) retain the same [build-specific limitations](../flight-57/README.md). The results are engineering evidence. They do not confer Class A/B approval.

### Native cFE starts

The original overlapping batches stopped twice. cFE entered its operational state without reporting either BPNode readiness or an explicit exit by the existing observation limit. See the [first diagnostic](interrupted/part2.txt), [second diagnostic](interrupted/part3.txt) and [log digests](interrupted/logs.sha256). The [86 completed configurations](interrupted/images.json.gz) account for 625 complete observations, 367 ready and 258 expected refusals. The two missing outcomes remain recorded. No trace shows a TCPCL retry in these startup observations, and the cause is unconfirmed.

We then ran the four native batches sequentially from the beginning. All [996 starts](boots.csv) matched expectations, with 588 ready states and 408 deliberate refusals. The same Core Flight Executive, module inputs and observation limits were used. [All 138 library configurations](modules.csv) were built on [Ubuntu WSL](build-host.txt) against the target SDK and linked on [AlmaLinux](link-host.txt). The comparison covers both wrappers, 276 [build markers](markers.json.gz) and 372 [alias relinks](relinked.csv). The additional compact delivery LTP checks used 50 ordinary starts and 50 with temporary writer contention.

## Reproduce

### Offline audit

From the Rust repository root, use Python 3.10 or later and a full Git clone or the packaged source archives. The [verifier](verify_retry.py) reads the pinned source from Git or the package. It checks the historical incident, membership of each series, process exits, raw observations, negative controls, build inputs and file hashes. The [tests](test_retry.py) challenge the checks with omitted, substituted and inconsistent results.

```bash
d=docs/assurance/tcpcl-retry
python3 -B -m unittest discover -s "$d" -p test_retry.py
(cd "$d" && sha256sum -c SHA256SUMS)
```

### Functional tests and full acquisition

With the locked Cargo dependencies available, run the two affected procedures first.

```bash
cargo test --locked --offline --features epp,ltp,spp,pq --lib \
  -- --exact tcpcl::flight_checks::negotiation_and_control_replies
cargo test --locked --offline --features epp,ltp,spp,pq --example cfs_bpnode_app \
  -- --exact qualification::bounded_duplex_and_return_path
```

For the full campaign use the [mission prerequisites](../tcpcl-admission/README.md#reproduce), a full clone including the historical SQLite upgrade revision, Clippy, LLVM tools, strace with syscall delay support, and fresh private directories. The sequential recipe retains multiple build caches. Provision space for them outside the repository. Use a disposable test host with loopback and local IPC namespaces available.

```bash
d=docs/assurance/tcpcl-retry
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash "$d/rerun.sh" /var/tmp/tcpcl-next
bash "$d/compare.sh" /var/tmp/tcpcl-next /var/tmp/tcpcl-pair
```

[rerun.sh](rerun.sh) verifies the pinned source archive and rejects failed child processes, including a failure in any ordinary T462 series. [compare.sh](compare.sh) rebuilds the earlier child from its own pinned archive. The published measurements used the previously retained executable with SHA-256 `7768bc70eb92f8b1bc903d76ac1a2bbfedb289934b71bf7fe67394fe049e92ab`. A rebuild can change debug paths and binary hashes. The offline audit still requires the exact measured identities. The delay test requires a Linux SQLite build that actually uses `fsync`. If that call is absent the trace cannot establish the intended delay.

### Native builds and pacing controls

Use Rust 1.96.0 on Ubuntu WSL with matching AlmaLinux OpenSSL headers and libraries. Transfer `source.tar`, `build-host.txt` and the three profile packages privately to the input directory on the VM.

```bash
d=docs/assurance/tcpcl-retry
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/build.sh" /var/tmp/tcpcl-build
python3 -B "$d/../egress-pacing/mutations.py" /var/tmp/tcpcl-build/rust /var/tmp/tcpcl-mutations

# On AlmaLinux, from the same repository revision
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/native.sh" /var/tmp/tcpcl-inputs /var/tmp/tcpcl-native
```

The measured campaign disabled Cargo incremental compilation, overlapped independent phases and released completed build caches to fit the shared VM. Native archives arrived in four batches as the builds finished. We ran the quieter series and alternating comparisons after the other test jobs completed. No protocol deadlines were increased.

Original contributions and documentation are available under the [Apache License 2.0](../../../LICENSE).
