<!-- SPDX-License-Identifier: Apache-2.0 -->
# TCPCL custody admission under storage contention

[Measured Rust source f573d0a](https://github.com/banderson777/bpsec-bplib-rust/tree/f573d0ae418701b80c5b9109125f47a26cf56756) · [Earlier timing incident](../startup-recovery/README.md#tcpcl-timing) · [Test traceability](traces.csv) · [Assurance index](../README.md)

**The revised receiver passed 20 of 20 reserved-writer trials in two series.** Under a real contested release it retained custody, returned a resource refusal and accepted a retry in 200 of 200 exchanges. The original 750 ms exchange deadline still applies. [Full qualification](#almalinux-qualification) includes the remaining coverage limits.

## Why the peer saw EOF

The Rust passive TCPCL receiver had already read the final segment. For a downstream custody signal, it called the general outbox constructor, which can create a database, switch to WAL, install schema and wait on a writer. Even an empty database with no possible offer went through initialization. The TCPCL final ACK follows successful admission. When the handler returned after the exchange deadline, the deadline stream correctly rejected the write. The sending peer then read EOF while waiting for its ACK.

The [matched control](deadline.py) starts a real SQLite `BEGIN IMMEDIATE` on a fresh outbox before launching the downstream case of [T462](../../../examples/cfs_bpnode_app.rs#L8308). It alternates immediate unlock with a reservation until process exit or 1,200 ms, whichever comes first. T462 uses a **750 ms exchange and a 5 s contact**. The 1,200 ms setting is a fault injection ceiling. Process time includes launch, test setup and shutdown. The earlier sporadic failure lacked per-operation timestamps. These experiments reproduce a sufficient cause and do not identify every source of scheduler delay on the shared machine.

| Measured process | Immediate unlock | Reserved writer | Process time for reserved runs |
|---|---:|---:|---:|
| [Original executable](before.csv) from [e9a0a4e](../startup-recovery/README.md) | 10/10 passed | 10/10 EOF after admission | 1,240 / 1,252 / 1,308 |
| [Revised executable](deadline.csv) | 10/10 passed | 10/10 passed | 115 / 125 / 141 |

The final column gives minimum, median and maximum milliseconds. The [earlier parallel challenge](early/deadline.csv) on the revised binary also passed all 20 trials, taking 115 / 116 / 117 ms with the writer reserved. A revised reserved run counts only when the test finishes while the writer is still reserved. [Before transcripts](before-logs.json.gz) and [after transcripts](deadline-logs.json.gz) preserve the exact test output in ledger order. The verifier checks each hash and the two different executable identities.

## Where the time went

During the [first parallel run](early/signals.csv), one successful process took 4,599 ms. The busy fixture creates the outbox, commits a real offer and reserves another writer **before** opening the loopback socket. To distinguish setup from protocol work, [timing.py](timing.py) made 30 additional measurements with `strace` on the same executable. The [intervals](timing.csv) are differences between syscall entry timestamps in the [test-only traces](timing.json.gz). They include scheduling and tracing overhead. They do not measure remote network latency or the arrival of the last byte at the peer.

| Interval in milliseconds | Minimum | Median | Maximum |
|---|---:|---:|---:|
| Whole process | 195 | 292 | 2,552 |
| First setup sync to connect | 60.896 | 120.914 | 2,251.948 |
| Connect to initial transfer write | 45.541 | 46.723 | 48.206 |
| First transfer write to refusal write | 1.463 | 5.171 | 6.048 |
| Refusal write to retry write | 0.249 | 0.647 | 0.977 |
| Retry write to success ACK write | 47.191 | 53.722 | 311.377 |

Each trace contains 28 sync calls before connect. In the slowest traced process, trial 11, setup took 2,251.948 ms between the first sync and connect. The refusal began after 5.078 ms and the retry ACK after 96.096 ms. The earlier 4,599 ms process was untraced, so its exact breakdown remains unknown. All traced exchanges completed within budget.

## Behavior and safety boundaries

1. [Classify the peer and validate the signal](../../../examples/cfs_bpnode_app.rs#L2536) before using storage, including missing and empty stores. The negotiated identity, TLS settings, routing scope, source, destination, signal type, time and [stored transfer checks](../../../examples/cfs_bpnode_app.rs#L1869) still apply. There is no new fallback for untrusted data.
2. [Open the existing outbox](../../../src/host_custody.rs#L616) without creation. A missing or empty outbox, or an older queue without recorded peer associations, has nothing eligible to release. Existing records remain pending. An unrecognized schema or a read error propagates. Normal queue creation and upgrades still belong to the regular open path.
3. For a queue with offer associations, preserve the configured storage policy and FULL synchronization. Use a private connection with zero SQLite busy wait. Read the offers and retire the matching ID/digest groups in one deferred transaction. Its snapshot prevents a peer association change between selection and release. A failure rolls back the groups together. A successful final ACK still follows admission.
4. Only SQLite BUSY on this return path creates the typed storage refusal. After consuming the complete transfer, [discard its reassembly state](../../../src/tcpcl.rs#L683), release its memory lease and send `XFER_REFUSE` with reason `0x02`, No Resources, for the same transfer ID. This is the resource refusal defined in [RFC 9174, Table 6](https://www.rfc-editor.org/rfc/rfc9174.html#table-6). The receiver can accept a new transfer ID on that contact. The peer chooses whether to retry or reconnect. The synthetic peer retries the same small administrative signal to exercise receiver recovery. This procedure does not test sender fragmentation policy or imply automatic same-session retries by the production sender.
5. Refusal gives no admission credit, no final success ACK and no renewal of the exchange clock. TLS, BPSec, authentication, timer values and data-bundle admission policy are unchanged. Disk I/O, a long scan, scheduling or a genuinely late commit can still exceed the budget. A large aggregate holds the transaction across bounded 32-record groups. Check writer latency on deployment storage.

## Regression evidence

- [T462 repeated cases](signals.csv) and [transcripts](signal-logs.json.gz) cover 100 locked-offer refusals and successful retries, 25 dual-role exchanges and five intentionally late commits. All 130 checks also passed in the [earlier parallel series](early/signals.csv). In the busy case a second connection holds the writer until the peer reads the exact ten-byte refusal. The test checks pending custody, releases the lock, retries on the same socket with a new ID and reopens the database to confirm retirement. The signal cases also reject a mismatched sender. The late case injects 800 ms and requires a timeout.
- [Separate Rust controls](admission_faults.rs) use the [linked workspace libraries](admission/linked.sha256). They check an abort on release 33 after a full group, rollback across reopen, peer isolation, missing/legacy/foreign schema handling, exact segmented refusal and ACK bytes, and fatal untyped errors. See the [four outcomes](admission/transcript.log).
- [Procedure links](traces.csv) include SEC06 for TLS identity and downgrade rejection, T503 for the SAN check, T089 for malformed input and T583 for mismatched custody signals. T462 is a loopback protocol test. TLS authentication is exercised separately.
- The intermediate implementation on `7b6b54b` passed its focused tests but raised `read_segment` from 14 to 16 on the complexity screen. That qualification was superseded before completion. Extracting `commit_error` restored 14. The final campaign is pinned to `f573d0a` throughout. An early attempt to assemble the native evidence saw only 137 completed records while the last module was still building. Assembly succeeded after the final record was written. No boot was discarded.

## AlmaLinux qualification

| Evidence | Outcome |
|---|---|
| [Platform](run/toolchain.txt) | AlmaLinux 10.3 x86-64, Rust 1.100.1, OpenSSL 3.5.10, FIPS flag 1, SELinux Enforcing. These host settings alone establish neither process confinement in a specific domain nor cryptographic module validation. |
| [Two workspace runs](run/runs.csv) and [serial run](run/serial.csv) | 658 successful execution events in each, including five nested executions, for 653 distinct active cases. Five driver-dependent tests were ignored in each. The separate doc and minimal runs passed 3 and 44 cases. |
| [External drivers](run/missions.json) | All five driver-dependent cases passed. HDTN custody (T264), SQLite upgrades (T074 and T328), mixed C/Rust direct EPP (T030) and the 48-bundle TCPCL constellation (T003). |
| [Storage stress](stress.csv) | 100 concurrent admission trials, 100 protected EPP chain trials and 25 each of writer revalidation and expiry recheck. All passed. [Protected EPP attempt 89](pressure.csv) logged two transient would-block messages and finished successfully. No SQLite locked error was reported. |
| [Quieter controls](quiet.csv) | All 50 additional protected EPP and 25 downstream TCPCL processes passed. EPP trial 7 logged two temporary would-block messages. No SQLite lock diagnostics or TCPCL failures appeared. |
| [Failure controls](run/faults.csv) and [interfaces](run/endpoint.csv) | 21 fault trials, four endpoints, ten [CLI repetitions](run/cli-repeats.sha256) and 52 [listener invocations](run/challenge.csv). |
| [Coverage](run/coverage.csv), [complexity](run/complexity.csv) and [Clippy](run/clippy.csv) | 16,712 of 18,762 mapped lines (89.07%). TCPCL covered 594/606, host custody 1,795/1,816 and the cFS app 2,075/2,218. Peak score 15. Clippy passed with warnings denied on the original sources. |
| [Native cFE](boots.csv) | [138 configurations, 276 module images](modules.csv), [372 matching relinks](relinked.csv) and 996 expected startup outcomes (588 ready, 408 expected refusals). The compact delivery module also passed 50 ordinary and 50 writer-contended LTP starts. Rust libraries were built on the [Ubuntu host](build-host.txt) against the target SDK, then [linked](link-host.txt) and booted on AlmaLinux. |
| [Decision checks](run/mcdc_vectors.csv) | 480 interface vectors for 106 conditions and 27 decisions. The [isolated suite](run/isolated.csv) covers 265 procedures with a further 30 [custody trials](run/trials.csv). |

The [independent MC/DC scores](audit.csv) are **2,266/2,324 (97.50%)** for the first acquisition and **2,267/2,324 (97.55%)** for the repeat. The first recorded 76,746 events and 1,601 complete-input effects. The repeat recorded 76,936 events and 1,602 complete-input effects. Each also had 665 based on short-circuit reasoning. No observations were pooled.

[Decision 602.1](../../../examples/support/egress.rs#L340) was the only difference in pairing. This conditional selects pacing after reaching the automatic handoff limit. The worker can drain eight records in smaller passes as they are staged. The first acquisition saw only the unlimited outcome. The repeat and all three [controlled seven/eight-record checks](handoff/) exercised both. This [previously observed timing dependency](../flight-57/README.md) remains a repeatability limitation. The [other 57 gaps](../remaining-59/dispositions.csv) are unchanged. The [predicate comparison](changes.csv) uses the earlier remaining-59 source as its baseline, so it also lists the prior EPP clock change at 918.

The Boolean probe has 2,038 sites. It does not instrument every Rust pattern match. In particular the new schema, commit error and typed SQLite classification arms require the direct positive and negative tests above. The replay script pins the shifted stop decision using its byte range and expression digest. The verifier checks the relocated TCPCL feature gate against the measured source and compiler evidence. These results are engineering evidence. They do not grant Class A/B acceptance or certify other architectures.

## Reproduce

Use a full clone with the prior SQLite revision available, the [offline Cargo and mission dependencies](../remaining-59/README.md#reproduce-and-challenge-the-results), a native C build, HDTN and strace. The linked-control transcript omits the harness's surrounding blank lines. Use fresh private output directories with room for several Cargo trees. The sequential recipes retain the build caches. On the shared VM the independent phases overlapped, finished caches were released, and the workspace reused the intermediate dependency cache. The temporary driver changed only the location of the tools and the fresh-cache guard. Cargo rebuilt the project crates from the pinned archive. No trial data from the intermediate build is merged into the scores.

```bash
d=docs/assurance/tcpcl-admission
python3 -B -m unittest discover -s "$d" -p test_admission.py
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash "$d/rerun.sh" /var/tmp/tcpcl-next
```

The first command after setting `d` checks the published evidence offline using the pinned Git archive or a packaged `source.tar`. The [workspace recipe](rerun.sh) runs the ordinary suite, [linked controls](faults.sh), storage challenges and external cases. Check all trial ledgers even when the driver exits successfully. For a matched baseline use the [original qualification recipe](../startup-recovery/rerun.sh) to create `measured-app`, or copy the corresponding cFS test executable from that run into an empty directory under that name. Run `python3 "$d/deadline.py" /path/to/baseline` in a fresh directory. [logs.py](logs.py) takes the baseline directory, revised run and output directory to package the transcripts. Different builds have different binary hashes.

On Ubuntu with Rust 1.96.0 and the matching AlmaLinux OpenSSL headers and libraries, build the Rust static libraries with [build.sh](build.sh). Transfer `source.tar`, `build-host.txt` and the three profile archives privately to the VM. Set the native paths there and use [native.sh](native.sh). The measured run transferred completed configurations in batches and checked the same configuration and wrapper inventory.

```bash
export OPENSSL_DIR=/path/to/alma-sdk
bash "$d/build.sh" /var/tmp/tcpcl-native-build

# On AlmaLinux, from the checkout containing this evidence
export CORE_CPU1=/path/to/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/native.sh" /var/tmp/tcpcl-native-inputs /var/tmp/tcpcl-native-run
```

Original project changes and documentation are available under the [Apache License 2.0](../../../LICENSE).
