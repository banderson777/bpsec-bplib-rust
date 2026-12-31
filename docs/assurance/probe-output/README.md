<!-- SPDX-License-Identifier: Apache-2.0 -->
# MC/DC log isolation and AlmaLinux requalification

**Follow-up** — The [59-condition review on 075aa05](../remaining-59/README.md)
adds two primary effects and repeats the isolation checks. This page records the earlier run.

31 December 2026 · [Measured revision b3497f6](https://github.com/banderson777/bpsec-bplib-rust/tree/b3497f6198cf26a76f9a7f98e0aab861314212be) · [Recorder and launcher changes](https://github.com/banderson777/bpsec-bplib-rust/compare/5d08dd0...b3497f6) · [Qualification matrix](traces.csv)

**Zero diagnostic records entered the primary coverage log.** We reused the actual instrumented executables for two concurrent sets of the seven tests involved in the [previous incident](../contact-tests/README.md#evidence-boundaries). All 14 processes wrote their own files. The [1,057 diagnostic events](run/redirection.csv) are available for replay separately from the [76,685 scored events](run/observations.gz).

| [Snapshot check](run/snapshot.csv) | Bytes | Records | SHA-256 |
|---|---:|---:|---|
| Before reuse | 677,209 | 76,685 | `1301db35ddf568b43bf0c06e811264e22efba8dce4ea913f7528f75a1ec9ca17` |
| After reuse | 677,209 | 76,685 | `1301db35ddf568b43bf0c06e811264e22efba8dce4ea913f7528f75a1ec9ca17` |

The inode and modification time also stayed unchanged. [The original acquisition digest](run/decision.sha256) was checked again after the supplemental runs. No log trimming or reconstruction was needed.

## Why the earlier 531 records appeared

The former recorder used Rust's `env!("DECISION_FILE")` macro. Rust substituted the **build-time** path into every instrumented executable. A later diagnostic supplied a new path when it launched each process. The reused binaries kept writing to their original destination. The previous recovery preserved the combined file and verified the original prefix against its pre-diagnostic hash.

A small reproduction on Ubuntu WSL compiled the old template with a writable decoy and ran it twice with different destinations. The first file grew from one event to two. The second file was absent. The defect was in the recorder and the way it was invoked. No TCPCL, BPSec, custody or forwarding logic changed.

The number 531 was specific to the earlier run. The recorder deduplicates Boolean observations per thread. For example, whether a server polls before its client connects can change the number of observations. This campaign recorded 528 and 529 events in its two groups. The acceptance criteria are unchanged primary bytes, separate nonempty outputs, correct decision paths and matching hashes for every invocation.

## What changed

* [Runtime selection](../../npr7150/complexity/src/runtime.in) reads `DECISION_FILE` from the executing process on first use and caches the absolute path. An absent, empty, relative or unopenable destination fails explicitly. There is no compiled fallback. Set the variable before launch and start a new process to change it.
* [Primary collection](../../npr7150/probe.sh) uses a fresh private working directory. After the tests and endpoint checks, it copies the log to a different inode, publishes it without overwriting an existing result and verifies the bytes before scoring. The published file has mode `0400`. Removing the temporary name leaves any late writer on the old inode. Permissions and hashes protect against accidental reuse. They do not prevent an owner or privileged process from deliberately replacing evidence.
* [Custody trials](../custody-expiry/record.py), [controls](../custody-expiry/controls.py), [flight profiles](../flight-mcdc/profiles.py), [native modes](../../qualification-3/modes.sh) and the [reduced-feature cFS test](../../../examples/cfs_bpnode_app.rs) explicitly forward the intended destination where a subprocess builds a clean environment. The only change to application source is in a test.
* Historical verifiers use [frozen tool text](../../npr7150/historical/) and still compare it byte for byte with the pinned historical archives. The historical template is never used by current instrumentation.

## Tests of the instrumentation

| Check | Evidence and acceptance criteria |
|---|---|
| [Runtime tests](../../npr7150/test_probe_output.py) | [Four tests passed](run/runtime-tests.txt). The compiled fixture uses a writable decoy, distinct and shared paths, eight concurrent processes, per-thread deduplication and invalid destinations. |
| [Publication tests](test_output.py) | In a disposable shell fixture, a retained alias of the staging file accepted a late write. The published file remained unchanged and read-only. An existing destination blocked publication. The fixture substitutes build and endpoint commands to isolate the actual publication script. |
| [Live diagnostic replay](redirect.py) | T549, T550, T551, T603, T604, T653 and T654 ran twice with single-threaded libtest output. The [raw labeled events](run/redirection.gz) reconstruct every independent file and its SHA-256. A separate [missing-path control](run/missing-path.txt) deliberately launched T653 without the variable and required the specific runtime rejection. |
| [Reduced-feature child](child.sh) | A fresh invocation of `missing_cla_rejects_both_workers` launched three children with cleared environments. All [37 child events](run/child.gz) went to an independent file. The [existing reduced stream](run/reduced-before.sha256) retained its original digest. |
| [Independent truth-table check](synthetic.sh) | Both builds of the rewriter had the [same binary hash](run/fixture/exact.sha256). For 107 forms and 84 Boolean shapes, 1,826 inputs matched the original results and operand evaluation order. The oracle found exactly the 491 expected distinct events. Both rewriter unit tests passed. |
| [Evidence rejection tests](test_output.py) | Detect extra primary records, altered snapshot metadata, writable or linked snapshots, event reassignment, missing diagnostic executions and a substituted decision even with a recomputed file hash. |

## Qualification results

AlmaLinux 10.3 x86-64 ran Rust 1.100.1 with [SELinux enforcing and kernel FIPS flag 1](run/toolchain.txt). Those are host settings. No product certification or per-process SELinux domain claim is inferred.

| Area | Result |
|---|---|
| [Two default runs](run/runs.csv) and [one serial run](run/serial.csv) | Each passed 650 distinct active tests and five nested repeats, giving **655 successful executions per run**. The names, counts and results matched. Three doc tests and 44 minimal-library tests passed. |
| [Mission drivers](run/missions.json) | All five Cargo-ignored cases ran through the HDTN custody restart, SQLite upgrade, mixed C/Rust EPP and 20-node TCPCL drivers. All 48 bundle digests matched with zero outstanding. |
| [Ordinary listener stress](run/challenge.csv) | 52 of 52 passed. T603 and T604 each took 12.007 seconds including process startup. The no-contact deadline remains 12 seconds. |
| [Endpoints](run/endpoint.csv), [faults](run/faults.csv) and [replay](run/cli-repeats.sha256) | Serial, pipeline, PQ restart and ACK reset each returned 18 receipts and EOF. All 21 fault trials, four feature checks, three standalone cases and ten CLI repetitions passed. |
| [Isolated replay](run/isolated.csv) | 262 procedures, 30 [custody trials](run/trials.csv), two additional controls and 12 [database capability checks](run/capabilities.csv). [Listener paths](contacts.csv) cover timeouts and terminal errors. |
| [MC/DC](audit.csv) | **2,265 of 2,324 (97.46%)**. All 2,038 sites retained their expression hashes, shapes and paired operands. Of the demonstrated effects, 1,602 had complete inputs and 663 relied on short-circuit reasoning. The [59 remaining primary conditions](../primary-gaps/dispositions.csv) retain their dispositions. |
| [LLVM](run/coverage.csv), [complexity](run/complexity.csv) and [Clippy](run/clippy.csv) | 16,620 of 18,657 mapped lines (89.08%). Peak complexity 15 across 2,168 entries. Ordinary Clippy passed with warnings denied. The generated probe copy produced unused-function warnings for the logger in a target without decisions. |
| Additional checks | [480 interface vectors](run/mcdc.csv) covered 106 conditions in 27 decisions. WSL checked [186 cFE selections](platforms/builds.csv) representing 138 configurations. CUDA and native Windows helper checks passed separately. These builds and the diagnostics contribute no additional primary credit. |

## Reproduction

### Quick recorder checks

From a checkout with Rust and Python 3.11 or newer, run the template tests and the offline assessment. The latter needs a full clone containing the measured revision or the supplied package with its embedded source archive. Use Linux with GNU coreutils for the shell publication tests.

```bash
python3 -B docs/npr7150/test_probe_output.py -v
python3 -B -m unittest discover -s docs/assurance/probe-output -p test_output.py
```

For manual diagnostics, select a **new absolute path per process**. Intentionally share a path only among workers contributing to the same acquisition. Use a private directory with sufficient storage. Never point a diagnostic at a completed log.

```bash
diagnostic=$(mktemp -d)
DECISION_FILE="$diagnostic/events.csv" "$INSTRUMENTED_BINARY" --exact "$TEST_NAME"
test -s "$diagnostic/events.csv"
```

### Full AlmaLinux campaign

Use the [recorded toolchain](run/toolchain.txt), Clippy, matching LLVM tools, cached locked dependencies, OpenSSL development files, SQLite, local IPC namespaces, available loopback ports and built C and HDTN trees. Use a new output directory outside the repository with space for multiple build caches.

```bash
unset CARGO_TARGET_DIR DECISION_FILE RUST_TEST_THREADS
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash docs/assurance/probe-output/rerun.sh /var/tmp/probe-output-next
```

[The driver](rerun.sh) verifies the source archive before execution, runs the qualification and isolation tests, exports the selected evidence into `run/` and rebuilds the review tables. The recorded campaign overlapped independent jobs in private directories and removed completed build caches to conserve disk. The reproduction driver runs sequentially. Keep the primary and reduced binaries until the associated reuse checks finish. Timing and raw event counts can differ with load.

For independent WSL and Windows acquisition, follow the [platform steps](../primary-gaps/README.md#optional-fresh-wsl-and-windows-measurements) with [this revision's platforms.sh](platforms.sh). The default verifier uses the included platform evidence. To review a fresh run with different platform measurements, put its `source.tar` and `run/` in a fresh review directory and run `python3 -B docs/assurance/probe-output/verify_output.py --rerun REVIEW_DIRECTORY PLATFORM_DIRECTORY`.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
