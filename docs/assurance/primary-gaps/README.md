<!-- SPDX-License-Identifier: Apache-2.0 -->
# Review of 66 Rust MC/DC conditions

31 December 2026 · [Measured source 1637ce8](https://github.com/banderson777/bpsec-bplib-rust/tree/1637ce84d705d8b714b0a13624ef6cb69f4b7ce6) · [Prior gaps on 1ba5ee5](../custody-expiry/gaps.csv) · [Disposition register](dispositions.csv) · [Test register](traces.csv)

**Seven additional conditions demonstrated an independent effect in the AlmaLinux workspace test build.** Primary coverage rose from 2,258 to **2,265 of 2,324 (97.46%)**. All previously demonstrated effects were retained. All 59 remaining conditions stay in the primary denominator. Each has a reproduced pair in a separate configuration.

The seven gains include controlled input states and simulated errors. They establish source-level behavior in the tested binary. Mission approval, fault fidelity on the target, compiler correspondence and acceptance of the instrumentation remain open.

## What the new tests exercise

| Test | Site and new conditions | Result and limits |
|---|---|---|
| [T649](../../../examples/cfs_bpnode_app.rs#L8642) | 76.1, recheck pending custody | A second SQLite connection commits retirement between the scan and claim. The normal case counts one expiry. Competing retirement counts zero. A second pass and reopening the store confirm no outstanding row. The ordering is controlled. |
| [T650](../../../examples/cfs_bpnode_app.rs#L8685) | 247.1 and 248.1, listener and worker rollback | One test adapter fails the nonblocking call. Another refuses worker two after the first real worker starts. Neither case publishes a partial generation. Both restart with two workers on the bound port, shut down and release it. These are simulated errors at real resource boundaries. |
| [T651](../../../examples/full_endpoint.rs#L2268) | 326.1, unsupported batching | The CPU configuration rejects CUDA upstream. Supplying a stale internal batch setting directly exercises the defensive dispatch error. Zero records enter custody. The supported path admits both records. |
| [T652](../../../examples/full_endpoint.rs#L2316) | 393.1–3, record-zero replay diagnostic | Controlled inputs vary the diagnostic flag, record index and previous first-record state. The real host publication path returns the correct ACK over loopback and preserves pending custody. GPU execution is measured separately. |

All four procedures run during the ordinary, instrumented and [isolated](run/isolated.csv) campaigns. The verifier requires each procedure's own ordered observations. The [recorder](../../npr7150/complexity/src/runtime.in) emits the first occurrence of each site, path and result per thread. Duplicate evaluations are checked by test assertions. Event counts are not invocation counts. For T652 the complete input pairs are `011/111`, `101/111` and `110/111` in the order flag, index-is-zero, prior state. They come from the caller's explicit tuples. Rust evaluates `0--`, `10-`, `110` and `111`. A dash is a skipped operand. The first two pairs retain their short-circuit designation in the primary score.

The Rust additions are test-only. The verifier removes the four reviewed conditional hooks and the new test bodies from the measured source in memory and matches the prior digest over all 108 Rust files outside documentation. The 2,038 decision sites kept their expression hashes, operand counts, order and scope. The [independent truth-table replay](audit.csv) and the repository scorer agree on 76,537 accepted events. [1,602 pairs](independence.csv) have fully observed operands and 663 use short-circuit reasoning. No earlier supplemental unique-cause count was transferred to this revision.

## Engineering disposition of the 59 open conditions

The [register](dispositions.csv) retains all 66 original rows with the current file, line, expression digest, operand, measured paths, engineering basis, alternate witness and reopening criteria. “Infeasible” below applies only to the stated build and assumptions. Approval remains with the mission authority.

| Open | Why both outcomes cannot occur here | Separate observation and reopening trigger |
|---:|---|---|
| 39 | The primary Rust build omits GPU features. 31 depend on accelerator library or CLI code and eight require the GPU endpoint implementation. | [Accelerator](platforms/accelerator.txt) and [CUDA endpoint](platforms/cuda.csv) runs on WSL. Reopen for the selected GPU hardware and runtime. |
| 11 | PAUSE is enabled. Ten plain CLI conditions and the disabled-PAUSE relay guard compile only without it. | [Plain dispatch](run/plain.txt) and [TCPCL cFE entry point](run/modes.txt). Reopen for a PAUSE-disabled target. |
| 2 | TCPCL is enabled. Its two disabled-transport settings guards are absent. | [Reduced](run/reduced.csv) and [STCP-only](run/modes.txt) builds. Repeat the unsupported-setting checks on affected images. |
| 4 | Native Windows identity and atomic publication helpers are excluded on Linux. | [Original and instrumented Windows helper tests](platforms/windows.txt). Reopen for a filesystem or platform change. |
| 2 | At 240.1 and 240.3, the earlier TCPCL check at 239 already called the same session-count and timeout parsers. Under stable startup configuration the second parse cannot newly fail. | T465 accepts 32 and 4,294,967,295 ms and rejects 33 and 4,294,967,296 ms before 240. The reduced build exercises both later refusals. Reopen if configuration becomes mutable or parsing changes. |
| 1 | At 243.1 both STCP and TCPCL are compiled. Either identity choice selects a supported transport. | Toggling the identity on the reduced build demonstrates the refusal. Repeat on each selected transport combination. |

The 52 feature exclusions, four platform exclusions, two earlier rejections and one constant capability are disjoint. The [separate boundary replay](run/boundary.csv) repeats the original controlled failures independently of the new tests. Its first disposable build left two unused adapter warnings. Removing the redundant test-only wrapper in that copy gave the same decision ledger with no warnings. This package uses the clean replay. The CUDA run also exercises the four endpoint conditions now tested on the CPU. No pair combines outcomes from different executables.

## Deployment review

1. Find the profile and six switches in [builds.csv](platforms/builds.csv). The order is STCP, TCPCL, LTP, EPP, SPP and PAUSE. SPP also enables EPP.
2. Look up [counts per selection](by-build.csv). Filter the [12,276 selection and condition rows](flight.csv) by `selection` and join `condition` to the [register](dispositions.csv).
3. Apply the [required review](actions.csv) to the actual mission image. Retain the object and link map, feature manifest, target traces, fault method and reviewer decision. Approval remains pending in every row.

The WSL Makefile expansion and Cargo checks covered 186 selections across dev, release and compact profiles. The 138 distinct configurations all type-checked with zero warnings. Execution in the linked flight images requires a separate campaign. For example, the missing-stream guard is constant true or false when neither or both streams are present. It requires target tests when exactly one is present. The native profiles exclude the standalone endpoint, even where the workspace tested its host logic.

## Qualification and rejected attempts

| Check | Result |
|---|---|
| [AlmaLinux 10.3 x86-64](run/toolchain.txt) | SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1. These are host settings. They establish neither application FIPS validation nor confinement of every binary to a dedicated domain. |
| [Ordinary workspace tests](run/runs.csv) | 648 distinct active tests passed twice. Five ran twice within each pass, yielding 653 successful executions per pass. Three documentation and 44 minimal-library tests passed. |
| [External drivers](run/missions.json) | Five ignored cases were run through HDTN custody restart, old SQLite WAL recovery, mixed C/Rust EPP and the 20-node TCPCL test. All 48 payload digests matched and zero bundles remained outstanding. |
| [Endpoint](run/endpoint.csv), [faults](run/faults.csv) and [CLI](run/cli-repeats.sha256) | Serial, pipeline, post-quantum restart and ACK reset each produced 18 receipts and EOF. All 21 fault trials, four feature checks, three standalone cases and ten durable replay runs passed. |
| [Isolated replay](run/isolated.csv) | 260 procedures, plus 30 [custody trials](run/trials.csv), T408 and T452 controls and [12 database capability checks](run/capabilities.csv). |
| [LLVM](run/coverage.csv) and [complexity](run/complexity.csv) | 16,603 of 18,635 mapped lines (89.10%). The raw count includes four test-hook statements. Maximum complexity was 15 across 2,165 entries. Clippy passed with warnings denied. |
| [Other measurements](run/mcdc.csv) | 480 complete interface vectors demonstrate 106 conditions in 27 scoped decisions. The device campaign includes five endpoint modes, 11 accelerator controls and three GPU endpoint tests. |

[Three primary probe attempts](run/probe-attempts.csv) are recorded. Only the third trace contributes to the score.

* T604 in the first attempt received `AddrInUse` instead of reaching the 12-second no-contact deadline. Its test releases an ephemeral socket before rebinding the port. The exact competing binder was not identified.
* Setting `RUST_TEST_THREADS=1` across the workspace made child listener announcements unparsable in T549, T550 and T551. A [WSL diagnostic](platforms/listener-format.txt) captured how the test prefix displaced the expected address or label. The diagnostic stopped after reading the announcement.
* The complete probe was reacquired from the same source with normal test scheduling, fresh output and unchanged assertions and timers. T603 and T604 also ran individually in the isolated suite. The relay fixture's potential port race remains a test-harness limitation.

**Follow-up on b512ee6** — The [contact test repair and rerun](../contact-tests/README.md)
resolved both fixture issues. The exclusions above remain part of the historical record for `1637ce8`.

## Reproduction

From the Rust repository root, use Python 3.11 or newer with a full Git clone or the offline archive. The verifier checks the source and site digests, replays the primary events twice, validates the individual paths and separate builds, and reconstructs all review tables.

```bash
python3 -B docs/assurance/primary-gaps/verify_gaps.py
python3 -B -m unittest discover -s docs/assurance/primary-gaps -p test_gaps.py
```

For the four new tests use an isolated Cargo target directory. The default Rust test scheduler must be available to the subprocesses. The primary profile uses the default features plus EPP, LTP, SPP and PQ.

```bash
unset RUST_TEST_THREADS
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo test --locked --features epp,ltp,spp,pq --example cfs_bpnode_app primary_checks::
cargo test --locked --features epp,ltp,spp,pq --example full_endpoint \
  qualification::unsupported_batch_before_custody qualification::publication_replay_observation
```

### AlmaLinux

Prepare a full clone, Rust with Clippy and the matching LLVM tools, a C compiler, Python, local IPC namespaces and free loopback ports. Install the C mission and HDTN dependencies and set their normal search paths. Cache the offline dependencies for the current workspace, the analyzer and the old SQLite writer at `6660fa6`. Use a new private output directory with space for several target trees. Keep transient stores, keys and raw service logs private.

```bash
unset CARGO_TARGET_DIR RUST_TEST_THREADS
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash docs/assurance/primary-gaps/rerun.sh /var/tmp/primary-gaps-next
```

[The driver](rerun.sh) verifies the archive for `1637ce8`, runs the [workspace qualification](../../npr7150/qualify.sh), [isolated and alternate tests](supplement.sh) and external drivers, then builds a fresh review. The recorded campaign ran the mission drivers concurrently in a private source copy. The reproduction script runs them sequentially. The accepted probe was reacquired after the two excluded attempts. It uses the same ordinary test, fault, endpoint and LLVM results from this revision. Fresh runs compare the AlmaLinux output with the included supplemental platform measurements by default. Timing, event counts and LLVM hits may vary.

### Optional fresh WSL and Windows measurements

Use an NVIDIA CUDA host with NVPTX-capable Clang, Make, Rust, the offline Cargo cache and the Windows MSVC Rust toolchain. See the [build host](platforms/build-host.txt) and [device versions](platforms/cuda_host.txt). The WSL script type-checks the cFE configurations, verifies the exact site map, measures both device builds and extracts the two native Windows helpers. The latter use the checked-in Windows lockfile.

```bash
# In WSL at the repository root
out=/var/tmp/gaps-platforms-next
bash docs/assurance/primary-gaps/platforms.sh "$out"
cp -r "$out/windows" /mnt/c/Temp/gaps-windows-next
```

```powershell
# In PowerShell, with a fresh helper directory
$d = 'C:\Temp\gaps-windows-next'
& "$d\run_windows.ps1" -Directory $d | Tee-Object -FilePath "$d\output.txt"
```

```bash
# In WSL after the Windows run
gzip -nc /mnt/c/Temp/gaps-windows-next/events >"$out/platforms/windows.gz"
tr -d '\r' </mnt/c/Temp/gaps-windows-next/output.txt >"$out/platforms/windows.txt"
```

To compare fresh acquisitions, use a new review directory containing the AlmaLinux `source.tar` and exported `run/` directory. Run `python3 -B docs/assurance/primary-gaps/verify_gaps.py --rerun DIRECTORY "$out/platforms"`. The command creates `DIRECTORY/review/`. It leaves the published results intact.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
