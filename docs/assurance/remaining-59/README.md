<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust MC/DC review of the 59 remaining conditions

**Follow-up** — The [native cFE assessment](../flight-57/README.md) checks
the 57 remaining conditions against linked modules and identifies a wrapper
dependency, an intermittent coverage gap and open startup findings.

31 December 2026 · [Measured source 075aa05](https://github.com/banderson777/bpsec-bplib-rust/tree/075aa05f357be4645f50e7ce8f6199427b30ee84) · [Source and tests](https://github.com/banderson777/bpsec-bplib-rust/commit/075aa05f357be4645f50e7ce8f6199427b30ee84) · [Test traceability](traces.csv)

**Two additional cFS BPNode conditions were demonstrated.** The AlmaLinux CPU workspace now shows **2,267 of 2,324 conditions (97.55%)**, up from [2,265 (97.46%)](../probe-output/README.md). All prior effects were retained. The other **57 conditions are infeasible in this configuration**. They remain in the denominator and have individual engineering dispositions. Independent review and acceptance for a specific flight image remain pending.

Use the [condition register](dispositions.csv) to look up a site and operand, the source location, both sets of paths, the evidence behind the disposition, a separately measured witness and when to reopen the decision. Look up a cFE selection in the [build summary](by-build.csv), then filter the [flight register](flight.csv) and consult the [required actions](actions.csv).

## Why the two checks became reachable

At startup, the TCPCL passive check used to read the shared bundle count and timeout while resolving overrides. It could reject an invalid shared value at decision 239 before the shared validator at 240 saw it. Earlier tests correctly observed a rejection, but could not demonstrate the independent effect of either input at 240 under a fixed configuration.

[Startup validation](../../../examples/cfs_bpnode_app.rs#L3089) now validates the passive overrides against known valid defaults. The shared validator checks the actual settings once at startup. A [live passive contact](../../../examples/cfs_bpnode_app.rs#L1396) still inherits the configured limits and preserves the shared exchange deadline. No transport, identity, TLS, timer or resource limits were relaxed.

| Setting after the `RUST_BPNODE_` prefix | Valid range | Default or inheritance |
|---|---|---|
| `TCPCL_SESSION_BUNDLES` | 1–32 | 1 |
| `TCPCL_TIMEOUT_MS` | 1–4,294,967,295 ms | 1,000 ms |
| `TCPCL_INGRESS_BUNDLES` | 1–4,096 | Shared count |
| `TCPCL_INGRESS_TIMEOUT_MS` | 1–4,294,967,295 ms | Shared timeout for passive lifetime |

Only the expression at 239 changed. Its four paths and three effects were measured again. The identical four-input expression at 240 now has all four effects. [T655](../../../examples/cfs_bpnode_app.rs#L8492) fixes the passive count at 16 and lifetime at 2,000 ms. Each clean process checks all four predicate results separately before exercising the public `RustBpNode_StartIngress` path with no listener configured.

| T655 case | Individual error predicates | [Observed expression](startup.csv) | Startup |
|---|---|---|---|
| Valid control | `0000` | `0000=0` | Accepted |
| Shared count 33, **240.1** | `1000` | `1---=1` | Rejected |
| Unknown CCS format | `0100` | `01--=1` | Rejected |
| Shared timeout 4,294,967,296 ms, **240.3** | `0010` | `001-=1` | Rejected |
| Incomplete endpoint pair | `0001` | `0001=1` | Rejected |

A dash means Rust skipped that operand. The separately checked inputs support the independence argument. Both new pairs remain in the short-circuit category. [T465](../../../examples/cfs_bpnode_app.rs#L8568) repeats the two excessive values without overrides. [T656](../../../examples/cfs_bpnode_app.rs#L8516) checks defaults, inheritance, maximum passive limits and rejection of zero, malformed and excessive values.

## Dispositions for the primary configuration

| Conditions | Engineering disposition and evidence | Reopen when |
|---:|---|---|
| 2 | Demonstrated at 240.1 and 240.3 in the primary build. | Startup, bounds or inheritance changes. |
| 39 | CPU build excludes `gpu` and `gpu-gcm` code. [Accelerator](platforms/accelerator.txt) and [CUDA](platforms/cuda.csv) tests provide separate evidence. | A device path, toolchain, runtime or feature set changes. |
| 11 | PAUSE is enabled. These branches require PAUSE disabled. | Selecting a build without PAUSE or changing command handling. |
| 2 | TCPCL is enabled. These refusal paths compile only without TCPCL. | Disabling TCPCL or changing unsupported-setting handling. |
| 4 | Windows-only filesystem helpers are excluded on Linux. [Native Windows tests](platforms/windows.txt) exercise them. | Changing the target or filesystem semantics. |
| 1 | At 243.1, [both entries](../../../examples/cfs_bpnode_app.rs#L888) in the stream capability table are true. [T657](../../../examples/cfs_bpnode_app.rs#L8547) chooses STCP and TCPCL and sees `1=0` twice. An incomplete identity fails before selection. | Changing either feature or the selector. Repeat the refusal tests with a missing transport. |

The [compiler experiment](exclusions.py) copied the source into a disposable tree, inserted a `compile_error!` marker at each of 45 decisions representing 56 conditions and checked the [resolved features](run/features.json) and source attributes. Cargo accepted this copy. In three separate positive controls, the compiler diagnosed all 13 markers in active code at the expected files and lines. The [ledger](run/exclusions.csv) records those intentional Cargo exits. The marker builds supplied no primary observations.

The [separate-build verifier](../primary-gaps/verify_gaps.py) recomputed each pair from that build's own events. All 59 had separate evidence. No alternate paths, isolated replays or diagnostic events contributed to the primary total. Every one of the [186 native cFE selections](platforms/builds.csv) was type-checked on WSL, representing 138 distinct configurations. The 10,974 selection and condition combinations retain pending approval. Both shared limits now require target tests in every selection. The former earlier-rejection rationale is retired. For release, check the actual executable, linked objects, settings and operational inputs, and obtain independent disposition approval. This engineering review does not establish Class A or B compliance or tool qualification.

## AlmaLinux qualification

The [host record](run/toolchain.txt) reports AlmaLinux 10.3 x86-64, Rust 1.100.1, SELinux enforcing and kernel FIPS mode enabled. These are host settings. This run does not certify a cryptographic provider.

| Check | Observed result |
|---|---|
| [Workspace](run/runs.csv) and [serial parity](run/serial.csv) | Two normal passes and one single-threaded pass each recorded 653 distinct active tests and five nested repeats, 658 successful executions. Three documentation tests and 44 minimal-library tests also passed. |
| [External drivers](run/missions.json) | All five normally ignored cases passed. HDTN custody restart, both SQLite upgrades, mixed C/Rust EPP and the 20-node TCPCL constellation ran. All 48 digests matched, with zero bundles outstanding. |
| [Application paths](run/endpoint.csv) and [fault injection](run/faults.csv) | Serial, pipelined, post-quantum restart and acknowledgment reset each produced 18 receipts and EOF. All 21 fault trials and [ten CLI repeats](run/cli-repeats.sha256) passed. |
| [Isolated replay](run/isolated.csv) | 265 procedures, 30 [custody trials](run/trials.csv), two additional controls, 12 [database capability checks](run/capabilities.csv) and [52 listener challenges](run/challenge.csv) passed. |
| [Primary audit](audit.csv) | Independent replay of 76,770 observations across 2,038 sites found 1,602 effects with complete inputs and 665 relying on short-circuit reasoning. The [scoped interface tests](run/mcdc.csv) separately exercised 106 conditions across 27 decisions with 480 complete vectors. |
| [Recorder isolation](run/snapshot.csv) | All 677,909 primary bytes stayed unchanged. Fourteen [redirected runs](run/redirection.csv) produced 1,052 events in private files. Synthetic instrumentation checks covered 107 forms, 84 shapes and 1,826 inputs. |
| [LLVM](run/coverage.csv), [complexity](run/complexity.csv) and [Clippy](run/clippy.csv) | 16,630 of 18,669 mapped lines (89.08%). Maximum complexity 15 across 2,169 entries. Clippy passed with warnings denied. The generated `codec_cost` probe copy emitted two unused logger warnings for `destination` and `save`. |

## Reproduce and challenge the results

From the repository root, use Python 3.11 or later with a full Git clone containing the measured commit or an extracted offline package containing its source archive. The [verifier](verify_review.py) checks the source pin, replays the decision log with two scorers, checks for lost effects and regenerates the register. The [tests](test_review.py) also challenge altered expressions, missing observations, exclusions, configuration changes and premature approvals.

```bash
here=docs/assurance/remaining-59
python3 -B "$here/verify_review.py"
python3 -B -m unittest discover -s "$here" -p test_review.py
```

For quick startup checks on the measured source, run the three tests separately with the locked dependency cache.

```bash
for case in reject_each_shared_ingress_error validate_passive_overrides_and_inheritance check_dual_transport_selection
do
    cargo test --offline --locked --features epp,ltp,spp,pq --example cfs_bpnode_app \
        "qualification::$case" -- --exact || exit 1
done
```

For fresh acquisition, use a full clone including the older SQLite writer revision, the recorded Rust toolchain with Clippy and matching LLVM tools, cached dependencies, OpenSSL development files, SQLite, build tools, user IPC namespaces, free loopback ports and built C and HDTN trees. Choose a fresh directory outside the checkout with space for multiple Cargo caches.

```bash
unset CARGO_TARGET_DIR RUST_TEST_THREADS DECISION_FILE
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash docs/assurance/remaining-59/rerun.sh /var/tmp/remaining-59-next
```

The [driver](rerun.sh) verifies the pinned archive, runs [qualification](../../npr7150/qualify.sh), [additional builds](supplement.sh), compiler challenges and external tests, and creates a new review. This campaign overlapped independent jobs in private directories and released completed build caches to conserve space. The script runs them sequentially. Raw event counts, timing and LLVM hits may vary.

The default comparison uses the included supplemental platform measurements. For fresh device and Windows results, follow the [WSL and Windows instructions](../primary-gaps/README.md#optional-fresh-wsl-and-windows-measurements) with [this platforms.sh](platforms.sh). Use a fresh review directory containing `source.tar` and `run/`, then run `python3 -B docs/assurance/remaining-59/verify_review.py --rerun REVIEW_DIRECTORY PLATFORM_DIRECTORY`.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
