<!-- SPDX-License-Identifier: Apache-2.0 -->
# Clockless custody expiry after a handoff

The [subsequent 66-condition assessment](../primary-gaps/README.md) reports the measurements and build-specific dispositions for 1637ce8. This page retains its original baseline.

31 December 2026 · [Qualified Rust source 1ba5ee5](https://github.com/banderson777/bpsec-bplib-rust/tree/1ba5ee54496b2f49f4a7848ac95b8f9b0517b668) · [Original finding](../flight-dispositions/README.md#same-tick-expiry-finding) · [Test register](traces.csv)

**Resolved for the tested protected LTP and direct EPP relay paths.** A handoff made a 13 ms old bundle effectively 2,013 ms old without advancing the clock. The original relay called the transmit callback despite a 1,000 ms lifetime. The corrected relay discarded the bundle before arming a retry or calling the transport. A still-current relay bundle went out with the corrected Bundle Age. The one-second retry interval is unchanged.

## What went wrong

For a clockless bundle the [lifetime calculation](../../../examples/cfs_bpnode_app.rs#L360) adds local residence to the incoming Bundle Age. The [handoff transaction](../../../src/host_custody.rs#L2211) preserves the **earliest** receipt time for a duplicate identity. The relay could select a frame at 70,000 ms, then wait behind a handoff that moved the recorded receipt from 70,000 to 68,000 ms. The previous guard skipped its second check if the DTN clock still read 70,000 ms. The relay had also prepared the wire image before the wait.

[The offer path](../../../examples/support/secure_epp.rs#L706) now checks eligibility and local custody policy first. Source encryption stays outside the writer queue. After acquiring its turn the worker samples the clock, rechecks expiry unconditionally and prepares the opaque relay image using the reconciled baseline and that clock sample. It checks size and contact, then arms custody under the same turn. It releases the writer before transport I/O. [Handoff selection](../../../examples/support/egress.rs#L380) uses that writer for both protected relay transports. LTP pacing and the 100 ms acquisition budget are unchanged.

The scope is a managed node with its own database and cooperating workers. The process-local queue cannot serialize an independent process writing directly into the same database. The expiry decision applies at the final check before arming. It cannot recall a frame already admitted to a transport.

## Regression evidence

[T647](../../../examples/support/secure_epp_tests.rs#L2123) holds the outbox turn until the real offer worker queues behind it. The holder commits a staged inbox handoff using a second connection before releasing the worker. Only the clock input is controlled. A callback captures the image locally, checks that the writer is free and counts offers. Each successful image must have the expected Bundle Age and decrypt to the original payload. No expired test image needs to be transmitted on the network.

| Scenario | Receipt, ms | Final clock, ms | Effective age, ms | Expected and observed |
|---|---:|---:|---:|---|
| Same tick, LTP and direct EPP | 68,000 | 70,000 | 2,013 | Discarded, zero offers |
| Clock advances 1 ms, LTP | 68,000 | 70,001 | 2,014 | Discarded, zero offers |
| No change, LTP | 70,000 | 70,000 | 13 | Offered once |
| Exact lifetime, both transports | 69,013 | 70,000 | 1,000 | Offered once |
| One millisecond over, LTP | 69,012 | 70,000 | 1,001 | Discarded, zero offers |
| Earlier receipt, still current, LTP | 69,500 | 70,000 | 513 | Offered once with 513 ms on wire |
| Clock unavailable, LTP | 70,000 | Unavailable | Unknown | Error, retained unarmed |

After reopening SQLite, expired frames must be absent from pending work with zero retry and peer rows. Current frames must retain exactly one retry and one peer, remain ineligible at 999 ms and become eligible at 1,000 ms. A missing clock retains pending work with neither row. The [30 separate executions](outcomes.csv) comprise three repetitions of nine T647 scenarios and one [T648](../../../examples/support/egress.rs#L1299) selector test. Each execution has an [executable hash and event count](run/trials.csv). Age and offer counts in the table are fixture expectations enforced by assertions, while the branch observations come from the [raw events](run/custody.gz).

## Decision requalification

The [independent truth-table replay](audit.csv) and the repository scorer agreed on 76,382 events at 2,038 sites. The [primary coverage](independence.csv) is **2,258 of 2,324 candidate conditions (97.16%)**. Of these, 1,597 have complete observed operands and 661 use short-circuit reasoning. The [crosswalk](crosswalk.csv) verifies the scope, expression hash, kind, shape and previously demonstrated operands at 2,035 retained sites, including 258 with changed numbers. The totals stayed constant because three retired decisions and three new ones each account for four conditions.

| Previous site on 8765181 | Disposition on 1ba5ee5 | Evidence |
|---|---|---|
| 610, LTP-only handoff | 605 selects LTP or direct relay. 611 uses the selection. | T648 supplies 00, 01 and 10. T467 exercises both dispatch outcomes on its signed chain. |
| 864, optional writer turn | Retired. A protected offer always takes its turn. | T647 verifies queue ordering and lock release before I/O. |
| 865.1 and 865.2, clock change and expiry | Retired the clock-change gate. New 864 directly evaluates expiry. | T647 at a fixed clock with 1,000 and 1,001 ms age gives 0 and 1. |
| 861, initial expiry, and 863, image size | 862 and 865 respectively | Both outcomes of each guard persist in the primary trace. |

For site 605, T648 changes only the LTP input between 00 and 10, and only the direct input between 00 and 01. The probe correctly records 10 as `1-` because the right operand is skipped. The checker binds that input to the actual test tuple and preserves the raw short-circuit classification. All four new conditions have witnesses. [Procedure attribution](procedures.csv) lists the isolated tests that saw each affected path. Two [additional controls](run/controls.gz) bind earlier expiry and invalid custody administration to T408 and size rejection to T452. Every primary path listed for the 11 reviewed sites has at least one named procedure. [Raw primary paths](run/decisions.csv) remain authoritative for that score.

[66 conditions](gaps.csv) remain open on the primary CPU build. Separate Linux configurations cover 19 of them. The other 47 belong to Windows, CUDA or accelerator configurations outside this run. No separate build increases the primary score. The [prior unique-cause review](../flight-dispositions/README.md) and its 567 supplemental pairs apply to 8765181. No cross-revision transfer of that credit or claim of flight certification is made here.

## AlmaLinux qualification

[AlmaLinux 10.3 x86-64](run/toolchain.txt), SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1, LLVM 23.1.5. These are host observations. They do not establish FIPS validation of an application or a specific SELinux domain for every test.

| Check | Result |
|---|---|
| [Two workspace runs](run/runs.csv) with default features plus `epp,ltp,spp,pq` | 644 distinct active tests, 649 passing executions per run because five tests ran twice. All 649 distinct procedures including five ignored cases have [source and requirement links](traces.csv). |
| [External drivers](run/missions.json) | HDTN custody drained after restart, both old SQLite WAL tests recovered, mixed C/Rust EPP passed, and all 48 payloads matched their digests across 20 TCPCL nodes with zero outstanding. |
| Documentation, minimal library, standalone and CLA builds | 3 doc and 44 minimal tests passed. [Four feature checks and standalone tests](run/extra.sha256) and [ten CLI replay/drain runs](run/cli-repeats.sha256) passed. |
| [Fault cases](run/faults.csv) and [endpoint runs](run/endpoint.csv) | 21/21 fault trials. Serial, pipeline, post-quantum restart and acknowledgement reset each returned 18 receipts for 18 records and reached EOF. |
| [Isolated procedures](run/isolated.csv) and [interface vectors](run/mcdc.csv) | 256 procedure runs. 480 complete inputs demonstrated 106 conditions across 27 scoped decisions. |
| [Separate CPU builds](gaps.csv) | Reduced, plain dispatch, injected boundaries, STCP and TCPCL cFE entry points. All [12 database creation and reopen cases](run/capabilities.csv) passed integrity checks. |
| [Static analysis](run/complexity.csv) | Clippy with warnings denied passed. Maximum score 15 across 2,165 entries. Selection scored 6, preparation 10 and the writer path 15. |
| [LLVM line coverage](run/coverage.csv) | 16,589 of 18,631 lines (89.04%) across 79 files. |

The offer region still has three unhit line records. Line 749 rejects an invalid role/key combination, 794 constructs the budget exhaustion error and 813 closes a fallible arm call. The successful open path in egress also leaves its open-failure return at line 414 unhit. In unchanged code, the LTP session counter retry at line 202 was unhit this time and the cFS worker line 3231 was hit. These line counts and the Boolean independence measurements have different scopes.

An initial local run reused a previously instrumented build directory and failed three chain tests. A fresh target passed all 191 active cFS tests, including the new cases. The intermediate fix `0c6f628` scored 27 on the complexity screen. Selection and preparation were split out and the entire AlmaLinux acquisition was repeated on `1ba5ee5`. Only the latter run contributes to these figures.

## Reproduce or review

Run these commands at the repository root. A full Git clone or the packaged offline source archives are enough for evidence review with Python 3.11 or newer. The verifier regenerates the primary report from raw events, checks every effect against the independent truth table, matches the trace register, verifies the isolated paths and checks [file digests](SHA256SUMS). The negative controls reject a stale offer, a lost boundary, missing trials, mixed executables, invented evaluations and mismatched site identities.

```bash
python3 -B docs/assurance/custody-expiry/verify.py
python3 -B -m unittest discover -s docs/assurance/custody-expiry -p test_expiry.py
```

To rerun the two new Rust tests on this source, use a new Cargo target directory. The first command runs nine scenarios in separate processes with private stores.

```bash
export CARGO_TARGET_DIR="$(mktemp -d)"
cargo test --locked --features epp,ltp,spp,pq --example cfs_bpnode_app \
  secure_epp::tests::qualification::recheck_age_at_writer_turn -- --exact
cargo test --locked --features epp,ltp,spp,pq --example cfs_bpnode_app \
  egress::resilience_checks::packet_handoff_writer_selection -- --exact
```

For a fresh AlmaLinux run use a full clone including the old [SQLite writer](https://github.com/banderson777/bpsec-bplib-rust/tree/6660fa6ae274ddd0d39721c9a63a6214520962a7). Install Clippy and the matching Rust LLVM tools. Prepare the offline Cargo cache for both lockfiles and the analyzer, the C toolchain, Python, IPC namespaces and the native C mission and HDTN builds. Load their normal executable and library search paths. Reserve a fresh output directory outside the checkout, sufficient build space for multiple Cargo targets and free local test ports. Unset any target override from a previous run.

```bash
unset CARGO_TARGET_DIR
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash docs/assurance/custody-expiry/rerun.sh /var/tmp/custody-recheck-next
```

[The runner](rerun.sh) checks the Git archive SHA-256, runs the [primary suite](../../npr7150/qualify.sh), exercises [separate configurations](supplement.sh), then runs the four mission drivers in another copy. The measured campaign ran those drivers concurrently with the primary run in a separate directory. T408 and T452 ran after the other custody trials using the same executable while the last configuration tests finished. The replay script runs them sequentially for easier diagnosis. It stores fresh public ledgers in `run/` and derived review tables in `review/` below the requested directory. Event frequencies, log hashes and line hits can vary by schedule. Keep the original directory private because it also contains transient stores and diagnostic logs.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
