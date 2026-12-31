<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust unique-cause MC/DC for the 47 pending priority conditions

30 December 2026 · [Measured source 8765181](https://github.com/banderson777/bpsec-bplib-rust/tree/876518109e1515336c3ec5d93aba02ac60739667) · [First review](../unique-cause/README.md) · [Class A and B evidence](../README.md)

For subsequent results see the [14-condition disposition review](../flight-dispositions/README.md). The measurements below describe the preceding campaign.

**33 of the 47 conditions have complete-input pairs in supplemental AlmaLinux tests.** One requires a reversed schedule passed directly to the Rust setter. Excluding that robustness case leaves 32 pairs. Fourteen have no demonstrated pair. The [47-row ledger](pairs.csv) records both outcomes, observed execution paths, full input vectors, fixture names, executable digests and reasons for deferral. No production Rust source, timer, security policy or flight configuration changed.

| Component | Prior pairs | New pairs | Cumulative | Open |
|---|---:|---:|---:|---:|
| [Native cFS BPNode](native.rs) | 64 | 13 including the reversed window | 77 / 78 | 1 |
| [Secure packet service](packet.rs) | 73 | 9 | 82 / 87 | 5 |
| [LTP](recovery.rs) | 55 | 4 | 59 / 61 | 2 |
| [Authenticated endpoint](endpoint.rs) | 29 | 7 | 36 / 42 | 6 |
| Four priority files | 221 | 33 | **254 / 268** | **14** |
| Other files | 305 | 0 | 305 / 393 | 88 |
| Previously short-circuited conditions | 526 | 33 | **559 / 661** | **102** |

The [102-condition follow-up list](remaining.csv) retains every pending identifier. The [primary measurement](audit.csv) reproduced **2,258 of 2,324** independent effects under the original short-circuit rule. Of those, 1,597 already had fully observed operands. The new observations supplement the earlier 526 complete-input demonstrations. They do not increase the primary score, close the [66 separate primary gaps](../flight-mcdc/register.csv) or establish coverage in any particular flight binary. See the [build-specific review](../flight-mcdc/by-build.csv) before applying host results to a mission.

## What the fixtures exercise

* **Clock and contacts.** At a fixed DTN time, an expired bundle is retired when unrouted or owned by the graph scanner. A statically routed bundle stays with its route owner. The exact lifetime boundary is still current. Local delivery rejects a zero creation timestamp without Bundle Age. First-hop availability, a transmitter's ready flag and the command mask are varied independently while the pending frame stays durable. The owner thread takes one complete turn on a bound loopback receiver under automatic and explicit pacing. Separate controls check the primary SPP gate and relay-only alternate gate.
* **Custody.** The native tests present a protected request with transit disabled and enabled, change local and upstream identities to detect loops, and exercise zero and mismatched sender identities. The zero-node input tests the local rejection function directly. It makes no claim that a session with that peer can be negotiated. On loopback TCPCL, data from a downstream-only peer is refused. A configured upstream can send the same ordinary data. Contacts use equal or longer lifetime than the exchange timeout with shutdown inactive.
* **Recovery and transmission.** With a 1,000 ms retry period, the second staged frame launches at 999 ms and stays pending at 1,000 ms. Closing the link suppresses launch. Retiring that record independently suppresses launch. A blackout before SQLite staging leaves both frames unarmed. A separate clock test allows the inclusive age limit and discards at the next tick. The LTP peer observes retransmission of the same partial report, acknowledges it in one case and allows exhaustion in another. The receiver processes cancellation acknowledgment and clears abandoned state. An admitted block survives idle maintenance. An unsolicited repair leaves the new block empty.
* **Endpoint.** The tests distinguish a 16-record flush from a partial final group, enforce the session ID on protected input, reject a malformed saved package, compare receipts against published bytes and synchronize eight files at and one byte above the large-write policy boundary. Each process owns its database and filesystem.

For example, the decision at `secure_epp.rs:1019` checks deadline reached, contact open, staged offer pending and expired discard, with the middle two operands negated by the source. The following complete vectors use values **before** those negations. The outcome is the decision to stop the burst.

| Condition | Continue | Stop | Stop path | Changed input |
|---|---|---|---|---|
| 884.1 | `0110` | `1110` | `1---` | Deadline reached |
| 884.2 | `0110` | `0010` | `00--` | Contact closed |
| 884.3 | `0110` | `0100` | `010-` | Staged tail retired |

The recorder deduplicates identical events within each thread. The fixture separately asserts the launch count and durable state. Event numbers identify witnesses and cannot be used as a transmission count or timing trace.

## Evidence rules and limits

[Tree generation](campaign.py) checks the measured Git archive, expression hashes and operand spans. Both temporary trees contain the same test functions, fixed-clock seam and bounded induct turn. Only the observation tree wraps selected operands and records supplemental inputs. The primary suite uses its original source and instrumentation. [Test cases](cases.py) run as separate processes. Each has a private working directory and an explicit environment. The two builds each use a library test executable and the cFS BPNode and full endpoint example test executables.

[The verifier](verify_pairs.py) first checks actual short-circuit paths and outcomes with the [independent truth model](../flight-mcdc/oracle.py). Every supplemental read that coincides with an actual input must agree. Both observations for a condition must have the same source site, executable name and SHA-256, come from the designated procedure, execute the distinguished operand in opposite directions and differ in that bit alone. The decision must change. A dash is unevaluated. Unknowns cannot earn credit. No complementary observations are assembled across builds.

| Type of evidence | Where it matters | Limitation |
|---|---|---|
| Stable inputs and read-only checks | Files, fixed clocks, environment, identities, route lookups, staged status and contact masks | Private directories and single-owner fixtures exclude concurrent mutations. |
| Non-consuming readiness probe | 945.1 | An extra bounded wait checks the idle socket. This measures successful polling, including timeout. It does not demonstrate packet arrival or bound production latency. |
| Direct preconditions | 884.1–3 and 1814.1–2 | A current dated bundle returns false before discard writes. An absent reply returns false before report handling. Neither skipped operation is invoked. |
| Independent append trial | 1785.1 | A separate empty block executes the identical offset-zero append. The receiver never performs a skipped insert. Credit depends on the reviewed empty-state invariant. |
| Malformed schedule | 89.1 | The safe Rust setter accepts the test inputs. With end zero, a nonzero start is outside the validated cFE schedule domain. Count this pair only in the robustness supplement. |

These are source-level host tests with controlled inputs. They do not show every operand executing in a short-circuited expression. The added readiness wait, extra reads and shadow append have an instrumentation cost. Matching functional assertions and repeat traces provide a check on the test method. An independent reviewer still needs to assess the seams, operand equivalence, qualified tools, executable mapping and project coverage criteria. No waiver, on-target timing claim or Class A/B approval is implied.

## Open decisions

| IDs | Why credit remains open |
|---|---|
| 54.1, 846.1, 849.1 | Null buffers or descriptor arrays paired with otherwise valid positive lengths violate unsafe caller contracts. |
| 838.2, 865.1 | The relay role determines handoff eligibility. An unchanged time already passed the earlier expiry check. The controls show these coupled values. |
| 881.1 | A contact closed before staging. A skipped durable transaction has no recorded result. |
| 1743.1, 1826.1 | A true bitmap entry beyond the accepted scope and a zero-length accepted checkpoint conflict with the receiver invariants under test. |
| 304.1, 373.1, 373.2, 390.1, 392.1, 408.1 | Receipt and digest binding, staging rendezvous, missing package bytes, prior admission and guarded subtraction require separate review. |

The [condition-specific actions](priority_review.py) distinguish missing evidence from a formal infeasibility determination. Review safe input-validation boundaries and transaction ownership before considering a production refactor.

## AlmaLinux qualification results

The [host record](run/toolchain.txt) shows AlmaLinux 10.3 x86-64, SELinux Enforcing, kernel FIPS flag 1, OpenSSL 3.5.10 and Rust 1.100.1. Those settings alone do not verify a process domain or certify a provider.

| Check | Result |
|---|---|
| [Ordinary tests](run/runs.csv) and [identities](run/tests.csv) | Both runs passed all 642 active identities. Each logged 647 successes including five repeat executions. Three doctests, 44 minimal tests, three standalone checks, four CLA builds and [Clippy](run/clippy.csv) with warnings denied passed. |
| [External drivers](run/missions.json) | Five ignored identities passed via HDTN custody, two SQLite upgrade checks, mixed C/Rust EPP and the 20-node TCPCL driver. The network delivered 48 unique 8,192-byte bundles in 12.901 seconds. |
| [Isolated](run/isolated.csv), [faults](run/faults.csv), [endpoint](run/endpoint.csv), [CLI](run/cli-repeats.sha256) and [storage](run/capabilities.csv) | 253 isolated replays, 21 fault trials, four endpoint modes, ten CLI repetitions and twelve database creation and reopen checks passed. |
| [Decision replay](run/decisions.csv) | 74,555 events at 2,038 sites. The decision table matches the pinned assessment byte for byte. |
| [LLVM lines](run/coverage.csv) and [complexity](run/complexity.csv) | 16,555 / 18,597 mapped non-test lines (89.02%). Ten files remain unmeasured. Peak complexity remained 15 across 2,164 functions. |
| [Plain](evidence/plain/cases.csv) and [instrumented](evidence/probe/cases.csv) controls | 34 cases per build, three passes each, **204 successful executions**. The probe produced [108 distinct observations](observations.csv) per pass at 27 sites. All [136 repeat executions](evidence/repeat.csv) matched their respective initial trace bytes. Plain runs generated no recorder events. |

The [qualification replay](check_run.py) checks the exact mapped-line difference against the flight assessment. This run reached the signal send at `src/host_custody.rs:2361`. Relative to the preceding unique-cause run, two closing braces at `examples/support/egress.rs:693,700` were no longer marked covered. The decision counts did not change. The CPU qualification did not rerun the separate GPU, Windows or 114-case interoperability campaigns.

## Verify the published results

Use Python 3.10 or later, a full Git clone containing the tested commit or the exported package with its verified `docs/qualification-3/source.tar`. Run from the Rust repository root. The [manifest](SHA256SUMS) covers the campaign code, raw evidence and ledgers. The [negative controls](test_pairs.py) challenge executable identity, missing and coupled inputs, inconsistent values, illegal execution paths and fabricated transaction success.

```bash
h=docs/assurance/priority-pairs
python3 -B -m unittest discover -s docs/assurance/unique-cause -p test_evidence.py
python3 -B -m unittest discover -s "$h" -p test_pairs.py
```

The second command reconstructs the new trees and checks the primary and supplemental ledgers. The exported package retains the first-pass logs, source and binary digests, raw observations and repetition hashes. Rebuilding executables, generating LLVM data and checking private mission logs require the test environment.

## Run a new measurement

Install the [AlmaLinux prerequisites](../../qualification-91/README.md#reproduce-and-inspect), cache locked Cargo dependencies and enable loopback. Allow disk space for separate builds. The scripts require new output directories. Use the [four mission drivers](../../qualification-3/README.md#external-drivers) separately with the prepared C mission, HDTN and repository history.

```bash
set -euo pipefail
umask 077
h="$PWD/docs/assurance/priority-pairs"
lab=$(mktemp -d /var/tmp/priority-pairs.XXXXXXXX)
bash docs/qualification-3/rerun.sh "$lab/cpu"
python3 -B "$h/cases.py" "$lab/flight"
python3 -B "$h/repeat.py" "$lab/flight" "$lab/repeats"
python3 -B "$h/export.py" "$lab/flight" "$lab/evidence"
cp "$lab/repeats/repeat.csv" "$lab/evidence/repeat.csv"
python3 -B "$h/verify_pairs.py" --replay "$lab/evidence" "$lab/review"
```

The last command scores the new supplemental export in the private directory. It checks the recorded case, site and result counts and fails on drift. Compare the new primary results, independent pairs, residuals and executable identities with the reviewed evidence before accepting a different baseline. Keep binaries until export and repetition checks finish.

Original contributions are available under the [Apache License, Version 2.0](../../../LICENSE).
