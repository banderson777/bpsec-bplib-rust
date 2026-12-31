<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust MC/DC dispositions for the last 14 priority conditions

30 December 2026 · [Source 8765181](https://github.com/banderson777/bpsec-bplib-rust/tree/876518109e1515336c3ec5d93aba02ac60739667) · [Previous ledger](../priority-pairs/pairs.csv) · [Class A and B review](../README.md)

**Eight additional supplemental unique-cause pairs were observed.** Six use fault injection. The other two exercise a delayed handoff and a controlled transaction on a duplicate queue. Six conditions remain unpaired. Each has an engineering disposition of infeasible within a stated input domain. All remain in the denominator. No approval or waiver has been issued.

**Follow-up** — [Source 1ba5ee5 and new evidence](../custody-expiry/README.md) resolve the clockless relay defect on the tested CPU profile. This report preserves the original measurements and decision numbers for 8765181.

**Finding on 8765181** — an earlier receipt time restored during a relay handoff made a clockless bundle expire within one clock tick. The offer callback still ran. A passing characterization test means the behavior was reproduced. It does not resolve the finding.

| Component | Prior supplemental pairs | Additional pairs | Total | Unpaired |
|---|---:|---:|---:|---:|
| Native cFS BPNode | 77 | 0 | 77 / 78 | 1 |
| Secure packet service | 82 | 2 | 84 / 87 | 3 |
| LTP | 59 | 2 | 61 / 61 | 0 |
| Standalone authenticated endpoint | 36 | 4 | 40 / 42 | 2 |
| Four priority files | 254 | 8 | **262 / 268** | **6** |
| All previously short-circuited conditions | 559 | 8 | **567 / 661** | **94** |

The [94 unpaired entries](remaining.csv) include 88 outside the priority files. The [primary run](audit.csv) again paired **2,258 of 2,324** conditions under the original short-circuit criterion. Its 1,597 fully observed conditions, 661 dependent on skipped inputs and [66 separate gaps](../flight-mcdc/register.csv) retain their original classifications. The cumulative supplemental count includes previous robustness tests and the new injected states. It cannot establish a score for an individual flight image.

## Same-tick expiry finding

At [secure_epp.rs:739](https://github.com/banderson777/bpsec-bplib-rust/blob/876518109e1515336c3ec5d93aba02ac60739667/examples/support/secure_epp.rs#L739), the relay rechecks expiry only when its DTN clock reading changed. The first lifetime check precedes image preparation and the writer turn. During the intervening handoff, [the queue keeps the earlier receipt time](../../../src/host_custody.rs#L2211). For bundles with a zero creation timestamp, [age depends on that receipt time](../../../examples/cfs_bpnode_app.rs#L377). The bundle can age even when the DTN clock stays on the same tick.

The [test](packet.rs) uses a protected bundle with 13 ms of Bundle Age, 1,000 ms lifetime and a receipt at 70,000 ms. It interposes the normal relay handoff after image preparation. The replay supplies a receipt at 68,000 ms for the identical frame. The test writes the two baseline timestamps only to fresh private databases. It uses the implementation's handoff and writer coordination to reconcile them.

| Handoff | Final clock (ms) | Age (ms) | Expired | Offer callback |
|---|---:|---:|---|---|
| None | 70,000 | 13 | No | Yes |
| Earlier receipt | 70,000 | 2,013 | Yes | **Yes** |
| Earlier receipt | 70,001 | 2,014 | Yes | No |

Both [fixture-only](evidence/plain/logs.json) and [instrumented](evidence/probe/logs.json) runs reproduced the three observations. The callback only counted calls. No expired frame went onto a network. The forced ordering shows the effect at the component boundary. Its frequency and reachability in a deployed mission schedule remain unmeasured.

**Original disposition for 865.1 on 8765181** — keep this finding open for the clockless relay profile. The earlier assumption of a stable baseline across writer entry is insufficient. Before release, demonstrate that the selected workflow excludes the interleaving or revalidate the effective age after writer acquisition whenever the receipt baseline can change. Require both expired controls to suppress transmission and the current control to retain its offer. Rebaseline any changed decision. This campaign preserves the measured production source.

## Engineering dispositions

The [register](dispositions.csv) binds every condition to a file, source line, predicate digest, required vector pair, input domain, rationale, source references, reopening rule and review status. The [Boolean enumeration](domain.csv) includes all 72 vectors across 13 decisions. The [review code](ruling.py) enumerates opposite-result pairs where only the target input changes and the target executes both ways. Exactly one abstract pair exists per condition. It then tests both vectors against the declared constraints.

The enumeration establishes the consequence of each stated constraint. The constraints themselves come from source and caller review and require independent confirmation. A surviving vector is a candidate. Only measured same-executable witnesses earn supplemental credit.

### Six infeasible within their stated domains

Vectors use unnegated operands in source order. A dash in an execution path means the operand was skipped.

| ID | Required vectors | Constraint and test |
|---|---|---|
| 54.1 | `01 / 11` | A null source buffer cannot provide a positive readable byte count under the unsafe caller contract. |
| 846.1 | `011 / 111` | A null descriptor array cannot supply an in-range positive count of aligned descriptors. |
| 849.1 | `01 / 11` | A null payload cannot name a borrowed, positive-length record. |
| 390.1 | `01 / 11` | In a stable single-writer directory, an absent package has no bytes for an unequal comparison. A read error supplies no Boolean result. Reopen for concurrent writers. |
| 408.1 | `00 / 10` | At count zero, checked subtraction has no value. Wrapping on x86-64 gives a result above the 32-bit limit. Neither yields the required false comparison. Reopen for 32-bit targets. |
| 838.2 | `1000 / 1100` | A non-relay returns zero handoff time or a configuration error. Positive handoff time with relay disabled cannot be selected. |

The [fixture generator](bounds.py) extracts the first four expressions from pinned bytes into safe standalone checks. No invalid pointer reaches an unsafe entry point. These copies have no recorder and earn no original-site credit. The remaining tests exercise the original count parser and handoff policy. The role controls include a short retry configuration solely to check the disabled handoff path.

### Eight supplemental pairs

| ID | Evidence and limit |
|---|---|
| 304.1 | Change the retained receipt ID after releasing a control frame, leaving its digest intact. The restart validator rejects it. This is a storage metadata fault. Nominal feasibility remains unresolved. |
| 373.1, 373.2 | Prequeue one release in the actual one-slot channel before supplying the only group. Vary receiver loss and the admission result separately. An ordered publisher cannot send this premature token. |
| 392.1 | Supply a conflicting frame directly to the publisher and independently confirm refusal on a duplicate store. A missing predecessor prevents EOF publication and ACK. Normal pipeline admission excludes the inconsistent group. |
| 865.1 | Change the clock by one millisecond with the earlier receipt held fixed. Check discard on an independent store with the same frame and recovered baseline. See the open finding above. |
| 881.1 | Close contact just before staging or leave it open. An independent empty store accepts the identical group, peer, protected images and deadlines with remaining writer budget. The original closed outduct remains unarmed. The result is limited to uncontended fresh queues. |
| 1743.1 | Inject a stale bit at the scope boundary inside allocated storage. The claim stays bounded. Accepted extents cannot populate that bit in the normal receiver. |
| 1826.1 | Present a previously created receipt to a reset block slot. No empty payload is admitted. A separate real decode rejects a zero-length checkpoint. Normal processing inserts nonempty data before responding. |

Five injected-state pairs are also infeasible under the stated normal protocol or receiver invariants. These five plus the six unpaired cases make eleven domain-limited determinations. The remaining three are the metadata fault with unresolved nominal reachability, the interleaving finding and the staging experiment. The [eight witnesses](witnesses.csv) reference the [25 recorded events](observations.csv). The changed operand must execute both ways. All other Boolean inputs must be known and unchanged. Actual and supplemental values must agree whenever both are present. Probes do not replay skipped writes against the original store.

## Build applicability and review

The [selection table](build-scope.csv) maps 14 conditions to the [186 previously checked native Linux cFE build selections](../flight-mcdc/builds.csv). The 2,604 assignments are source-level screening. This campaign did not rebuild every selection. An operator must verify the mission configuration, actual linked objects, command policy and target tests.

| Screening result | Assignments | Review action |
|---|---:|---|
| `native-review` | 186 | Confirm the source admission contract at the cFE boundary. |
| `endpoint-only` | 1,116 | Verify the standalone application is excluded or qualify it separately. |
| `feature-off` | 342 | Confirm the disabled module in the release link map. |
| `check-ltp-role` | 288 | Shared packet code can be compiled with EPP. Check actual role selection and reliable transport gates. |
| `ltp-review` | 672 | Check LTP, storage policy, packet configuration and fault assumptions on target. |

Use [worksheet.py](worksheet.py) to issue an unsigned sheet for a selected build. Complete the image digest, safety and requirements links, hazard analysis, independent review and authorized decision separately. The original [66-condition review](../flight-mcdc/README.md) remains applicable.

## AlmaLinux qualification

[AlmaLinux 10.3 x86-64](run/toolchain.txt) reported SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1 and OpenSSL 3.5.10. Host settings do not demonstrate process confinement or provider certification.

| Check | Result |
|---|---|
| [Ordinary suites](run/runs.csv), [identities](run/tests.csv) and [Clippy](run/clippy.csv) | Both runs passed 642 active identities, with 647 successful executions in each including repeats. Three doctests, 44 minimal tests, three standalone checks, four CLA builds and Clippy with warnings denied passed. |
| [External drivers](run/missions.json) | All five ignored identities passed through HDTN custody, two SQLite upgrades, mixed C/Rust EPP and the 20-node TCPCL driver. The network delivered 48 unique 8,192-byte bundles in 12.908 seconds. |
| [Isolation](run/isolated.csv), [faults](run/faults.csv), [endpoints](run/endpoint.csv) and [storage](run/capabilities.csv) | 253 isolated replays, 21 fault trials, four endpoint scenarios, ten CLI repetitions and twelve database creation and reopen checks passed. |
| [Primary decision replay](run/decisions.csv) | 74,683 observations over 2,038 sites. The accepted decision table is byte-identical to the preceding one. |
| [LLVM coverage](run/coverage.csv) | 16,556 of 18,597 mapped non-test lines (89.03%). Ten files remain unmeasured. Compared with the previous priority run, newly marked lines were egress.rs 693 and 700 and ltp.rs 202. Lines 3231 in cfs_bpnode_app.rs and 2361 in host_custody.rs were no longer marked. |
| [Fixture-only](evidence/plain/cases.csv), [probe](evidence/probe/cases.csv) and [repetitions](evidence/repeat.csv) | 24 cases in two builds, three passes each. All 144 executions reproduced the expected observations, including the expiry discrepancy. All 96 repetitions matched their initial event bytes. |

The [first LLVM attempt](run/llvm-attempts.csv) stopped on T603 with `AddrInUse`. The test drops its ephemeral port reservation before the verification listener binds. The competing owner was not identified. A new complete instrumented run used fresh profiles. The first [decision pass](run/probe-attempts.csv) interleaved two TCPCL test names and success messages on one line. The collector rejected that log. The full replacement pass satisfied the unchanged identity check. No rejected observations or profiles entered the accepted totals.

## Reproduce

Verify the saved campaign from the Rust root using Python 3.10 or newer and a full Git clone with the measured commit, or the exported package containing the verified `docs/qualification-3/source.tar`. The [manifest](SHA256SUMS) covers the evidence and generators. The [tests](test_flight.py) check the enumerated domains, invalid observations, binary identity, repeated traces, review templates and the primary replay.

```bash
h=docs/assurance/flight-dispositions
python3 -B -m unittest discover -s "$h" -p test_flight.py
python3 -B "$h/worksheet.py" compact-010000 A ./compact-010000-review.csv
```

For fresh measurements follow the [CPU prerequisites](../../qualification-91/README.md#reproduce-and-inspect) and [external driver setup](../../qualification-3/README.md#external-drivers). Cache the locked Cargo dependencies first. Use fresh private directories, loopback networking and separate build space. The historical CPU runner verifies the archive digest. The supplemental runner adds test seams only in its private trees.

```bash
set -euo pipefail
umask 077
h="$PWD/docs/assurance/flight-dispositions"
lab=$(mktemp -d /var/tmp/flight-dispositions.XXXXXXXX)
bash docs/qualification-3/rerun.sh "$lab/cpu"
python3 -B "$h/directed.py" "$lab/flight"
python3 -B "$h/repeat.py" "$lab/flight" "$lab/repeats"
python3 -B "$h/export.py" "$lab/flight" "$lab/evidence"
cp "$lab/repeats/repeat.csv" "$lab/evidence/repeat.csv"
python3 -B "$h/verify_flight.py" --replay "$lab/evidence" "$lab/review"
```

The last command checks only the new supplemental export. Review a changed event count, witness, finding or source digest before replacing a baseline. All new work is available under the [Apache License, Version 2.0](../../../LICENSE).
