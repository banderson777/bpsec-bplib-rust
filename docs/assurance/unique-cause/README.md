<!-- SPDX-License-Identifier: Apache-2.0 -->
# Unique-cause review of the 661 short-circuit conditions

30 December 2026 · [Tested Rust source 8765181](https://github.com/banderson777/bpsec-bplib-rust/tree/876518109e1515336c3ec5d93aba02ac60739667) · [Prior assessment](../flight-mcdc/README.md) · [Class A and B review](../README.md)

The [follow-up on 47 priority conditions](../priority-pairs/README.md) adds 33 supplemental pairs, including one reversed schedule. The figures below describe the first review.

**526 of 661 conditions (79.58%) have a complete-input unique-cause pair in supplemental host testing.** This includes 221 of the 268 conditions in the four priority files. The remaining 135 have [individual review records](review.csv). No production implementation or timer changed. No gap was waived.

| Component | Previously dependent on skipped inputs | Complete-input pairs | Still open |
|---|---:|---:|---:|
| Native cFS BPNode | 78 | 64 | 14 |
| Secure EPP | 87 | 73 | 14 |
| LTP | 61 | 55 | 6 |
| Authenticated endpoint | 42 | 29 | 13 |
| **Priority subtotal** | **268** | **221** | **47** |
| Other candidate files | 393 | 305 | 88 |
| **Total** | **661** | **526** | **135** |

The ordinary probe retained **2,258 of 2,324** under its existing short-circuit rule (97.16%). It still has 1,597 conditions with fully observed operands and the [original 66 gaps](../flight-mcdc/register.csv). Across the two analyses, 1,597 + 526 = **2,123 distinct conditions** have full Boolean input evidence. This leaves **201** without that strength of evidence, including the 135 above and the original 66. These are source-level engineering counts across separate builds. They do not establish an MC/DC percentage for any one flight image.

## Inspect a pair

1. Find a condition in [pairs.csv](pairs.csv). The first number is the zero-based [site](run/sites.csv), the second is the one-based operand. `original_pair` is the earlier projected witness. Compare `inputs_a` and `inputs_b` for exactly one changed bit and check that `result_a` and `result_b` differ.
2. Match `record_a` and `record_b` in [witnesses.csv](witnesses.csv) to see the executed path, snapshot, executable and thread label. A record ID gives the campaign and one-based row in its compressed trace. Use [images.csv](images.csv) to find the executable SHA-256. A thread label can name a worker or the main thread and may be absent. It is not always a test ID.
3. For a skipped operand, inspect the [source bytes](spans.csv) and its [sampling policy](policy.py). A dash means unknown or skipped. Both complete input columns must contain only zeros and ones. `actual` records values evaluated by Rust before logical negation. `snapshot` records the supplemental input values. They must agree wherever both exist.

**Example — LTP 1682.1.** An engine check protects a one-shot session-liveness callback. The [cancellation test](cancel.rs) binds the callback input to true for both observations. With the wrong engine, record `controls-127` has inputs `01`, executed path `0-` and result 0. With the correct engine, `controls-129` has inputs `11`, path `11` and result 1. The test also confirms that the first case never invokes the callback and that only a matching live session sends an acknowledgment. This discharges the engine condition for the controlled callback contract. Other callbacks remain opaque.

## How the evidence was collected

The [instrumenter](prepare.py) builds a new disposable tree from the pinned archive for each campaign. It checks the predicates against their source hashes. A separate Rust grammar locates 1,070 leaf spans in 411 decisions across 51 files. Leaves are observed at the original short-circuit evaluation points. The actual decision supplies the result. A second observation records only approved inputs that can be established without forcing the guarded operation. The return value of the original expression controls the application.

| Campaign | Input records | First qualifying pairs | What changed in the test copy |
|---|---:|---:|---|
| [Survey](survey/inputs.gz) | 19,994 | 430 | Stable local inputs, pure predicates and explicit bounds guards. The first operand is always observed directly. |
| [Focus](focus/inputs.gz) | 2,208 | 68 | [Read-only settings](focus.py), successful optional lookups, prior-report tests, routing roles, resource admission and CLI boundaries. |
| [Controls](controls/inputs.gz) | 704 | 17 | [Pre-mutation observations](controls.py), bound callback, EPP header version, TCPCL extensions and segment length, publication, relay record and memory limits. |
| [Settings](settings/inputs.gz) | 22 | 11 | [Sixteen fresh processes](settings/directed.csv) with explicit environments for route selection, custody, admission, ingress, egress, PAUSE, extension numbering and SQLite writer waits. |

Both full instrumented runs matched the original 647 test identities and the four endpoint scenarios. The controls campaign targeted the library and the two cFE examples. The settings campaign recorded the exact event range for each process. Counting follows the table order and credits each condition once.

The [recorder](recorder.rs) saves the outcome, actual evaluations and sampled inputs separately. For set insertion, for example, prior membership establishes whether adding the item would be new. The recorder never performs a second insertion. Fallible reads without a result and guarded reads without a valid extent remain unknown. Sampling is restricted to reviewed expressions in this revision. Configuration inputs assume stable process settings during a decision. The controls for next hops use the static configuration only when a dynamic route table is absent. New or changed expressions require a new review.

The [scorer](score.py) checks each event against the [independent truth-table evaluator](../flight-mcdc/oracle.py). A complete input must project to the exact observed path and outcome. For credit, the condition under test must actually execute both ways. Both records must come from the same campaign, the same source site and the same executable. The two complete Boolean input vectors must differ in the selected bit alone and change the decision. The checker never fills a missing value from a compatible truth table. It retains five cross-executable candidates without awarding credit. The [review generator](review_cases.py) independently checks the selected witnesses and accounts for each open condition.

### What remains

* **130** lack a qualifying pair in the collected data. **Five** more have full input pairs only across different executables. The [review list](review.csv) binds all 135 conditions to their source digest, reason and proposed next action.
* The six remaining LTP conditions concern the bitmap scan boundary (1743.1), live timeout (1771.1), a mutating insert (1785.1), expiry and report retries (1814.1 and 1814.2), and block completion (1826.1). A controlled clock and synchronized report state would address the timing cases. Do not read outside the bitmap or perform a skipped insert.
* Some outcomes are coupled. For example, an EPP one-byte header fixes the total length. Other conditions guard live sockets, cryptographic provider use, storage commits or pointer validity. No absence of evidence is treated as proof of infeasibility.
* These are test-only observations of Boolean inputs. Additional reads, allocation, logging, compiler settings and scheduling can affect execution. Test identities and matched outcomes do not establish target timing, object-code equivalence, safety allocation, independent organizational approval or tool accreditation. Use the [flight build worksheet](../flight-mcdc/README.md#find-a-build-and-review-its-66-conditions) and review the selected image before allocating credit.

## AlmaLinux qualification

[AlmaLinux 10.3](run/toolchain.txt) reported SELinux Enforcing, kernel FIPS flag 1, OpenSSL 3.5.10 and Rust 1.100.1. These host observations do not certify the cryptographic module or establish process confinement.

| Check | Result |
|---|---|
| [Two ordinary runs](run/runs.csv), LLVM and primary probe | [642 active identities](run/tests.csv) passed. Five ignored identities ran separately. Each ordinary run logged 647 successes including five repeats. Three doctests, 44 minimal tests, three plain standalone checks, four isolated CLA builds and [Clippy](run/clippy.csv) with warnings denied passed. |
| [External drivers](run/missions.json) | HDTN delivered both bundles and drained, two SQLite migrations passed, mixed C/Rust EPP passed in four roles. The 20-node TCPCL test delivered 48 unique 8,192-byte bundles in 12.816 seconds with no rejected or outstanding deliveries. |
| [Isolated](run/isolated.csv), [fault](run/faults.csv), [endpoint](run/endpoint.csv) and [CLI](run/cli-repeats.sha256) | 253 isolated replays, 21 fault trials, four endpoint scenarios and ten CLI repetitions passed. [Database checks](run/capabilities.csv) passed on 12 creations and reopens. |
| [Decision replay](audit.csv) | 74,534 primary records across 2,038 sites. The [decision table](run/decisions.csv) matched the previous table byte for byte. [480 interface vectors](run/mcdc_vectors.csv) still support 106 conditions across 27 decisions. They overlap the measured population. |
| [LLVM lines](run/coverage.csv) and [complexity](run/complexity.csv) | 16,556 of 18,597 mapped non-test lines (89.03%). Ten files remain unmapped. The maximum complexity score remained 15 across 2,164 functions. |

Two differences were investigated. The historical verifier pins the prior LLVM count of 16,554. This run additionally covered closing braces at lines 693 and 700 of `examples/support/egress.rs`. The new verifier checks exactly those differences, with no lost lines. There was no corresponding change in decision coverage. In the first settings trial, invalid TCPCL timeout input returned before the instrumented site 240. Adding site 239 to the test copy and rerunning the entire settings campaign confirmed the earlier rejection. The verifier requires 239 alone for that case and 239 followed by 240 for the valid and invalid CCS controls.

This suite reran the AlmaLinux CPU qualification and external drivers. It reused previous same-source GPU and Windows traces for the historical comparison. There was no new device, flight hardware or 114-case interoperability campaign.

## Reproduce or audit

From the reporting repository root, use Python 3.10 or newer with a full Git clone containing the measured commit or an extracted package with the verified archive in `docs/qualification-3/source.tar`. The [verifier](verify.py) checks the source digest, reconstructs the four instrumented trees, checks log identities, replays the primary and supplemental observations, scores the 22,928 new events and verifies [the package manifest](SHA256SUMS). The [11 assessment tests](test_evidence.py) include negative controls for missing values, inconsistent samples, changed results, coupled inputs and crossing executable or campaign boundaries.

```bash
h=docs/assurance/unique-cause
python3 "$h/verify.py"
python3 -m unittest discover -s "$h" -p test_evidence.py
```

For fresh measurement, install the [AlmaLinux prerequisites](../../qualification-91/README.md#reproduce-and-inspect) and cache the locked Cargo dependencies. Use a private directory, loopback networking, matching LLVM tools and sufficient room for multiple separate builds. The scripts require unused output paths. Run the [external drivers](../../qualification-3/README.md#external-drivers) separately with the prepared C mission, HDTN and Git history. Preserve the generated test binaries through the identity check.

```bash
set -euo pipefail
h="$PWD/docs/assurance/unique-cause"
lab=$(mktemp -d /var/tmp/short-circuit.XXXXXXXX)
bash docs/qualification-3/rerun.sh "$lab/cpu"
bash "$h/run.sh" "$lab/survey"
bash "$h/run.sh" "$lab/focus" focus
bash "$h/controls.sh" "$lab/controls"
python3 "$h/settings_run.py" "$lab/settings"
python3 "$h/identity.py" "$lab" "$lab/images.csv"
python3 "$h/score.py" "$lab" "$lab"/{survey,focus,controls,settings}/inputs.gz
```

Inspect the new `pairs.csv` and decoded `observations.csv` in the private directory. Recheck binary identities, thread labels, site hashes, fixture results and complete pairs before accepting a new baseline. Thread order, path names and record indices may differ. To regenerate [operand spans](spans.csv), use [spans.py](spans.py) with `tree-sitter==0.23.2` and `tree-sitter-rust==0.23.2` and give it a new output file. Compare the output to the pinned file byte for byte. The saved grammar pass ran on Ubuntu WSL.

Original contributions are available under the [Apache License, Version 2.0](../../../LICENSE).
