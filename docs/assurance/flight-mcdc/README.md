<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust flight build MC/DC dispositions and instrumentation assessment

The [subsequent 66-condition assessment](../primary-gaps/README.md) reports the measurements and build-specific dispositions for 1637ce8. This page retains its original baseline.

30 December 2026 · [Source 8765181](https://github.com/banderson777/bpsec-bplib-rust/tree/876518109e1515336c3ec5d93aba02ac60739667) · [Qualification history](../../qualification-3/README.md) · [Class A–D register](../README.md)

**Engineering decision** — retain the source probe for regression analysis. Withhold acceptance as the sole basis for flight qualification. All 66 gaps have proposed dispositions for each of the 186 native Linux cFE BPNode selections. No exceptions have been approved. No flight source changed.

The new AlmaLinux run reproduced **2,258 of 2,324 candidate conditions (97.16%)** under the existing short-circuit rule. That denominator belongs to a workspace test build. It cannot be assigned to any individual flight module. A separate scoring method confirmed the pairs and identified **661** that need further justification about unevaluated operands. The report distinguishes these from the 66 without a primary pair. Neither group has been removed from the denominator.

The [follow-up unique-cause review](../unique-cause/README.md) found supplemental full-input evidence for 526 of these 661 conditions. It preserves the original measurement and all per-build dispositions.

## Find a build and review its 66 conditions

1. Find the selected row in [builds.csv](builds.csv). Read the six digits from left to right as **STCP, TCPCL, LTP, EPP, SPP, PAUSE**. One enables the switch. For example, `compact-010000` selects compact TCPCL without PAUSE.
2. Read the proposed counts in [by-build.csv](by-build.csv). Filter [dispositions.csv](dispositions.csv) by `selection` and join `condition` to [register.csv](register.csv) for the source, expression digest, supporting build, pair, risk and test criterion. Join `disposition` to `code` in [actions.csv](actions.csv) for the rationale and required evidence. Condition IDs use the zero-based site and one-based operand in [sites.csv](run/sites.csv) for this revision only.
3. Verify the package and issue a new worksheet outside the evidence tree. Substitute the release selection and project-assigned class A or B. The command refuses an existing output file.

```bash
h=docs/assurance/flight-mcdc
python3 "$h/assess.py"
python3 -m unittest discover -s "$h" -p test_assessment.py
python3 "$h/review.py" compact-010000 A ./compact-010000-class-A.csv
```

4. Bind the worksheet to the authorized mission configuration, actual image digest, target, toolchain, safety allocation, requirements and hazards. The reference module hash is populated only for a linked example. Record the verification procedure, observations, applicability, justification, residual risk, tool approval, reviewer independence and approval references under project configuration control. Use an approved deviation process for any applicable shortfall. Reopen affected entries on changes to requirements, source, features, linking, compiler, platform or measurement tools.

### Build scope

No approved mission inventory or safety allocation accompanied this review. The inventory therefore covers the Linux `cfs_bpnode_app` target in [Makefile.cfs](../../../examples/Makefile.cfs). There are 31 nonempty CLA combinations, two PAUSE settings and three profiles (`dev`, `release`, `compact`). SPP pulls in EPP, so 62 switch selections reduce to 46 distinct feature sets per profile. [The build checker](builds.py) compared all 186 make dry runs with an independent feature model. Locked, offline Cargo checks passed for all **138 distinct configurations**, with zero warnings. Each row includes the resolved features and compiler log digest.

[Three representative native modules](modules.csv) linked against a prepared Linux cFE simulation build. Each exported `RustBpNode_AppMain`. Their hashes, sizes and native flag digest are retained. The default `dev-110001`, all-enabled `release-111111` and TCPCL-only `compact-010000` modules were linked for inspection. They were not launched as flight images. The other selections have compile checks only. A different target OS, optional GPU or other Cargo overrides, separate command-line programs, other cFE apps or project-specific build recipes require a fresh inventory and analysis.

### Engineering dispositions

Each selection has **59 provisional exclusions** and **seven native decisions or operands** to evaluate. The 59 consist of 29 conditions in other executables or lab adapters, 28 behind GPU feature gates (7 software provider, 15 batch, 6 combined) and 2 Windows-only relay store conditions. Review the actual link map, compiler configuration, deployed executables and dependencies before accepting any exclusion. Reopen a condition wherever its code is delivered.

| Available stream transports | Selections | Common exclusions | Other feature gates | Fixed result | Earlier guard | Target test | Fault test |
|---|---:|---:|---:|---:|---:|---:|---:|
| Neither | 42 | 59 | 2 | 1 refuse | 0 | 3 | 1 |
| STCP only | 48 | 59 | 0 | 0 | 0 | 4 | 3 |
| TCPCL only | 48 | 59 | 1 | 0 | 2 | 1 | 3 |
| Both | 48 | 59 | 1 | 1 accept | 2 | 0 | 3 |

Each row after the selection count sums to 66 **per selection**. Packet CLAs may be present in any row. Of 12,276 assignments, 366 require target tests and 474 require fault tests. The remaining assignments still require evidence for exclusion, deactivation or guard ordering. Treat missing requirements and possible dead code as separate investigations. Absence of a pair alone establishes neither.

| Native site | Proposed disposition and required behavior |
|---|---|
| 76.1 | All builds need a controlled concurrency check. Retire the pending frame after the first read but before claiming it. Verify no duplicate discard or publication. |
| 238.1 | With TCPCL disabled, reject an orphan TLS setting before listener startup. With TCPCL enabled, confirm the disabled-transport check is excluded and the active TLS validator runs. |
| 240.1 and 240.3 | Accept 32 bundles and 4,294,967,295 ms. Reject 33 bundles or 4,294,967,296 ms separately. Without TCPCL verify the refusal at 240. With TCPCL, `ingress_limits()` at 239 reads both limits first. Verify stable inputs across both reads before claiming that the later error branches are unreachable. Investigate redundant validation or mutable configuration. |
| 243.1 | Hold packet ingress off. Toggle valid TCPCL identities versus no identities. The stream guard accepts both choices with both transports, refuses both with neither, and distinguishes them with one transport. Check that valid packet ingress bypasses the guard. |
| 247.1 and 248.1 | With a stream, inject nonblocking setup failure and second-worker startup failure separately. Check cleanup, port reuse and successful restart. Otherwise confirm listener and worker exclusion. |

[Twenty-four focused checks](profile-runs.txt) ran in fresh processes for LTP-only, STCP-only, TCPCL-only and default dual-stream development builds. [The test](ingress.rs) was appended to a disposable copy **after** instrumentation. [The recorded events](profile-events.csv) distinguish refusals at 238, 239 and 240 and the settings that reach 243. [Three controlled fault outcomes](run/boundary.csv) support the rollback and pending-frame procedures. These are host test observations. They do not replace the selected release's fault and configuration tests.

All 66 have [separate supporting pairs](../../qualification-3/supplemental.csv). We rechecked the AlmaLinux reduced configuration (4), plain STCP (10), cFE modes (1 each) and injected scenarios (3). We revalidated the saved, same-source WSL accelerator (31), CUDA endpoint (12) and Windows helper (4) traces offline. The latter platforms were not rerun. None of these pairs was added to the primary score.

## Independent instrumentation assessment

**Intended use** — identify source-level test gaps, compare revisions and suggest witness pairs. This is a methodologically independent cross-check developed within the same engineering effort. The oracle shares the measured source, site inventory and traces with the instrument. It uses a different algorithm and imports no production scorer. No organizationally independent team, accreditation board or NASA IV&V organization signed this report.

| Check | Evidence and observations | Remaining risk |
|---|---|---|
| Input identity and scope | [Verifier](assess.py) pins the source archive, original probe sources and site map. [Oracle](oracle.py) compares byte spans, line numbers, hashes, counts and an explicit list of 16 lab executables. Of 2,038 sites, 178 are lab sites. Of 1,860 candidates, 208 pattern sites have no Boolean operands and 1,652 sites contribute 2,324 conditions. | This file policy approximates scope. Reconcile with the mission requirements, hazards, generated sources, dependencies and final linked code. Analyze pattern outcomes separately. |
| Independent grammar | [Tree-sitter census](syntax.csv) matched 2,038 spans in 70 files and the logical structures of non-pattern decisions. It mapped 1,531 direct `if` and `while` conditions. [Five other loops](outside.csv) are CRC table generation in constant functions. [19 parser recovery diagnostics](parse-recovery.csv) were outside measured expressions. | Confirm constant evaluation in the delivered objects. Review the parser recoveries and 370 macro invocations. The latter count indicates how many invocations need inspection. This census covers files with measured sites only. |
| Source transformation | [Challenge program](challenge.py) compiled original and instrumented Rust using 107 decision-kind and expression combinations covering all 84 Boolean shapes observed. All 1,826 inputs preserved results and operand evaluation order. Exactly 491 distinct events matched. [Two scanner tests](crosscheck/tool-tests.txt) passed. | This exercises the observed forms in a synthetic program. It does not establish equivalence under every optimizer, target, resource limit or schedule. Pattern binding and opaque macro internals receive no automatic credit. |
| Tool identity | The separately built scanner and qualification scanner have [different binary digests](probes.sha256). [Running the exact qualification scanner](exact.sh) against the fixture reproduced the same [site map, rewritten program, ordered output and event bytes](crosscheck/exact.sha256). | Preserve and authorize the precise tool binary, options and environment for each use. Behavioral agreement on this corpus does not demonstrate reproducible builds. |
| Raw traces and scoring | [Independent results](audit.csv) cover 74,606 primary records. A stack evaluator enumerates total Boolean inputs, projects the leaves Rust would evaluate and flips each input in turn. It verifies packed values, outcomes, all reported paths, pairs, the exact 66 gaps and each supplemental witness separately. The repository verifier runs afterward. | The model treats leaves as independent. Validate feasibility for coupled data, repeated predicates, stateful calls and concurrent inputs. The candidate inventory may omit source or object decisions. |
| Fully specified inputs | The [selected interface tests](run/mcdc.csv) give 106 unique-cause pairs for 27 decisions. The second evaluator checked [480 full-input rows](run/mcdc_vectors.csv) for complete tables and one change per witness with opposite results. | This subset overlaps the primary population. Never add the counts. Check the link from each interface to its actual caller. |
| Negative controls | [Eleven assessment tests](test_assessment.py) include malformed encodings, illegal short-circuit paths, changed source digests and scope, omitted events, false pairs, ragged truth tables, simultaneous changes and unsigned review records. | A consistent omission upstream of both reports can escape detection. Independently review extraction completeness and recoverability on the actual platform. |

### What a pair proves

[All 2,324 operands](independence.csv) have one of three states. The witness uses `0` for false, `1` for true and `-` for skipped. A slash separates two observations.

* **1,597 fully observed** have at least one pair in which every operand was evaluated, just the designated operand changed and the decision flipped. This is evidence at the Boolean observation boundary.
* **661 short-circuit** have a compatible completion of missing values. For `a && b`, the traces `0-/11` are consistent with holding `b` true, but the first execution never evaluated it. Require full test inputs and an argument about feasibility, purity and coupling, or another approved method, before granting unique-cause credit. Do not evaluate skipped expressions just for logging.
* **66 open** have no such pair in the primary run. Review the per-build dispositions above.

The [recorder](../../npr7150/complexity/src/runtime.in) stores only completed decisions. A return, error propagation or panic can prevent a result. Per-thread deduplication suppresses repeated events, so records do not establish execution counts, test identity, chronology or concurrency. Appending to a shared path adds allocation and I/O, may perturb timing and can panic on write failure. Use fresh private directories and explicit per-test attribution. Compare timing, stack, allocation, exceptions, concurrent writer behavior and fault recovery with the uninstrumented target. Analyze macro expansion, compiler-generated branches, optimized object code, C interfaces, external libraries and device code separately.

## Class A and B release decision

The [NPR 7150.2D applicability matrix](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC) and [Class A](../class-A.md) and [Class B](../class-B.md) views guide applicability. A Cargo profile does not assign a NASA class. For project-identified safety-critical software, [§3.7.4, SWE-219](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter3) calls for 100% MC/DC. Route any proposed deviation with its technical rationale to the appropriate Technical Authority.

| Decision for both classes | Required release evidence | Current assessment |
|---|---|---|
| SWE-219 and SWE-189 | Approved criticality allocation, image-specific inventory and requirements linkage. Resolve tests, omitted requirements, deactivated branches or unnecessary code individually. | Open. No approved denominator, reclassification or waiver. |
| SWE-136 and SWE-070 | Defined tool purpose and operating envelope, controlled versions, validation plan with acceptance criteria, witnessed results, anomaly disposition, change control and organizational accreditation. | Open. Differential tests support the tool assessment. Withhold flight qualification credit. |
| SWE-186 and SWE-073 | Repeatable tests, uninstrumented target or justified high-fidelity execution, representative loads and review of deviations. | Repeat host runs passed. Target validation remains open. |

See [NPR 7150.2D §§4.4–4.5](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter4). Arrange independent design, execution, witnessing and approval of formal tests under the project's assurance plan. For Class A also address the applicable NPR 8705.2 testing and integration provisions. The engineering team cannot infer approval from matching totals.

## AlmaLinux qualification rerun

[Host and toolchain](run/toolchain.txt) — AlmaLinux 10.3 x86-64, SELinux Enforcing, kernel FIPS flag 1, OpenSSL 3.5.10, Rust 1.100.1 and LLVM 23.1.5. These are host observations. Process confinement and cryptographic module certification are outside this measurement. The primary build used workspace defaults plus `epp,ltp,spp,pq`.

| Procedure | Result |
|---|---|
| [Two ordinary runs](run/runs.csv), LLVM and source probe | Same [642 active tests and five ignored identities](run/tests.csv). Each ordinary log contains 647 successes including five repeats. Three doctests, 44 minimal library tests and three plain standalone checks passed. STCP, TCPCL, EPP and LTP each compiled in isolation. [Clippy](run/clippy.csv) passed with warnings denied. |
| [Five driver-only checks](run/missions.json) | HDTN delivered 2 and drained custody, two legacy SQLite migrations passed, mixed C/Rust EPP passed four roles, and the TCPCL-only 20-node scenario delivered 48 unique 8,192-byte bundles in 12.884 seconds with zero rejected or outstanding. HDTN and mixed EPP used private IPC namespaces. |
| [Isolated replays](run/isolated.csv), [faults](run/faults.csv), [CLI](run/cli-repeats.sha256), [endpoints](run/endpoint.csv), [storage](run/capabilities.csv) | 253 isolated executions, three rounds of seven faults, ten CLI repetitions, four 18-record endpoint scenarios and 12 SQLite creation and reopening checks passed. |
| [LLVM lines](run/coverage.csv) and [complexity](run/complexity.csv) | 16,554 of 18,597 mapped non-test lines (89.01%) across 69 files, with 10 unmeasured files. Maximum complexity score 15 across 2,164 functions. |

**Capture anomaly** — A custody queue diagnostic interleaved with the test harness line for `ingress_keeps_committed_prefix_after_invalid_burst_member` in the second ordinary run. Although the test passed, the strict collector rejected the incomplete record. We retained the [first capture digests](rejected.sha256), reran the complete affected pass and validated the replacement using the unchanged collector. The source probe also generated an unused logger warning in `examples/codec_cost.rs`, which contributed no measured sites. Keep combined output capture under review.

## Reproduce the measurements

The verification commands above require Python 3.10 or later and either a full clone containing the tested revision or the extracted archive containing `docs/qualification-3/source.tar`. The verifier checks the source against the pinned digest and regenerates derived tables in a temporary directory. [SHA256SUMS](SHA256SUMS) covers the assessment scripts and evidence. The narrative is versioned in Git. Checksums detect changes relative to this snapshot and carry no approval authority.

For a fresh run use the [AlmaLinux prerequisites](../../qualification-91/README.md#reproduce-and-inspect), a matching LLVM toolchain, Clippy, offline Cargo dependencies, Python, Make, a C toolchain and GNU binutils. Set `CFE_FLAGS` to the absolute path of the prepared native BPNode `CMakeFiles/bpnode.dir/flags.make`. Use a private work directory with space for multiple Cargo builds. From the repository root run the following commands.

```bash
set -euo pipefail
h="$PWD/docs/assurance/flight-mcdc"
lab=$(mktemp -d /var/tmp/flight-review.XXXXXXXX)
out="$lab/cpu"
bash docs/qualification-3/rerun.sh "$out"
python3 "$h/builds.py" "$out/rust" "$lab/builds"
bash "$h/link_modules.sh" "$out/rust" "${CFE_FLAGS:?set the BPNode flags path}" "$lab/modules"
python3 "$h/profiles.py" "$out" "$lab/profiles" >"$lab/profile-runs.txt"
python3 "$h/challenge.py" "$out" "$lab/fixture"
bash "$h/exact.sh" "$out" "$lab/fixture"
```

Run the [external drivers](../../qualification-3/README.md#external-drivers) separately with the C mission, built HDTN and required Git history. Keep their logs with the new output. This qualification suite does not include a fresh 114-case multi-implementation matrix. The archived run used a separate workspace for isolated tests and supplemental profiles, with matching site coordinates. For the independent grammar pass use Python with `tree-sitter==0.23.2` and `tree-sitter-rust==0.23.2` on a host with the same source bytes. This pass ran under Ubuntu WSL.

```bash
mkdir "$lab/grammar"
python3 "$h/syntax.py" "$out/rust" "$out/sites.csv" "$lab/grammar"
diff -u "$h/syntax.csv" "$lab/grammar/syntax.csv"
diff -u "$h/outside.csv" "$lab/grammar/outside.csv"
diff -u "$h/parse-recovery.csv" "$lab/grammar/parse-recovery.csv"
```

Compare site identities, per-condition witnesses, accepted settings, raw event sets and test identities before interpreting totals. Build paths, compiler messages, timing and thread scheduling may change digests. Preserve new observations separately and investigate differences before creating a new baseline.

Original contributions are available under [Apache 2.0](../../../LICENSE).
