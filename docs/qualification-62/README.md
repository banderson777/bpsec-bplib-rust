<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust MC/DC review of 62 conditions

30 December 2026 · [Tested source 04aa3f4](https://github.com/banderson777/bpsec-bplib-rust/tree/04aa3f45c6ea9cc75b44bc751dccd7361303f2fe) · [Previous assessment](../qualification-78/README.md)

The [next review](../qualification-3/README.md) tests the three fixed policies and traces all 91 remaining conditions.

**The AlmaLinux build gained 12 independent-effect pairs, retained all 2,221 previous pairs and lost none.** Of the 50 remaining conditions outside the four priority files, 47 have pairs in separate builds. The other three are fixed feature choices. Both settings ran in separate executables. No conditions were waived or removed.

| Primary source-probe scope | Previous | Current | Open |
|---|---:|---:|---:|
| Outside the four priority files | 1,362 / 1,424 | **1,374 / 1,424 (96.49%)** | 50 |
| cFS BPNode, secure EPP, LTP and full endpoint | 859 / 900 | 859 / 900 (95.44%) | 41 |
| All candidate conditions | 2,221 / 2,324 (95.57%) | **2,233 / 2,324 (96.08%)** | 91 |

Use the [62-row review](review.csv) to find each prior gap by file, line, site and operand. Filter `primary` for `open`. The `other_builds` column locates supplemental pairs and `remaining_check` explains fixed features. The [full comparison](delta.csv) includes unchanged and priority conditions. The [test inventory](traces.csv) and [reverse index](reverse.csv) map test IDs to source, proposed requirements and pending links.

## Flight-path tests

| Current sites | Procedures | What the checks establish | Gains |
|---|---|---|---:|
| 1237, 1249 | T634 | Reject duplicate Bundle Age blocks on input. Independently reject a second age reference during retry normalization and advertised age lookup. | 2 |
| 1294, 1243, 1409 | T635, T588, T589 | Preserve the first custody assignment and location on a duplicate. Reject residual custody in a local clockless delivery and trailing bytes in a custody signal age. | 3 |
| 1122, 285 | T468, T636 | A timed primary still needs a CRC for signing. A decoded STCP sink bundle still needs the checked primary marker before publication. | 2 |
| 584, 758 | T504, T563 | Reject zero redial when enabled and reject a null administrative next hop independently of its spelling. | 2 |
| 801, 802 | T559, T560 | Hold relay bytes fixed and change the expected decoded fields. Both the protected and legacy plain fixture comparisons must detect a mismatch. | 2 |
| 1331 | T637 | Match CRC32C against the scalar result, including the four zero checksum bytes, at 63, 64, 65 and 255 bytes. | 1 |

[Both observed paths](gains.csv) for every gain appear in [242 isolated replays](isolated.csv). Four new procedures, T634–T637, complement seven expanded tests. Some outer decoders already reject invalid input before an inner guard executes. The tests retain those rejections and supply inconsistent intermediate values directly to the production helpers. Those targeted checks exercise defensive code. They do not imply that invalid wire input can reach the downstream guard. The relay comparisons check the fixture itself.

T637 uses a test-only, thread-local switch to suppress SSE4.2 on one detection. The production detector still requires runtime CPU support. The test cannot enable an unavailable instruction. This covers fallback on the measured CPU. A physical processor lacking SSE4.2 still needs platform-specific validation.

## Interpreting the measurements

The [source probe](decisions.csv) uses short-circuit masking MC/DC. A pair must change the decision and the selected operand, with every other operand evaluated on both paths held equal. A dash means evaluation was skipped. The [site comparison](changes.csv) accounts for 17 renumbered sites and four reviewed expression changes, three of which also moved. The verifier requires one-to-one correspondence for all 2,036 sites and rejects unreviewed expression changes. Eight of the 12 gains use byte-identical expressions.

A separate [unique-cause check](mcdc.csv) covers 106 selected conditions using [480 vectors](mcdc_vectors.csv). The methods overlap. Results are never added across methods or builds. Neither source measurement covers all macro expansions, generated machine decisions or CUDA kernel internals. Formal [NPR 7150.2D Class A–D evaluation](../assurance/README.md) still requires project allocation, tool assessment and independent review.

## What remains outside the priority files

| Conditions | Independent evidence | Scope |
|---:|---|---|
| 31 | [Accelerator](accelerator.csv) | Ubuntu WSL and RTX 3070 Ti. Seven CRC tests, three interoperability tests and an incomplete-group test passed. [Five endpoint modes](cuda.csv) each produced all 18 receipts. |
| 10 | [Plain STCP](plain.csv) | AlmaLinux standalone settings and [delivery checks](plain.txt) for batches, windows and pipelines, including conflicting replay rejection. |
| 2 | [STCP only](mode-stcp.csv) and [TCPCL without PAUSE](mode-tcpcl.csv) | Separate cFE static builds, each called from C. Sites 273 and 699 independently cover disabled task and PAUSE handling. |
| 4 | [Native Windows](windows.csv) | Two extracted production helpers, both original and instrumented. File identity, hard links, an independent copy, a device without a file ID, embedded NUL, successful publication and refusal to overwrite were checked. This is limited to the helpers. |
| 3 | [Feature outcomes](modes.txt) | No within-executable pair. Keep each open for configuration review. |

At sites **604.1** (handoff) and **1479.1** (storage), the primary LTP build observed `10` and `11`. The STCP-only build observed `0-`. At **1169.1** (custody CLI usage), PAUSE was true in the primary binary and false in the reduced binary. These operands are Cargo `cfg!` constants. Combining the two binaries would overstate MC/DC. The first reduced test run requested LTP on an STCP-only worker and correctly failed before creating a queue. The [corrected driver](modes.sh) requires that refusal, then starts and joins the empty queue with valid settings. No traffic is required for that check.

## AlmaLinux qualification

[AlmaLinux 10.3](toolchain.txt) reported SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1 and OpenSSL 3.5.10. Host settings alone do not establish process confinement, provider certification or flight readiness.

* The [two ordinary runs](runs.csv), LLVM build and decision probe agreed on [633 active tests and five ignored identities](tests.csv). Each ordinary run logged 638 successes including five repeated executions. Three doctests, 43 minimal library tests and three plain standalone checks passed. STCP, TCPCL, EPP and LTP each compiled in isolation. [Clippy](clippy.csv) passed with warnings denied.
* [All five driver-only checks](missions.json) passed separately. HDTN delivered both bundles and drained both queues. Both legacy SQLite migrations passed. Mixed C/Rust EPP passed in all four roles. The TCPCL-only 20-node run verified 48 distinct 8,192-byte deliveries in 12.855 seconds with zero outstanding or rejected. This suite does not rerun the historical 114-case interoperability matrix.
* [Three rounds of seven faults](faults.csv), [ten custody CLI repetitions](cli-repeats.sha256) and [four endpoint scenarios](endpoint.csv) passed. Each endpoint scenario delivered 18 of 18 records with all receipts and EOF. [Reduced STCP](reduced.csv) and [listener injection](boundary.csv) observations remain separate.
* [LLVM](coverage.csv) reported 16,475 of 18,526 mapped non-test lines (88.93%). The table lists 69 mapped files and ten unmeasured files. [Complexity analysis](complexity.csv) screened 2,148 functions with maximum score 15.

## Reproduce and inspect

Use Python 3.10 or later and a full clone containing the tested revision, or extract the supplied archive with its embedded `source.tar`. From the reporting checkout run the following commands.

```bash
python3 docs/qualification-62/check.py
python3 -m unittest discover -s docs/qualification-62 -p test_snapshot.py
```

The [verifier](check.py) checks the source archive and [evidence digests](SHA256SUMS), reconstructs the primary and supplemental pairs from compressed observations, checks each new path against isolated replays and validates the driver summaries. Raw mission logs, SQLite files and LLVM profiles stay on the test host. Static and line totals are checked from recorded tables. The verifier does not regenerate those private inputs.

### Fresh CPU run

Install the [AlmaLinux prerequisites](../qualification-91/README.md#reproduce-and-inspect), including matching Rust LLVM tools, Clippy, C development tools and OpenSSL headers. Cache locked Cargo dependencies, enable loopback and reserve space for multiple build trees. Use a new private output directory. The [runner](rerun.sh) extracts the pinned source, then invokes the reporting checkout's CPU tools.

```bash
bash docs/qualification-62/rerun.sh /var/tmp/qualification-62-next
```

Inspect `current-delta.csv` for differences due to scheduling. The recorded isolated run used a second probe tree in parallel. Its site map matched the primary and WSL maps byte for byte. Its endpoint reference matched the primary results. Only the primary probe supplies the primary counts.

### External drivers

Use a disposable checkout of the tested source with history including `6660fa6`. Set `C` to the C mission checkout, `B` to its prepared native build, `HDTN_SOURCE_ROOT` to the built HDTN tree and `X` to a fresh private directory. Reserve free loopback ports. From that Rust checkout run the four drivers for the five ignored test identities.

```bash
export RUST_REPO="$PWD" HDTN_SOURCE_ROOT
python3 examples/check_hdtn_custody.py "$C" "$B" "$HDTN_SOURCE_ROOT"
bash examples/check_sqlite_upgrade.sh
python3 examples/check_mixed_epp.py "$C" "$B" --base 32000 --evidence "$X/direct"
python3 examples/constellation/scenario.py "$X/network" --tcpcl-only --session-bundles 4
```

### Supplemental platforms

For the accelerator checks, use a disposable copy of the measured revision on Ubuntu WSL with CUDA, NVIDIA driver access and NVPTX-capable Clang. Set `EVIDENCE` to the reporting checkout's absolute `docs` directory. Only replace the coordinate table in the disposable tree. The historical GPU runner expects eight site columns.

```bash
cp "$EVIDENCE/qualification-62/sites.csv" docs/npr7150/decisions.csv
bash docs/npr7150/gpu.sh /var/tmp/qualification-62-device
bash "$EVIDENCE/qualification-78/accelerator.sh" /var/tmp/qualification-62-device
```

For the Windows checks, [extract both helpers](windows.py) from the fresh CPU output using the reporting checkout. Transfer the generated directory to an NTFS volume and use the Windows MSVC toolchain with the dependencies in [windows.lock](windows.lock) cached. Use a fresh directory each time.

```bash
python3 docs/qualification-62/windows.py /var/tmp/qualification-62-next /var/tmp/file-contract
```

```powershell
.\docs\qualification-62\run_windows.ps1 -Directory C:\Temp\file-contract
```

The [runner](run_windows.ps1) uses separate output trees for the original and instrumented sources. Compare the two printed hashes with [the recorded build](windows.txt) and the emitted events with [the native observations](windows.gz). Two independent Windows runs produced identical events.

Original contributions are available under [Apache 2.0](../../LICENSE).
