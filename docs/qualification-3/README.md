<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust MC/DC review of feature policies and remaining flight paths

30 December 2026 · [Tested source 8765181](https://github.com/banderson777/bpsec-bplib-rust/tree/876518109e1515336c3ec5d93aba02ac60739667) · [Previous results](../qualification-62/README.md)

**The primary AlmaLinux build gained 25 independent-effect pairs and retained coverage for all 2,233 previously demonstrated conditions.** The new pairs cover the three previously unpaired policies outside the four priority files and 22 conditions in those files. All 19 conditions that previously lacked evidence in any configuration have pairs in the current source. Six additional conditions that previously had only supplemental evidence now have primary pairs.

| Primary source probe | Previous | Current | Open in primary |
|---|---:|---:|---:|
| Outside the four priority files | 1,374 / 1,424 | **1,377 / 1,424 (96.70%)** | 47 |
| cFS BPNode, secure EPP, LTP and full endpoint | 859 / 900 | **881 / 900 (97.89%)** | 19 |
| All candidate conditions | 2,233 / 2,324 (96.08%) | **2,258 / 2,324 (97.16%)** | **66** |

Each of the 66 primary gaps has a pair in a separate configuration or fault-injection experiment. No alternate results count toward the primary percentage. No conditions were waived. [All 91 original gaps](review.csv) link previous and current site and operand numbers. [All 2,324 operands](delta.csv) include retained conditions.

The [follow-up assessment](../assurance/flight-mcdc/README.md) reproduces this result, checks the instrumentation with a second algorithm and assigns each of the 66 gaps a proposed disposition per native cFE selection. Review the short-circuit limitations there before interpreting this score.

## Which builds cover the 47 outside conditions?

These are distinct observations from the current revision. The same groups accounted for 47 gaps in the previous review. The [supplemental table](supplemental.csv) gives file, line, original and current IDs, build and exact pair. Filter `component` to `outside` for just these rows.

| Count | Host and build | Decisions exercised |
|---:|---|---|
| 31 | [Ubuntu WSL, RTX 3070 Ti](accelerator.csv), release with defaults plus `epp,ltp,spp,pq,gpu,gpu-gcm` | 15 batch CRC and framing conditions, 7 software provider conditions, 6 combined protection conditions and 3 in the node CLI. [Device results](accelerator.txt) include failure handling. |
| 10 | [AlmaLinux plain STCP](plain.csv), no defaults, `software,stcp` | 9 in `custody_node`, 1 in `lunar_node`. [Dispatch checks](plain.txt) cover settings, queue drainage and conflicting replay rejection. |
| 4 | [Native Windows MSVC](windows.csv), Rust 1.77.2, windows-sys 0.52.0 | 2 file identity checks in the video sink and 2 publication checks in the relay store. Original and probed production helpers were extracted into a test crate. This is helper-level evidence only. |
| 1 | [AlmaLinux STCP cFE library](mode-stcp.csv), no defaults, `software,stcp` | Site 273 accepts a loopback step and rejects a TCPCL lab task. A C caller invokes the Rust static library. |
| 1 | [AlmaLinux TCPCL cFE library](mode-tcpcl.csv), no defaults, `software,stcp,tcpcl` | Site 699 rejects PAUSE configuration when PAUSE is absent. Its control reaches the next configuration check. |

The remaining **19 priority** conditions are separate. [Twelve endpoint conditions](cuda_decisions.csv) ran under WSL with defaults plus `epp,ltp,spp,pq,gpu-gcm`. All [five modes](cuda.csv) delivered 18 records with 18 receipts and EOF each. [Four cFS conditions](reduced.csv) ran on AlmaLinux with defaults disabled and `software,stcp,handoff-batching`. [Three cFS conditions](boundary.csv) used a disposable probe with controlled custody retirement, listener setup failure and second-worker startup failure. Injected faults are evidence for the tested response only.

## The three build choices

A Cargo feature is fixed for the lifetime of an executable. Three private policy functions now accept capability information from the production caller. Tests supply both values directly, without runtime switches to enable unavailable transports. The pairs below are for those functions. A test of a policy with a supplied capability does not toggle the Cargo feature or measure a compiler-eliminated branch in a flight image.

| Previous → current | Isolated test and primary pair | Independent build check |
|---|---|---|
| 604.1 → 604.1 | T638, `0-/11`. Automatic handoff needs both LTP support and the relay role. | T384 and T411 exercise signed LTP forwarding. The reduced [cFE driver](modes.sh) rejects a stale LTP role before creating storage and starts the empty STCP queue with valid settings. |
| 1479.1 → 1480.1 | T639, `0-/11`. Only a compiled LTP profile with a known role selects the page hint. | Both real CLI builds created six databases each. The full build selected 1,024-byte pages for source, relay and destination. The reduced build kept its 4,096-byte default. Both honored a 2,048-byte override. |
| 1169.1 → 1170.1 | T640, `0/1`. Only a PAUSE-capable build advertises the optional argument. | [Both uninstrumented binaries](capabilities.csv) returned usage errors and only the full build included `[PAUSE_CONFIG]`. |

The [binary comparison](capabilities.sh) reopens each of the 12 databases with a 4,096-byte creation hint. Every database retained its original page size and passed SQLite integrity checks. These are creation hints, with no migration of existing databases. The default page size is specific to the measured SQLite build.

## Flight-critical paths

| Component | Gains | Tests and acceptance criteria |
|---|---:|---|
| LTP | 5 | T641 rejects a short or impossible datagram count and a repeated session ID before window admission. T439 tests a wire report rejected by the parser, supplies gapped progress directly to the retirement routine, checks that no ACK was sent, then verifies the correct ACK on a complete report. T642 tests size discovery, overflow, truncation and exact fit. |
| Secure EPP | 3 | T382 checks report authority independently of source clock requirements. T644 checks pairing with and without host support and all automatic and configured batching combinations. |
| cFS BPNode | 6 | T643 tests available and unavailable adapters, rejects an LTP engine without support, exercises both handoff policies and checks the two pending records at the destination store. |
| Authenticated endpoint | 8 | T645 checks device selection, compiled support and incompatible key choices. T646 rejects too few or too many records before publishing, invoking the device or modifying a chunk's headers. It uses sentinel bytes for framing. The separate CUDA run tests actual processing. |

Nine new tests (T638–T646) complement T382 and the expanded T439. The [253 isolated executions](isolated.csv) include a named procedure for every gain. [Witness attribution](gains.csv) lists both observed vectors and their executions. [Test traces](traces.csv) and the [reverse index](reverse.csv) preserve pending engineering links.

Two former decisions contained repeated checks of tightly coupled inputs. The source now checks application identity, time and lifetime before report authority (old site 815 → 815 and 816). LTP rejects cancellation and oversize before checking the final extent (old 1772 → 1773 and 1774). The first three LTP operands are expressed as rejection tests with reversed polarity. The checks retain their order and the total operand count is unchanged. The new pairs measure the revised decisions. They do not retroactively establish independent effects for the previous compound expressions.

The [verifier](check.py) requires an explicit correspondence between 2,036 previous and 2,038 current sites, including every operand of both splits. [Changed predicates](changes.csv) retain source hashes and rationale. All remaining expressions must match byte for byte. The probe measures short-circuit masking MC/DC. Each pair changes the outcome and one operand evaluated on both paths. Other jointly evaluated operands must agree. A dash means evaluation was skipped.

A separate [unique-cause measurement](mcdc.csv) covers 106 selected conditions with [480 vectors](mcdc_vectors.csv). The populations overlap. This source evidence excludes uninstrumented compiler and macro decisions and CUDA kernel internals. Tests with policy parameters, simulated send counts and injected failures require an applicability review for each target. Formal [NPR 7150.2D Class A–D assessment](../assurance/README.md) still requires safety allocation, independent review, tool assessment and disposition of residual gaps.

## AlmaLinux qualification

[AlmaLinux 10.3](toolchain.txt) reported SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1 and OpenSSL 3.5.10. Host settings alone do not establish process confinement, provider certification or flight readiness.

* The [two ordinary runs](runs.csv), LLVM build and decision probe agreed on [642 active tests and five ignored identities](tests.csv). Each ordinary run logged 647 successes including five repeated executions. Three doctests, 44 minimal library tests and three plain standalone checks passed. STCP, TCPCL, EPP and LTP each compiled in isolation. [Clippy](clippy.csv) passed with warnings denied.
* [All five driver-only checks](missions.json) passed separately. HDTN delivered both bundles and drained both queues. Both legacy SQLite migrations passed. Mixed C/Rust EPP passed in all four roles. The TCPCL-only 20-node run verified 48 distinct 8,192-byte deliveries in 12.793 seconds with zero outstanding or rejected. This suite does not rerun the historical 114-case interoperability matrix.
* [Three rounds of seven faults](faults.csv), [ten custody CLI repetitions](cli-repeats.sha256) and [four endpoint scenarios](endpoint.csv) passed. Each endpoint scenario delivered 18 of 18 records with all receipts and EOF. [Reduced STCP](reduced.csv) and [listener injection](boundary.csv) observations remain separate.
* [LLVM](coverage.csv) reported 16,554 of 18,597 mapped non-test lines (89.01%). The table lists 69 mapped files and ten unmeasured files. [Complexity analysis](complexity.csv) screened 2,164 functions with maximum score 15.

The first HDTN driver attempt stopped during cFE initialization with `shmget` returning `EINVAL` for the user-reserved segment. The shared host IPC namespace contained many existing segments. An isolated rerun succeeded with the same build. This is consistent with a shared-memory key or size conflict. The exact conflicting segment was not identified. No existing shared-memory objects were removed. The final four-driver run used fresh private IPC namespaces for HDTN and mixed EPP. The reported results and hashes are from that complete run.

## Reproduce and inspect

Use Python 3.10 or later and a full clone containing the tested revision, or extract the supplied archive with its embedded `source.tar`. From the reporting checkout run the following commands.

```bash
python3 docs/qualification-3/check.py
python3 -m unittest discover -s docs/qualification-3 -p test_snapshot.py
```

The [verifier](check.py) checks the source archive and [evidence digests](SHA256SUMS), reconstructs the primary and supplemental pairs from compressed observations, checks each new path against isolated replays and validates the driver summaries. Raw mission logs, SQLite files and LLVM profiles stay on the test host. Static and line totals are checked from recorded tables. The verifier does not regenerate those private inputs.

### Fresh CPU run

Install the [AlmaLinux prerequisites](../qualification-91/README.md#reproduce-and-inspect), including matching Rust LLVM tools, Clippy, C development tools and OpenSSL headers. Cache locked Cargo dependencies, enable loopback and reserve space for multiple build trees. Use a new private output directory. The [runner](rerun.sh) extracts the pinned source, then invokes the reporting checkout's CPU tools.

```bash
bash docs/qualification-3/rerun.sh /var/tmp/qualification-3-next
```

Inspect `current-delta.csv` for differences due to scheduling. The recorded isolated run used a second probe tree in parallel. Its site map matched the primary and WSL maps byte for byte. Its endpoint reference matched the primary results. Only the primary probe supplies the primary counts.

### External drivers

Use a disposable checkout of the tested source with history including `6660fa6`. Set `C` to the C mission checkout, `B` to its prepared native build, `HDTN_SOURCE_ROOT` to the built HDTN tree and `X` to a fresh private directory. Reserve free loopback ports. The recorded Linux host permits unprivileged user and IPC namespaces via util-linux. From that Rust checkout run the four drivers for the five ignored test identities.

```bash
export RUST_REPO="$PWD" R="$PWD" HDTN_SOURCE_ROOT TMPDIR="$X"
unshare --user --map-current-user --ipc python3 examples/check_hdtn_custody.py "$C" "$B" "$HDTN_SOURCE_ROOT"
bash examples/check_sqlite_upgrade.sh
unshare --user --map-current-user --ipc python3 examples/check_mixed_epp.py "$C" "$B" --base 32000 --evidence "$X/direct"
python3 examples/constellation/scenario.py "$X/network" --tcpcl-only --session-bundles 4
```

### Supplemental platforms

For the accelerator checks, use a disposable copy of the measured revision on Ubuntu WSL with CUDA, NVIDIA driver access and NVPTX-capable Clang. Set `EVIDENCE` to the reporting checkout's absolute `docs` directory. Only replace the coordinate table in the disposable tree. The historical GPU runner expects eight site columns.

```bash
cp "$EVIDENCE/qualification-3/sites.csv" docs/npr7150/decisions.csv
bash docs/npr7150/gpu.sh /var/tmp/qualification-3-device
bash "$EVIDENCE/qualification-78/accelerator.sh" /var/tmp/qualification-3-device
```

For the Windows checks, [extract both helpers](windows.py) from the fresh CPU output using the reporting checkout. Transfer the generated directory to an NTFS volume and use the Windows MSVC toolchain with the dependencies in [windows.lock](windows.lock) cached. Use a fresh directory each time.

```bash
python3 docs/qualification-3/windows.py /var/tmp/qualification-3-next /var/tmp/file-contract
```

```powershell
.\docs\qualification-3\run_windows.ps1 -Directory C:\Temp\file-contract
```

The [runner](run_windows.ps1) uses separate output trees for the original and instrumented sources. Compare the two printed hashes with [the recorded build](windows.txt) and the emitted events with [the native observations](windows.gz).

Original contributions are available under [Apache 2.0](../../LICENSE).
