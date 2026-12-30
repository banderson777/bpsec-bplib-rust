<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust flight-path MC/DC review of 91 conditions

AlmaLinux 10.3 · 30 December 2026 · [Measured source c7ba258](https://github.com/banderson777/bpsec-bplib-rust/tree/c7ba25878966dde1da5e317c80638fa237347eea) · [Previous measurement b2a471b](../npr7150/README.md)

For the next run, see the [78-condition review](../qualification-78/README.md). This snapshot remains pinned to c7ba258.

**15 of the 91 original gaps gained primary pairs.** All 91 expressions could be matched across revisions. Of the 76 still open on that list, 28 have separate GPU evidence and 10 have separate plain STCP evidence. The other 38 remain unresolved across these runs. The current source also introduces two new open conditions outside the priority group, making **78 open outside** in the primary build.

| Primary scope | Previous pairs | Current pairs | Current open |
|---|---:|---:|---:|
| Outside the four files | 1,321 / 1,412 | 1,346 / 1,424 (94.52%) | 78 |
| cFS BPNode, secure EPP, LTP, full endpoint | 862 / 903 | 859 / 900 (95.44%) | 41 |
| All candidate conditions | 2,183 / 2,315 (94.30%) | **2,205 / 2,324 (94.88%)** | **119** |

Use the [91-row review](review.csv) for the original list and the [full delta](delta.csv) for today's denominator. Filter `change` for `open` and `new-open`. The [source ledger](decisions.csv) records line, byte range, expression hash, paths and pairs. The four priority files are defined in [condition_delta.py](../npr7150/condition_delta.py).

## What changed

| Case | Safety behavior checked | New pairs |
|---|---|---:|
| [T620](../../bpsec-kem/src/lib.rs) | Fail ML-KEM encapsulation and decapsulation on initialization or operation errors and incorrect output sizes. Complete genuine provider round trips before and after the faults. | 9 |
| [T621](../../crypto/src/bpk1.rs) | Reject short package and cache signatures after real signing. Confirm recovery with full-length output. | 2 |
| [T622](../../src/bib.rs) | Bind full-scope BIB input to the decoded primary block. Refuse an inconsistent subject. | 1 |
| [T623](../../examples/support/egress.rs) | Force dispatcher launch failure and shutdown immediately after dequeue. Join workers, retain the original durable record and verify no peer connection. | 2 |
| [T624](../../examples/support/transmission.rs) | Expire the route after TCPCL negotiation and before the first transfer write. Verify EOF with no transfer bytes and retain the original record. | 1 |

The fault controls compile only for tests. T620 runs the provider source as a separate test target under the crypto crate's PQ configuration. It uses a temporary key and controlled status and length responses. T621 changes the reported signature length. These tests exercise caller behavior under simulated faults. They do not establish that the provider actually malfunctioned or validate a cryptographic module. Production checks and retransmission timers are unchanged.

[Both sides of each gain](gains.csv) were observed in [227 separate replays](isolated.csv). Each case lists its own independent pairs. Sites 624 and 1001 require two procedures in the same configuration. T593 supplies the ordinary dispatch path for both. T623 supplies the stopped worker and T624 the expired contact. T623 alone covers both dispatcher startup outcomes at site 636. [Forward traces](traces.csv) and [inverse links](reverse.csv) cover 625 identities including T617–T619 from the intervening endpoint configuration work. The links are engineering proposals.

## How to interpret the numbers

The probe uses short-circuit, masking-style evidence. A pair requires opposite decisions, a changed evaluated target and no change among other operands evaluated on both paths. A dash means skipped. The [106 unique-cause witnesses](mcdc.csv) from [480 exhaustive input vectors](mcdc_vectors.csv) are a separate, narrower measure. Neither set is added to the other. The syntax inventory includes lab expressions and pattern sites without Boolean operands. Only candidate Boolean conditions enter the totals. Compiler-generated logic, device kernels and all possible mission configurations are outside this measurement.

Source changes since the earlier run include configurable endpoint identities. [The checker](check.py) aligns ordered sites by file, decision kind, Boolean shape, expression SHA-256 and scope. It checks the eleven changed ranges explicitly. Of 2,296 unchanged operands, all 2,166 previously paired operands retained a pair. The [19 retired operands](retired.csv) include 17 prior pairs. The 28 added or replaced operands have 24 pairs. Thus the net increase is 22 pairs, including 15 demonstrated on unchanged expressions. A changed spelling or enclosing closure can create a replacement. The priority group lost three operands from its denominator and retains the same open count.

The two new outside gaps are the zero source and zero destination checks at [site 1201](../../src/bpsec.rs#L37). Exercise each with a distinct valid peer and verify rejection. The equal-node case already has a pair. In the priority group, replaced site 240 still needs independently invalid session-count and timeout settings. The 38 unresolved original cases comprise 13 earlier validation paths, six fixture invariants, five compile-time selections, five platform paths, three device behaviors, two provider contracts, and one each for contact recovery, readiness, memory and storage. Prioritize recoverable I/O faults and retained custody. Do not bypass earlier validation to reach a guard. Fixed and platform-dependent paths need configuration evidence or a reviewed disposition. No omission is waived.

## Qualification results

* On [AlmaLinux](toolchain.txt), SELinux reported Enforcing and the kernel FIPS flag was 1. Rust 1.100.1 and OpenSSL 3.5.10 were used. These host settings alone do not establish a particular SELinux domain or provider certification.
* [Two ordinary runs](runs.csv), LLVM instrumentation and decision instrumentation passed the same [620 active identities](tests.csv). Each ordinary run recorded 625 successes including five repeated executions, plus five ignored identities. Three doctests and 42 minimal library tests passed. Clippy produced [zero warnings](clippy.csv) with warnings denied. The isolated STCP, TCPCL, EPP and LTP feature checks and three plain standalone tests passed.
* All five [driver-only identities](missions.json) passed separately. HDTN delivered two bundles and both reopened Rust queues drained. Both SQLite migration checks and mixed C/Rust EPP passed. The TCPCL-only 20-node scenario verified 48 distinct 8,192-byte payloads in 12.869 s with zero rejected and zero outstanding. This is the Rust qualification suite. The historical 114-case interoperability matrix was outside this run.
* [Seven fault cases](faults.csv) passed three times each. [Ten custody CLI retries](cli-repeats.sha256) passed. All [four endpoint scenarios](endpoint.csv) delivered 18 of 18 with EOF in ordinary, LLVM and probe runs.
* [LLVM coverage](coverage.csv) was 16,379 / 18,447 mapped non-test lines (88.79%). Unmeasured files remain visible. [Complexity](complexity.csv) screened 2,134 functions with maximum score 15. This is a source heuristic.
* Separate builds account for 63 of the 119 unpaired primary conditions. The 38 outside are in [accelerator](accelerator.csv) and [plain dispatch](plain.csv). Within the four files, 15 are in the [CUDA endpoint](cuda_decisions.csv), seven in [reduced STCP](reduced.csv) and three in [injected listener tests](boundary.csv). The [device tests](cuda_host.txt), [five endpoint modes](cuda.csv) and [CRC and interoperability checks](accelerator.txt) ran on Ubuntu WSL with an RTX 3070 Ti. No cross-build pairs or pooled coverage percentage are used.

## Reproduce and inspect

From a full clone containing the tested commit, or the evidence archive with its adjacent `source.tar`, run the following from the repository root with Python 3.10 or later.

```bash
python3 docs/qualification-91/check.py
python3 -m unittest discover -s docs/qualification-91 -p 'test_snapshot.py'
```

The checker verifies the source archive digest, reconstructs pairs from compressed observations, checks source coordinates and trace identities, replays the scoped vectors and validates the mission summaries. It checks stored totals for LLVM and Clippy. The private raw logs and LLVM profiles are retained separately. Their digests support comparison on the originating host. Use `--write` only to regenerate derived tables in a working copy.

For a fresh run, provision the [Rust qualification tools](../npr7150/README.md) including Clippy, matching llvm-tools, the OpenSSL CLI with ML-KEM-768 and ML-DSA-65, development headers, a C compiler, SQLite tooling, Python and cached locked Cargo dependencies for the workspace and syntax analyzer. Allow loopback sockets, a private writable filesystem and space for several Cargo targets. Use a new directory.

```bash
bash docs/qualification-91/rerun.sh /var/tmp/rust-qualification-next
```

The runner extracts the pinned Rust revision, uses the corrected collection tools in this checkout, runs the primary suite and replays, and reports changed pairs in `current-delta.csv`. Run the [four mission drivers](../npr7150/README.md#what-was-measured) separately with the prepared native C and HDTN builds and Git history for the old SQLite writer. For GPU reproduction use a disposable source extraction on WSL. Copy this snapshot's `sites.csv` over the disposable extraction's `docs/npr7150/decisions.csv` for the eight-column coordinate check, then run `gpu.sh` and `accelerator.sh` from the prior tooling with the same fresh output path.

During collection a service diagnostic joined a test result. The corrected parser accepts only recognized receive diagnostic prefixes followed by a complete standalone result. It rechecked the original logs. LLVM emitted the same provider source through two path aliases. The collector now takes the union of hit lines per physical source, rejects duplicate raw records and retains raw function and region totals per compilation. Measurement resumed on the original profiles. The initial parallel replay lacked its endpoint reference, so all isolated cases ran again against the primary endpoint result. Supplemental and primary site files matched byte for byte.

[Class A–D evidence](../assurance/README.md) remains subject to project review, safety allocation, tool assessment and independent verification. This report conveys no flight approval or compliance determination. Original contributions are available under [Apache 2.0](../../LICENSE).
