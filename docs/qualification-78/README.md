<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust MC/DC review of 78 flight-path conditions

30 December 2026 · [Tested Rust source 325c94a](https://github.com/banderson777/bpsec-bplib-rust/tree/325c94a042448868e70ad074e776d29215d855b6) · [Prior evidence c7ba258](../qualification-91/README.md)

The [next review](../qualification-62/README.md) follows the remaining 62 conditions.

**16 of the 78 open conditions gained independent-effect pairs on AlmaLinux.** The primary build retained all 2,205 earlier pairs. Of the remaining 62 conditions outside the four priority files, 43 have separate evidence in another build. Nineteen have no pair in any measured configuration.

| Primary scope | Previous | This run | Open |
|---|---:|---:|---:|
| Outside the four priority files | 1,346 / 1,424 | 1,362 / 1,424 (95.65%) | 62 |
| cFS BPNode, secure EPP, LTP and full endpoint | 859 / 900 | 859 / 900 (95.44%) | 41 |
| All candidate conditions | 2,205 / 2,324 (94.88%) | **2,221 / 2,324 (95.57%)** | **103** |

The [review](review.csv) follows each of the 78 from the prior line number to the current one. Filter `primary` for `open`, then inspect `other_builds` and `remaining_check`. [All operands](delta.csv), [per-site observations](decisions.csv) and [both sides of every gain](gains.csv) support independent review.

## Flight-path changes and evidence

| Sites | Procedures | Behavior checked | New pairs |
|---|---|---|---:|
| 1201, 1240 | T628, T625 | Reject a zero source or destination independently, including an explicitly allowlisted zero report origin. | 3 |
| 1209, 1288, 1133 | T626, T627, T629 | Require both protection and custody, check ION primary representation under a valid CRC and require Previous Node #2 for the tested BIB #3 layout. | 3 |
| 6, 41 | T631, T632 | Refuse short HKDF results for either key and incomplete HMAC output for signing and verification. Require a successful retry. | 2 |
| 662, 1183, 1612 | T529, T616, T630 | Keep ciphertext pending after a silent peer, retry an interrupted accept, propagate a terminal socket fault and recover after parent-directory replacement during durable publication. | 3 |
| 797, 1384 | T559, T560, T390 | Detect a changed payload CRC encoding despite identical decoded data. Reject a length beyond the STCP wire limit without consuming the socket. | 2 |
| 289, 299 | T548, T633, T366, T578 | Require exact bytes before the peer acknowledges, and fail cFE library startup independently on incorrect encode or decode results. | 3 |

Open the [test traces](traces.csv) by procedure ID for the test name, source location, implementation and proposed engineering links. The [inverse index](reverse.csv) retains gaps. The T629 numbering test deliberately ends with an incomplete security block. Its valid-number control advances to subsequent validation. T333 separately checks the valid HDTN exchange. T627 exercises primary parsing rather than full BIB authentication. T626 authenticates at delivery after the metadata check.

The provider tests alter lengths only after real provider operations. The cFE tests inject wrong codec output. T616 supplies one controlled interrupted result because the standard library can retry real signals internally, then runs the real listener shutdown. T529 uses a 150 ms receive deadline only in its isolated silent-peer child. Its production wait remains 12 seconds. T630 replaces the test directory with a regular file between cleanup and lookup, verifies the published prefix survives and replays the group after restoring the directory. T390 tests the numeric bound without allocating a 4 GiB frame.

## Coverage interpretation

The [checker](check.py) requires all 2,036 site IDs, files, kinds, operand shapes and scopes to agree with the pinned prior ledger. Only [three reviewed expressions](changes.csv) changed. Sites 6 and 41 now compare a named provider output length. Site 1384 uses the original slice length in a helper, preserving empty, local limit and wire limit checks in order. Thirteen gains have byte-identical expressions. Three gains are at these explicitly mapped predicates. The denominator stayed fixed.

The primary probe measures short-circuit, masking-style MC/DC at candidate Boolean operands. A pair changes the decision and one operand evaluated on both paths. Other operands evaluated on both paths must agree. A dash indicates a skipped operand. [Scoped unique-cause evidence](mcdc.csv) independently checks 106 conditions using [480 input vectors](mcdc_vectors.csv). These populations overlap. No sums across methods or configurations are used. Source probes do not cover compiler-generated decisions, all macros, CUDA kernels or every deployed configuration.

## Separate builds and remaining work

The 43 outside conditions with additional evidence are distributed as follows.

* **31 on the [Ubuntu WSL accelerator build](accelerator.csv)** with an RTX 3070 Ti. The [driver](accelerator.txt) exercised seven CRC tests, three GPU interoperability tests and an incomplete-group test. Three new pairs model a missing driver, a failed allocation before submission and an omitted result after authenticated GPU processing. Scalar fallback rejected corrupted data and accepted the repaired group. No partial group reached the caller. The [endpoint build](cuda.csv) also passed five modes.
* **10 on [plain STCP](plain.csv)** on AlmaLinux. Windowed and pipelined delivery drained both senders and rejected conflicting replays.
* **Two in [reduced cFE builds](modes.txt)** on AlmaLinux. A C caller invoked the Rust static library. [STCP only](mode-stcp.csv) accepted loopback and refused a TCPCL task. [TCPCL without PAUSE](mode-tcpcl.csv) rejected an unsupported PAUSE option before contact setup. The control reached the next configuration check. Each pair comes from one executable.

For the 19 without a pair, the review identifies nine checks behind earlier validation, two deterministic relay fixture checks, three fixed feature selections and five platform dependencies. For example, T562 and T588 exercise rejection before downstream custody guards, and T589 rejects trailing age data in the administrative decoder. Preserve those protections. Prioritize Windows file identity and replacement failures and a non-SSE4.2 CRC host. A fixed build choice cannot independently toggle within that executable. Each proposed disposition still needs review. No condition has been waived.

## AlmaLinux qualification

[AlmaLinux 10.3](toolchain.txt) reported SELinux Enforcing, kernel FIPS flag 1, Rust 1.100.1 and OpenSSL 3.5.10. These settings describe the host. They do not certify a provider, a specific process domain or flight readiness.

* [Two ordinary runs](runs.csv), the LLVM build and the decision probe agreed on [629 active identities and five ignored identities](tests.csv). Each ordinary run logged 634 successful executions including five repeats. Three doctests, 42 minimal library tests, three plain standalone checks and four reduced feature checks passed. [Clippy](clippy.csv) reported no warnings with warnings denied.
* [All five driver-only tests](missions.json) passed separately. HDTN delivered two bundles and drained both queues. Both migration tests and mixed C/Rust EPP passed. The TCPCL-only 20-node scenario verified 48 distinct 8,192-byte deliveries in 12.761 seconds with zero rejections and zero outstanding. These are Rust qualification checks. The historical 114-case interoperability matrix is separate.
* [238 isolated replays](isolated.csv), [three rounds of seven faults](faults.csv), [ten custody CLI repeats](cli-repeats.sha256) and [four endpoint scenarios](endpoint.csv) passed. Endpoint deliveries were 18/18 per mode. The [STCP feature](reduced.csv) and [listener injection](boundary.csv) results remain separate.
* [LLVM](coverage.csv) measured 16,411 of 18,465 mapped non-test lines (88.88%). Unmeasured files remain visible. [Source complexity](complexity.csv) screened 2,136 functions with maximum score 15.

## Reproduce and verify

Use a full clone containing the measured revision or the supplied archive with its embedded source tar. From the repository root, use Python 3.10 or later.

```bash
python3 docs/qualification-78/check.py
python3 -m unittest discover -s docs/qualification-78 -p test_snapshot.py
```

The verifier checks the archive, baseline and evidence hashes, reconstructs pairs from compressed observations and validates procedure attribution and driver summaries. Raw logs, SQLite databases and LLVM profiles stay private. [Instrumentation digests](instrumentation.csv) support local comparison. The verifier checks recorded static-analysis and LLVM totals without regenerating those private inputs.

For a fresh CPU run use [the same provisioning as the prior review](../qualification-91/README.md#reproduce-and-inspect). Install matching Rust LLVM tools, Clippy, the C toolchain and OpenSSL development libraries, cache the locked dependencies and allow loopback networking. Reserve space for several build trees. Choose a new private output path.

```bash
bash docs/qualification-78/rerun.sh /var/tmp/qualification-78-next
```

The runner extracts the pinned source, uses this checkout's collection tools and reruns primary and supplemental CPU checks. Inspect `current-delta.csv` for scheduling variation. The recorded isolated runs used a second probe tree in parallel. Primary, supplemental and WSL site files matched byte for byte. The endpoint reference also matched the new ordinary and instrumented results.

Run the [external drivers](../npr7150/README.md#what-was-measured) separately with a prepared C mission, HDTN and the earlier SQLite writer in Git history. For optional GPU reproduction, export the tested source to a disposable WSL tree with CUDA, NVIDIA driver access and NVPTX-capable Clang. From that tree use the following commands with a new output path. The coordinate copy supplies the eight site columns expected by the older GPU runner. Keep the archived evidence in your main checkout intact.

```bash
cp "$EVIDENCE/qualification-78/sites.csv" docs/npr7150/decisions.csv
bash docs/npr7150/gpu.sh /var/tmp/qualification-78-device
bash docs/qualification-78/accelerator.sh /var/tmp/qualification-78-device
```

Here `EVIDENCE` is the absolute path to the reporting checkout's `docs` directory. [NPR 7150.2D Class A–D reviews](../assurance/README.md) still require project safety allocation, independent review, tool assessment and formal disposition. Original contributions are licensed under [Apache 2.0](../../LICENSE).
