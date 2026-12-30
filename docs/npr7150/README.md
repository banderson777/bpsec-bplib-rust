<!-- SPDX-License-Identifier: Apache-2.0 -->
# Rust evidence for NASA NPR 7150.2D

**Review status on 30 December 2026 — engineering evidence only.** The package covers Rust commit [11eceb6](https://github.com/banderson777/bpsec-bplib-rust/tree/11eceb626da7b638ddf5a7b377ae5acef15bdc6f) on AlmaLinux 10.3. It makes no determination of software class, safety criticality, tailoring, acceptance, flight readiness or NASA approval. A process requirement cannot be closed solely by a passing implementation test.

**Latest result.** AlmaLinux demonstrated **30 of the 133 previously open conditions** outside the four priority components, retaining every earlier primary pair. The primary build increased from 92.48% to **2,171/2,315 (93.78%)**. Of the 144 remaining conditions, 103 are outside the priority files and 41 are inside. Separate builds demonstrated 38 of those 103. All 601 active tests passed twice and in both instrumented builds. All five driver-only checks passed separately.

Start with [the 100-row mapping](matrix.csv). Filter the class columns only after assigning the system and subsystem under review. Follow the space-separated record keys into the [evidence index](records.csv). Inspect [selected trace links](traces.csv) and [test results](tests.csv) by package, target and test name. Records that start with `source/` refer to paths inside the tested source archive. Preserve the frozen evidence. Put project decisions, justifications and signed approval references into a controlled working copy of the mapping.

## Evaluation boundary

The [directive preface](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Preface) and [Chapter 2](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter2) govern applicability and tailoring. The evaluated revision is D, effective 8 March 2022. Confirm the governing revision and contract before relying on the package. The [Appendix C matrix](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC) is the basis for the class and authority fields. Short action descriptions are reviewer prompts. Read the entire governing paragraph, its conditions and subitems before signing a row.

We compared the set of 100 distinct Appendix C identifiers with the bracketed SWE identifiers in [Chapter 3](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter3), [Chapter 4](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter4) and [Chapter 5](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter5) and matched all 45, 34 and 21 respectively. The [separate role register](roles.csv) tracks the 30 Chapter 2 SWE identifiers without assigning agency responsibilities to Rust developers. Consult [Chapter 6](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter6) when selecting content for missing lifecycle records.

| Appendix C view | Marked X | Supporting records | Open |
|---|---:|---:|---:|
| A | 100 | 50 | 50 |
| B | 100 | 50 | 50 |
| C | 92 | 50 | 42 |
| D | 64 | 35 | 29 |
| E | 12 | 3 | 9 |
| F | 65 | 35 | 30 |

“Supporting” means some relevant material exists. “Open” means this package supplies no direct record for the action. **Zero requirements are marked approved.** The counts are neither percentages of conformance nor an assessment of project practices outside these repositories. Class columns overlap. Blank authority or class cells follow the published table, including the blank F authority on SWE-015. Seek clarification from the responsible project authorities when needed.

## What was measured

The [baseline](baseline.json) pins the tested source, lockfile, features and archive. The [environment](toolchain.txt) records Rust 1.100.1, AlmaLinux 10.3 x86-64, OpenSSL 3.5.10, SELinux enforcing and kernel FIPS mode enabled. The account was unconfined_t. This is a host CPU test build. The FIPS flag provides no assurance that every provider or operation was validated. GPU, physical token, confined flight execution and production hardware were outside this test.

* Two standard workspace runs from a fresh archive each passed **601 distinct tests** with five ignored. Separate LLVM and decision-instrumented builds returned the same named outcomes and multiplicities. [Runs](runs.csv) count 606 successful events per standard run because five nested invocations repeat a name. Three documentation tests and 42 minimal library tests passed separately. See the [test ledger](tests.csv), [38 changes](changes.csv) and [84 resolved dependencies](dependencies.csv). The latter includes three local packages and omits system dependencies.
* [Clippy](clippy.csv) found no diagnostics in the final run with warnings denied. The BPK1 regression, key policy and TLS identity controls remain in the suite. The BPK1 restart regression passed in all four AlmaLinux runs with OpenSSL 3.5.10.
* The ignored tests require HDTN, migration, constellation and mixed EPP drivers. [Previous driver testing](https://github.com/banderson777/bpsec-bplib-integration/blob/252da1840aa160edae7e3086ee9cd2a11ebf9c61/docs/alma-packet-qualification.md), [41 Rust routes](routes.csv) from the earlier [114-case matrix](https://github.com/banderson777/bpsec-bplib-integration/blob/b8137bb016b171442178a053588df37739d9ba41/docs/alma-tcpcl-latency.md) and [mutual TLS controls](mtls.txt) are historical context. The earlier records remain separate from the new external tests below.

The [earlier four-implementation regression](https://github.com/banderson777/bpsec-bplib-integration/blob/cdf7fbc/docs/alma-four-peer-regression.md) ran separately against Rust 8c3163e before the test-only changes here. All 34 supported directions from C or Rust to HDTN or ION and back passed within the 114-case matrix. The same report includes 354 protected phases, the older ION failure, pinned rebuild, SPP and mutual TLS controls. Those external observations do not supply MC/DC credit or replace the archived routes in this package.

### Separately driven tests

All five tests marked ignored in the Cargo inventory passed using their drivers with the same Rust source archive. The [driver records](missions.json) include the private log digests and the 20-node delivery manifest. The [checker](mission_drivers.py) reconstructs all 48 expected payload hashes, checks delivery IDs, requires activity on every node and rejects incomplete release. These runs add no instrumented observations.

| Trace | Independent execution and result |
|---|---|
| T264 | C BSL ciphertext traversed HDTN to the keyless Rust cFS relay. Both bundles arrived. Each reopened queue retained two identities with zero frames, retries, protected copies, offers, handoffs or pending acceptances. The driver also confirmed HDTN rejected the incompatible type-13 control. Custody begins after HDTN in this adapter. The native driver uses its own 1.5-second retry setting. |
| T074 and T328 | The historical writer at 6660fa6 produced uncheckpointed WAL files. Both the current reader and TCPCL replay passed. |
| T030 | Rust endpoints, relay, source and sink with C peers each passed direct EPP signed custody, exact delivery and drain. |
| T003 | Twenty Rust BPNode processes delivered 48 distinct 8,192-byte bundles over TCPCL with four bundles per session, zero outstanding and zero rejected. The accelerated contact plan completed in 12.804 seconds on this VM. |

Run from the tested source with Git access to the old writer, the [prepared native build](https://github.com/banderson777/bpsec-bplib-integration/blob/cdf7fbc/docs/standards-review.md#reproduce-the-review), and a new private results directory. Keep raw logs, keys and queues private. Run sequentially to avoid sharing cFS outputs across feature sets.

```bash
set -euo pipefail
umask 077
unset CARGO_TARGET_DIR RUST_BPNODE_SMOKE_REJECTION
mkdir "$X"
run_case() {
    local name=$1
    shift
    "$@" >"$X/$name.log" 2>&1
    echo "$name PASS" >>"$X/results"
}
run_case hdtn python3 examples/check_hdtn_custody.py "$C" "$B" "$HDTN_SOURCE_ROOT"
run_case upgrade bash examples/check_sqlite_upgrade.sh
run_case direct python3 examples/check_mixed_epp.py "$C" "$B" --base 32000 --evidence "$X/direct"
run_case constellation python3 examples/constellation/scenario.py "$X/network" --tcpcl-only --session-bundles 4
python3 "$EVIDENCE/mission_drivers.py" "$X" >"$X/missions.json"
```

Set `X` to the new absolute output path, `C` to the C checkout, `B` to its native build, `HDTN_SOURCE_ROOT` to the metered checkout and `EVIDENCE` to this review directory.

## Flight paths and remaining complexity risk

The [comparison](comparison.csv) against [the last qualification](https://github.com/banderson777/bpsec-bplib-rust/blob/3c12be9/docs/npr7150/complexity.csv) is unchanged for all 2,122 bodies. The changes to deployed source files are test-only. The [previous refactoring comparison](https://github.com/banderson777/bpsec-bplib-rust/blob/c60a1d6/docs/npr7150/comparison.csv) records the earlier reductions summarized below.

| Selected function | Prior | Current | Responsibilities separated |
|---|---:|---:|---|
| Bundle::parse_profile | 58 | 11 | Primary block, extension identity, data checks and payload header |
| BPSec parse_blocks | 57 | 12 | Primary metadata, canonical fields, extension state and ION payload checks |
| RustBpNode_StartIngress | 52 | 9 | Configuration, identity and route checks, transport plan, binding and worker launch |
| admit_tcpcl_wire | 48 | 13 | Archive, transit, decryption, endpoint policy and custody response |
| decode_ccs_for | 42 | 12 | Collection layout, sequence scope, bounded spans and overlap rejection |
| publish_ltp_and_release_limited | 35 | 15 | Staged group, single dispatch and existing peer paths under the same transaction |
| verify_payload_bib_header | 33 | 14 | Relay header, payload restoration and integrity verification |
| TCPCL read_segment | 29 | 14 | Segment order, transfer identity, buffer reservation and commit before final ACK |
| Lab run_contacts | 81 | 8 | Contact setup, replay, reception, custody acceptance and drain |
| Lab full_endpoint main | 169 | 11 | Settings, source, sink, provisioning, publication and ACK handling |

The flight-facing paths were prioritized by their roles in admission, persistence, forwarding and authenticated delivery. The project has yet to allocate safety criticality. Changes also cover report parsing and publication, PAUSE, contact routing, packet workers, host utilities, relay fixtures and CUDA output assembly. No retry interval, protocol limit, cryptographic policy or SQLite durability setting was relaxed.

Two findings during that earlier refactoring affected the final code. The first extraction of the extension decoder read the CRC marker from the advanced cursor. Existing administrative extension and clockless custody tests caught the regression. The final decoder reads the original block header before consuming flags. Single-transport builds then exposed unused ingress fields. Feature gates now follow the compiled transports and the isolated checks fail on compiler warnings. The complete qualification was repeated after these changes.

### Additional executable checks

The [endpoint driver](endpoint.py) starts an actual source and sink over loopback STCP. It uses fresh temporary software keys for the serial and pipelined cases. A third case uses ML-KEM-768 and ML-DSA-65 for signed key establishment. The driver makes just the first three records available, checks publication without an end marker, stops both programs, and supplies the rest on restart. It requires an unchanged installed package and exact receipt, file and EOF bytes. On restart a second isolated source uses the same ephemeral test provisioning and session ID to generate a distinct, validly signed package. The live sink must close that offer without an acknowledgment, keep the installed bytes unchanged and finish the original transfer. A fourth case places a loopback proxy between a serial source and a pipelined sink. The proxy waits for the first durable publication and the sink’s reset marker, resets both TCP connections before the first ACK and requires a byte-identical retransmission. It forwards each subsequent sink ACK only after matching the frame ID. ACK1 is an unauthenticated correlation check on a trusted test hop. All [four modes](endpoint.csv) delivered 18 records of 4,096 bytes plus EOF. This checks interrupted publication and restoration of saved state. It does not simulate a power cut or measure final custody drain.

The same driver requires rejection of 17 invalid CLI and feature combinations before creating state. The [application driver](apps.sh) also checks 64 ordered events for eight frames at five STCP nodes and four invalid chain settings. These checks run alongside the standard, LLVM and decision measurements. They contribute no additional named Cargo tests. No GPU device is needed for the CPU feature rejection tests.

### Separate GPU endpoint qualification

The AlmaLinux VM had no CUDA device. The same source archive ran on [Ubuntu WSL](cuda_host.txt) with an RTX 3070 Ti, driver 621.14, Clang 14 and Rust 1.96.0. The release build adds gpu-gcm to the host feature list. T457 exercised the configuration guards again with CUDA enabled. Two GPU-only tests rejected mismatched seal inputs without modifying the frame and stopped invalid grouped input before admission. Five [source and sink runs](cuda.csv) delivered 18 records and EOF each with exact content and receipts. Each row reports source / sink counts from the [device logs](cuda.txt).

| Mode | Record bytes | GCM targets | Launches | Work splits | Replays |
|---|---:|---:|---:|---:|---:|
| software | 4,096 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| single | 4,096 | 38 / 38 | 38 / 38 | 0 / 0 | 0 |
| batch | 4,096 | 38 / 38 | 3 / 3 | 0 / 0 | 0 |
| split | 1,048,576 | 38 / 38 | 6 / 6 | 3 / 3 | 0 |
| retry | 4,096 | 38 / 40 | 2 / 20 | 0 / 0 | 1 |

The software control ran inside the GPU-enabled build. With a batch limit of eight, the 4 KiB case reduced launches from 38 to three per side. With two streams and 1 MiB records, the runtime split work three times in each direction. Resetting the first acknowledgment caused one replay and two extra receive targets. No timing, speedup or cryptographic validation claim follows from these counters.

The [GPU endpoint ledger](cuda_decisions.csv) pools the three tests and five scenarios within this one build. Its [observations](cuda.gz) use the same site map as AlmaLinux. The verifier checks the map and lockfile hashes, regenerates the ledger and parses the counts. The GPU column in [priority.csv](priority.csv) contains two pairs in the selected 39. Both are also present on the primary build. These are Rust endpoint decisions. Device kernels, the separate CUDA crate and cross-build pairs receive no coverage credit.

To reproduce, use a CUDA-capable WSL host with a compatible NVIDIA driver, NVPTX-capable Clang++, nvidia-smi, Rust and the locked dependencies cached for offline use. If Clang is outside PATH, point CUDA_CLANG to the installed executable and add its shared libraries to LD_LIBRARY_PATH. From the extracted evidence ZIP, use a fresh directory and run the outer [GPU driver](gpu.sh) against the pinned source.

```bash
here=$PWD
work=$(mktemp -d)
mkdir "$work/rust"
tar xf source.tar -C "$work/rust"
cd "$work/rust"
CUDA_CLANG=$(command -v clang++-14) LD_LIBRARY_PATH=/usr/lib/wsl/lib bash "$here/gpu.sh" "$work/gpu"
```

Run the additional CRC and batch checks in that same shell with `CUDA_CLANG=$(command -v clang++-14) LD_LIBRARY_PATH=/usr/lib/wsl/lib bash "$here/accelerator.sh" "$work/gpu"`. This requires a fresh accelerator log. See the [supplemental observations](#separate-feature-builds).

Inspect cuda.csv, cuda_host.txt and cuda_decisions.csv in the new gpu directory. Preserve the event log for comparison. Batching and launch counts may vary with scheduling.

## Earlier receiver and transmission changes

The [previous screen](https://github.com/banderson777/bpsec-bplib-rust/blob/e5d4126/docs/npr7150/complexity.csv) and this run use the same counting rules. Scores belong to individual bodies. The smaller entry points delegate work, and their scores do not describe the aggregate path.

| Entry point | Before | Current | Responsibilities separated |
|---|---:|---:|---|
| LTP process_datagram | 83 | 14 | Decode, bounds, peer binding, session reservation, report replay, admission |
| TCPCL send_connected_frame | 118 | 14 | Negotiation, route claims, durable offers, duplex input, ACK and CCS, refill and drain |
| RustBpNode_StartEgress | 72 | 1 | FFI wrapper delegates to plan validation, handoff, per-contact and graph workers |
| LTP maintain | 16 | 12 | Report retry separated from cancellation and idle expiry |

The LTP induct validates the packet before reserving a bounded session. Overflow checks include an offset at the block ceiling and u64::MAX. Replayed checkpoints may reproduce reports but cannot readmit data. Report retries retain the original deadlines. The native contact worker owns mutable reply and custody state directly. It commits a custody offer before writing, checks the active route at first write and releases the payload lease before refill. A transmission ACK alone cannot retire a custodial offer. Existing regressions cover redial, busy writers, interrupted contacts, identity validation, refusal and recovery.

The [TCPCL contact module](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/examples/support/transmission.rs) and [worker startup module](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/examples/support/egress.rs) have no screened body above 15. Check the complete ranked inventory before allocating safety-critical functionality.

## LTP sending and report processing

The [sender](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/src/ltp.rs) now separates checkpoint and repair cycles from socket ownership, per-session scheduling and report validation. The [prior screen](https://github.com/banderson777/bpsec-bplib-rust/blob/d4accc1/docs/npr7150/complexity.csv) used the same source counting rules. The table compares individual function bodies, including the entry points after delegation.

| Function | Prior score | Current score | Work separated |
|---|---:|---:|---|
| exchange_block | 53 | 7 | Segment emission, one-shot start callback, gate, retry and cancellation |
| Outduct::send_window | 50 | 6 | Framing, independent deadlines, pending sessions and report dispatch |
| Reports::add | 31 | 6 | Identity, bounds, claim decoding and scope merging |

All 136 bodies screened in src/ltp.rs score at most 15. The highest score is in cancel_sender. The [line inventory](coverage.csv) shows 1,405/1,456 mapped LTP lines hit in both runs. The score of a wrapper alone cannot establish the complexity of the entire path. A successful send returns the connected socket for reuse after clearing the traffic mark. Errors during the exchange discard that socket. The default checkpoint interval remains one second. A declared pause suspends the serial timer. Unanswered windows retry individual checkpoints. None of the LTP reports authorizes a BP custody release.

**NC-04.** Previously a report bearing the current checkpoint and the previous repair trigger's serial could contribute a partial scope before the serial was rejected. A later report covering the complementary range could then make the block appear complete. The sender now checks the serial against the trigger before decoding claims or changing accumulated state. In the 12-byte regression, the valid second half alone must remain partial. Only a fresh first half completes the report.

We also ran a negative control on AlmaLinux using a disposable copy of d4accc1. We appended only the LTP15 test, adapting it to the old six-argument add method and applying the caller’s serial filter after add returned. That version failed the assertion that the second scope was partial. The regression passed on bb038fd and the current revision. This intentional failure is separate from the qualification counts.

### Automated interruption and storage tests

The [LTP unit tests](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/src/ltp.rs#L2671) and [integration tests](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/tests/fault_injection.rs) are part of every full qualification. All seven passed in both ordinary runs and both instrumented builds. The [fault driver](faults.py) also repeats them serially three times. All [21 additional checks](faults.csv) passed. A one in a case column means one named passing execution in that log. Missing, extra, failed or ignored cases fail the driver. Follow the IDs into [traces.csv](traces.csv) for exact names and procedure locations.

| Trace | Injected event | Required observation |
|---|---|---|
| LTP15 | Previous trigger reused on a split report | Reject it without counting its bytes |
| LTP16 | Peer discards the first 64 bytes of a 128-byte block | Repair just that gap with the next checkpoint and correct report number. Notify the application once |
| LTP17 | Withhold one of two reports, then send a stale cancellation for the completed neighbor | Only the unanswered checkpoint repeats, byte for byte, once |
| LTP18 | Close the contact gate for at least 1.15 s after transmission with zero retries allowed | Resume and complete on the original checkpoint |
| DB18 | Limit a disposable SQLite store to 128 pages and exceed capacity on the second insertion | Observe SQLITE_FULL. Reopen with prior data intact and no partial batch, lift the cap and retry |
| DB19 | Abort the second custody release update with a test trigger | Both records survive reopening. Removing the trigger allows the whole release |
| DB20 | Abort receiver admission before commit | Observe no report during the 100 ms check and no record. Replay after recovery yields a report and one persisted frame |

From the repository root, use the following commands for a focused rerun of three unit cases and four integration cases. Use a provisioned Cargo cache for offline runs. Leave the LTP service at its default.

```bash
cargo test --offline --locked --features epp,ltp,spp,pq --lib ltp::fault_ -- --test-threads=1
cargo test --offline --locked --features epp,ltp,spp,pq --test fault_injection -- --test-threads=1
```

These tests use in-memory report state, private loopback UDP endpoints and temporary WAL databases. No network interface or system disk is disabled or filled. A controlled contact gate and SQLite errors exercise specific application recovery paths. Power cuts, physical media faults, failed device flushes and flight radio outages still require separate testing.

## Decision coverage

### Source-level decision coverage

[Per-file results](decision_summary.csv) · [Decisions and witness pairs](decisions.csv) · [Boolean observations](observations.gz) · [Run hashes](decision.sha256)

**2,171 of 2,315 candidate conditions have an independent-effect witness (93.78%).** The [condition comparison](condition_delta.csv) checks the complete site inventory against the [previous ledger](https://github.com/banderson777/bpsec-bplib-rust/blob/3c12be9/docs/npr7150/decisions.csv). The site identifiers, byte positions, shapes, expression hashes and denominators match. This comparison counts changes by operand, even when the selected pair changes. The 106 scoped unit witnesses below overlap these observations and are reported separately.

The project has no signed flight or safety allocation. For this review we included the Rust libraries and bindings, both node binaries, cFS adapters, application support modules and full_endpoint. That deliberately includes some host-only paths. The scan found candidate sites in 52 files. Sixteen other example files are labeled lab. The separate CUDA crate, third-party code and test procedures are outside this decision measurement. Conditional code in the scanned files stays visible even when unavailable in this build.

| Candidate category | Sites | Sites with every condition demonstrated | Demonstrated / conditions |
|---|---:|---:|---:|
| Single Boolean | 1,227 | 1,152 | 1,152 / 1,227 |
| Compound | 416 | 371 | 1,019 / 1,088 |
| Total | 1,643 | 1,523 | 2,171 / 2,315 |

Of the 120 incomplete sites, 30 have partial evidence, 40 showed one outcome and 50 had no completed observation. Another 208 pattern-binding conditions are listed separately without MC/DC credit. Outside the candidate set, lab examples have 169 Boolean sites with 6 of 217 conditions demonstrated and nine pattern sites. The scope excludes object-code analysis and cannot establish flight safety.

**How to read the evidence.** [probe.sh](probe.sh) creates a separate tree and builds it with the same CPU feature set. The [syntax visitor](complexity/src/decisions.rs) instruments ordinary if and while conditions, match guards, short-circuit expressions and comparisons. The runtime records Boolean leaves in source order, preserving lazy evaluation and evaluating each encountered operand once. One observation per distinct path per thread is sufficient. The signal includes no payload, key, endpoint address or actual operand data beyond Boolean truth. The logger adds work and can affect schedules. Its run supplies no timing evidence. One generated helper in the codec_cost test harness was unused. Clippy checked the unchanged build separately.

The private copy has a fresh log. The published gzip stream contains 71,983 numeric rows, each giving site ID, packed truth values and decision outcome. Each successive two-bit field starting at the least significant bits encodes skipped (0), false (1) or true (2). The [checker](decisions.py) replays each expression tree and rejects impossible evaluation orders, unknown sites and inconsistent results. In the ledger, shape uses prefix operators `&`, `|`, `!` and leaf `x`. Paths use `0`, `1` and `-` for false, true and skipped. Location includes one-based line and column and a zero-based, end-exclusive UTF-8 byte range with an expression digest.

A pair requires the target to be evaluated both times, change truth and reverse the decision. All other operands evaluated in both must agree. This short-circuit criterion permits skipped operands. It provides less information than holding every other input fixed in two complete vectors. For example, site 1618 at [LTP options validation](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/src/ltp.rs#L151) has six witnesses. Paths `011110` and `011111` isolate the retry ceiling. For the first condition the rejecting path `1-----` never evaluates the remaining limits. The archive verifier checks the source and event hashes and reconstructs the entire decision ledger and its per-file [summary](rollup.py).

**Earlier tests.** T357 checks all 256 combinations of mock token role, key size, permissions and object flags against both requested roles. T358–T364 test TCPCL negotiation and segmentation, LTP budgets, dispatch debt, EPP channel endpoints, administrative reports, graph edges and calendar conversion. T365–T369 cover record admission, cFE startup, a real loopback reply with each field changed separately, CLI rejection and lunar contact windows. Both five-condition token role predicates, the seven-field reply and record checks, the five-field edge check and the six LTP limits have a pair for every operand. Site observations pool executions. These procedure links describe intended stimulus and do not assign an individual event to a particular test.

### Flight paths outside the four priority files

The [previous qualification](https://github.com/banderson777/bpsec-bplib-rust/blob/3c12be9/docs/npr7150/README.md#flight-paths-outside-the-four-priority-files) left 133 open conditions in 30 other files. The first priority was to check whether interrupted transfers, unavailable routes and memory pressure could release a stored bundle too soon. Test code and evidence tools changed. Flight behavior, custody policy, timers and validation rules stayed unchanged.

| Component | Prior | Gained | Lost | Current / conditions | Missing |
|---|---:|---:|---:|---:|---:|
| cFS BPNode | 260 | 0 | 0 | 260 / 273 | 13 |
| Secure EPP | 224 | 0 | 0 | 224 / 227 | 3 |
| LTP | 252 | 0 | 0 | 252 / 257 | 5 |
| Authenticated endpoint | 126 | 0 | 0 | 126 / 146 | 20 |
| Four priorities | 862 | 0 | 0 | 862 / 903 | 41 |
| Other candidates | 1,279 | 30 | 0 | 1,309 / 1,412 | 103 |
| All candidates | 2,141 | 30 | 0 | 2,171 / 2,315 | 144 |

Coverage outside the four files rose from 1,279/1,412 (90.58%) to **1,309/1,412 (92.71%)**. The [review](review.csv) accounts for each of the original 133 conditions. The [condition ledger](outside.csv) records the expression, execution paths and supporting tests. The [file inventory](outside_files.csv) includes unchanged files. These are the files with new primary pairs.

| Source | Missing before | Gained | Lost | Missing now |
|---|---:|---:|---:|---:|
| `examples/support/transmission.rs` | 10 | 7 | 0 | 3 |
| `examples/support/live_relay.rs` | 5 | 4 | 0 | 1 |
| `examples/support/egress.rs` | 12 | 3 | 0 | 9 |
| `examples/support/native_packet.rs` | 4 | 3 | 0 | 1 |
| `src/report_archive.rs` | 3 | 3 | 0 | 0 |
| `examples/support/worker_events.rs` | 2 | 2 | 0 | 0 |
| `src/bundle.rs` | 3 | 2 | 0 | 1 |
| `examples/cfs_stcp_peer.rs` | 2 | 1 | 0 | 1 |
| `examples/support/bib_exchange.rs` | 2 | 1 | 0 | 1 |
| `examples/support/five_node.rs` | 2 | 1 | 0 | 1 |
| `examples/support/relay.rs` | 5 | 1 | 0 | 4 |
| `src/custody.rs` | 2 | 1 | 0 | 1 |
| `src/epp.rs` | 1 | 1 | 0 | 0 |

#### Flight-critical observations

| Trace | Stimulus and acceptance criteria |
|---|---|
| T591 | Hold a second SQLite writer before and after arming an offer. An empty window reports backpressure. A live window drains without arming the next bundle. Invalid subjects, reverse traffic, EOF and reset leave custody pending. A route mismatch writes no bytes. A clockless bundle gets a rebuilt image and stays pending when the contact closes. |
| T592–T594 | Reserve the entire 65,536-byte workspace and wait for a capacity wait before releasing it. Handoff preserves the complete frame. STCP receives the same transfer ID and bytes, and the matching ACK retires it. A rolling graph contact checks the negotiated TCPCL peer and the delivered wire image. A separately paced LTP handoff worker stops and the outbox reopens empty. |
| T595–T597 | Stop LTP after receipt of a data segment and before a link report. Reopening the queue returns the original frame. In both EPP receive policies, one invalid BP image generates an error and only the subsequent valid bundle reaches storage. A disposable Linux subprocess observes listener hangup, lowers its own soft descriptor limit for a two-entry poll and restores it before checking normal polling. |
| T587–T590 | Check the extension boundary and reserved block numbers, reject residual custody at plain delivery, read a clockless signal with a CRC-free age block and reject extra age bytes. Six archive creators converge on one directory. A dangling link is rejected and an overlong final name leaves no staged report. The read-only directory check depends on the user's privileges. |
| T598–T600 | Make the ADU readable while the protected outbox exceeds the Linux pathname limit. Confirm the source retains the ADU. Exercise an invalid downstream address scope and preserve the same pending relay record through a 15-second route wait on recovery. A missing restart gate separately expires after 25 seconds. |
| T601–T605 | Leave loopback peers absent for the real BIB, relay and STCP accept deadlines. Cargo builds the BIB and relay checks in two targets each. The 17 new procedures therefore have 19 test identities. |

**Attribution.** Among 30 new primary pairs, 15 can be demonstrated within a single procedure in the [208 replay records](isolated.csv). Of these, 15 have at least one new test that demonstrates a pair. The [selected path ledger](outside_paths.csv) identifies which new tests observed each side of the particular pair chosen by the full run. Both sides appear for 15 pairs, including 15 in a shared procedure. One side appears for 15 and neither for 0. A replay can demonstrate a different valid pair. Execution of a rejection path alone earns no credit for a later guard.

**Collection and repeatability.** In the second standard run, a cFE self-check message interrupted a Cargo result before its success line. The observer run separately stopped a supervised service after it printed only the word `receive` and a space. Both interruptions triggered inventory checks. The [collector](collect.py) now recognizes that exact message only inside the STCP smoke target, for two known test names and a complete standalone success line. The standalone target also permits an unfinished receive prefix immediately before a complete outcome. Collection resumed from the original unedited logs. Negative tests cover missing, failed, ignored, malformed and duplicate messages and the wrong test or target. The [pinned replay](rerun.sh) writes the full condition comparison before failing on a missing baseline pair, even if an unrelated gain keeps the percentage unchanged. The identity check covers all 2,029 measured sites. The [collector tests](test_evidence.py) cover both diagnostics. Run this qualification on an unprivileged account with write access to a private temporary directory.

#### Separate feature builds

The [supplement](supplement.csv) has 38 distinct pairs for primary gaps. The [checker](feature_witnesses.py) reconstructs each build from its own events. No cross-build pairing contributes to the primary score.

| Build | Pairs among the 133 | Evidence |
|---|---:|---|
| AlmaLinux, software and STCP without PAUSE | 10 | [Dispatch](plain.csv) and [results](plain.txt) |
| Ubuntu WSL, gpu and gpu-gcm | 28 | [Host decisions](accelerator.csv) and [results](accelerator.txt) |

The STCP driver checks five invalid configurations, an empty lunar plan and three durable delivery modes with conflicting replay. The WSL driver adds an empty combined CUDA group to the size and count boundary cases. All four inputs to the combined group guard (1361) have independent pairs in this build. The six CRC tests, three GPU integration tests and five endpoint scenarios passed. Only Rust host decisions are measured here. Device kernels remain outside this scope.

#### Remaining work

Among the 103 open conditions outside the four files, 22 are in partially demonstrated decisions, 32 in decisions with one observed outcome and 49 in decisions with no completed observation. **65 have no demonstrated pair in any of these three builds.** The [follow-up list](review.csv) separates deployment choices from runtime and platform checks.

Start with buffered TLS data while a writer is busy, poll failure inside the active packet worker, graph worker startup and redial shutdown. T588 reached the plain-profile rejection before the residual custody check at 1238.2. T589 reached administrative validation before the trailing-data check at 1402.1. Both remain open for independent review. Provider result checks need controlled fault evidence. Windows filesystem behavior requires a matching host. No condition was waived or excluded.

### Recheck of the four priority files

The [39-condition ledger](priority.csv) follows the same operands as the [earlier review](https://github.com/banderson777/bpsec-bplib-rust/blob/a43e042/docs/npr7150/README.md#results-for-the-39-priority-conditions). The 13 earlier primary gains remain covered. Another seven have pairs only with the reduced build, leaving 19 in this specific review. The broader four-file inventory includes 22 more conditions with feature-specific evidence from previous passes. The tables above retain every condition in the primary denominator.

#### Earlier procedures repeated here

* **T461, LTP cancellation.** The unresolved options have a zero checkpoint interval. A connected UDP refusal could appear on a subsequent send before the receive guard ran. With resolved defaults, an idle peer reaches the bounded receive timeout and a closed peer returns connection refused on the first wait. The test checks the cancellation bytes and the number of stop checks.
* **T462, TCPCL custody.** A real negotiated loopback connection sends data and custody signals from a dual-role peer and a signal from a downstream-only peer. A delayed admission commits data but misses the exchange deadline. In the protected case, withholding the first reverse ACK fills eight additional reply slots. The tenth request fails before admission and the nine accepted records remain pending.
* **T463–T465, cFS.** Fully reserve a 64 KiB pool, observe a deferred graph scan, release the control reservation when a waiter enters the allocator, and verify one dispatch on retry. Start and stop direct EPP ingress. Accept 32 session bundles and the maximum 32-bit timeout, then reject each oversized setting independently.
* **T466–T467, secure EPP.** Stop an idle induct, verify that explicit pacing disables grouped dispatch, then preload eight records behind a closed contact and open it with a seven-session source window. Check the delivered bytes, duplicate markers and durable state along both raw and encapsulated signed LTP chains.
* **Endpoint replay.** Two offers of the same signed package to a fresh provisioned sink must return correlated ACKs and identical installed bytes. The restarted original sink still rejects a different valid package. A separate pipeline sink expects a different EOF index. It must reject the authentic first record twice with no ACK, receipt, publication or reset marker. The original transfer must still complete.
* **BP11, lunar recovery.** See [the executable checks](#standalone-executable-integration). The primary probe and each of ten independent runs must demonstrate both site 1192 operands.

The [reduced build](variant.py) uses the same instrumented sources with defaults disabled and only software, STCP and handoff batching enabled. Its [seven cases](reduced.gz) run separately from the primary and GPU builds. They exercise a drained and populated batch, disabled engine and TCPCL paths, unsupported security settings, overflow limits and the PQ request gate. With TCPCL enabled, ingress_limits rejects the invalid count and timeout before the repeated checks at site 241. The reduced build reaches those checks directly. The verifier regenerates [the reduced ledger](reduced.csv) independently.

### Supplemental fault tests

Three of the 19 conditions still open in both AlmaLinux builds have [both outcomes in a dedicated test harness](boundary.csv). For each of these sites the [compressed observations](boundary.gz) include both vectors from one named procedure. The [driver](boundary.py) copies the already instrumented tree, checks each insertion point occurs exactly once and inserts [test-only hooks](boundary.rs) outside the three recorded expressions. It leaves the primary probe and the deployed code untouched. The priority ledger links these procedures separately. They receive no ordinary-build credit.

* **pending_recheck (76.1)** runs expiry once with a pending subject and once with a second SQLite connection committing release between the scan and the dispatch claim. The second connection checks the exact frame before and after retirement. Both passes leave no pending subject.
* **startup_rollback (248.1 and 249.1)** returns a simulated nonblocking setup error on a real bound listener, then separately returns a simulated worker start error after the first worker starts. Each failure must consume its one-shot event, return without publishing ingress, permit a two-worker restart at the same address, and release the port on shutdown. The test does not induce kernel resource exhaustion.

### Feasibility review

The remaining 16 comprise eight compile-time choices, two coupled operands and six paths constrained by implementation invariants or bounded-run assumptions. An ID such as 811.7 denotes site 811, seventh Boolean operand. The following dispositions are engineering arguments for review under SWE-219. **No operand was removed, waived or awarded test credit through analysis.**

| Operands | Disposition and rationale |
|---|---|
| 182.1, 187.1, 189.2, 193.2, 838.2 | Fixed feature selections for handoff batching, LTP and EPP. Changing a Cargo feature requires a different executable. The selection itself cannot take both values in one build. |
| 834.1 | The Unix target predicate is constant on both Linux hosts. Testing another target would require a separate build. |
| 307.3, 410.2 | GPU-GCM and PQ availability are compile-time constants. Runtime configuration can exercise adjacent operands, including 410.1 on STCP-only. |
| 811.7 | Infeasible independent change under the current criterion. The same role is compared to Source at operands 3 and 7 with opposite polarity. Reaching 7 always evaluates 3. Changing 7 changes 3 as well. |
| 1765.6 | Infeasible independent change. The block size is immutable during the decision. Operands 2 and 6 both test whether it is zero, and 2 is always evaluated before 6. |
| 1632.1 | On Linux a successful UDP datagram send transfers the whole datagram. An error returns through the preceding question-mark operator. A short successful write requires a different transport contract or a test double. |
| 1675.1, 1676.1 | The outer duplicate search and its equality check use a nonzero incrementing atomic session ID. With at most 16 slots, equality needs an entire nonzero 32-bit cycle between allocations, including intervening callers. This is a bounded-run assumption. It is not a lifetime uniqueness guarantee. |
| 1678.1 | Pending::report uses the full block as the checkpoint range. Every positive gap overlaps that range and report_gaps rejects it before Complete can carry a nonempty gap list. T439 checks a partial claim without allowing completion. |
| 339.1 | Only a validated group can reach staged publication. start_admission checks the record count before passing on the same owned group. Recomputing with unchanged bytes and parameters yields the same count. The synchronous rejection path is exercised separately. |
| 407.1 | seal_group checks equal input counts and chunks equally. A successful seal_cuda_batch maps one output per header or returns an error. A shorter successful vector would break that contract. |

Run `python3 feasibility.py` to check the two repeated-input arguments. The script pins each expression digest and enumerates all 256 and 128 complete truth assignments respectively. Enforcing just the repeated-input relation reduces 13 short-circuit paths to 10 and 12 to 9. Each target has an independent pair in the unconstrained model and none under its relation. The script also checks the observed paths against the model. No model-generated path enters any execution ledger.

**Where evidence is missing.** Sort the summary by missing conditions. Use the site and operand numbers in the condition comparison to select the next targeted cases. Review each site against the deployed build and safety allocation. Distinguish disabled features, infeasible combinations, error returns and untested operational cases. A skipped argument or a failed operation before the condition returns gets no synthetic value. Review coupled expressions, opaque macros and calls, implicit error propagation, match selection, pattern bindings, constant contexts and generated code separately. This experimental syntax tool cannot enumerate all of those decisions. No automatic waiver or safety approval is assigned.

### Exhaustive unit predicates

[Measured vectors](mcdc_vectors.csv) · [Independence pairs](mcdc.csv) · [Measurement and validation](mcdc.py)

**106 of 106 Boolean inputs demonstrated independent effects in 27 selected production decisions.** This repeats the prior exhaustive scope. The predicates cover intake, data security, custody, backpressure and routing. The driver executed 480 vectors, covering all Boolean combinations for each selected three- to six-input function. The table lists the inputs in declaration order. The qualification job runs the real predicate for every declared input vector and compares its result against a separately specified expected set. It then derives a pair for each input from the observations. The vectors in a pair differ in exactly that input and produce opposite decisions. For example, can_start returns true for 1100 and false for 1110. Adding the routing requirement changes the decision when permission is absent.

| Predicate | Conditions in bit order, left to right | Independent inputs |
|---|---|---:|
| sender_ready | engine set, port set, address specified, size allowed | 4/4 |
| report_matches | engine, session and checkpoint match, serial differs from trigger | 4/4 |
| report_bounds | nonzero serial, upper bound in block, ordered scope, allowed claim count | 4/4 |
| claim_fits | ordered, separated, nonempty, fits in scope | 4/4 |
| delete_unprocessed | Required local extension handling (local, known, required) | 3/3 |
| ion_layout | ION security layout and custody exclusion (mode_ok, timed, replicated, unchecksummed, secured, custody) | 6/6 |
| ccs_run_count | CCS run bounds (nonempty, odd, fits, legacy, bounded) | 5/5 |
| compatible_envelope | Acceptance envelope identity (source, destination, silent, dated, lifetime) | 5/5 |
| ion_relay_header | BIB relay processing (standard, full, sha512, previous) | 4/4 |
| can_split_handoff | Handoff fallback (multiple, full, invalid) | 3/3 |
| valid_offer_group | Protected offer admission (identified, future, bounded) | 3/3 |
| valid_limits | PAUSE configuration (complete, storage_ok, ingress_ok) | 3/3 |
| segment_order | TCPCL segment order (data, reserved_clear, start_matches, single, complete) | 5/5 |
| relay_ingress | Inbound relay permission (relay, endpoint_key, tcpcl) | 3/3 |
| packet_listener | Packet listen requirement (peer, epp, engine, listening) | 4/4 |
| valid_spp_mode | SPP mode selection (spp, compiled, direct, protected) | 4/4 |
| grouped_source | Source grouping (burst, source, retry_ok, pipelined) | 4/4 |
| retry_relay | Relay retry (burst, relay, empty) | 3/3 |
| immediate_poll | Induct polling (automatic, failed, open) | 3/3 |
| usable_contact | SPP slot and address validation (vacant, distinct, bound, port, specified) | 5/5 |
| route_candidate | Route eligibility (nonempty, current, remote) | 3/3 |
| valid_extent | start in range, nonempty, fits, exact byte count | 4/4 |
| valid_checkpoint | service matches, nonzero number, final red, triggered | 4/4 |
| batch_allowed | relay, rolling, scheduled, multiple | 4/4 |
| retry_allowed | retry budget, transit, claimed, routed | 4/4 |
| can_start | plan unchanged, contact open, routed, permitted | 4/4 |
| can_refill | batchable, custodial, refused, open | 4/4 |

This is **unit-level unique-cause MC/DC** on read-once Boolean functions. All argument values are supplied even when the expression short-circuits. The ledger records inputs and results, without instrumenting the evaluation order inside the compiler. Some input combinations cannot occur at the packet interface. For example, a nonempty extent above the ceiling cannot also fit. The measured denominator excludes callers, other expressions, macros, unselected features, machine code and unreachable-path analysis. No whole-component percentage follows from these pairs.

The ten previously measured decisions use the original four-input observer. The [variable-width observer](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/tests/support/decision.rs) runs inside the unit tests. See the fourteen SWE-219 entries in [traces.csv](traces.csv) for links to test procedures. The [driver](qualify.sh) captures a separate serial test log. The collector checks the individual test names and each vector width. Missing or duplicate observations, a changed expected result, a missing independent pair or incompatible signatures fail collection. The offline verifier re-derives every witness from the packaged vectors and pinned source. Extend the scope by adding reviewed production predicates, their independent truth sets and executed unit vectors. Preserve project review of infeasible conditions and tool suitability.

## Standalone executable integration

**NC-05, CLI observation race.** On revision `4479c9d` both main runs passed but the separate STCP build failed DB17 at tests/standalone.rs line 97. A sequence could be released between listing its ID and loading its frame. The observer unwrapped an empty result. Revision `3727c21` reads up to three frames from one ordered SQLite statement and still requires an empty source and exactly one byte-matching sink frame after service shutdown. No production custody code changed. The fresh qualification passed, including the standalone tests and [ten further DB17 runs](cli-repeats.sha256). Reproduce those runs with `bash docs/npr7150/repeat_cli.sh /var/tmp/rust-next` from the tested tree after qualification. The script keeps each attempt and stops at the first failure.

The [CLI driver](https://github.com/banderson777/bpsec-bplib-rust/blob/11eceb6/tests/standalone.rs) runs the actual Cargo binaries with isolated stores, temporary loopback addresses and a 15-second polling deadline per step. It stops only the child processes it starts and reopens the stores to verify durability.

* custody_node rejects an invalid identity before database creation, accepts the same file twice with one identity and drains a single pending frame to the sink. The test verifies all identity and payload bytes.
* lunar_node rejects an invalid window, injects a CRC-32C bundle and forwards during a repeating contact. The test verifies the recovered payload and endpoint metadata and rejects a damaged frame before creating an output file.

A third CLI test checks invalid configuration and short frame handling before service or publication. All three pass with the default PAUSE feature and with only software and STCP enabled. The [additional checks](extra.sh) compile the native app separately for STCP, TCPCL, EPP and LTP with default features disabled. [Log digests](extra.sha256) identify those private results. These are local plaintext transport exercises. No cross-implementation, orbital, throughput or flight deployment conclusions follow.

Long-running services were previously stopped before LLVM could flush their counters. [coverage.sh](coverage.sh) enables LLVM runtime counter relocation and per-process continuous profiles for those services and the application driver. It requires at least four service profiles and nine application profiles. The test harness still checks durable state after shutdown. This run hit 104/110 custody_node lines and 146/148 lunar_node lines. With both services starting together, immediate delivery could skip the failure branch. After empty dispatch, BP11 runs the sender with one closed route and one unavailable loopback contact on port zero. It observes two failed attempts on the open route and none on the closed one, stops the sender, verifies the exact pending frame, then delivers it over a real contact. This recovers lines 161–163. Site 1192 recorded `00` (attempt), `01` (hold) and `1-` (closed). Before injection, BP11 closes two empty inbound streams in sequence. The single listener accepts once per turn, so observing both closes establishes an intervening empty dispatch. The verifier requires lines 73, 159, 161–163 and 282, the line threshold and both contact pairs. The replay driver requires both pairs in every BP11 run.

The initial LCOV import encountered two relative module paths for the shared MC/DC test helper. The collector now filters paths to the declared implementation inventory before checking uniqueness. Reprocessing the original profiles kept the full production denominator. Duplicate implementation paths still fail collection. The regression fixture exercises both cases.

## Structural measurements and priorities

[Coverage by file and missed line ranges](coverage.csv) · [Ranked functions and closures](complexity.csv) · [Instrumentation log and artifact hashes](instrumentation.csv)

| Scope | Hit / mapped lines | Line coverage | Bodies above 15 / screened |
|---|---:|---:|---:|
| Libraries | 8,636 / 8,814 | 97.98% | 0 / 993 |
| Binaries | 250 / 258 | 96.90% | 0 / 28 |
| Applications | 7,408 / 9,306 | 79.60% | 0 / 1,063 |
| GPU | 0 / 0 | unmeasured | 0 / 38 |
| All | 16,294 / 18,378 | 88.66% | 0 / 2,122 |

The [previous run](https://github.com/banderson777/bpsec-bplib-rust/blob/3c12be9/docs/npr7150/coverage.csv) hit 16,266 of 18,378 mapped lines. The four priority files now reach 2,017/2,170 lines in cfs_bpnode_app, 1,236/1,281 in secure_epp, 1,406/1,456 in LTP and 807/835 in full_endpoint. Line hits alone provide no condition-pair credit.

Only LLVM LCOV DA records in the selected source directories contribute to the physical line counts. Linked code without a hit counts as missed. Files without measurements remain visible and contribute no denominator. The library row includes the Rust libraries under src, crypto/src and bpsec-kem/src. Binaries are src/bin. Applications include native adapters, flight-facing examples, demonstrations and benchmark programs, so the pooled figure is not a flight metric. Separate tests, dependencies, build artifacts, documentation and this analysis tool are outside the denominator. The GPU row covers the static complexity screen only. Separate device runs have no LLVM line measurements.

The analyzer drops spans of test functions and test-only modules, functions and impls gated by cfg(test) or conjunctive test gates, and the separately included concurrent_contacts, constellation_host and secure_epp_tests modules. Mixed files can still contain helper code. LLVM JSON function and region totals are raw and include mapped tests within a file. LLVM summary lines can count overlapping spans, so use the separate physical line columns. No branch, condition, object-code or MC/DC results are inferred from LLVM line hits. Concurrent scheduling can vary the lines hit.

The [Rust syntax analyzer](complexity/src/main.rs) parses the source with pinned syn. Each function, method with a body and closure starts at one. It adds one for if, while, for, let-else, each short-circuit operator, question-mark propagation and match guards, plus the number of extra match arms. Nested closures and functions receive separate scores. Plain loop has no conditional test. This conservative source screen includes optional configurations. It does not expand macros, build a compiler control-flow graph, count all pattern alternatives or model unwinding. The macro column counts unexpanded invocations. A low result cannot exclude hidden decisions.

**Zero of 2,122 screened bodies exceed 15**, unchanged since the preceding run. The highest score is 15. No analyzer exemptions or project waivers were added. The screen counts 967 closures separately. Named local closures keep borrowed sockets, database statements and worker state within their original ownership scope. Calls and nested bodies still contribute to the behavior of a complete transaction. In particular, the lab relay contact loop still spans hundreds of lines.

Summing score minus one across bodies gives 5,974 decision increments in both runs. This is an inventory of syntax counted by the tool. A lower entry point score does not measure reduced work or prove that every complete control path is simple. Review the boundaries and call chains independently, especially where a policy combines many helpers.

Under [§3.7](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter3), safety-critical applicability is a component decision. SWE-219 has limited decision evidence. Full safety-critical MC/DC remains open. SWE-220 has screening evidence only. Obtain approved component boundaries, tool validation, independent review of the counting convention, and a decision on each applicable exceedance. SWE-190 now includes measured coverage. The project still has to select and approve criteria, evaluate gaps and establish test adequacy. No waivers are assumed.

## Bidirectional traceability

The [606 trace records](traces.csv) cover every named test from the main feature build across 49 primary implementation files and [11 proposed allocations](allocations.csv). We retained all 587 prior links and added T587–T605. The verifier requires a unique behavior ID and exact package, target, name and result. T003, T030, T074, T264 and T328 are ignored by Cargo and receive credit only in the separate driver record. The [five findings](findings.csv) are local engineering records. Pending leaves the defect association for review.

Follow P-SPP to SPP01, D-SPP, src/epp.rs and the reopen test. Starting from the test or NC-02 in the [reverse index](reverse.csv) returns SPP01. The index also includes procedure source lines, design components, proposed hazards, code files and related SWE identifiers. There are zero unmapped tests and 25 non-test source files without a primary test allocation. These include auxiliary examples and optional builds. A file hit cannot prove which test exercised which line. The links are curated engineering associations.

The verifier checks test identities and source anchors in the pinned archive, code inventory, linked records, pending status and agreement with the recomputed inverse. Run `python3 reverse.py` after intentional trace edits. The six relationship types in [§3.12 Table 1](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=Chapter3) still require project baselines, system hazard and control identifiers, complete allocations and independent disposition of nonconformances. These local objectives do not create approved requirements.

## Decisions needed for project use

1. **Project manager and assurance team.** Define the intended use, mission phase, version, hardware, fault containment and component boundaries. Classify each under [Appendix D](https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixD), retain independent assessment records and determine safety criticality with SMA. A rover relay, ground test tool and crew command endpoint can have different allocations. No class is inferred from the programming language or simulation.
2. **Engineering and responsible authorities.** Complete SWE-125, including supplier obligations. For each invoked row enter an owner, evidence revision, status and independent reviewer. Record proposed tailoring, rationale, risk and approval references under Chapter 2. Do not treat an empty record as an exemption. Confirm assurance, safety and IV&V obligations, including the relevant NASA-STD-8739.8 activities.
3. **Systems and safety teams.** Extend the test-level traces to the full class-dependent Table 1 in §3.12.1. Connect allocated requirements to verification and nonconformances, then add applicable parent, design, code and hazard relationships. Include negative and off-nominal tests for each hazard control. For applicable safety-critical components, §3.7 requires 100% MC/DC and complexity at or below 15 with documented review and waiver of complexity exceedances. This package includes a preliminary syntax screen. Component-wide MC/DC and authority review remain open.
4. **Verification and security teams.** Set acceptance budgets, resolve analysis warnings, assess reused software and security controls, qualify tools and test on the required target or justified surrogate. Review the secure coding baseline, access authorization, key management and security event handling. Preserve rejected cases and defects through closure.
5. **Configuration and project management.** Supply approved plans, estimates, schedules, training, risk, peer review, audit, version, acceptance, maintenance and retirement records. Retain original logs with access controls. Hashes provide change detection against a trusted copy and do not replace review signatures.

## Verify, package and rerun

Use Python 3.10 or newer. From this directory in a full checkout, run the following. The optional second command checks the section, SWE identifier, authority and class cells against NASA's HTML. A class view does not select applicability.

```bash
python3 verify.py --software-class B
curl -fsSL 'https://nodis3.gsfc.nasa.gov/displayDir.cfm?Internal_ID=N_PR_7150_002D_&page_name=AppendixC' -o /tmp/npr7150-appendix-c.html
python3 verify.py --appendix-c /tmp/npr7150-appendix-c.html
python3 verify.py --output /tmp/rust-npr7150-evidence.zip
```

The ZIP includes the evaluated Git archive, evidence files and SHA-256 inventory. Extract it and run `python3 verify.py` at its root, without a Git checkout or network. Treat the package as unsigned. The pinned archive digest can depend on Git archive formatting. Use the packaged archive if the local Git version produces different bytes.

The tested tar archive includes a prior evidence directory from the source revision. Use the **outer** scripts and ledgers to reproduce this assessment. Keep the ZIP and its digest together under configuration control.

### Reproduce on AlmaLinux

Use the recorded host configuration with the matching rustup toolchain, Clippy, LLVM tools, OpenSSL 3.5 development files and CLI with the required PQ algorithms, a C compiler, SQLite build prerequisites, Bash and Python 3.10 or newer. Allow at least 10 GiB of disposable disk. Provision the components and download the locked target dependencies once in an approved network environment. In a full checkout, from docs/npr7150 run

```bash
rustup component add clippy llvm-tools-preview
cargo fetch --manifest-path ../../Cargo.toml --locked --target x86_64-unknown-linux-gnu
cargo fetch --manifest-path complexity/Cargo.toml --locked --target x86_64-unknown-linux-gnu
python3 -m unittest test_evidence
bash rerun.sh /var/tmp/rust-evidence-new
```

For the offline ZIP, prepopulate the Cargo cache for both manifests first. If Cargo metadata requests packages for additional targets, fetch the full locked graph without the target option. The output directory must be new. Use Linux with LLVM continuous profiling support. Keep space for the isolated, boundary, plain and reduced target trees until verification finishes. The [pinned replay](rerun.sh) verifies the archive, runs [qualification](qualify.sh) and compares the test inventory, dependencies, diagnostics, decision vectors, witness pairs, endpoint receipts and complexity ledger. Inspect replay_delta.csv, isolated.diff, decisions.diff and coverage.diff for differences caused by scheduling or instrumentation. The [collector](collect.py) rejects inconsistent outcomes or missing summary counts. Preserve private logs and profile data with the [instrumentation hashes](instrumentation.csv). Toolchain, timing or directory changes can alter raw hashes.

### Measure a new revision

From the project root of a fresh checkout run `bash docs/npr7150/qualify.sh /var/tmp/rust-next`. Use a new external directory for every run. This command generates new records in summary without replacing the reviewed snapshot. Inspect the missed lines and all scores over 15. Review each new or changed finding, trace and unmeasured file before updating any baseline. No thresholds are automatically waived. Run `python3 -m unittest test_evidence` in docs/npr7150 to exercise the verifier, including rejection of broken links, missing evidence and false approval entries.

To compare a later run against this one, use the following commands from the evidence directory after qualification. Review changes to expressions before rebaselining. The isolated replay requires the probe tree and the same named procedures.

```bash
python3 condition_delta.py decisions.csv /var/tmp/rust-next/summary/decisions.csv > /var/tmp/rust-next/delta.csv
python3 isolate.py /var/tmp/rust-next
python3 boundary.py /var/tmp/rust-next
python3 variant.py /var/tmp/rust-next
python3 feasibility.py
(cd ../.. && bash docs/npr7150/repeat_cli.sh /var/tmp/rust-next)
```

The original engineering tools and records are offered under Apache-2.0. Dependency licenses and NASA materials retain their respective terms.
