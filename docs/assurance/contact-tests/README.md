<!-- SPDX-License-Identifier: Apache-2.0 -->
# TCPCL port ownership and single-threaded listener tests

31 December 2026 · [Measured Rust revision b512ee6](https://github.com/banderson777/bpsec-bplib-rust/tree/b512ee6d643ba291a80c0fb9e10c69e6c9d90096) · [Changes from the preceding review](https://github.com/banderson777/bpsec-bplib-rust/compare/7ed0c35...b512ee6) · [Test register](traces.csv) · [Measured paths](contacts.csv)

**All three AlmaLinux workspace runs passed.** Both default runs and the run with `RUST_TEST_THREADS=1` produced the same test names, outcomes and execution counts. The focused checks passed 52 of 52 times. The timeout values, native relay port offsets and security checks stayed in place.

## Failure analysis

The [previous run](../primary-gaps/run/probe-attempts.csv) recorded two different fixture failures.

* **TCPCL** — T604 expected the nonblocking accept loop to reach its 12-second deadline and return `WouldBlock`. It instead got `AddrInUse`. The test bound port zero, read the assigned port, dropped the socket, then asked the verifier to bind that port again. A successful probe gave it no reservation. The two-contact test also probed and released the adjacent port. The identity of the original competing binder remains unknown.
* **STCP and signed BIB** — T549, T550 and T551 launched child test processes and parsed their stdout as a readiness signal. With one test thread and `--nocapture`, libtest printed the test name and ellipsis on the same line as the listener announcement. Neither a bare address parse nor a prefix match succeeded. The child timed out waiting for the parent. See the [captured line formats](../primary-gaps/platforms/listener-format.txt). We reproduced the old T549 and T551 failures in Ubuntu WSL before editing the fixtures.

### Changes and regression tests

| Target | What the test now checks |
|---|---|
| [TCPCL relay](../../../examples/support/relay.rs) | T603/T604 and T612/T613 give the actual listener to the accept loop. T559/T560 keep two OS-assigned sockets open, move each directly to its owner and connect to the bound addresses. No adjacent-port search, bind retry or startup sleep is needed. Both relay identities and the reverse deletion report are still checked. |
| Native port contract | The native verifier still accepts bases 1024 through 65530 and uses loopback offsets +2 and +3. New T653/T654 check both valid limits and their invalid neighbors. They attempt a second bind to each live test port and require `AddrInUse`. Both fixture binaries execute the shared test. |
| [STCP peer](../../../examples/cfs_stcp_peer.rs) | T549 prebinds a listener and runs the server in a scoped thread. It checks the advertised length, exact bytes, response length and reply bytes. A short length or changed request must return the expected error with no reply. T605/T614 retain the expiry and forced shutdown cases. |
| [Signed BIB exchange](../../../examples/support/bib_exchange.rs) | T550/T551 pass a bound socket to the receiver, which uses its own fixture key. Full-scope verification precedes delivery. Valid input must echo the exact payload. A signed bundle with a wrong source or destination must produce the endpoint error and no payload. T601/T602 and T610/T611 exercise expiry and shutdown. |

The STCP and BIB clients get their address from `local_addr()`. The server still writes and flushes the announcement before accepting. Each test checks the complete text separately, including the success line only for accepted input. The deployed example entry points still write to stdout. These edits affect the lab fixtures and test selection. No Rust library, flight stack, cryptography, C implementation or protocol timer changed.

## AlmaLinux qualification

[AlmaLinux 10.3 x86-64](run/toolchain.txt) ran Rust 1.100.1 with SELinux enforcing and kernel FIPS flag 1. These settings alone establish neither application FIPS validation nor domain confinement of each test process.

| Check | Recorded result |
|---|---|
| [Two standard runs](run/runs.csv) and [single-threaded run](run/serial.csv) | 650 distinct active tests per run. Five also ran in a nested test process, giving 655 successful executions per run. Five driver cases appeared as ignored in Cargo and ran separately. [Log digests](run/test-logs.sha256) |
| [Concurrent challenge](run/challenge.csv) | T603 and T604 completed in 12.029 s and 12.023 s, including process startup. T549, T550, T551, T653 and T654 each passed ten times with inherited single-thread output and `--nocapture`. Seven separate processes could run concurrently. Times depend on host contention. |
| [External drivers](run/missions.json) | All five cases passed through four drivers covering HDTN custody restart, SQLite WAL upgrade, mixed C/Rust EPP and the 20-node TCPCL constellation. All 48 bundle digests matched, with zero outstanding. |
| [Endpoint](run/endpoint.csv), [faults](run/faults.csv) and [standalone](run/extra.sha256) | Serial, pipeline, post-quantum restart and ACK reset each produced 18 receipts and EOF. All 21 fault trials, four feature checks, three standalone cases, ten durable replay repeats, three doc tests and 44 minimal-library tests passed. |
| [Isolated tests](run/isolated.csv) | 262 procedures plus 30 [custody trials](run/trials.csv), two controls and 12 [database capability checks](run/capabilities.csv). [Contact paths](contacts.csv) distinguish waiting, timeout and terminal socket errors. |
| [LLVM](run/coverage.csv), [complexity](run/complexity.csv) and [Clippy](run/clippy.csv) | 16,617 of 18,657 mapped lines (89.07%). Peak complexity 15 across 2,168 entries. Clippy passed with warnings denied. |
| [Primary MC/DC](audit.csv) | 2,265 of 2,324 conditions (97.46%). All 2,038 decision sites retained their expression hashes, shapes and paired operands. The two evaluators agreed. Of the 2,265 pairs, 1,602 used complete inputs and 663 used short-circuit reasoning. |
| [Interface checks](run/mcdc.csv) and [other builds](platforms/builds.csv) | 480 complete vectors covered 106 conditions in 27 decisions. WSL checked 186 cFE selections representing 138 configurations. CUDA and native Windows helper tests ran separately. No cross-build pooling. |

The [previous 66-condition assessment](../primary-gaps/dispositions.csv) still applies. The verifier reconstructs that register and the build actions. **59 primary conditions remain open.** This is source-level regression evidence. Flight approval and target-specific validation remain separate.

### Evidence boundaries

**Follow-up on b3497f6** — [Runtime output selection and a separate published snapshot](../probe-output/README.md)
resolved the recorder issue described below. The 531 excluded records remain part
of the historical evidence for `b512ee6`.

[The serial collector](serial_results.py) handles split status lines from native subprocesses. It reconciles names, explicit success markers, ignored cases, completed child summaries and the final unfiltered total with both ordinary logs. A child start alone earns no extra execution. The [challenge driver](challenge.py) uses only ordinary executables. It requires the exact test name, a successful exit and one passing result per invocation.

The primary probe passed on its first run. An initial diagnostic **after** primary collection reused instrumented executables. Their event destination is compiled into the binary with `env!`. Changing the environment at runtime did not redirect them. The diagnostic stopped when its separate event files were absent. It appended 531 records to the original 76,402. We preserved the combined file and recovered the first 674,694 bytes by matching the [pre-existing SHA-256](run/decision.sha256). Only those original bytes contribute to coverage. The [verifier](verify_contacts.py) also reconstructs and hashes the combined stream from [measured events](run/observations.gz) and [excluded diagnostics](excluded.gz). The completed 52-case challenge used ordinary binaries and preserved the original hash.

## Reproduce

For a quick check, use a Linux Rust checkout with the locked dependencies cached. Run from the repository root.

```bash
RUST_TEST_THREADS=1 cargo test --offline --locked --features epp,ltp,spp,pq \
  --example cfs_stcp_peer --example host_bib --example cfs_stcp_app \
  --example tcpcl_relay dispatch_checks:: -- --nocapture
cargo test --offline --locked --features epp,ltp,spp,pq \
  --example tcpcl_relay relay::resilience_checks::relay_requires_an_outbound_contact -- --exact
```

Verify the published evidence with Python 3.11 or newer in a full clone containing the measured commit, or in the offline package with its embedded source archive.

```bash
python3 -B -m unittest discover -s docs/assurance/contact-tests -p test_contacts.py
```

For the full run use AlmaLinux with the [recorded toolchain](run/toolchain.txt), Clippy, matching LLVM tools, cached dependencies, Python, OpenSSL development files, SQLite, loopback sockets, local IPC namespaces and built C and HDTN trees. The [qualification instructions](../../npr7150/README.md) cover the host tools. Use a fresh external directory with room for multiple Cargo targets. Keep it private because raw logs and databases can contain local paths.

```bash
unset CARGO_TARGET_DIR
export C_ROOT=/path/to/bpsec-bplib-integration
export C_BUILD="$C_ROOT/build/native"
export HDTN_SOURCE_ROOT=/path/to/HDTN
bash docs/assurance/contact-tests/rerun.sh /var/tmp/contact-tests-next
```

[The runner](rerun.sh) checks the pinned source, runs both default passes, repeats the workspace with one test thread, challenges the listeners, then runs the supplemental and mission drivers. The reported campaign overlapped independent jobs in separate directories and removed completed Cargo caches to conserve VM storage. The scripted reproduction runs sequentially. Keep the ordinary binaries through the challenge. Collect alternate builds separately.

For fresh platform evidence, follow the [WSL and Windows steps](../primary-gaps/README.md#optional-fresh-wsl-and-windows-measurements) using **[this revision's platforms.sh](platforms.sh)** and new output directories. The AlmaLinux verifier uses the included alternate-build measurements by default. To substitute new ones, copy `source.tar` and `run/` to a fresh review directory and run `python3 -B docs/assurance/contact-tests/verify_contacts.py --rerun REVIEW_DIRECTORY PLATFORM_DIRECTORY`. Check the resulting `review/` tables. Timing and event totals can vary with host load.

Original contributions are available under the [Apache License 2.0](../../../LICENSE).
