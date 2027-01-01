<!-- SPDX-License-Identifier: Apache-2.0 -->
# Native Rust flight configurations and MC/DC evidence

AlmaLinux 10.3 qualification, 2027-01-01 · [Measured code d92a1d2](https://github.com/banderson777/bpsec-bplib-rust/commit/d92a1d2c1dd8ff11158a19dec96c900b05ca4a97) · [C BPNode, BPLib and BSL](https://github.com/banderson777/bpsec-bplib-integration/tree/44ae0313648390e6865106eac9da8221a117ac06/docs/assurance/flight-mcdc-c) · [Class A–D evidence](../README.md)

**100% MC/DC remains open.** The broad test suite and the native configurations answer
different questions. The suite exercises internals with test-only access. The native
measurement uses real cFE startups and the public Rust interfaces in instrumented
modules. A condition earns build-specific credit only when its two paths occur in
the same measured module. No production code, security requirements, retransmission
timers or storage barriers changed.

## What the measurements show

| Measurement | Result | How to interpret it |
|---|---|---|
| [First workspace acquisition](run/decisions.csv) | 2,264/2,324 (97.42%) | Three fewer effects than the previous workspace result |
| [Three independent process replays](audit.csv) | Each 2,267/2,324 (97.55%) | Each includes 1,602 fully specified pairs and 665 that use short-circuit reasoning |
| [Default module](flight.csv), 138 builds | 4.123–8.203%, mean 6.317% | From 1 paired operand per startup-only build to 39–143 with direct exercise |
| [Delivery module](flight.csv), 138 builds | 4.228–8.203%, mean 6.319% | From 3–17 paired operands with startup to 40–142 with direct exercise |
| [Reduced-build variable conditions](reduced-flight.csv) | 276/276 instances | Two specific conditions with independently variable outcomes in the linked Rust interface |
| [Control shim](control.csv) | 22/22 default and 24/24 delivery outcomes | Only the separately compiled C startup gate and worker regions |

The native percentages are per-module measurements with **919–1,882** retained
operand instances. Means weight each module equally. The marker inventory is deliberately
conservative. A retained static marker can describe an unused function, a constant
expression or a path the wrapper never calls. A zero-hit entry remains in the
denominator. These numbers describe the reach of the executed scenarios.
They are neither an estimate of overall code quality nor a ceiling on achievable coverage.

The [build table](flight.csv) gives cumulative pairs after cFE startup, direct ABI calls,
plain transfers, protected transfers and preflight. The `complete_inputs` column requires
a pair with no skipped terms. The `workspace_replay_only_context` column is a source
cross-reference to pairs in the first broad replay. It adds **zero** native credits.
Use the [individual operand ledger](flight-effects.csv.gz) with the [site map](run/sites.csv)
to see the first demonstrating stage, ordered pair and open instances. Site IDs are
zero-based, operand numbers start at one and a dash means the term was skipped.
The verifier checks the Boolean result and evaluation order, permits only one changed
jointly evaluated term and never assigns a skipped value.

## Disposition of the 57 broad-suite gaps

[The three matching replays](remaining.csv) each lack the same 57 effects. The earlier
alternate-build evidence is retained separately. Of those 57, the new archive
inventory contains only sites 238.1 and 243.1. The other 55 are outside these native
configurations. No alternate GPU, CUDA, Windows or other feature evidence enters a
native score. The first run's three further gaps are [recorded separately](changes.csv).

| Source condition | Configuration | Native observations |
|---|---|---|
| 238.1 at [ingress validation](../../../examples/cfs_bpnode_app.rs#L3101) | TCPCL omitted | 132/132 instances paired with clean settings and an orphan parameter. Another 144 omit this check at compile time. |
| 243.1 at [transport selection](../../../examples/cfs_bpnode_app.rs#L3156) | Exactly one of STCP or TCPCL compiled | 144/144 instances paired by requesting both kinds of stream. The unavailable one was refused. |
| 243.1 | Both stream transports compiled | All 72 returned true from the transport availability check. Both entries in the two-element selection table are true. |
| 243.1 | Neither stream transport compiled | All 60 returned false. Both entries are false. |

The last two rows are proposed configuration-specific invariants, pending independent
review. Both remain open in the raw denominator. The default wrapper does not call
ingress on startup. The [reduced-build register](reduced-flight.csv) distinguishes
138 startup pairs from the 276 demonstrated with access to exported functions.
Direct invocation demonstrates the Rust interface behavior even where the default
wrapper omits that call. No joint coverage claim is made for all flight code.

## Tests on the reference VM

[Host evidence](run/toolchain.txt) records FIPS flag 1, SELinux Enforcing and OpenSSL 3.5.10.
The runs used private IPC namespaces and test-account processes. They do not assert
per-process `bpnode_t` confinement. The workspace ran with AlmaLinux Rust 1.100.1.
The [archive builder](build-host.txt) used Rust 1.96.0 on Ubuntu WSL with matching
AlmaLinux OpenSSL headers and libraries. The [target linker](link-host.txt), cFE
core and executed processes were on AlmaLinux.

* [Workspace](run/runs.csv) and [serial run](run/serial.csv) passed 653 active tests
  per run, 658 successful executions including nested cases. All 44 minimal and three
  documentation tests passed. The five ignored cases ran through the [external drivers](run/missions.json)
  for HDTN signed custody, SQLite upgrade, mixed C/Rust EPP and the TCPCL constellation.
  The ordinary drivers used the established peer installation. A second direct EPP
  exercise against the pinned C rebuild passed all four Rust placements.
* [Clippy](run/clippy.csv) passed with warnings denied. Maximum [screened complexity](run/complexity.csv)
  was 15. [LLVM line coverage](run/coverage.csv) recorded 16,691/18,739 mapped lines.
  Ten units remain unmeasured. The qualification includes [faults](run/faults.csv),
  [52 listener trials](run/challenge.csv), [endpoint checks](run/endpoint.csv),
  ten CLI repeats, [265 isolated procedures](run/isolated.csv) and [bidirectional test links](traces.csv).
* [Stress](stress.csv) passed 250/250 and [quiet checks](quiet.csv) passed 75/75.
  Three transient forwarding backpressure diagnostics occurred in attempts 36 and 50.
  No database lock diagnostics occurred in the 100 [pressure trials](pressure.csv).
  The checker verified [390 TCPCL process observations](signal-outcomes.csv), including
  the expected failure controls, as well as [deadline](deadline.csv) and [sync](sync/trials.csv) results.
* [186 feature selections](relinked.csv) resolve to 138 archives, 46 each for compact,
  release and dev. Relinking both wrappers gives 372 checks and 276 distinct [modules](modules.csv).
  The uninstrumented [996 starts](concurrent.csv) produced 588 ready and 408 intended
  refusals, zero sync warnings and 341 overlapping observations. The measured
  readiness counter was committed before acknowledgment. Fifty additional LTP starts
  and fifty held-writer controls passed. See [fault recovery](restarts.csv) and
  [delayed sync comparisons](delay-trials.csv).
* The instrumented modules reproduced all 996 startup outcomes. The [ABI exercise](abi.py)
  covers command dispatch, bounds, durable admission, consecutive boot eras, failed
  storage access and teardown. Two [plain transport passes](traffic.py) each verified
  624 transfers across STCP, TCPCL, EPP and LTP. The [protected pass](protected.json.gz)
  added 192 EPP, 96 SPP and 144 LTP transfers, with fresh payload and hop keys, a
  one-second custody retry, real durable queues and signed custody responses.
  The sink refuses publication once and then requires the exact retried payload.
  A separate observer checks both stores at both endpoints for outstanding obligations.
  Protected tests added at least one pair in 240 module images. The [preflight runner](preflight.py)
  added 4,872 setting checks, including refusal of incomplete security options.

## Deviations and repeatability

* The first workspace acquisition missed the retry-only outcomes at 632.1 and
  635.1 in egress and the one-second window rollover at 1182.1 in the standalone
  custody node. All three replays reached them. These are timing-sensitive observations.
  The first snapshot stays intact and the test plan still needs deterministic control
  of those inputs. No union of the four runs is reported.
* The [initial sync series](first-pairs.json.gz) included one 38.901 ms observation
  against a 39 ms minimum for the injected 40 ms delay. The complete [48-observation repeat](pairs.json.gz)
  passed the original gate. At 450 ms per sync the reference emitted 20 warnings
  and the current build emitted zero. No delay or threshold was relaxed.
* In the [first concurrent series](first-reproductions.json.gz), the OS refused
  one executable launch with `Text file busy` before cFE ran. The [revised harness](paired.py)
  stages and hashes one read-only core before parallel starts. It uses hard links
  from each private runtime directory. All [80 pairs](paired.csv) then overlapped
  and reached the expected outcomes.
* During protected-transfer development the in-process SQLite observer saw inconsistent
  progress and one child terminated with SIGBUS. Concurrent independent SQLite runtimes
  in one process were a possible source of interference. The evidence does not establish
  a definitive cause. The scored campaign uses only a separate read-only observer
  and completed all 432 protected trials. The plain matrix was repeated after the change.
* A draft preflight oracle applied the 32-bundle active limit to passive ingress.
  Passive ingress accepts 1–4,096. The corrected test includes 0, 1, 33, 4,096 and
  4,097. All builds were rerun with the corrected oracle.

## Reproduce and verify

Run from a full Git clone. The offline check requires Python 3.12 and the historical
objects referenced by the evidence chain. No VM or compiler is needed for replay.

```bash
d=docs/assurance/flight-mcdc-94
python3 -B "$d/test_native.py" -v
python3 -B "$d/verify_flight.py"
```

For a new acquisition follow the [baseline qualification procedure](../boot-sync/README.md)
for the C mission, target SDK, previous core, uninstrumented archives, workspace and
driver inputs. Use [paired.py](paired.py) for the simultaneous reproductions with the
same arguments as the earlier paired-case script. Run the [repeat procedure](../startup-recovery/repeat.sh)
two additional times with distinct output directories for the confirmations.
Use fresh build directories and keep all compiler caches, raw logs, keys and databases private.

```bash
# On the Rust builder with the pinned toolchain, offline Cargo cache and target SDK
d=docs/assurance/flight-mcdc-94
export RUSTUP_TOOLCHAIN=1.96.0 OPENSSL_DIR=/path/to/alma-sdk
LANES=2 bash "$d/probes.sh" build /path/to/new-probe-build

# Copy the six part-*.tgz archives to the VM. In the same full checkout on AlmaLinux
d=docs/assurance/flight-mcdc-94
export CFE_CORE=/path/to/native/install/cpu1/core-cpu1
export CFE_FLAGS=/path/to/native/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make
bash "$d/probes.sh" exercise /path/to/new-results /path/to/packages
```

The sequential driver wraps the stages used here. The measured run used two independent
target lanes and six build workers. The [probe builder](compile_probes.py) marks each
discovered predicate in a private copy before conditional compilation. The [collector](measure.py)
checks archive identity, uses the original link command and validates cFE decisions against
the existing oracle. All four later phases must reproduce the instrumented ELF hash.
[Scoring](score_native.py) independently evaluates every distinct vector, requires the
exact build inventory and rejects events with no marker. The [manifest](SHA256SUMS)
binds the checked-in snapshot. Never use the instrumented images in production.

## Remaining assurance work

The next coverage work is to drive more storage recovery, worker failure, routing and
authorization paths through these specific target builds, then review compiler mapping,
linker retention, macros and unreachable branches against the mission's hazard allocation.
The native inventory covers the configured Linux software cFE application. It does
not qualify GPU, other operating systems, vendor runtimes or a selected board's
optimized flight binary. Independent review of the tools, configuration invariants
and outstanding effects is still required for a Class A/B assurance claim.
