<!-- SPDX-License-Identifier: Apache-2.0 -->
# Native receive, custody and forwarding qualification

On 2027-01-01 all 276 instrumented Rust BPNode modules gained **1 to 55 MC/DC
conditions per module**. The [per-module results](forwarding.csv) range from
**7.446% to 14.779%**. A workspace test build reached 97.55%. Its test-only
entry points and feature selection differ from those of the linked modules.

This change adds a test driver and evidence. It leaves flight code, one-second
custody retries, protocol timers, authentication and storage settings unchanged.
For the companion C results see [BSL policy and cryptographic processing](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-96).

## How to read the measurements

Each row starts with one exact instrumented image from 138 configurations and
two wrappers. The baseline includes its boot, preflight, direct ABI and
[interface calls](interfaces.json.gz) plus [plain](traffic.json.gz),
[second-pass](final-traffic.json.gz) and [protected](protected.json.gz)
traffic. The new score adds only that same module's [AlmaLinux path
observations](routed.json.gz). The 720 new cases follow the original 1,680
transfers, giving **2,400 completed transfers** on AlmaLinux. The independent
[WSL repeat](wsl-links.json.gz) contributes no additional coverage credit.

| Module example | Before | After | Eligible | Gain |
|---|---:|---:|---:|---:|
| compact-pause-software-tcpcl, delivery | 92 | 93 | 1,249 | 1 |
| compact-epp-ltp-pause-software, default | 153 | 203 | 1,483 | 50 |
| compact-epp-ltp-software-spp-stcp, delivery | 173 | 227 | 1,536 | 54 |

The [new condition list](new-paths.csv) has **58 distinct site and operand
pairs**. Of these, 38 are in secure EPP, nine in egress, three in host custody,
two each in the cFS application, SPP contacts and LTP, and one each in worker
events and bundle processing. They occur 9,482 times across builds. Counts
repeated across builds cannot be added to a single flight score.

The [operand ledger](forwarding-effects.csv.gz) gives the two witness vectors
and a separate flag for evidence with all inputs observed. A dash marks an
operand skipped by short circuit. The full score uses the existing short-circuit
rule. The complete-input count is the subset also supported without skipped
operands. Unpaired operands remain open. This source-level instrumentation is
not independently qualified and cannot establish Class A/B acceptance.

## New transfer checks

The [driver](paths.py) starts real linked modules in separate processes with
independent SQLite directories on loopback. The [process ledger](transfers.csv)
has 1,872 observations per host. All 720 cases passed on each host.

| CLA | Cases per host | Checks |
|---|---:|---|
| LTP | 144 | Source, relay and sink, 512-byte segments, one-second checkpoint and report timers |
| EPP | 192 | Three processes with separate inbound and outbound relay contacts |
| SPP | 96 | Three processes with APIDs 123 and 124 and separate SPP contact rows |
| STCP | 144 | Two endpoints, explicit application refusal followed by delivery of a different payload |
| TCPCL | 144 | The same stream checks with peer endpoint identifiers |

* Each packet route uses two independent hop integrity keys. Only endpoints
  are configured with the payload encryption key. The driver checks the relay
  environment. The processes share a test user, so this is a configuration
  check without operating-system isolation of keys. Stream controls run in the
  plain profile and make no claim about TLS or encrypted custody.
* The sink defers its first valid offer, polls reentrantly, accepts the exact
  binary payload once on retry and requires an empty follow-up poll. The two
  matching hashes represent two offers to the callback and one acceptance.
  Stream sources must also finish both sends before teardown.
* On packet routes both stores at each node must have the expected record
  counts and no retained frames, retries, custody offers, protected copies,
  pending acceptances or report handoffs. The driver checks again after closure.
  [Negative tests](test_paths.py) exercise the independent [scorer](ledger.py),
  including every store column, wrong or duplicate payloads and incorrect role settings.

## AlmaLinux 10.3 qualification

The [host](run/toolchain.txt) had FIPS enabled and SELinux enforcing. Those
settings alone do not establish a specific process domain or FIPS certification.

| Evidence | Result |
|---|---|
| [Ordinary](run/tests.csv), [serial](run/serial.csv) and [smaller runs](run/runs.csv) | Two ordinary runs and a serial run each passed 653 active tests, with 658 success events including nested invocations. All 44 minimal and three documentation tests passed. |
| [Mission drivers](run/missions.json) | All five normally ignored tests passed. T264 covers HDTN signed custody, T074 and T328 cover upgrades, T030 exercises mixed C/Rust EPP and T003 runs the TCPCL constellation. |
| [Static analysis](run/clippy.csv) and [standalone](run/cli-repeats.sha256) | No Clippy findings with warnings denied. Ten CLI repeat logs recorded. |
| [Ordinary starts](concurrent.csv) and [instrumented starts](native.json.gz) | Each series recorded 588 ready decisions and 408 expected refusals. No sync warnings in the 996 ordinary starts. 428 overlapped another process. |
| [Startup controls](paired.csv) and [delays](delay-trials.csv) | 80 synchronized pairs, 50 extra LTP starts, 50 writer holds, 48 delayed observations and six [fault and recovery cases](faults.json.gz). At 450 ms per sync the current shim had no warnings. |
| [Stress](stress.csv), [quiet](quiet.csv), [pacing](pacing.csv), [signals](signal-outcomes.csv) | 250 stress, 75 reduced-load, 112 pacing and 390 signal observations passed. All five [mutations](mutations.json) were detected. |
| [TCPCL retry](timing-summary.csv) | Both versions acknowledged 6/6 undelayed. At 685 ms the current build acknowledged 10/10 in 697.774–711.676 ms, mean 704.346 ms. The historical control acknowledged 0/10. The current build withheld all three late acknowledgments at 800 ms against the unchanged 750 ms limit. |

### Repeats and exceptions

The [four workspace streams](audit.csv) cover 2,038 decisions and 2,324
conditions. The primary and two confirmations paired 2,267 each, including
1,602 with complete inputs and 665 using short-circuit evidence. The intervening
repeat paired 2,265. It missed the retry-true branch of `!retry` at 632 and the
first true operand of `retry || matches!(...)` at 635. These two outcomes
depend on observing queue pressure. [Both differences](changes.csv) are
retained. No runs were pooled.

One initial [paired-start log](initial-pairs.json.gz) interleaved two cFE
messages between the STCP listener prefix and its address in compact delivery
trial five. The worker reported ready, but the strict address check failed.
The verifier preserves that observation separately. The full 160-process repeat
passed the original check. During parallel work, preliminary transfers also
missed startup guards, including an SPP sink on AlmaLinux and an LTP sink on
WSL. Incomplete roles were repeated with the same modules and time bounds.
The driver also fixed an early teardown race in the test by waiting for both
stream sends within the original exchange window. Completed results do not
guarantee startup latency under shared-host contention.

## Source identity and reproduction

The [public input](https://github.com/banderson777/bpsec-bplib-rust/commit/59330af71e73f119107f482f59dbc4e84deecc9b)
contains all 2,955 [tracked inputs](source.json.gz). The [target](alma.txt)
and [WSL](wsl.txt) receipts match. The [overlay hash](overlay.sha256) identifies
the added driver. The [WSL builder](build-host.txt) used Rust 1.96.0 and the
AlmaLinux OpenSSL SDK. The [VM linker](link-host.txt) produced the modules.
The [WSL interface replay](wsl.csv) matched the 276 ELF hashes, interface event
counts and ordered interface hashes. Live event ordering can vary. For routed
traffic the verifier requires the same images, cases, role results and custody
outcomes on both systems. It validates the vectors for each host independently.

The [separate WSL smoke test](wsl-tests.csv) recorded 636 successes and five
ignored tests using [OpenSSL 3.0.2](wsl-host.txt) without the PQ feature. The
full PQ workspace ran on AlmaLinux with Rust 1.100.1 and OpenSSL 3.5.10.

Replay the committed evidence from the repository root with Python 3.10 or newer.

```bash
D=docs/assurance/native-96
sha256sum -c "$D/overlay.sha256"
(cd "$D" && sha256sum -c SHA256SUMS)
python3 -OB "$D/test_paths.py"
python3 -B "$D/qualify.py"
```

For a new campaign, follow the [build and acquisition procedure](../native-95/README.md#verify-and-reproduce)
with the revision, manifest and overlay from this directory. Use the tools in
`native-95` for the existing interface acquisition. Keep its six 23-archive
image packages and the corresponding individual interface JSON files. Use a new
scratch directory for each host. Run from the current repository root with
`IMAGES` and `PROOF` pointing at those inputs and `OUT` pointing at the host's
empty output directory. Reserve loopback ports 27000–31499. Run on AlmaLinux
first. For WSL, transfer the identical archives and proof files and set
`RUNTIME` to the private AlmaLinux Python 3.12 and loader tree used for replay.
Leave `RUNTIME` unset on AlmaLinux.

```bash
set -eu
D=$PWD/docs/assurance/native-96
for k in {1..6}; do
  python3 -B "$D/paths.py" "$IMAGES/elf96$k.tgz" "$PROOF" "$OUT/routed" ${RUNTIME:+"$RUNTIME"}
done
python3 -B docs/assurance/flight-mcdc-94/combine.py "$OUT/routed" "$OUT/routed.json.gz"
```

Name the six packages `elf961.tgz` through `elf966.tgz` in batch order. The
driver checks each module digest before calling it. A retry can use the same
output folder for the same input to skip fully recorded wrappers. Keep the
AlmaLinux result as `routed.json.gz` and the WSL result as `wsl-links.json.gz`
in a new evidence directory alongside the baseline series. Use the
[scorer](qualify.py) as a reference for independent checks. Its exact pins and
exception inventory are specific to this campaign.

Original contributions are available under [Apache 2.0](../../../LICENSE).
Third-party components retain their own licenses.
