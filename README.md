# BPSec and BPLib integration in Rust

> [!WARNING]
> **Disclaimer for the original work in this project**
>
> Note that this project has been wholly created by AI. AI can make mistakes, come to incorrect conclusions, have hallucinations, be poisoned with bad data, etc., and its results need human validation and verification. This platform is an experiment, and available for entertainment purposes only, and in no way claims to be accurate in its findings, uses, tests, evaluations, or in any other respect. Additionally, it may not be secure, and so should not be used to hold proprietary data. It may, perhaps, serve as a somewhat useful way to explore ideas, can be freely forked to create more useful platforms, etc. under the Apache 2.0 license.

**License and attribution.** The project's original contributions are licensed
under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). You may use,
modify and redistribute them under its terms. When redistributing, include a
copy of the license, mark changed files and retain applicable copyright and
attribution notices. See [NOTICE](NOTICE) for credits. The software is provided
"AS IS", without warranties, subject to the license and applicable law.

The AI disclaimer applies to this project's original work. NASA and other
third-party components retain their own authorship, licenses and notices.

## Start with your task

| Goal | Guide |
|---|---|
| Choose an application, install prerequisites, build and run | [Node setup](docs/node-roles.md) |
| Configure source, space relay, ground relay, cloud or destination | [Rust roles](docs/node-roles.md) · [C roles](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/node-roles.md) |
| Check a protocol requirement or look up a test | [RFC and CCSDS matrix](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/matrix.md) · [Cases and results](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md) |
| Reproduce LTP and egress qualification | [Current results and instructions](docs/assurance/native-99/README.md) · [Per-build coverage](docs/assurance/native-99/burst.csv) |
| Review native secure EPP, custody and forwarding MC/DC | [AlmaLinux results and repeatability](docs/assurance/native-98/README.md) · [C BSL variants and policy](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-98) |
| Review flight path MC/DC and timing exceptions | [Rust configuration and restart tests](docs/assurance/native-97/README.md) · [C BSL results](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-97) |
| Check native receive, custody and forwarding | [Rust coverage by module](docs/assurance/native-96/README.md) · [C BSL policy and cryptography](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-96) |
| Review native interface coverage | [Rust module evidence and timing exceptions](docs/assurance/native-95/README.md) · [C BSL, storage and custody](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-95) |
| Inspect flight coverage by build | [Native Rust and cFE MC/DC](docs/assurance/flight-mcdc-94/README.md) · [C BPNode, BPLib and BSL](https://github.com/banderson777/bpsec-bplib-integration/tree/main/docs/assurance/flight-mcdc-c) |
| Review qualification and remaining work | [Class A–D verification and validation](docs/assurance/README.md) · [Rust MC/DC](docs/qualification-3/README.md) |
| Review code and test documentation | [Comment audit](docs/assurance/comments.md) |

### Rust qualification

[LTP startup and TCPCL storage contention](docs/assurance/native-100/README.md)
covers 240 LTP repetitions with competing writes and 105 scheduled TCPCL
exchanges on AlmaLinux. The [report](docs/assurance/native-100/README.md#tcpcl-storage-delays)
includes the missed deadlines under uncontrolled writes. For new runs,
use the [coordinated launch and storage procedures](docs/assurance/native-100/README.md#collect-new-data).
The [verification steps](docs/assurance/native-100/README.md#reproduce-and-audit)
reconstruct the evidence without a VM.

#### Previous campaigns

[LTP completion and TCPCL egress qualification](docs/assurance/native-99/README.md)
reproduced the source crash and isolated SQLite observation. All four
[workspace runs](docs/assurance/native-99/audit.csv) demonstrated 2,267
of 2,324 candidate conditions. The [exceptions](docs/assurance/native-99/README.md#exceptions-and-evidence-limits)
describe interrupted launches and storage overruns.

[Secure EPP, custody and forwarding tests](docs/assurance/native-98/README.md)
demonstrated 57 new source conditions. [Native module results](docs/assurance/native-98/burst.csv)
range from 8.41% to 20.38%. All 336 new transfers completed on AlmaLinux
and WSL. Three LTP cases required another attempt. The
[repeatability notes](docs/assurance/native-98/README.md#exceptions-and-repeatability)
cover those cases and the separate workspace variation.

[Configuration and recovery tests](docs/assurance/native-97/README.md) added
2–47 conditions in each of 276 native modules. [Per-module coverage](docs/assurance/native-97/recovery.csv)
ranges from 8.17% to 17.45%. All 720 restart transfers completed on AlmaLinux
and WSL. The [timing exceptions](docs/assurance/native-97/README.md#timing-exceptions)
include a missed TCPCL deadline under injected storage delay.

[Receive, custody and forwarding tests](docs/assurance/native-96/README.md)
added 1–55 conditions per module across 276 linked builds. The
[per-module scores](docs/assurance/native-96/forwarding.csv) ranged from
7.45% to 14.78%. All 720 new transfers passed on AlmaLinux and WSL.
[Workspace measurements](docs/assurance/native-96/audit.csv) ranged from
2,265 to 2,267 of 2,324 conditions across four runs.

[Native interface measurements](docs/assurance/native-95/README.md) added 40–46
demonstrated conditions to each of 276 flight modules. WSL and AlmaLinux produced
matching interface event hashes. The [per-module scores](docs/assurance/native-95/gains.csv)
range from 7.45% to 11.20%. The broader workspace reached 97.55%.
[Three loaded TCPCL retries missed their deadline](docs/assurance/native-95/README.md#timing-and-incomplete-runs)
before the isolated repeat passed.

[cFE startup and durable readiness on d92a1d2](docs/assurance/boot-sync/README.md)
passed [all 996 starts](docs/assurance/boot-sync/concurrent.csv). At 450 ms per filesystem
sync, [the reference emitted 20 warnings and the revised build emitted none](docs/assurance/boot-sync/delay-trials.csv).
Wait for `RUST_BPNODE: command pipe ready` before sending traffic. ES can reach
`OPERATIONAL` while the database is still committing. See the [MC/DC scope and remaining work](docs/assurance/boot-sync/README.md#can-both-implementations-reach-100-mcdc).

[Concurrent cFE startup on 0f792f7](docs/assurance/concurrent-startup/README.md) reduced
fresh default startup from 30 filesystem syncs to 10. All [996 first starts](docs/assurance/concurrent-startup/concurrent.csv)
and [80 synchronized pairs](docs/assurance/concurrent-startup/paired.csv) returned the expected decisions
without startup-sync warnings. The [storage-delay tests](docs/assurance/concurrent-startup/delay-trials.csv)
also document the internal synchronization limit under severe storage delays.
Both [MC/DC acquisitions](docs/assurance/concurrent-startup/audit.csv) demonstrated 2,267 of 2,324 conditions.

[TCPCL custody retry on d85a3a5](docs/assurance/tcpcl-retry/README.md) documents
the trial 82 reproduction, bounded writes and [matched sync delays](docs/assurance/tcpcl-retry/timing-summary.csv).
All 300 ordinary busy-writer retries passed with the original 750 ms exchange deadline.
Both [MC/DC measurements](docs/assurance/tcpcl-retry/audit.csv) demonstrated 2,267 of
2,324 conditions. See the [native startup results](docs/assurance/tcpcl-retry/README.md#native-cfe-starts)
for the interrupted attempts and the full sequential rerun.

[Deterministic relay pacing and AlmaLinux qualification](docs/assurance/egress-pacing/README.md)
on `29974c0` demonstrates **2,267 of 2,324 MC/DC conditions (97.55%)** in
each of two independent runs. T648 checks seven and eight records in a
single handoff and recorded both pacing outcomes in [100 of 100 trials](docs/assurance/egress-pacing/pacing.csv).
All five external cases passed and all 996 native startup checks matched
their expected outcomes. One supplemental [TCPCL retry](docs/assurance/egress-pacing/README.md#open-tcpcl-finding-from-the-extended-run)
ended early in that campaign. The [follow-up](docs/assurance/tcpcl-retry/README.md)
reproduces that symptom under a measured storage delay.
See the [57 remaining conditions](docs/assurance/remaining-59/dispositions.csv)
and [native build review](docs/assurance/flight-57/README.md) for the limits of this evidence.

[Earlier TCPCL storage contention results](docs/assurance/tcpcl-admission/README.md)
on `f573d0a` explain how a busy custody release preserves the offer and
refuses the transfer without renewing the exchange timer. The [two earlier
measurements](docs/assurance/tcpcl-admission/audit.csv) differed at 602.1.

[Review of the 59 primary MC/DC gaps](docs/assurance/remaining-59/README.md)
on `075aa05` shows **2,267 of 2,324 conditions (97.55%)**. Two cFS BPNode
startup checks now have direct primary evidence. The other 57 are
infeasible in this CPU configuration. See the [condition register](docs/assurance/remaining-59/dispositions.csv)
and [target review actions](docs/assurance/remaining-59/flight.csv).
The full AlmaLinux qualification and all five external cases passed.

#### Earlier qualification runs

[AlmaLinux MC/DC log isolation on b3497f6](docs/assurance/probe-output/README.md)
verified that reusing instrumented binaries leaves a completed coverage
log unchanged. All 1,057 diagnostic observations went to separate files.
The primary score stayed at **2,265 of 2,324 (97.46%)**. Set
`DECISION_FILE` to a fresh absolute path before running a diagnostic.

[AlmaLinux listener qualification on b512ee6](docs/assurance/contact-tests/README.md)
covers TCPCL port ownership and single-threaded STCP and signed-bundle
tests. Two default runs and one serial run each passed 655 executions.
All five external cases and 52 focused listener checks passed. Primary
MC/DC remained at 2,265 of 2,324 conditions (97.46%).

[Primary MC/DC review on 1637ce8](docs/assurance/primary-gaps/README.md)
demonstrates seven additional independent effects in the AlmaLinux CPU test
build, bringing the primary result to **2,265 of 2,324 (97.46%)**.
The [66-condition register](docs/assurance/primary-gaps/dispositions.csv)
keeps 59 conditions open. It distinguishes controlled errors and internal
endpoint states from operational coverage. Each condition also has evidence
from a separately measured configuration. For cFE deployment, select a
[build profile](docs/assurance/primary-gaps/by-build.csv) and review the
[required target checks](docs/assurance/primary-gaps/actions.csv).

#### Previous same-tick custody repair

[Same-tick custody expiry and AlmaLinux requalification](docs/assurance/custody-expiry/README.md)
covers the repair in `1ba5ee5`. A delayed handoff can move a clockless
bundle's receipt time earlier even when the local clock stays fixed.
Protected LTP and direct EPP relays now check the effective age again
under the writer turn, before arming custody or sending. See the
[boundary cases](docs/assurance/custody-expiry/outcomes.csv) and
[decision comparison](docs/assurance/custody-expiry/crosswalk.csv).
All 644 active tests and the five externally driven tests passed.

#### Earlier qualification on `8765181`

The [14-condition review](docs/assurance/flight-dispositions/README.md)
adds eight supplemental unique-cause pairs. Six rely on injected faults.
The [disposition register](docs/assurance/flight-dispositions/dispositions.csv)
records six conditions without pairs and the assumptions that exclude them.
The [original reproduction](docs/assurance/flight-dispositions/README.md#same-tick-expiry-finding)
records the behavior before the fix. Decision numbers below belong to that build.

Together with the [first review](docs/assurance/unique-cause/README.md)
and [47-condition follow-up](docs/assurance/priority-pairs/README.md),
the host tests demonstrate supplemental pairs for **567 of 661** previously
short-circuited conditions, including 262 of 268 in the four priority files.
The [94 unpaired conditions](docs/assurance/flight-dispositions/remaining.csv)
stay in the denominator. The primary score and its 66 gaps are unchanged.

The [flight build assessment](docs/assurance/flight-mcdc/README.md) maps the
66 open conditions to all 186 native Linux cFE build selections. The AlmaLinux
rerun reproduced 2,258 pairs. Of those, 1,597 have fully observed operands
and 661 required the supplemental review above. The [build register](docs/assurance/flight-mcdc/by-build.csv)
and unsigned Class A/B worksheets support mission review. Flight acceptance remains open.

The [preceding qualification](docs/qualification-3/README.md) demonstrated 25 additional
independent effects and retained all 2,233 previously paired conditions. The primary
AlmaLinux build reached **2,258 of 2,324 candidate conditions (97.16%)**.
All 642 active tests and five external checks passed. The three previously
untestable build choices now have direct policy tests backed by separate
compiled configurations. Each of the 66 primary gaps has [supplemental evidence](docs/qualification-3/supplemental.csv).
See the [91-condition review](docs/qualification-3/review.csv) and
[full comparison](docs/qualification-3/delta.csv) for the scope of each result.

* [Reproduce the measurements](docs/qualification-3/README.md#reproduce-and-inspect)
* [Test traces](docs/qualification-3/traces.csv) and [reverse links](docs/qualification-3/reverse.csv)
* [Line coverage](docs/qualification-3/coverage.csv), [complexity](docs/qualification-3/complexity.csv) and [decision witnesses](docs/qualification-3/decisions.csv)
* [NPR 7150.2D mapping and previous evidence](docs/npr7150/README.md)

The [AlmaLinux C and Rust regression](https://github.com/banderson777/bpsec-bplib-integration/blob/cdf7fbc/docs/alma-four-peer-regression.md) covers HDTN and ION, protected custody, mutual TLS and SPP.
The Class A/B views are engineering review aids. Mission approval remains open.

`bpsec-bplib-rust` is a Rust implementation of selected Bundle Protocol
version 7 (BPv7) and Bundle Protocol Security (BPSec) functions for
delay-tolerant networks. Use it to develop and test nodes on a workstation,
exchange bundles with C BPNode peers, or run a Rust application under NASA's
core Flight System (cFS). The host examples run independently of cFS.

## What the Rust version supports

- **Bundles and security.** Encode and decode bundles, check lifetimes, verify
  integrity with a Block Integrity Block (BIB), encrypt payloads with a Block
  Confidentiality Block (BCB), or combine both protections.
- **Intermittent links.** Store bundles in SQLite, track custody and resume
  forwarding when a contact returns.
- **Transport choices.** The default build includes STCP, TCPCLv4, Pause and
  software keys. LTP over UDP and EPP encapsulation are opt-in features.
- **Interoperability.** Run host tests, native cFE application checks and
  mixed C/Rust transfer scenarios. See the [conformance review](CONFORMANCE.md)
  for supported profiles and remaining verification work.

See [routed custody](docs/routed-custody.md) for signed CCS return through ION
and the confined 20-node orbital qualification.

## Quick start — trace a transfer and check bundle security

Use a current stable Rust toolchain with Cargo and a native C compiler for
bundled SQLite. The locked SQLite dependencies require Rust 1.89 or newer.
On Ubuntu, install the system packages below and use [rustup](https://rustup.rs/)
for Rust. If your rustup toolchain is older, run `rustup update stable`.

```bash
sudo apt-get update
sudo apt-get install -y git build-essential pkg-config libssl-dev
git clone https://github.com/banderson777/bpsec-bplib-rust.git
cd bpsec-bplib-rust
rustc --version
```

If you already have the source, start in the directory containing this README
and `Cargo.toml`. These commands select only the features each exercise needs.

**1. Follow three frames through five local nodes.**

```bash
cargo run --locked --no-default-features --features stcp --example stcp_chain -- 3 8192 trace
```

The example starts four loopback TCP links in one process. Follow each
`frame_id` in the CSV output to see an 8,192-byte frame cross the relays and
reach the sink. The throughput summary goes to standard error. This exercise
tests transport only.

**2. Verify protected bundles against independent test data.**

```bash
cargo test --locked --no-default-features --features software,stcp --test bpsec_profile
```

Look for `test result: ok` with zero failures. The tests check bundle lifetime,
decrypt a BCB test vector and open a bundle with combined protection.
For the next step, see the [BPNode user manual](docs/user-manual.md) or the
[key handling guide](CRYPTO_BOUNDARY.md).

## Further reading

[Batched GPU protection and five-node measurements](docs/gpu-gcm-batch.md) · [Experimental CUDA AES-256-GCM for endpoint encryption and decryption](docs/gpu-gcm.md)

[Optional CUDA encoding, receive validation, lunar queue command and benchmarks](docs/gpu-x25.md)

[AlmaLinux mixed custody restart and regression checks](docs/alma10-restart-2026-12-20.md)

[LTP client services, SPP sequence counts and conformance limits](docs/packet-profile.md)

[Mixed C and Rust protected LTP tests](docs/ltp-interop.md) · [Lunar LTP timers, segmentation and outage tests](docs/ltp-lunar.md) and [native Rust protected LTP custody](docs/ltp-custody.md)

[EPP for BP or LTP](docs/epp.md) and [LTP/UDP](docs/ltp.md) are disabled by default.
See the [optional standalone SPP adapter and ION results](docs/spp.md).
See the [protected C and Rust EPP test guide](docs/epp-interop.md) for mixed five-node deployments.
For protected source, relay and MOC deployments, see [Rust EPP custody and BPSec](docs/epp-custody.md).
See [LunaNet v5 service coverage and remaining tests](docs/lunanet-v5.md).
The guide covers the C and Rust builds, supported wire profile and live tests.

See the [custody and security profile matrix](docs/standards-profiles.md) for strict defaults, legacy peer configuration, test vectors and verified results.

Use the [BPNode performance user manual](docs/user-manual.md) to size a node for available CPU, RAM and storage, then evaluate network settings separately.

See the [test case register](TEST-CASES.md) for individual test descriptions, prerequisites, network conditions, outcomes and measured durations. The [alternating disk trials and Wallops trace](docs/validation/2026-12-12-wallops/README.md) investigate the [original 4,096-bundle comparison](docs/validation/2026-12-12-node-load/README.md) with per-node CPU, workspace, storage, throughput and delivery evidence.

The [native Linux custody comparison](docs/validation/2026-12-12-native-custody/README.md) covers prepared SQLite statements, atomic release of a range of accepted offers, per-worker WAL measurements and the public Ubuntu replay workflow.

The [December 14 code review and regression results](docs/review-2026-12-14.md) describe durable peer authorization, endpoint validation, test assumptions and outstanding qualification work.

## Select convergence layers, Pause and storage limits

The default build includes **STCP, TCPCLv4 and Pause**. Select exactly the capabilities you need with Cargo features. The compact profile controls optimization and stripping independently.

```sh
# Compact host executables without Pause, retaining both CLAs
cargo build --locked --profile compact --no-default-features --features stcp,tcpcl --bins
# Native cFE BPNode, TCPCL only, without Pause
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS=/path/to/bpnode.dir/flags.make BPNODE_PROFILE=compact BPNODE_STCP=0 BPNODE_PAUSE=0
```

**Build change:** `--no-default-features` alone now selects the core library without any CLA. To repeat earlier Pause-free builds, add `--features stcp,tcpcl`. The host executables require STCP. For a default build, omit the feature flags entirely.

Set `RUST_BPNODE_MEMORY_BYTES` to share a [transfer memory budget](docs/storage-and-transports.md#native-bpnode-transfer-memory) across native workers. It is optional and independent of process RSS. The [20-node comparison](docs/validation/2026-12-11-memory/README.md) covers loads through 4,096 bundles. [Memory-aware scheduling](docs/storage-and-transports.md#memory-aware-scheduling-and-backpressure) adjusts concurrent sends and wakes waiting workers as reservations are released. See the [backpressure replay and audit](docs/validation/2026-12-11-backpressure/README.md). See [handoff batches and WAL checkpoint timing](docs/storage-and-transports.md#handoff-batches-and-wal-checkpoint-timing) for database sizing and the [4,096-bundle SQLite measurements](docs/validation/2026-12-12-sqlite/README.md).

Use `RUST_BPNODE_DB_MAX_PAGES` to cap each SQLite database, `RUST_BPNODE_REPLAY_SECONDS` to opt into delayed reclamation of released history, and `RUST_BPSEC_RELAY_MAX_RECORDS` to limit lab relay files. None is set by default. Read the [transport matrix, storage sizing and replay guarantees](docs/storage-and-transports.md) before setting a replay horizon. See also [Pause configuration](docs/pause-bundles.md#compile-time-selection) and the [earlier size and performance measurements](docs/validation/2026-12-11-efficiency/README.md).

## Space mission profile

This implementation uses the published CCSDS BPv7 constraints and the CCSDS
custody signal format. The conformance review lists the controlling editions,
tested behaviors, deployment obligations and open requirements. See
[standards and regression evidence](CONFORMANCE.md#controlling-profile-and-evidence).

| Native BPNode interface | Configuration and behavior |
| --- | --- |
| Maximum encoded bundle | Native TCPCL accepts up to 10,485,760 bytes by default. Set the node MIB maximum bundle length to an integer from 1 through 10,485,760 for subsequent sessions. Headers and extensions count toward this limit. TCPCL segments are bounded separately. The cFE Software Bus ADU limit still applies to local application packets. |
| Session deadline | `RUST_BPNODE_TCPCL_TIMEOUT_MS` accepts 1 through 4,294,967,295 milliseconds, default 1,000. Allow enough time for negotiation, storage and ACKs over the actual link. |
| Concurrent ingress | `RUST_BPNODE_INGRESS_WORKERS` selects 1–32 simultaneous incoming connections (default 4). `RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS` adds comma-separated upstream IPN administrative EIDs to the configured inbound TCPCL peer. |
| Concurrent egress | The primary and optional alternate contacts each have a sender. With both provisioned, each can drain its own destination while the other awaits an ACK or custody signal. A separate worker moves committed handoffs into the outbound queue. |
| Bundles per contact | `RUST_BPNODE_TCPCL_SESSION_BUNDLES` accepts 1 through 32. The default is 1 for compatibility. Increasing it allows successive inbound transfers and several outstanding custodial offers to the same destination on the primary outbound contact. Graph-routed sources can also reuse a session for the same destination node and service. Each offer retains its own durable retry and release state. |
| Persistent outbound custody | Set `RUST_BPNODE_TCPCL_CUSTODY_WINDOW` to 1 through 4096 live offers per sender to enable [rolling duplex sessions](docs/user-manual.md#persistent-duplex-custody). Omit it for the existing fixed limit. |
| Shared TCPCL relay inbox | Enable [FIFO admission](docs/tcpcl-writer-contention.md#fair-tcpcl-inbox-admission) with `RUST_BPNODE_TCPCL_FAIR_INBOX=1` for competing transit connections. Default off. |
| Rolling transit admission | [Bounded writer retries](docs/tcpcl-writer-contention.md) keep static TCPCL relays connected through short SQLite contention. |
| Rolling session lifetime | `RUST_BPNODE_TCPCL_EGRESS_TIMEOUT_MS` accepts 1 to 4294967295 ms with a window and defaults to 120000. The exchange timeout still bounds idle waits and the oldest pending response. |
| Passive TCPCL overrides | `RUST_BPNODE_TCPCL_INGRESS_BUNDLES` selects a receive target from 1 through 4096. `RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS` sets the absolute inbound lifetime from 1 through 4294967295 ms. Omitted settings inherit the corresponding session limits. A longer lifetime keeps the shorter progress timeout. See [C peer measurements and settings](docs/validation/2026-12-12-c-interop/contact.md). |
| Authenticated TCPCL | Set `RUST_BPNODE_TCPCL_TLS_CA`, `RUST_BPNODE_TCPCL_TLS_CERT` and `RUST_BPNODE_TCPCL_TLS_KEY` to the PEM trust anchors, local certificate chain and corresponding private key. Both peers must offer TLS 1.3 and a valid certificate with the peer's IPN administrative ID in the BundleEID otherName (`1.3.6.1.5.5.7.8.11`, IA5String). Provision both peers with credentials. An incomplete configuration or missing TLS offer fails the protected contact. With all three variables unset, native TCPCL uses the existing plaintext lab profile. |
| Custody wire format | The default is `RUST_BPNODE_CCS_FORMAT=ccsds`. An older peer requires `legacy` together with `RUST_BPNODE_LEGACY_CCS_PEER=ipn:30.0` for node 30 only. Both formats require local acceptance and a valid return path before delivery. |
| Application send indication | A sender subscribing to `RUST_BPNODE_SEND_IND_MID` (lab default `0x09F3`, overridable at build time) receives a telemetry packet after durable ADU acceptance. The request MID and CCSDS packet sequence count correlate the indication with the original request. The source IPN node/service and BP creation time/sequence identify the stored bundle. A refused ADU produces no success indication. See the [packet definition](examples/cfs_bpnode_indication.h). |
| BIB algorithm policy | The Rust library's `add_payload_bib_with_policy` and `verify_payload_bib_with_policy` select HMAC-SHA-256, SHA-384 or SHA-512. The existing native lab policy pins SHA-512. Omitted RFC parameters are checked against the configured policy before delivery. |



This is the starting point for a Rust rewrite of the
[original integration](https://github.com/banderson777/bpsec-bplib-integration).
It implements bounded STCP framing and tests the existing wire layout.

Run `cargo test --locked --workspace --all-targets` to check the host profiles. Protocol and deployment parity
remain open, including BPv7, BPSec, TCPCLv4, routing, durable custody, the
five-node runtime, video tools, and the original fault and interoperability tests.

Use the [C compatibility work list](PARITY.md) for implementation order and
acceptance tests. The [conformance review](CONFORMANCE.md) records the tested
standards profiles.

## BPSec key handling

The Rust BIB, BCB and combined codecs take opaque `KeyHandle` references.
See the [cryptographic boundary](CRYPTO_BOUNDARY.md) for the architecture,
caller migration, software and device builds, PKCS #11 session contract,
key lifecycle and verification steps. The default build enables lab software
keys. Use `--no-default-features` to exclude that provider.

Run `python3 examples/check_crypto.py --host-only` for the two build
configurations, API checks, lint, static library and host exchanges. On Linux,
omit `--host-only` to include the native cFE and five-node harnesses.

## Deployment target

The five-node DTN lab targets cFS deployment. The application port must retain
the mission startup and lifecycle integration and use cFS services at the
application boundary. The separately maintained
[cFS Rust rewrite](https://github.com/banderson777/cfs-rust) will provide a
second runtime target once it implements and validates those services.

`StcpConnection` sends and receives bounded frames on an owned TCP socket. It
closes the session after a receive or socket-write error so the caller can
reconnect on a clean frame boundary. The loopback test checks bytes directly
against the legacy wire framing. A monotonic timeout applies to each complete frame, including its header and payload.

## Native cFE loader smoke test

On Linux x86-64, build the probe with
`cargo build --locked --example cfs_stcp_smoke`. In a fresh staging directory
with a `cf` subdirectory, copy in a native cFS `core-cpu1` executable. Copy
`target/debug/examples/libcfs_stcp_smoke.so` to `cf/rust_stcp.so` and
`examples/cfs_stcp_smoke.scr` to `cf/cfe_es_startup.scr`. Run `./core-cpu1`
from that directory. Look for the `RUST_STCP` framing self-check marker and
the cFE `OPERATIONAL` state. Stop the isolated instance after verification.

This probe is a cFE startup library. It verifies native loading and the Rust
framing codec. The BPNode application lifecycle and five-node transfers remain
separate milestones.

## Native cFE application task smoke test

After building native cFS with the Unix Makefiles generator, run
`make -f examples/Makefile.cfs CFE_FLAGS=/path/to/sample_app.dir/flags.make`
from this repository. Use the flags generated for the same native CPU build as
the executable. The make target links the Rust work step into a cFE module
whose C entry point calls Executive Services using the mission headers.

Use a fresh staging directory as above, with `target/rust_stcp_app.so` copied
into `cf/` and `examples/cfs_stcp_app.scr` installed as `cf/cfe_es_startup.scr`.
After starting the core, check for the Rust work-step marker and
`Exit Application RUST_STCP_APP Success`. This test exchanges two STCP frames over loopback TCP
on a real cFE application task.

To exercise a separate process, build it in advance with
`cargo build --locked --example cfs_stcp_peer`. Run the resulting peer in
one terminal and start the staged core in a second terminal with
`RUST_STCP_PEER=127.0.0.1:PORT ./core-cpu1`, using the address printed
by the peer. The peer waits up to ten seconds for a connection, checks the
request's wire bytes, sends the response, and exits. Omit the variable for
the self-contained task test.

To build, stage, and verify the two-process exchange in one command, run
`bash examples/check_cfs_stcp.sh /path/to/core-cpu1 /path/to/sample_app.dir/flags.make`.
Use matching files from the same native cFS build. The command prints its
temporary directory and retains both process logs there for inspection.

The separate-peer smoke test exchanges a BPv7 bundle derived from
[RFC 9173 Appendix A.1.1.3](https://www.rfc-editor.org/rfc/rfc9173.html#appendix-A.1.1.3).
The original vector captures an intermediate bundle before protection is
added. The smoke test adds CRC-16 checksums to both blocks for validation by both codecs. Unit
tests cover the original, primary-only, and both-block vectors.

Pass a recursive clone of the legacy integration repository as a third
argument to `examples/check_cfs_stcp.sh` to build the original C STCP
adapter and BPLib/QCBOR codec as the peer. Both decoders verify the
endpoints and payload. The legacy encoder rebuilds both blocks and
computes fresh CRC-16 values for the response. The C fixture provides a bounded node config and
rejects extension storage allocations. Live legacy BPNode delivery and
BPSec remain open.

The legacy peer returns a distinct BPv7 reply with swapped source and
destination, a report-to endpoint matching the reply source, and sequence 41.
The standalone Rust peer returns a matching wire fixture. The cFE application
checks the decoded reply fields and payload.

The TCPCLv4 startup module exchanges contact headers and session parameters
for the legacy BPNode mission's plain-TCP loopback profile. The caller supplies
a stream with timeouts. Bundle segments, acknowledgements, and session lifetime
handling remain separate from this handshake.

To verify session startup against a running legacy BPNode relay, prepare and
start node 2 with the legacy five-node lab commands. Then run
`cargo run --locked --example tcpcl_probe -- 127.0.0.1:4602 ipn:20.0`.
For a custom port base, use that base plus two. The probe verifies the peer's
node ID, prints its advertised limits, and closes the socket.

Append `tests/fixtures/bpv7-block-crc16.cbor` to the probe command to send
one complete TCPCLv4 segment and check the peer's transfer ID and cumulative
length acknowledgement. The acknowledgement verifies transport receipt.
Application delivery is a separate check.

The TCPCLv4 module can also receive one complete segment and acknowledge its
transfer ID and length. It checks both the advertised limits and a separate
allocation limit before reading the payload. Application validation starts
after transport acknowledgement. The multi-segment receiver also checks cumulative size and transfer IDs.

Verify live legacy relay forwarding with
`bash examples/check_bpnode_relay.sh LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE`.
Use a native build of the legacy five-node lab and an unused loopback port
base. The check starts legacy node 2, injects a fresh bundle at its inbound
contact, and compares the bundle delivered on its outbound contact with the
original endpoints, timestamp, and payload. The Rust contacts run in one
host process. The command retains the probe and relay logs in a temporary
directory. This covers one unprotected relay hop. The Rust sender uses 32-byte segments
and validates each cumulative acknowledgement. The Rust receiver advertises a 32-byte segment limit and reassembles
the relay’s outbound transfer.

Append the native `core-cpu1` executable and its matching
`sample_app.dir/flags.make` to the relay check command to run both Rust
contacts on a native cFE application task. The harness starts a separate
legacy cFE process for BPNode and checks the Rust application's success
marker and Executive Services exit status. Both cFE logs are retained.

The relay probe uses a separate monotonic deadline for each TCPCLv4 handshake
and complete transfer. Receiving or acknowledging a segment consumes the same
budget as the rest of that transfer.

Run the legacy application endpoint checks with
`bash examples/check_bpnode_endpoints.sh LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE`.
The harness queues a unique ADU through legacy node 1. Rust verifies and
decrypts the protected bundle and checks its endpoints and exact ADU bytes.
It then generates a distinct bundle in Rust and applies BPSec with the Rust
codec. Legacy node 5 authenticates it and publishes the expected payload.
Two separate Rust sender processes also protect the same bundle with the
same key and the harness checks that their IVs differ. Rust runs as a host
peer for this endpoint check. The separate relay harness covers the cFE task.

The BPSec software provider uses OpenSSL on Linux and ring on Windows. It supports the lab BCB profile with one payload target, a shared key,
scope 7, a checksummed primary and CRC-free ciphertext. Session fixtures and unit
tests cover rejection of wrong keys, missing BCBs, and modified ciphertext.
A restart test samples distinct random IVs. It does not establish a
persistent nonce counter or a production key rotation policy.

Run a protected five-node mission with a Rust cFE source and four legacy
BPNode processes using:

```sh
bash examples/check_bpsec_five_node.sh LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE CORE CFE_FLAGS
```

Use the native core and matching compiler flags from the same cFS build.
The source sends the staged data and EOF ADUs, and the harness requires
the sink's completion marker and an exact output match. Append `wrong-key`
to require a legacy sink authentication failure and zero published output.
The harness retains logs and ephemeral test keys in its private temporary
directory. The Rust source has no durable custody or restart recovery in
this test. Relays and sink still use the legacy runtime.

Append `restart-sink` to pause the Rust source after the first ADU and wait
until the legacy sink has persisted a receipt. The harness restarts the sink,
waits for both ends of its contact to reconnect, verifies the receipt's
SHA-256 hash, and releases EOF. The run passes only when the restarted sink
reports completion and its published bytes match the input.

Append `restart-source` to terminate the Rust cFE source after the sink
persists its first receipt, then start a fresh source process and replay
the staged ADUs. The source stores the run timestamp and protected bundle bytes in a disk
outbox before sending. It validates each existing entry against the staged
ADU before replaying it. The harness requires byte-identical sink output,
completion, and unchanged SHA-256 hashes for the first outbox entry and sink
receipt. Replay resends the original ciphertext. Newly encoded bundles use
fresh IVs. The outbox retains files after TCPCL acknowledgements. Custody
acceptance is persisted in the custody modes. Reclamation is opt-in.

The Rust CCS decoder reads CCSDS sequence collections by default. It preserves
compact ranges, rejects overlap and checks arithmetic before publishing a signal. The source verifies the signal’s enclosing bundle and matches accepted
sequences to its persisted records in the isolated loopback lab.

`decode_ccs_bundle` checks the administrative flag, block CRCs, and
expected source and destination IPN addresses before parsing the signal.
It accepts the legacy lab's optional age block. Contact trust and persistent
sequence matching are still required before reclaiming an outbox entry.

Append `observe-custody` to include a legacy custody-transfer block in each
Rust bundle and wait for node 2's compressed custody signal. The check matches
the expected endpoint IDs, persisted sequence ID, and accepted range after
transport acknowledgement. It also verifies final sink output and confirms
the outbox files remain available for replay.


In `observe-custody` mode the source durably publishes one acceptance marker
per matched signal. Each marker binds the custodian, local endpoint, custody
sequence and SHA-256 hashes of the staged plaintext and protected artifact. On restart the source checks
the marker against that artifact and skips the acknowledged transfer. The
harness requires the restarted source to send zero ADUs and exit successfully.
The isolated loopback contact is the trust boundary. The outbox retains its
protected files alongside the acceptance markers.


Append `reclaim-custody` to remove protected artifacts after the matching
acceptance marker has been synced to disk. Restart validates the retained
marker against the staged ADU and skips an already accepted sequence even
when its ciphertext file is gone. If interrupted between marker publication
and deletion, restart can finish reclamation. Older `CCS1` markers stay
readable with their protected artifacts and are ineligible for reclamation.

Append `withhold-custody` to exercise reclamation with node 2's custody
signal deliberately held. The source must time out, retain the protected
file, and leave the acceptance marker absent. The harness also checks that
the source never staged EOF and that the sink never marked the run complete.

The `withhold-custody` check then releases the fault and starts the Rust
source again. The acceptance marker must contain the SHA-256 of the original
protected file. The restarted source must reclaim both accepted bundles, and
the legacy sink must finish with byte-identical output.

The relay codec can rewrite the hop-local custody block without an endpoint
key. It preserves the primary block, BCB, and ciphertext bytes. It also
encodes an upstream CCS for one accepted sequence. The caller must persist
the forwarding record before issuing that acceptance. These APIs are used by the native cFE relay example.

The relay store persists the upstream custody tuple, downstream custody tuple,
and exact forwarded ciphertext together before returning an acceptance-ready
record. Restart recovers the same forwarding bytes. Exact duplicate requests
reuse their existing record, while conflicting requests and write failures
return errors. The native cFE relay example connects storage, upstream CCS issuance,
and downstream acceptance for the finite lab fixture.

After a trusted downstream contact returns a matching acceptance, the relay
store syncs an accepted record before removing the pending entry. Recovery
does not replay a record with a matching accepted copy, including after an
interruption between those two operations. The accepted copy retains the
protected wire bytes for exact duplicate detection.

Append `rust-relay` to the protected five-node check to replace node 3 with a
keyless Rust cFE task. The fixture sends two ADUs through legacy nodes 2, 4
and 5. The Rust relay persists each forwarded bundle before acknowledging
upstream custody and leaves the pending queue only after a matching
downstream acceptance. The harness checks exact sink output, two accepted
relay records, an empty pending queue, and successful cFE task exit.
The fixture handles one outstanding bundle at a time. Live relay restart
and injected storage failure remain separate test cases.

Append `rust-relay-storage-fail` to make the Rust node 3 queue path
unavailable after its contacts start. The harness requires a persistence
error, an empty offline Rust queue, a retained custodial bundle in legacy
node 2's SQLite database, and no sink output or completion marker.

Append `restart-rust-relay` to stop the Rust source and relay after node 3
has durably queued the first bundle and acknowledged upstream custody. The
harness checks that the sink has yet to publish it. The restarted relay then
recovers and forwards the pending record while the source is stopped. After
the first downstream acceptance, the harness restarts the source to send the
remaining ADU. It verifies the recovered record's hash and exact sink output.
This finite case restarts with the first sequence pending. The mixed harness
can time out waiting for legacy node 2 to acknowledge custody to the source.
That checkpoint occurs before the relay restart.

Run the relay recovery test with controlled TCPCL peers:

```sh
cargo test --locked --example cfs_stcp_app recovers_after_downstream_disconnect_before_custody_signal
```

The downstream peer sends a TCPCL transfer acknowledgment and then disconnects
before sending a custody signal. The relay retains the pending record. A new
relay run reopens the queue, forwards the protected bundle without upstream
replay, and moves the record to accepted after a matching custody signal.
The test invokes the same Rust relay code as the cFE task using loopback TCP.
The recovery test also simulates a pending file timestamp ahead of the host
clock. The relay uses zero local residence time for that attempt. The mixed
harness separately verifies cFE execution and legacy interoperability.

The relay restores its next downstream sequence from both pending and
accepted records. It rejects a store with missing or duplicate ordinals
before forwarding. Restart after the first downstream acceptance has been
exercised during development. The complete legacy custody lifecycle in this
restart case remains unverified.

The default BCB API and its RFC 9173 aliases both emit and require a CRC-free
encrypted payload. On opening a single BCB the endpoint returns a CRC-16 on
the local plaintext. Old ciphertext carrying its own CRC is rejected. Drain
such bundles with their original endpoint version before upgrading.
For direct TCPCLv4 custody and strict BIB or BCB endpoints see the
[extended HDTN qualification](docs/peer-crc-interop.md#extended-hdtn-qualification).

See the [HDTN endpoint findings](docs/peer-crc-interop.md#hdtn-endpoint-findings) and [rationale for the two-BCB layout](docs/peer-crc-interop.md#why-rust-uses-two-confidentiality-blocks).

`update_forwarding_blocks` removes Previous Node, advances Bundle Age by
a caller-supplied residence interval, and increments Hop Count. It rejects
duplicate mutable blocks and exhausted hop limits. Tests verify that these
changes preserve payload authentication for the lab security profile.

The live cFE lab relay uses `prepare_forwarding` immediately before
transmission. It checks lifetime using the host DTN clock for nonzero creation
timestamps and Bundle Age for zero creation timestamps. It calculates local
residence time from the pending file's modification time, which survives a
relay restart. Each attempt derives its outgoing bytes from the stored record.
An expired bundle leaves the pending queue without a downstream transfer.
The relay keeps an expired record to preserve its assigned ordinal and reject
duplicate custody requests. Expired records contain only custody metadata.
Recovery compacts records from earlier versions and removes pending copies
left by interrupted cleanup. The `status::encode_lifetime_expired` API builds a BPv7 deletion report
for a nonfragmented IPN bundle and optionally includes the deletion time.
Set `RUST_BPSEC_DELETION_REPORTS=1` on the native relay task and configure
both authorization lists. For example,
`RUST_BPSEC_REPORT_SOURCE_ALLOWLIST=ipn:10.1,ipn:50.1` matches exact source
EIDs, and `RUST_BPSEC_REPORT_TO_ALLOWLIST=10,50` matches report-to node
numbers. An empty or unset list prevents report generation. The keyless
relay applies source policy to the EID carried in the bundle primary block.
Routing and report authorization are independent.
The relay checks lifetime on ingress before sending a custody acceptance and
checks it again before forwarding. The relay commits the report with the expiration record before
releasing the subject bundle bytes. Reporting is disabled by default.
After the finite custody exchange, the relay offers queued reports for IPN
nodes 20 and 40 over the matching TCPCL contact. Set
`RUST_BPSEC_REPORT_ROUTES=10=20,50=40` to route reports for IPN node 10
through node 20 and reports for node 50 through node 40. The relay preserves
the report-to endpoint, including its service number. Each next hop must
have a route onward to the destination. A complete TCPCL
acknowledgment retires the stored report. If the connection fails before
that acknowledgment, the next relay run retries the same encoded report.
An interruption after acknowledgment and before durable retirement may
cause duplicate delivery. Reports with no matching route remain queued until a later run finds a route
or their lifetime expires.

Node 3 reads the destination of each protected data bundle without an endpoint
key. Its default route for node 50 uses peer 40. For live route changes, set
`RUST_BPSEC_DATA_ROUTES_FILE` to a file containing comma-separated entries
such as `50=40,10=20`. Nodes 20 and 40 are always directly connected in
this finite harness. An empty file withdraws the indirect routes. Replace the
file atomically to publish a complete update. Node 3 reads it before sending
new or recovered data and checks the custody signal against the selected peer.
After the configured ingress count is reached, it retries unrouted pending
data for up to 15 seconds. On timeout, the task returns an error and keeps
the records available for recovery. The file controls data routing only.

If the established node 4 data contact disconnects or times out before a
matching custody signal arrives, node 3 opens one replacement TCPCL session
and checks its negotiated identity. It reevaluates the route, lifetime and
forwarding blocks from the stored record before replay. The custody ID stays
the same. A failed replacement handshake, second transport failure or invalid
custody signal leaves the record pending for the next run.

The controlled recovery test verifies two TCPCL hops for a report addressed
to `ipn:10.7`. It checks retry after a lost acknowledgment, receipt by the
configured next hop, and byte-for-byte receipt at the destination. The
onward hop in that test uses a simulated peer. The separate
`check_bpnode_relay.sh` interoperability test injects an encoded report from
`ipn:30.0` into native legacy BPNode 2 and checks its envelope and payload at
`ipn:10.0` over the upstream contact.

To exercise native generation and onward delivery in one run, append
`expiration-report` after the native core and cFE flags arguments to
`check_bpnode_relay.sh`. The harness stages an expired protected bundle,
starts the Rust cFE relay and legacy BPNode 2, and verifies the resulting
deletion report at `ipn:10.0`. It also checks that the Rust relay exits
successfully and leaves only the compact expiration record.

Use `ingress-expiration-report` in place of `expiration-report` to send an
already-expired protected bundle over TCPCL to a running Rust cFE relay.
The probe checks that the relay closes the ingress contact without a custody
acceptance and that native legacy BPNode 4 forwards the generated report to
`ipn:50.1`.

Use `hop-limit-report` to exercise a protected bundle that has reached its
hop limit. The native relay retires it before accepting custody and sends
an authorized deletion report with reason 9 through legacy BPNode 4.
The relay uses the same durable deletion records for both hop-limit and
lifetime decisions.

Use `reception-report` to exercise the bounded reception policy. The probe
sends a corrupted bundle, a CRC-valid bundle with an unsupported extension
that requests deletion, and a valid protected bundle. The relay withholds
custody acceptance for both rejected bundles. The unsupported-block case
can generate an authorized reason-11 deletion report. CRC-invalid frames
are dropped before staging, so they leave no durable custody ordinal or
report.

For checksummed extensions in this profile, an unsupported block is retained
unless its flags request removal or bundle deletion. Deletion takes
precedence. Removal is limited to the supported payload-only BCB profile.
The separate reception report requested by an unsupported block's status
flag is outside the implemented policy.

The bounded BPv7 codecs accept CRC-16 and CRC-32C. Use
`Bundle::encode_with_crc32c` for two-block bundles or
`Bundle::encode_with_custody_crc32c` to include the legacy custody block.
The relay preserves the CRC type when replacing custody or updating
Bundle Age and Hop Count. BCB encryption removes the payload CRC; the primary CRC stays protected by scope 7.
The `reception-report` native probe uses CRC-32C for its valid protected
bundle and CRC-16 for its rejected fixtures.

The `bib` module adds and verifies a payload BIB for two-block IPN bundles
using BIB-HMAC-SHA2 context 1 with HMAC-SHA-512. The original APIs use
scope zero and authenticate only the payload. Use
`add_payload_bib_with_scope` and `verify_payload_bib_with_scope` with
`IntegrityScope::FULL` to include the primary block, payload header,
and BIB header. The signer preserves the primary CRC and emits a CRC-free payload target. The verifier requires the scope and security source set by the
caller, which supplies a key dedicated to that source. Tests verify the
RFC 9173 Appendix A.1 bundle, match the canonical full-scope input in
Appendix A.4, and reject payload or covered primary changes even when the
associated CRC is recomputed. Run the native BIB fixture with:

```sh
bash examples/check_cfs_bib.sh /path/to/core-cpu1 /path/to/sample_app.dir/flags.make
```

Two isolated cFE tasks transmit a full-scope BIB over loopback STCP. The
destination verifies the configured security source and MAC before echoing
the payload. A second run uses mismatched keys and checks that the
destination returns no payload. The fixture uses private, per-run key
files. Mission key provisioning and other targets remain open.

Append `combined` to the native BIB fixture command to exercise shared
payload integrity and confidentiality. The Rust source adds the full-scope
BIB first, then encrypts the payload and the BIB with separate AES-256-GCM
BCBs and distinct nonces. The destination authenticates and decrypts both
targets before verifying the BIB and delivering plaintext. The negative
case keeps the AES key correct and changes the HMAC key to verify that
successful decryption alone cannot release the payload.

The combined codec uses dedicated keys, fixed block numbering, one payload
integrity target, and one security source in a two-block IPN input bundle.
Append `combined-reference` to the native fixture command to check both
directions against an independent Python peer. It requires `cbor2` and
`cryptography` in the `python3` environment. The peer verifies deterministic
CBOR, CRC-32C, both GCM tags, the distinct IVs, and the full-scope HMAC.
Append `combined` after the native core and cFE flags when running
`check_bpnode_relay.sh` to check legacy transit and endpoint behavior.
Native BPNode 2 can forward the combined bundle byte for byte, and the
receiving Rust probe decrypts and validates it. The shipped legacy endpoint
bridge accepts the single-BCB control and rejects the combined bundle
without returning plaintext. Its policy supports one payload BCB and
rejects BIBs. Other target layouts remain open.

## Five-node host trace and benchmark

```sh
cargo run --locked --release --example stcp_chain -- 3 8192 trace > trace.csv
cargo run --locked --release --example stcp_chain -- 10000 65536
```

The example passes numbered test frames through four loopback TCP links. CSV
events show when each relay receives a frame, when its local socket write
finishes, and when the sink accepts the frame. Correlate by `frame_id` and sort
by `elapsed_us` to follow a frame. The example prints delivered throughput to
stderr. Run without tracing when comparing throughput to avoid measuring CSV
output. The IDs belong to the test workload. Socket write completion confirms
local submission of bytes. The benchmark uses one host, one clock, and an
always-connected topology without persistent queues.

## Durable forwarding across interrupted contacts

From this crate, run each node command in its own terminal. Use one local database per node and reuse its path on restart. Each node has one fixed next hop.

```sh
cargo run --locked --bin custody_node -- run sink.db 127.0.0.1:41003 sink
cargo run --locked --bin custody_node -- run relay.db 127.0.0.1:41002 127.0.0.1:41003
cargo run --locked --bin custody_node -- run source.db 127.0.0.1:41001 127.0.0.1:41002
cargo run --locked --bin custody_node -- enqueue source.db 00000000000000000000000000000001 segment.ts
```

Assign a unique 16-byte ID to each payload and reuse it on retry. On a trusted link, the sender transmits one STCP frame containing the ID and payload. The receiver commits the frame to SQLite with full synchronous writes before replying with an STCP frame containing `ACK1` and the ID. A sender releases its payload only after validating that reply. A digest retained at each hop makes duplicate acceptance idempotent and detects conflicting reuse of an ID. At the sink, the `records.frame` column retains the ID followed by the original bytes.

A separate forwarding worker polls the oldest pending record while the listener accepts arrivals. A failed contact or missing acknowledgement leaves the record eligible for retry after one second. The ten-second socket timeout applies to each complete frame transfer. Pending records have no automatic expiry. Capacity depends on local disk space, including retained digests and sink payloads.

The custody tests exercise 1, 32, and 512 frames, a lost acknowledgement, conflicting IDs, and recovery from a reopened database. A five-process test stops the source and the first two relays during an outage, then restarts the relay holding custody and verifies every payload at the sink.

### Encoding movement observations

A Rust application can call `status::encode_status_report` with a
`StatusSubject` and `StatusEvent::Reception`, `Forwarding`, or `Delivery`
to encode a single observed event. Use the subject bundle’s creation tuple to
correlate observations across nodes. Supply the event time when the subject
requests timestamps. The caller checks reporting authorization and arranges
delivery. The five-node Rust relay automatically emits only its supported
deletion reports.

### Destination report archive

Run the standalone Rust report endpoint on a loopback TCPCL contact:

```sh
cargo run --locked --example report_collector -- 4605 50 ./bundle-reports
```

Send reports to the destination administrative EID, `ipn:50.0` in this
example. Source and relay roles do not archive incoming reports. The
destination saves reports by default. Set `RUST_BPSEC_SAVE_REPORTS=0`
to receive without saving. The archive requires Linux or another Unix
runtime and the `gzip` utility for standard reports.

The cFE example can receive a single report contact on the application
task. Set `RUST_BPSEC_REPORT_PORT` and optionally
`RUST_BPSEC_REPORT_DIR` (default `bundle-reports`). This mode uses
`ipn:50.0` and honors the same save switch.

The collector retains complete checked IPN lab wire bundles before
acknowledging the final TCPCL segment. Type-1 BPv7 reports are archived
as `.bsr.cbor.gz`. Type-14 CRS and legacy type-3 records are retained in
original CBOR as `.crs.cbor`. File names are published atomically.
The collector checks the complete report body using the lab IPN envelope profile.
Legacy type 3 retains its opaque body. CRS generation is a separate capability.

#### Authenticating reporters

Provision one independent, 64-byte binary HMAC key per reporting EID.
For example, a key for reporter `ipn:30.0` is named `30-0.key` in the
collector's trusted directory. Give the reporter only its own signing key.
Restrict the directory to its owner (mode 0700) and key files to mode 0600.
The collector and viewer need read access to the trusted copies. Anyone who
can read a shared key can produce a report under that identity.

In the Rust relay terminal, set the path to its own key before starting the relay:

```sh
export RUST_BPSEC_REPORT_SIGNING_KEY="$HOME/report-secrets/30-0.key"
```

In the collector terminal, select the trusted keys before starting the collector:

```sh
export RUST_BPSEC_REPORT_KEYS="$HOME/report-verification-keys"
cargo run --locked --example report_collector -- 4605 50 ./bundle-reports
```

The relay signs the deletion reports it dispatches. The configured collector
requires a full-scope payload BIB with the reporter as security source, even
when saving is disabled. It withholds the final TCPCL acknowledgment on a
missing key or invalid signature. With the key directory unset, the collector
accepts the unsigned lab report profile. Configure the viewer independently
with `--report-keys` to verify the original archived wire bytes.

### Plain BPv7 forwarding in native cFE

Stage the native Rust cFE application as described above. Start the
downstream peer first, then the relay, then the upstream peer.

| Setting | Plain forwarding behavior |
| --- | --- |
| `RUST_BPSEC_PLAIN_FORWARDING` | Set to `1` for plain forwarding. Unset or `0` selects protected custody. |
| `RUST_BPSEC_RELAY_STORE` | Selects the cFE relay entry point. Plain mode does not open this path. Protected mode uses it for persistent custody. |
| `RUST_BPSEC_PORT_BASE` | Base TCP port. The relay listens on loopback at base + 3 for peer `ipn:20.0` and connects to base + 4 for the configured downstream peer. |
| `RUST_BPSEC_PLAIN_DEST_ALLOCATOR` | Destination allocator for the plain route, from 0 (default) through 4294967295. The destination node number comes from `RUST_BPSEC_PLAIN_NEXT_NODE`. The TCPCL peer uses its existing lab identity. |
| `RUST_BPSEC_PLAIN_NEXT_NODE` | Downstream node in plain mode. Defaults to 40. Set to 50 for direct forwarding to the C sink. |
| `RUST_BPSEC_RELAY_COUNT` | Positive number of bundles to forward in this run. |

From the staged cFE directory, launch the relay with:

```sh
RUST_BPSEC_PLAIN_FORWARDING=1 RUST_BPSEC_PORT_BASE=43200 \
  RUST_BPSEC_RELAY_COUNT=1 RUST_BPSEC_RELAY_STORE=./relay-store ./core-cpu1
```

The plain mode uses live TCPCL contacts. Custody, restart recovery, and
deletion-report generation settings apply to protected mode. The report
collector starts separately under its own settings above.

This mode accepts IPN bundles with a checksummed primary, zero primary
processing flags or the bundle-must-not-be-fragmented flag, and a destination at the configured downstream node. The payload can carry no
CRC, CRC-16, or CRC-32C. The relay supports Previous Node, Bundle Age, and
Hop Count extensions with or without CRCs. It removes the incoming Previous
Node, increments Hop Count, and adds local processing time
to Bundle Age. It recalculates the affected block CRCs. A zero creation
time requires a Bundle Age block. Expired and hop-exhausted bundles fail
admission. The relay waits for the downstream TCPCL acknowledgment before
acknowledging the final upstream segment.
An admission or downstream transfer failure ends the session without that
final acknowledgment. Plain forwarding uses live contacts and has no durable
queue. The protected custody mode remains the default.

To exercise the native plain relay, stage `core-cpu1`,
`cf/rust_stcp_app.so`, and the Rust app's `cf/cfe_es_startup.scr` as for
the native STCP test above. Run `python3 examples/check_plain_cfs.py STAGE`.
This fixture requires Python with `cbor2`. Use `--port-base` to select a different range of local test ports.

For an unrecognized extension, the plain relay honors the delete-bundle
and discard-block flags. Delete takes precedence when both are set.
Otherwise, an unrecognized extension is retained byte for byte. Security
and lab custody blocks are outside the plain profile. The plain mode
does not generate a report for an unrecognized extension.

To compare unknown-extension handling with native C BPNode, use Python 3
with `cbor2` installed. Pass the staged Rust core, the legacy checkout,
and the build directory containing the native C five-node install.

```sh
python3 -B examples/check_unknown_extensions.py RUST_STAGE LEGACY_CHECKOUT LEGACY_BUILD
```

The matrix tests CRC type zero, CRC-16, and CRC-32C with retain,
discard-block, delete-bundle, and combined discard/delete flags. Each
result shows the observed downstream disposition and whether the upstream
peer received the final TCPCL acknowledgment. Use `--port-base` to isolate
the test's loopback ports.

### Plain application delivery in native Rust cFE

Set `RUST_BPSEC_PLAIN_SINK_PORT` to the loopback listener port and
`RUST_BPSEC_PLAIN_SINK_OUTPUT` to a new output file. The task accepts
one contact identifying as `ipn:40.0` and delivers one unexpired two-block
IPN bundle for `ipn:50.1`. The primary requires a CRC. The payload may
omit its CRC. The output contains the exact payload bytes. The final
TCPCL acknowledgment follows the file write and sync. Use this mode on a
trusted lab contact.

To reproduce C BPNode 4 forwarding to the Rust cFE application, use the
same stage and builds as the matrix above:

```sh
python3 -B examples/check_plain_delivery.py RUST_STAGE LEGACY_CHECKOUT LEGACY_BUILD
```

Use `--c-route-allocator 7` on the plain-delivery command to run C relay 4
and C sink 5. Repeat with `--explicit-ipn` to test the three-field destination.
Both runs verify the exact application receipt at node 5.

For the reverse test, add `--reverse`. The harness enables
`BPNODE_DEMO_PLAIN_SINK=1` on C node 5 and selects `ipn:50.0` as the Rust
relay's downstream peer. The C sink accepts a two-block bundle for
`ipn:50.1` with a checksummed primary and a valid lab video record.
This opt-in mode is for trusted lab contacts. The default video sink
continues to require BPSec protection.

### Combined BIB and BCB interoperability with C BPNode

Run the native relay probe in `combined` mode with Python 3 and `cbor2`
installed. It checks unchanged transit through C BPNode and runs the C
bridge and Rust verifier in both directions using disposable fixture keys.
Each verifier must recover the original payload and reject an incorrect
integrity or encryption key without producing output. The C bridge's
experimental combined policy requires explicit selection. For a C BPNode
lab deployment, set `BPNODE_DEMO_SECURITY_PROFILE=experimental-combined` and `BPNODE_DEMO_BIB_KEY_FILE` to a 64-byte binary key file
and use the ordinary configured video encryption key.

For a native Rust application sink, set `RUST_BPSEC_COMBINED_SINK_PORT`
and `RUST_BPSEC_COMBINED_SINK_OUTPUT` to a loopback port and a new output
file. Set `RUST_BPSEC_BIB_KEY_FILE` to a 64-byte integrity key and
`RUST_BPSEC_BCB_KEY_FILE` to a 32-byte encryption key. This mode accepts a
single bundle for `ipn:50.1` from a contact identifying as `ipn:40.0`.
The security source is `ipn:10.0`. Both security checks must succeed
before the application writes any payload bytes.

With the Rust cFE application staged and the C five-node lab built, run:

```sh
cargo build --locked --example lab_bpsec
python3 -B examples/check_combined_delivery.py RUST_STAGE LEGACY_CHECKOUT LEGACY_BUILD target/debug/examples/lab_bpsec
```

Pass `--allocator 7` to test protected delivery to `ipn:7.50.1` and rejection by
an allocator-zero sink with the correct keys. The fixture sets
`BPNODE_DEMO_PROTECTED_DEST_ALLOCATOR` for the C nodes and
`RUST_BPSEC_PROTECTED_DEST_ALLOCATOR` for the Rust combined sink. Both
default to zero. TCPCL and security-source identities keep their lab values.

Append `--explicit-ipn` to the combined-delivery command to exercise three-field IPN addresses with allocator zero in both directions, including wrong-key rejection.

The harness uses disposable keys. It runs the C bridge through C BPNode 4
to the native Rust sink, then sends a Rust-protected fixture to native C
BPNode 5. It verifies the output bytes with correct keys and no application
file with a wrong integrity or encryption key in either direction.

For a real native Rust source and C sink across all five lab nodes, prefix
the command for `examples/check_bpsec_five_node.sh` with
`BPSEC_TEST_COMBINED=1`. The harness provisions an integrity key only for
the Rust source and C sink. Its `wrong-key` mode changes the destination
encryption key and checks that neither video nor an application receipt is
published. Its `restart-sink` mode restarts the destination after the first
persisted receipt and verifies the resulting video.

Combined protection in this Rust source supports the two-block
noncustodial wire profile. The combined five-node mode therefore does
not exercise Rust relay custody recovery. The Rust combined sink also accepts the C source's Bundle Age and
custody extensions. It validates those blocks and uses Bundle Age for
lifetime checks when the source clock supplies a zero creation timestamp.
The default sink writes one application record. Set
`RUST_BPSEC_COMBINED_VIDEO_SESSION` to the run's 16-byte session file to
assemble video instead. The sink requires matching data records and an
end marker, orders segments and parts numerically, and writes the
assembled bytes to the configured output file. This lab mode uses one
TCPCL contact and holds up to 64 MiB and 16,384 data records in memory.
Before acknowledging a new record, the sink commits it to SQLite in
`OUTPUT.<hex-session-id>.session` beside the configured video output. Restart
with the same session and output path to resume. The completed file appears
atomically after reassembly. Keep the session directory through the retry
window so a repeated final record can be acknowledged. After stopping the
sink and ending retries, the directory can be removed. It contains decrypted
application data and needs the same storage protections as the output.

Run `python3 -B examples/check_video_sink_restart.py STAGE C_SECURITY_LIBRARY`
to test process termination immediately after a TCPCL acknowledgment. The
fixture restarts the native sink, completes delivery without resending the
first part, and exercises a repeated final record on a third contact.
Its TCPCL acknowledgments provide transport receipt. Intermediate
custody recovery is a separate capability.

Run the native C source through C relays 2–4 into the Rust application with:

```sh
python3 -B examples/check_c_source_combined.py RUST_STAGE LEGACY_CHECKOUT LEGACY_BUILD PORT_BASE
```

The harness verifies the complete concatenated video byte for byte.
If the host has stale cFE shared-memory segments, run the command in a
private IPC namespace with sufficient POSIX message-queue depth. For
example, on Linux with unprivileged user namespaces enabled:

```sh
unshare -Urimpf --mount-proc sh -c 'sysctl -qw fs.mqueue.msg_max=2048 && exec "$@"' sh \
  python3 -B examples/check_c_source_combined.py RUST_STAGE LEGACY_CHECKOUT LEGACY_BUILD PORT_BASE
```

Add `--restart-relay` to this C-source test to start C node 3 with
egress disabled. The harness waits for every protected record to enter
its durable custody queue, restarts node 3 with egress enabled, compares
the final Rust video byte for byte, and checks that node 3's custody
queue drains after downstream acceptance.

Use `--rust-relay --restart-relay` to run the same fixture with native
Rust at node 3. The harness checkpoints Rust's first durable record and
the remaining records at C node 2, then restarts both processes with
their own stores to reopen the interrupted contact. The verified run
delivered the exact video and recorded downstream acceptance for all six
bundles at node 3.

The harness sets `RUST_BPSEC_RELAY_RECONNECT=1`. This enables up to three
upstream contact reopens without downstream custody progress after connection
loss or an I/O deadline. A completed downstream transfer resets the budget. A
failed custody reply is sent again for the original persisted assignment.
Exact retries reuse that assignment. Video assembly allows up to 60
seconds per receive operation for intermediate contact recovery.

Add `--keep-upstream-running` to `--rust-relay --restart-relay` to restart
only Rust node 3. This variant verifies that the original C node 2 stays
running, all six bundles receive downstream custody acceptance, and the
assembled video matches the two input segments byte for byte.

### IPN wire forms

The bundle decoder accepts the packed two-element and explicit
three-element BPv7 IPN arrays described in RFC 9758. `Ipn::from_parts`
and `Ipn::parts` work with allocator, node, and service values. The Rust
encoder emits the packed form. Existing lab routes use allocator zero.
Pass `--explicit-ipn` to `check_plain_delivery.py` to test the explicit
default-allocator form in either native delivery direction. Combined
BPSec interoperability with explicit primary EIDs remains unverified.

For the Rust cFE five-node source, set `RUST_BPSEC_CHUNK_BYTES` when running
`examples/check_bpsec_five_node.sh`. The default is 4096 application data
bytes per chunk and the accepted range is 1 through 4096. Preparation stages
one ADU per chunk plus a final completion record. The Rust source preserves
those record boundaries during transmission and replay. Choose the size
before preparing a fresh run.

The host custody relay supports optional [one-hop Pause Bundles](docs/pause-bundles.md) for storage and ingress congestion.

The custody store uses bundled SQLite 3.54.1. From a Linux checkout with Git history, run `bash examples/check_sqlite_upgrade.sh` to recover queues created by the published pre-upgrade writer. The [review remediation runbook](docs/constellation-remediation.md) covers the upgrade, routing and expiry changes, and the post-upgrade constellation runs.

The [twenty-node Rust constellation test](examples/constellation/README.md) models equatorial and polar lunar relays, equatorial LEO contacts, four ground stations, two cloud nodes and four MOCs. Its [review and per-node measurements](docs/constellation-review.md) cover contact selection, delivery, custody and resource use. The [higher-load runbook and results](docs/validation/2026-12-11-higher-load/README.md) cover delivery and custody drain up to 1,024 bundles per run. The [TCPCL batching comparison](docs/validation/2026-12-11-session-batching/README.md) measures Wallops arrivals per contact and end-to-end custody drain with session limits of one and four.

The [ten-node lunar mission test](examples/lunar/README.md) exercises live video, CFDP file delivery, scheduled orbital and ground contacts, and encrypted Pause Bundles.

### Rust BPNode flight-interface prototype

Native BPNode uses [event-driven worker scheduling](docs/validation/2026-12-11-worker-events/README.md). Unix listeners wait for connections or shutdown. Queue commits, available senders, contact changes and retry deadlines wake outbound work. `BPNODE_WORKER_SLEEP_MS` remains the pacing floor (default 1 ms). Idle workers also resynchronize periodically for out-of-process writers and clock changes. The linked comparison includes replay instructions and per-node CPU, latency and custody checks.

The [Rust efficiency review and measurements](docs/validation/2026-12-11-efficiency/README.md) compare CPU, memory, delivery, custody drain and deployment size. The Linux makefile defaults to `BPNODE_PROFILE=dev` for debugging. Select `release` for normal optimization, or `compact` for a stripped module with only the BPNode application API exported. Keep a matching build with symbols for diagnosis. Use mission-specific `BPNODE_FLAGS` when building a deployable module; the smoke script builds its own test configuration.

```sh
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS=/path/to/bpnode.dir/flags.make BPNODE_PROFILE=compact
# Module: target/rust_bpnode_app.so. For the separate host utilities:
cargo build --locked --profile compact --bins
# Executables: target/compact/custody_node and target/compact/lunar_node
```

Run the Software Bus smoke test against the native Linux cFS build for the C BPNode mission. Pass the installed core executable and the generated compiler flags for BPNode.

```sh
bash examples/check_cfs_bpnode.sh /path/to/core-cpu1 /path/to/bpnode.dir/flags.make
```

Wait for `RUST_BPNODE: command pipe ready` before sending commands or ADUs.
A temporary POSIX worker initializes storage and reserves the durable startup
counter while the main task services cFE. The core can enter `OPERATIONAL`
first. The subscribed pipe holds only 16 messages and dispatch begins after
a successful commit and worker join. See [startup failures and restart checks](docs/assurance/boot-sync/README.md#failure-and-restart).

The prototype uses the mission headers for the BPNode command and Node MIB housekeeping packet layouts. The shim owns the cFE lifecycle and Software Bus calls. Rust dispatches no-op, reset-all-counters, reset-bundle-counters, and Node MIB counters housekeeping requests. Node MIB housekeeping reports live accepted and rejected directive counts and platform monotonic time. Housekeeping computes the DTN time correlation from cFE TAI and the mission epoch when cFE marks its clock valid. It reports zero for an invalid clock. Reset-bundle-counters clears the implemented ADU, forwarded, and expiration totals and counts as an accepted directive. Individual node-counter resets support directive totals, forwarded bundles, total and expired deletions, and received and delivered ADUs. Source MIB indices and other individual counters are rejected. Persistent time recovery still requires integration. The cFE table `RUST_BPNODE.Config` holds one native-endian `uint32` Software Bus receive timeout in milliseconds. It defaults to 250 ms and validates updates against the 10–1000 ms range. Mission BPNode tables and bundle ingress and egress still need implementation.

The mission commands to verify or initialize bundle storage, verify or rebuild bundle metadata, clear volatile data, reload saved data, add or remove latency, and perform a self-test are accepted compatibility no-ops. The reference C handlers also accept these directives without performing the named operations. Rust logs the command code and advances the accepted count. The eight add/remove authorization directives for sources, custody sources, custodians, and report-to EIDs have the same compatibility behavior. Authorization policy is configured separately and these directives leave it unchanged.

The native lab can subscribe to a primary ADU message ID by setting `BPNODE_FLAGS` to define `RUST_BPNODE_ADU_MID`, `RUST_BPNODE_SOURCE`, and `RUST_BPNODE_DEST`. It preserves the complete Software Bus packet as the bundle payload, uses IPN service 1 and the Linux wall clock for BP creation time, and persists bundles and source sequence numbers in `rust-bpnode.db` in the core's working directory. The smoke test configures and verifies this path. Storage runs on the application task in this prototype.

Set `RUST_BPNODE_PEER` in the native core environment to a numeric socket address to drain the outbound queue to a Rust `custody_node` sink. The worker retries pending bundles and releases their stored payload after a matching durable acknowledgment. Normal cFE app shutdown joins the worker. This path uses the Rust host custody framing and requires separate interoperability work for C BPNode convergence layers.

For native lab delivery, build with `RUST_BPNODE_DELIVERY_MID` and `RUST_BPNODE_SOURCE`, then set `RUST_BPNODE_LISTEN` to a numeric socket address. Received host custody frames are persisted in `rust-bpnode-in.db`. The app delivers complete Software Bus packets addressed to the local IPN node at service 1 and matching the configured delivery message ID. Keep the delivery and ingress IDs distinct. A Software Bus publish failure leaves the record pending for retry. Restart between publish and queue release can cause redelivery.

The ADU-enabled build registers `RUST_BPNODE.Route` with cFE Table Services. Its payload contains three native-endian `uint64` values in order: local IPN node, primary destination IPN node, and alternate destination IPN node. Regenerate older two-field table files. Define `RUST_BPNODE_ALT_ADU_MID` and `RUST_BPNODE_ALT_DEST` to enable a second ingress route. The build definitions provide startup defaults. Table validation rejects zero node numbers. Updates affect new admissions and local delivery checks. Previously queued outbound bundles retain their encoded destination, so drain pending inbound deliveries before changing the local IPN node.

Set `RUST_BPNODE_ROUTE_FILE=/cf/rust_bp_route.tbl` to load a cFE route table at startup. Generate the file with the `cfs_bpnode_route` target in `examples/Makefile.cfs`. Pass the mission's BPNode `flags.make` as `CFE_FLAGS`, the absolute path to the matching host `elf2cfetbl` as `ELF2CFETBL`, and the node definitions in `BPNODE_FLAGS`. The smoke script accepts the same tool as an optional third argument and verifies that file values override the compiled defaults.

The file-enabled smoke test also sends the cFE Table Services load, validate-inactive, and activate commands over the Software Bus and verifies the replacement contact destinations over the Software Bus, including an alternate with a nonzero IPN allocator.

For native lab TCPCLv4 egress, set both `RUST_BPNODE_TCPCL_LOCAL_EID` and `RUST_BPNODE_TCPCL_PEER_EID` alongside `RUST_BPNODE_PEER`. Each connection sends one BPv7 bundle, checks the peer's advertised node ID, and releases the local payload after the final TCPCL transfer acknowledgment. A TCPCL acknowledgment confirms transport receipt. Peer storage and custody guarantees depend on the receiving application. This profile uses cleartext TCP on a trusted test network.

The same identity pair selects TCPCLv4 for the listener configured by `RUST_BPNODE_LISTEN`. The receiver accepts the supported two-block BPv7 profile, preserves the wire bytes, deduplicates byte-identical retransmissions, and commits the bundle before acknowledging the final segment. Local endpoint and Software Bus message checks run at delivery.

Run `bash examples/check_cfs_bpnode_legacy.sh LEGACY_CHECKOUT NATIVE_BUILD PORT_BASE BPNODE_FLAGS_MAKE` to exercise Rust cFS egress against a separate native C BPNode. The test checks TCPCL acknowledgment, outbound queue release, and byte-for-byte C video sink delivery of a fixture staged in the Rust queue. The fixture uses the C demo video application format.

For example, set `RUST_BPNODE_TCPCL_SESSION_BUNDLES=8` on a graph-routed source or a relay whose peers support multiple transfers per TCPCL session. In fixed mode the outgoing session deadline covers negotiation, transfer ACKs and custody replies together. Incoming contacts can use separate limits. Enable `RUST_BPNODE_TCPCL_TRACE=1` to record ingress exit reasons, admission counts, egress phase timings and correlate offers, acceptances and refusals by opaque store identity. The [bounded-session benchmark](docs/c-rust-parity.md#bounded-tcpcl-sessions) includes the single-bundle control, larger bursts and a lost-signal test. The [4,096-bundle replay](docs/validation/2026-12-11-source-ack/README.md) pairs source ACKs with receiver admission times and measures use of each contact. Review [extra storage for encrypted retries](docs/storage-and-transports.md#protected-source-retries) before deployment.

After a failed TCP connection, each native outbound contact waits `RUST_BPNODE_TCPCL_REDIAL_MS` milliseconds before its next dial (default 1,000, range 1–4,294,967,295). For the five-node source restart, Rust storage refusal, and matched native relay load tests, see the [commands and acceptance criteria](docs/c-rust-parity.md#five-node-source-recovery-and-relay-throughput).

Native TCPCL egress services inbound transfers while waiting for each outbound segment ACK. Reverse-direction application data uses the configured listener peer, inbound key and report policy. A custodial send sets a durable retry deadline. Set `RUST_BPNODE_CUSTODY_RETRY_MS` to 1 through 4294967295 milliseconds (default 1000). A refusal leaves the bundle pending while other eligible frames on the route can proceed. A matching acceptance or expiration releases it. [Native custody and HDTN regression](docs/c-rust-parity.md#december-2026-native-tcpcl-and-security-regressions)

Set `RUST_BPNODE_TCPCL_BCB_KEY_FILE` to a private 32-byte key file to apply the legacy lab BCB policy on TCPCL egress. Each send attempt generates a fresh IV. The local outbound queue stores plaintext.

Set `RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE` to require and authenticate the legacy lab BCB on inbound TCPCL transfers. Set `RUST_BPNODE_LUNAR_PAIR` to 1 through 4 on both endpoints. The default, 1, binds `ipn:10.1` to `ipn:50.1`. Pairs 2 through 4 bind source nodes 11 through 13 to destination nodes 51 through 53, respectively, at service 1. Each source uses its own administrative EID at service 0 in the BCB. Install a separate 32-byte key for each pair. Plain or unauthenticated inputs receive no final transfer acknowledgment in this mode. The inbox stores authenticated plaintext and recognizes retries even when the sender uses a fresh IV.

Run `bash examples/check_cfs_bpnode_legacy_source.sh LEGACY_CHECKOUT NATIVE_BUILD PORT_BASE BPNODE_FLAGS_MAKE` for the reverse protected test. A live C BPNode reads a staged Software Bus packet, adds its BCB, and sends it over TCPCLv4. The Rust receiver authenticates it, serializes the verified application bundle for its local queue without the legacy hop extensions, and delivers the exact packet to a separate cFS subscriber.

The native app checks the lifetime of queued, timestamped bundles before forwarding or local delivery. Expired payloads are released while replay identities are retained according to the [storage policy](docs/storage-and-transports.md). Node MIB housekeeping includes the expired-bundle count. TCPCL data bundles with zero creation timestamps require a valid Bundle Age block. For local delivery the app adds the time since first durable receipt to the advertised age, including time spent queued across restart. The native lab uses the Linux wall clock for the receipt baseline. Older queued zero-timestamp records without a receipt baseline are discarded.

Set `RUST_BPNODE_EXPIRATION_REPORT_NODE` to an IPN collector node to request deletion reports for new locally originated ADUs. The outbound worker replaces an expired subject with its report in one SQLite transaction. Reports use service 0 and the configured outbound next hop, which must reach the collector. The lab data BCB policy does not protect administrative reports.

To collect administrative reports on the Rust BPNode TCPCL listener, set `RUST_BPNODE_REPORT_ARCHIVE_NODE` to the collector's IPN node number. The collector uses service 0 and the existing `RUST_BPSEC_REPORT_DIR`, `RUST_BPSEC_SAVE_REPORTS`, and optional `RUST_BPSEC_REPORT_KEYS` settings. Reports are validated and published to the archive before the TCPCL acknowledgment. New archive filenames include the SHA-256 digest of the received bundle. Byte-identical retries share one file while it remains in the archive, including across collector restarts. Existing archives with random filenames are preserved. Compressed archive output requires `gzip`. Data bundles continue through the normal receive policy.

Set `RUST_BPNODE_ADU_LIFETIME_MS` to a positive integer to override the 300,000 ms default for new ADUs. Run `bash examples/check_cfs_bpnode_expiration.sh CORE_CPU1 BPNODE_FLAGS_MAKE` to exercise expiration while the collector is offline, report transfer after it starts, and exact contents of the compressed archive across two native cFS instances.

TCPCL egress updates the forwarding blocks of queued zero-timestamp bundles just before sending. Each retry starts from the original stored wire and first receipt time, so queue residence is counted once.

Run `bash examples/check_cfs_bpnode_age.sh CORE_CPU1 BPNODE_FLAGS_MAKE` to verify native cFS TCPCL forwarding of a zero-timestamp fixture. The test checks the updated Bundle Age and CRC on the wire, the original SQLite payload before acknowledgment, and queue release afterward.

Set `RUST_BPNODE_IN_EXPIRATION_SOURCE_NODE` alongside `RUST_BPNODE_EXPIRATION_REPORT_NODE` to allow inbound expiry reports for the selected source at service 1. Only locally addressed bundles that request a deletion report to the configured collector qualify. The inbox stages the report and retires the subject in one transaction. The egress worker hands the report to the outbox using an idempotent frame ID. Configure the outbound next hop to reach the collector.

Pass `inbound` as the third argument to `check_cfs_bpnode_expiration.sh` to test inbound expiry between two native cFS instances. The test injects an expired bundle over TCPCLv4, checks that the subject and handoff queues drain, and compares the archived report against the released outbound record.

For four-MOC TCPCL egress, set `RUST_BPNODE_ROUTING_TABLE` to the path of the [timed destination-to-next-hop table](docs/native-routing.md). It supports independent senders, scheduled handovers, live plan replacement and delayed custody acceptance. Start with the [four-MOC configuration](examples/four_moc.routes). To choose between orbiters using predicted arrival across their scheduled downlinks, enable [optional contact graph routing](docs/native-routing.md#optional-contact-graph-routing) with the [two-orbiter example](examples/two_orbiters.cgr).

For the legacy two-contact configuration, set `RUST_BPNODE_ALT_NEXT_DESTINATION` to the ultimate IPN destination node, `RUST_BPNODE_ALT_PEER` to the next hop's socket address, and `RUST_BPNODE_TCPCL_ALT_PEER_EID` to its session identity. Bundles for that destination use the alternate peer. The primary peer handles other destinations. The worker selects each route independently and preserves queue order within each route. This is a static startup mapping.

The `RUST_BPNODE.Contacts` cFE table controls dispatch on existing next hops. Its payload is one native-endian `uint32` mask. Each bit opens the provisioned contact with that ID. Zero closes all contacts and the startup mask opens the provisioned contacts. In legacy mode the mask defaults to 3. Table activation governs new dispatch attempts. A transfer already underway can finish, and expiration processing continues while a contact is closed.

The `RUST_BPNODE.Schedule` cFE table adds one absolute window per next hop. Its payload contains four native-endian `uint64` values in DTN-epoch milliseconds, in order: primary start and end, then alternate start and end. A zero pair leaves that contact unrestricted by time. A nonzero window opens at its start and closes at its end. Dispatch requires both an open contact bit and an active window. The native lab uses the Linux wall clock.

Set `RUST_BPNODE_RELAY_NODE` to allow plain TCPCL transit forwarding to one ultimate IPN destination. Configure the listener and outbound next hop. A matching bundle for a nonlocal destination is durably handed from inbox to outbox, retaining its original receipt time. The relay updates supported forwarding blocks on transmission. This mode uses the restricted plain IPN profile. Protected transit requires a separate policy and custody integration.

The [concurrent-contact configuration and native regression](docs/c-rust-parity.md#concurrent-native-contacts) shows how to authorize a second transit destination and test two inbound peers and two outbound contacts inside cFE.

Set `RUST_BPNODE_TCPCL_IN_PEER_EID` when upstream and downstream TCPCL peers advertise different identities. Run `bash examples/check_cfs_bpnode_transit.sh LEGACY_CHECKOUT NATIVE_BUILD PORT_BASE BPNODE_FLAGS_MAKE` to exercise the Rust TCPCL source, native Rust cFS relay, and native C BPNode sink. The test starts the sink after the relay has durably queued the transit bundle.

The native Rust BPNode accepts the mission Contact Setup, Start, Stop, and Teardown commands for provisioned outbound contact IDs. The legacy configuration provisions IDs 0 and 1. Operator commands gate outbound scheduling together with the Contacts table and time windows. Stop and teardown affect subsequent sends. An in-flight transfer can finish using its existing deadline. These commands do not reconfigure socket addresses or the inbound listener.

The mission Channel/Contact Status housekeeping request reports lifecycle state for provisioned outbound contacts that fit in the mission packet, using the C state values. It reports the active route table destinations as exact IPN service-1 patterns, including any allocator number. Unconfigured destination slots and channel statistics are zero-filled in this profile. The reported lifecycle state is independent of table and schedule eligibility.

## Experimental signed transfer keys

Build the endpoint using
`cargo build --release --locked --features pq --example full_endpoint`.
The STCP custody relay needs no PQ feature. The ordinary pre-shared key profile remains the default.
Set `BPNODE_DEMO_PQ=1` for BPK1. Unset the variable to disable it.
Even a value of `0` selects the experimental profile. Use OpenSSL 3.5
with ML-KEM-768 and ML-DSA-65 available.

Use a fresh private working directory per endpoint and transfer. Provision
the same random 16-byte binary `session` on both ends. Give the source
`sign.pem` and the recipient's `kem.pub`. Give the sink `kem.pem` and the
sender's `sign.pub`. Authenticate the public keys out of band. The source
sends one signed package before encrypted data. Relays need no private keys.

Preserve `pq.source` as a secret. It contains the traffic keys as well as
the package. The sink saves `pq.package` and revalidates it on restart.
Both endpoints check the saved signature, session and current key identities
before reuse. If a check fails, restore the original trusted inputs or start
a fresh transfer in new directories. Protect local state against modification.
The wire signature covers the transmitted header and ciphertext. A separate
local signature binds the source package, cached traffic keys and timestamp.
The source validates this cache and its queue before forwarding. Use the
same immutable inputs and record count on restart. Older unsigned source
caches cannot be resumed with this version. Finish those transfers with the
previous build or start a new session in fresh directories.

See the [five-node qualification guide](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma10-pq.md)
for the wire format, cross-language probes, fault injection and timing results.
This is a lab profile with manually provisioned trust anchors.
