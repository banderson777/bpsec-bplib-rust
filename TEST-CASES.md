# Rust BPNode and BPLib test cases

## Five supervised tests on AlmaLinux

[December 15 results and reproduction commands](docs/validation/2026-12-15-alma-drivers/README.md)
cover all five tests skipped by the all-feature Cargo run. The HDTN custody
test, both SQLite upgrade tests, the 20-node Rust constellation and the
mixed EPP file endpoint all passed under their own drivers. The report
includes database drain checks and a 48-delivery manifest.

## Mixed 20-node convergence-layer test

Build `cargo build --locked --release --all-features --example mixed_cla_peer`
and follow `docs/mixed20.md` in the matching bpsec-bplib-integration checkout.
Its `demo/test_mixed_cla.py` starts the C and Rust peers alongside native ION
and HDTN. The AlmaLinux run delivered 48/48 protected bundles across 19 links
per bundle. Rust sends and accepts both BIB and BCB traffic. The two Rust TLS
peers use fresh IPN-bound certificates. The packet links exercise direct EPP,
LTP/UDP and LTP/EPP with C and Rust in both directions.

Run `cargo test --locked --all-features --lib ion_stcp` for the ION keepalive
regression. Only the ION-facing STCP receiver uses `read_ion_stcp_frame` with
a `DeadlineStream`. It skips up to 32 consecutive keepalives. Standard readers
still reject zero lengths. The 20-node test uses compiled fixed-route peers
outside cFS and does not exercise custody or interrupted contacts.

## Protected direct EPP

[Configuration, assumptions, per-test results and commands](docs/epp-custody.md)
cover the three-process loss and restart test, authenticated custody
signal matching, transactional admission failures and the native three-core
Software Bus test. The packet shims and the real cFE run are separate
checks. Run both before changing the forwarding or security policy.

## Mixed C and Rust EPP

[Nine AlmaLinux cases and seven Ubuntu cases](docs/epp-interop.md) cover
both endpoint directions, relay substitution, Software Bus delivery, C
tag placements and lost custody responses. Run `examples/check_mixed_epp.py`
with the matching C mission build. The ignored `mixed_file_node` case
is the file application launched by this supervisor.

## Optional AOS tests

The [fixed-frame AOS matrix](docs/aos-packet-service.md) includes both native
codec tests, paired C and Rust frame checks and six live mixed transfers.
It records the link assumptions, frame counts and outstanding provider work.

## Optional EPP tests

See [packet profiles and test instructions](docs/epp.md) for direct BP,
LTP over EPP, the native Rust/C echo, peer isolation and limits.
The 15 feature selections include EPP alone, EPP with LTP, AOS alone and AOS with LTP.
The [LunaNet v5 matrix](docs/lunanet-v5.md) separates host evidence from
space-link and provider tests still needed.

## Native protected LTP custody

The [three-node runbook](docs/ltp-custody.md#reproduction-and-results)
records the build, node settings, delay and MAC corruption, data loss,
retention and drain checks for raw UDP and EPI 1. The direct EPI 4
control and all four protected LTP runs passed on Ubuntu 26.04 WSL2.
The all-feature release regression passed 217 tests with five separately
driven cases ignored. The native example also passed with LTP alone,
LTP plus EPP, EPP alone and STCP alone.

## Mixed protected LTP custody

[Five-node build, matrix, acceptance criteria and results](docs/ltp-interop.md)
cover both C/Rust directions, paired endpoints and Rust transit. The
clockless delivery regression checks increasing Bundle Age across restart,
age rollback, content conflicts, expiration and distinct sequence numbers.

## Optional LTP/UDP tests

See [builds, lab assumptions and reproduction steps](docs/ltp.md). Run
`cargo test --locked --no-default-features --features ltp --lib ltp::tests`
on Linux. Eight library tests require no external peer. The
[28-case mixed matrix and native delayed custody replay](docs/ltp-lunar.md)
use the matching C integration checkout.

| Test | Expected result |
| --- | --- |
| `lunar_timer_limits` | Derive both intervals, honor an independent override and reject overflow, invalid segment sizes and unbounded slots. |
| `report_gap_bounds` | Return exact gaps and reject overlapping, truncated, out-of-range or checkpoint-excluding claims. |
| `overlap_bound_and_cancel` | At one session, reject conflicting bytes and competing incomplete admission. Release the slot after cancellation. |
| `stopped_during_blackout` | Terminate promptly on a hard stop while suspended with a 60-second interval. |
| `segment_vectors_and_bounds` | Exact SDNV bytes and boundary round trips. Reject malformed and mismatched reports. |
| `retry_after_refusal_at_maximum_size` | Refuse the initial 17,000-byte block, then accept the retransmission. Reject larger blocks. |
| `replay_keeps_serial_and_does_not_readmit` | Reuse the same report after a duplicate. A report ACK cancels the timer. Reject conflicting data. |
| `link_report_cannot_release_a_custody_offer` | Reject oversize admission and preserve an existing durable custody obligation across transport selection. |

The native cFS smoke cases check the Software Bus, scheduled contact opening,
three ADUs, restart and empty queues with Rust loopback and a C transport peer.
The feature script also checks compiler input files for LTP exclusion and inclusion.

## December 15 receiver and handover checks

See the [standards matrix](docs/standards-profiles.md) for both BCB tag
layouts, the fixed external vector, live C and HDTN tests, and the SQLite
wait policy. Run `cargo test --locked --example cfs_bpnode_app` to exercise
the wait limits and four-MOC handover, including a stalled peer.
[20-node results](docs/validation/2026-12-15-nasa/result.json) include
per-node data from the separate 48-bundle coverage run.

## SQLite crash recovery on a warm build

Run `bash examples/check_sqlite_upgrade.sh` from a checkout with history for
`6660fa6`. The SQLite 3.46.0 writer exits with an uncheckpointed write-ahead
log (WAL). The SQLite 3.54.1 reader checks that the single outbound offer
is ineligible at 99 ms and eligible at 100 ms. On a separate copy, the
TCPCL test checks the original bytes, retains custody on an unrelated
signal and clears the offer only on a matching acceptance.

In [the first hosted run](https://github.com/banderson777/bpsec-bplib-rust/actions/runs/49607139771),
the live reader checked too early and the peer waited indefinitely for a
connection. The test now waits for the persisted deadline and checks the
frame before starting the peer. The clock wait and connection wait each
have a four-second limit. No production retry or transport setting changed.

December 15 local results on Ubuntu 26.04 under WSL — both recovery checks
passed. For a separate timing check, launch the already-built writer in a
fresh directory and immediately run the live reader there, without the
logical reader or a rebuild between them. All 20 trials passed with reader
launches 35–95 ms after the fixture timestamp. The all-feature release
suite reported 199 passes (196 tests and three nested replays) and no
failures. Four opt-in cases use separate drivers, as detailed in the
[standards matrix](docs/standards-profiles.md).

## JPL ION BPv7 interoperability

The receiver fixes in `src/security_profile.rs`, `src/bib.rs` and
`src/bpsec.rs` cover ION 4.2.1-a.2 native replies and ION forwarding
of C BIBs. ION sets primary flags 64 and payload flags 1. Its captured
replies use Previous Node 2, default quality of service 3 (type 193),
Bundle Age 4 and security block 7. The authenticated input includes
the received primary, actual payload flags and security block number.
For forwarded C BIB 2 the two mutable blocks are Previous Node 3 and
Bundle Age 4. They are validated separately from the authenticated
payload. No key, algorithm, source or service fallback is allowed.

Run `cargo test --locked --test standards_profiles`. The four ION tests
in [standards_profiles.rs](tests/standards_profiles.rs) use native wire
captures in `tests/fixtures/ion-*.cbor`. For these fixtures only, the
payload and AES key are bytes 0 through 31 and the HMAC key is bytes 64
through 127. They came from a separate loopback run with those public
test values. Checks include wrong keys and services, altered ASB source,
scope and block number, malformed or duplicate metadata, payload changes,
truncation at every byte and trailing input. The previous hop may change.

The direct `verify_payload_bib_with_scope` API and the CLI now use the
same policy checks. The direct-call regression rejects an incorrect
security source or an attempt to substitute payload-only scope.

The [TCPCL receiver](examples/cfs_bpnode_app.rs) used to run the relay
custody parser before decrypting the replicated ION payload. The endpoint
now authenticates the BCB, extracts any hop-local custody request from
the opened bundle and applies the separate local and peer authorization
checks before admission. The keyless relay path is unchanged.

Run `cargo test --locked --release --all-features --example cfs_bpnode_app tcpcl_ion_bcb_admission`.
Two Rust peers replay the native ION BCB capture over TCPCLv4 on loopback.
A wrong key and a damaged ciphertext both leave the inbox empty and
withhold acknowledgment. The unchanged capture yields an acknowledgment
and the exact payload in the receiver's SQLite inbox. This test exercises
admission, independent of ION's own TCP convergence layer.

On December 15, 2026 the live AlmaLinux 10.3 UDP matrix improved from
57/69 to 69/69. Default debug and all-feature release builds agreed.
ION rejected four corruptions, C rejected 24 and Rust rejected 24 per run.
See `docs/ion-interop.md` and `demo/test_ion.py` in the C integration
checkout for the exact routes and commands. The test runs native ION
and HDTN with the C bridge and Rust `lab_bpsec` CLI. The TCPCL replay
is separate from this matrix. The release suite with all features and
targets reported 219 passes, no failures and five optional driver cases
ignored. All eight standards-profile tests also passed without default
features.

## Extended HDTN regressions

Run `cargo test --locked --test standards_profiles` to check the independent
HDTN fixtures. The BIB case includes bad CRC, truncation, a changed payload
and a block-number collision. The CCS case checks the null report-to,
mutated encoding and incorrect peer identities. Both passed. Generate the
fixtures with `demo/bsl_reference_peer.py` in the C integration checkout.
The full live procedures, topology and limitations are in its
`docs/hdtn-native.md`. The lab uses two independent builds of HDTN.
The archived build supplies comparison cases. The patched build exchanges
real custody signals with Rust on both sides of the relay in separate runs.

See the [custody and security profile matrix](docs/standards-profiles.md) for strict defaults, legacy peer configuration, test vectors and verified results.

This is the test register for the Rust repository. The [load report](docs/validation/2026-12-12-node-load/README.md) covers the original 4,096-bundle comparison. The [follow-up](#alternating-disk-comparison-and-trace-validation) adds directed timing and seven analysis cases. The [native Ubuntu comparison](docs/validation/2026-12-12-native-custody/README.md) measures the custody statements and checks the downloaded evidence. The [operator manual](docs/user-manual.md) explains deployment settings.

The [C interoperability audit](docs/validation/2026-12-12-c-interop/README.md) adds mixed relay timings, custody failures, direct socket probes and expanded TCPCL vectors. The [custody rerun](docs/validation/2026-12-12-c-interop/recovery.md) adds native clockless replay, database upgrade, C decoder and sender regressions. The [contact trace](docs/validation/2026-12-12-c-interop/contact.md) adds eight mixed and all-C pairs with independent inbound limits, adverse closure and intentional signal loss. Times in the original case table predate the new vectors.

The [December 14 regression supplement](docs/review-2026-12-14.md) covers late custody signals from static peers, invalid host frames, lost ACK replay, key-package rejection, exact EOF publication and recovery checks.

## Scope and acceptance

The register covers test functions under `src/`, `tests/` and `examples/`, the Python geometry suite, the standalone integration launchers, the two admission benchmarks and the scenario and historical performance suites. A parameterized test has one entry for its function with variants described together. A helper, data fixture or subprocess invoked inside a case is part of its parent. C, cFE, BSL, HDTN and the web viewer have separate repositories. This document covers their interactions exercised by this Rust project, excluding their internal suites.

* **Pass** means that the named case ran and all of its assertions held. Negative cases pass by observing the specified rejection, retention, timeout or recovery. Unexpected exit, a missing result or a deadline overrun is a failure.
* **Harness** identifies cases that need a coordinating process or an old database writer. See the external results below. **Not run** has no current functional or performance result. Prior evidence is labelled separately.
* In the case tables, milliseconds measure one complete test process from launch through exit, including fixture setup and teardown. [Case timings](docs/validation/2026-12-12-native-custody/cases.csv) give the executable target, fully qualified test name, source line, feature selection, elapsed and child CPU milliseconds. Timing precision does not establish repeatability. A negative test that deliberately waits for a timeout is expected to take longer. No general latency limit is inferred from a passing unit test.
* For a successful finite delivery experiment, compare destination, sequence and payload contents, then audit both stores per node. The final pending records, retry timers, staged handoffs, authorized offers and protected retry images must **each** be zero. They overlap and must not be summed as unique bundles. Retained replay digests and receipt timestamps are expected. Protocol tests that intentionally withhold acceptance instead require custody to remain durable.
* Watchdogs check specific blocking paths and do not establish deadlock freedom for all interleavings. This is test evidence for the recorded builds, not flight qualification, full standards coverage or hardware-in-the-loop validation. See [profile and requirements coverage](CONFORMANCE.md).

## Environment and assumptions

### Execution host

Local Ubuntu 22.04.5 LTS on the Windows Subsystem for Linux 2, kernel 6.18.58.1-microsoft-standard-WSL2, x86-64, Microsoft hypervisor. The guest reported a 12th Gen Intel Core i5-1235U with 12 logical CPUs, 3,842,840 KiB RAM, 1,048,576 KiB swap and a 1,921,420 KiB tmpfs. No additional CPU quota or memory limit was reported by the root cgroup. Linux data was on the guest ext4 volume inside a Windows-hosted virtual disk. Guest free blocks do not describe host free space. The Windows volume had about 4.5 GiB free at the start. [Environment snapshot](docs/validation/2026-12-12-node-load/environment.txt) and [load conditions](docs/validation/2026-12-12-node-load/conditions.csv) record build identity, workload signatures and per-trial conditions without workstation paths or keys.

The Rust target is x86_64-unknown-linux-gnu. Rust 1.98.0, Cargo 1.98.0, LLVM 22.1.8, GCC 11.4.0, Python 3.10.12 and OpenSSL 3.0.2 were used. Rust queues use rusqlite 0.41.1 with libsqlite3-sys 0.39.1 and bundled SQLite 3.54.1. Python's independent read-only database checks used SQLite 3.37.2. Use the locked dependencies. Reproduction requires Linux, local writable temporary space, loopback, Bash, Git history for the old writer, Python 3, GCC, OpenSSL development headers and GNU patch. Do not point tests at operational stores. Use a clean environment without inherited mission policy or credentials.

The reference measurements were collected on 12 December 2026. The release suite includes STCP, TCPCL and Pause, with single-row native handoffs. The TCPCL-only selection includes the optional handoff batch feature and omits STCP and Pause. The per-case runner prefers the default executable when both builds contain the same test. It measures each unique non-ignored Rust case serially with a 90 s external deadline. The application may create its own worker threads and peers. The broader Cargo regression uses normal libtest concurrency. Geometry tests run in a separate Python process per method. The timed load builds are distinct TCPCL-only release hosts with **single-row** handoffs, no Pause and diagnostic probes. Native smoke tests use the development module linked to the local cFE core.

### Traffic and isolation

| Fixture | Conditions shared by cases in that class |
|---|---|
| Local | Constructed bytes, parser, policy, local workers, controlled streams, process or file fixtures. No live network path is required. Standard test keys, invalid keys and corrupt inputs are confined to the case. |
| Store | Local persistence, in-memory SQLite or temporary queue files. Calls simulate receipt, backlog, retries, expiration, restart or contention. No physical transport delay is implied by simulated time. |
| Plan | Local contact and routing fixtures with explicit clock, eligibility or availability changes. IPs can be configuration data without an actual peer. |
| Pair | Connected Unix stream sockets on one host. Segmentation, ACK, pressure and TLS conditions are generated by the fixture. No IP routing or propagation delay. |
| TCP | Local TCP on loopback with controlled threads or child processes. Real socket timers and scheduling apply. The peer introduces the specified delay, refusal, partial write, disconnect or route change. No external traffic shaper. |
| 20 nodes | Twenty local Rust processes with separate queues. Measured traffic, contact geometry, timing, security and audit conditions are specified in the [load report](docs/validation/2026-12-12-node-load/README.md). |
| Mixed | Requires actual external binaries or native modules. See each harness for the role of adapters, transport and peer software. |

No cloud instance, radio channel, physical orbital path, random loss process, emulated Doppler, traffic shaping or controlled scheduler affinity was used in the measured 20-node runs. Synthetic outages and explicit faults appear only where the case calls for them. The inputs and boundary assertions are linked at each test function. Use the exact revisions when reproducing line numbers.

## Reproduction and maintenance

From the repository root, keep the outputs in a fresh directory. The case runner refuses to overwrite an existing result. It checks the compiled names against all Rust test annotations. Keep function names distinct or update the mapping when adding tests. Update descriptions and source links when changing assertions. Repeat the performance measurements separately from compilation and other test workloads.

```sh
cargo fetch --locked
cargo test --locked --release --all-targets
cargo test --locked --release --no-default-features --features software,tcpcl,handoff-batching \
  --test host_custody --test memory --example cfs_bpnode_app
out=$(mktemp -d)
python3 docs/validation/2026-12-12-node-load/cases.py "$out/cases.csv"
python3 examples/constellation/test_geometry.py
```

For a single case, use the target and qualified name in the CSV. For example, `cargo test --locked --release --test retention transit_uses_one_payload_at_the_page_ceiling -- --exact`. Use `--lib` for library cases, `--example cfs_bpnode_app` for native worker tests and the feature selection from the CSV. Ignored tests require the external launchers below.

## Results by case

The default release regression passed 182 cases with four delegated to external harnesses. The TCPCL-only handoff-batching selection passed 84 with two delegated. These totals overlap. The isolated inventory below includes 187 distinct Rust tests. Of these, 183 passed directly, three passed under their own supervisors and the HDTN case passed in the [December 14 follow-up](docs/review-2026-12-14.md#live-hdtn-follow-up-december-14-2026). All three Python geometry tests passed.


### `examples/cfs_bpnode_app.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`native_handoff_batching_follows_build_selection`](examples/cfs_bpnode_app.rs#L3375) | Store | Both builds deliver the same two items and report an empty pass once drained. Only the opt-in worker is allowed to coalesce them. | Pass | 5.183 |
| [`delivery_reader_sees_concurrent_commits_and_retries_after_restart`](examples/cfs_bpnode_app.rs#L3395) | Store | A cached empty poll must see later WAL commits. Backpressure, a busy publisher and an ingress restart must not drop or duplicate the ADU. | Pass | 40.051 |
| [`independent_redial_deadlines_and_recovery`](examples/cfs_bpnode_app.rs#L3443) | TCP | A failed primary dial defers only that contact. Reaching its deadline permits a connection and restores immediate eligibility for new traffic. | Pass | 2.182 |
| [`local_custody_reply_survives_restart_and_duplicate_admission`](examples/cfs_bpnode_app.rs#L3476) | Store | A lost TCPCL acknowledgment and a restart must leave one recoverable CCS. | Pass | 49.951 |
| [`tcpcl_local_custody_acceptance_and_refusal`](examples/cfs_bpnode_app.rs#L3561) | TCP | Run a configured local custodian in an isolated process. Accept a valid request, refuse the expired one and verify reply disposition and delivery queue contents. | Pass | 366.235 |
| [`native_custody_return_retries_until_tcpcl_ack`](examples/cfs_bpnode_app.rs#L3671) | TCP | Retry native CCS egress over a separate TCPCL session after a peer mismatch and a lost final ACK. | Pass | 176.763 |
| [`expired_local_custody_stages_one_refusal_without_admission`](examples/cfs_bpnode_app.rs#L3792) | Store | Expired requests stage one durable refusal and never enter local delivery. | Pass | 41.468 |
| [`worker_sleep_config_accepts_only_supported_milliseconds`](examples/cfs_bpnode_app.rs#L3846) | Local | Parse valid decimal worker delays, including zero and u32 maximum. Reject malformed or overflowing input. | Pass | 4.823 |
| [`worker_shutdown_interrupts_maximum_sleep`](examples/cfs_bpnode_app.rs#L3861) | Local | Interrupt the longest permitted pacing wait on shutdown and require the worker to return. | Pass | 25.246 |
| [`zero_worker_sleep_still_checks_for_shutdown`](examples/cfs_bpnode_app.rs#L3884) | Local | Signal stop when pacing is zero and require the worker to notice it. | Pass | 2.53 |
| [`correlates_valid_clocks_to_the_dtn_epoch`](examples/cfs_bpnode_app.rs#L3892) | Local | Convert fixture clock values to milliseconds since the DTN epoch and verify the correlation. | Pass | 1.931 |
| [`passive_limits_inherit_and_validate_independently`](examples/cfs_bpnode_app.rs#L3908) | Local | Inherit the original limits, accept the two maxima, and reject zero or overflow. | Pass | — |
| [`passive_contact_renews_after_commit_and_stops_between_transfers`](examples/cfs_bpnode_app.rs#L3931) | TCP | Admit two segmented transfers over a combined interval above the exchange budget, then stop with the sender connected. | Pass | — |
| [`tcpcl_ingress_bounds_total_contact_time`](examples/cfs_bpnode_app.rs#L4002) | TCP | A partially received contact header must release the sole ingress worker even while the peer continues to make progress between socket reads. | Pass | 1832.44 |
| [`protected_source_restarts_after_lost_keyless_acceptance`](examples/cfs_bpnode_app.rs#L4051) | TCP | A keyless relay that durably accepts a protected bundle but loses its reply must see identical bytes after a source restart. TCPCL ACK alone leaves both the source frame and the stable ciphertext pending. | Pass | 195.379 |
| [`native_clockless_retry_preserves_custody_and_expiry_after_restart`](examples/cfs_bpnode_app.rs#L4192) | Store | Restart after a lost acceptance. Require one handoff and reject expired, altered, wrong-peer and decreasing-age retries. | Pass | — |
| [`native_transit_retries_with_a_fresh_bcb_iv_after_restart`](examples/cfs_bpnode_app.rs#L4278) | Store | Losing the first reply and reopening the store must not assign custody twice. | Pass | 50.933 |
| [`native_transit_custody_handoff_and_separate_acceptance_survive_restart`](examples/cfs_bpnode_app.rs#L4386) | Store | Persist native protected transit ownership and reconcile a separate downstream CCS. | Pass | 121.997 |
| [`inbound_data_commits_while_outbound_ack_is_pending`](examples/cfs_bpnode_app.rs#L4464) | TCP | Exercise the egress worker's normal data-ingress policy in a private directory. A peer waits for durable receipt before sending the outbound ACK. | Pass | 218.214 |
| [`duplicate_dispatch_preserves_owner`](examples/cfs_bpnode_app.rs#L4555) | Store | In a child process, claim one ID twice. The second attempt must return within the four-second watchdog and preserve ownership until the first guard drops. | Pass | 7.529 |
| [`aggregate_release_respects_scope_and_conflicting_refusals`](examples/cfs_bpnode_app.rs#L4593) | Store | Process a destination-scoped CCS for four in-memory offers before TCPCL ACK. Release two, retain the conflicting refusal and the unrelated destination. | Pass | 3.56 |
| [`interrupted_burst_preserves_unaccepted_subjects`](examples/cfs_bpnode_app.rs#L4637) | TCP | A C-style peer can ACK three offers before sending any CCS. Release only the accepted subject when a refusal and disconnect interrupt the batch. | Pass | 422.721 |
| [`ingress_keeps_committed_prefix_after_invalid_burst_member`](examples/cfs_bpnode_app.rs#L4786) | TCP | A later invalid transfer on a reused ingress contact must not undo earlier admissions or receive a successful final segment ACK. | Pass | 4.092 |
| [`tcpcl_retains_custody_until_matching_downstream_acceptance`](examples/cfs_bpnode_app.rs#L4855) | TCP | Transport ACK, refusal, and unrelated acceptance leave custody with the sender. | Pass | 4581.176 |
| [`tcpcl_releases_only_after_transfer_acknowledgment`](examples/cfs_bpnode_app.rs#L4986) | TCP | Hold a queued transmission through a missing or invalid ACK. A matching transfer ACK permits ordinary release. | Pass | 48.662 |
| [`tcpcl_receiver_commits_valid_bundles_and_rejects_invalid_wire`](examples/cfs_bpnode_app.rs#L5037) | TCP | Send a valid bundle and malformed input. Only the valid wire image can enter the durable queue. | Pass | 5.233 |
| [`tcpcl_receiver_enforces_advertised_bundle_limit`](examples/cfs_bpnode_app.rs#L5077) | TCP | Send at the advertised maximum and then exceed it. Accept only the in-limit bundle and leave no durable oversized subject. | Pass | 222.057 |
| [`tcpcl_receiver_requires_configured_bcb_and_deduplicates_fresh_ivs`](examples/cfs_bpnode_app.rs#L5157) | TCP | Require the configured BCB policy at admission and deduplicate a retry encrypted with a different IV. | Pass | 10.897 |
| [`expiry_releases_payload_after_the_lifetime_boundary`](examples/cfs_bpnode_app.rs#L5243) | Store | Check the lifetime boundary and retire the expired subject while retaining its replay identity. | Pass | 2.836 |
| [`old_wal_tcpcl`](examples/cfs_bpnode_app.rs#L5786) | TCP | Resume a real TCPCL custody transfer from a crash snapshot produced by the old writer. Only the matching CCS can retire its persisted offer. | Upgrade harness | — |
| [`cgr_uses_protected_boundary_for_selection_and_dispatch`](examples/cfs_bpnode_app.rs#L5350) | Plan | One missing byte of contact capacity must switch even the initial selection to another peer, before the transfer or custody offer starts. | Pass | 9.85 |
| [`outage_expiry_keeps_up_with_repeated_arrivals`](examples/cfs_bpnode_app.rs#L5392) | Store | Multiple arrivals during a blackout must expire behind an older live prefix. Replay rows survive while outstanding retries and offers drain. | Pass | 8.645 |
| [`graph_dispatch_waits_for_a_ready_open_first_hop`](examples/cfs_bpnode_app.rs#L5440) | Plan | A reverse link, an unconfigured neighbor and a future first hop cannot justify reading queued bodies. Opening a provisioned link resumes service even when an onward contact is still in the future. | Pass | 2.844 |
| [`graph_pressure_skips_bulk_without_losing_it`](examples/cfs_bpnode_app.rs#L5490) | Plan | A full outbound allowance must not hide short traffic later in the same SQLite snapshot. Re-evaluate the deferred row after permit release. | Pass | 15.704 |
| [`shared_selection_scans_one_backlog_for_four_contacts`](examples/cfs_bpnode_app.rs#L5555) | Store | Control both algorithms against the same SQLite backlog. Only one of four neighbors carries this traffic. Three independent full scans are redundant. | Pass | 4.511 |
| [`expiry_continues_in_a_routing_gap`](examples/cfs_bpnode_app.rs#L5618) | Store | Close the usable route and advance time past expiry. The subject must leave the pending queue during the gap. | Pass | 2.905 |
| [`expiry_atomically_replaces_an_authorized_subject_with_a_report`](examples/cfs_bpnode_app.rs#L5640) | Store | Expire an authorized subject. A report must replace it transactionally without a double disposition. | Pass | 3.275 |
| [`expiration_report_reaches_archive_over_tcpcl`](examples/cfs_bpnode_app.rs#L5663) | TCP | Deliver the expiration report to a TCPCL archive peer and verify its subject. | Pass | 12.33 |
| [`persisted_residence_contributes_to_zero_timestamp_expiration`](examples/cfs_bpnode_app.rs#L5730) | Store | Restart with a zero creation timestamp. Include the stored residence interval in the expiration decision. | Pass | 4.11 |
| [`inbound_expiration_reports_as_the_receiving_node_and_hands_off_once`](examples/cfs_bpnode_app.rs#L5776) | Store | Expire an inbound subject and check that only the receiving node's authorized report is handed off once. | Pass | 4.235 |
| [`alternate_peer_drains_its_destination_while_primary_is_down`](examples/cfs_bpnode_app.rs#L5806) | TCP | Keep the primary peer down while delivering the alternate destination. Its independent queue must drain. | Pass | 50.875 |
| [`scheduled_contacts_open_at_start_and_close_at_end`](examples/cfs_bpnode_app.rs#L5902) | Plan | Evaluate contact start and end exactly. The start is eligible and the end is excluded. | Pass | 2.436 |
| [`transit_handoff_keeps_the_wire_and_original_receipt_time`](examples/cfs_bpnode_app.rs#L5916) | Store | Transfer ownership between inbox and outbox. Compare the exact wire bytes and initial receipt timestamp. | Pass | 8.446 |
| [`deletion_counter_resets_are_independent`](examples/cfs_bpnode_app.rs#L5947) | Local | Total and expiration deletions are independently resettable. | Pass | 1.603 |
| [`commands_update_and_reset_state`](examples/cfs_bpnode_app.rs#L5962) | Local | Exercise command handlers and counter reset. Check the state visible to telemetry after each operation. | Pass | 2.14 |
| [`missing_cla_rejects_both_workers`](examples/cfs_bpnode_app.rs#L5989) | Local | Configure a transport excluded at compile time. Neither worker may start or create a queue. | Pass | 4.313 |

### `examples/cfs_stcp_app.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`plain_delivery_replays_without_replacing_output`](examples/cfs_stcp_app.rs#L263) | Store | Interrupt file staging, lose the ACK and replay the subject. Identical bytes must recover and conflicting input must leave the published file unchanged. | Pass | 11.975 |

### `examples/support/concurrent_contacts.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`slow_peers_do_not_block_other_contacts`](examples/support/concurrent_contacts.rs#L237) | TCP | Delay one incoming peer and withhold one outbound custody response. Independent contacts must progress before both gates open and all queues drain. | Pass | 161.912 |
| [`four_mocs_and_timed_handover`](examples/support/concurrent_contacts.rs#L432) | TCP | Four rounds stall each neighbor in turn, then verify installation of the replacement plan, observe its contact gap on the DTN clock and handle a delayed CCS on a fresh TCPCL session. | Pass | 4997.972 |
| [`lost_orbiter_downlink_recomputes_path_and_drains_custody`](examples/support/concurrent_contacts.rs#L575) | TCP | Withdraw just the better orbiter's downstream contact. The lunar uplinks stay operational and the surviving orbiter must carry all subsequent traffic. | Pass | 3227.157 |

### `examples/support/constellation_host.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`run_node`](examples/support/constellation_host.rs#L67) | 20 nodes | The Python supervisor supplies a private directory, Linux clock and contact plan. Network transfers, routing, protection and custody all execute in Rust. | 20-node harness | — |

### `examples/support/live_relay.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`report_routes_use_only_known_contacts`](examples/support/live_relay.rs#L713) | Local | Checks direct, static, and absent routes and rejects invalid configuration. | Pass | 3.984 |
| [`recovers_after_downstream_disconnect_before_custody_signal`](examples/support/live_relay.rs#L730) | TCP | Proves a transport ACK alone leaves custody pending and that reopening the store retries the same protected bundle without upstream replay. An older expired record is skipped and keeps its assigned ordinal. Its report is retried through a static next hop to the final endpoint. | Pass | 845.264 |

### `examples/support/native_routes.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`timers_follow_all_graph_edges_in_order`](examples/support/native_routes.rs#L357) | Plan | Downstream-only changes and equal close/open edges must schedule exactly one new dispatch pass even when the local hop stays available. | Pass | 1.921 |
| [`graph_recomputes_after_downlink_loss`](examples/support/native_routes.rs#L368) | Plan | Contact withdrawal, operator gates, and graph direction constrain each eligible path independently of the socket catalog or plan line order. | Pass | 1.649 |
| [`graph_waits_for_earliest_feasible_arrival`](examples/support/native_routes.rs#L395) | Plan | A later first hop can win. Both complete transmission within each window and arrival before lifetime expiration are necessary, including at boundaries. | Pass | 1.866 |
| [`rejects_invalid_graph_configuration`](examples/support/native_routes.rs#L409) | Plan | Malformed plans cannot implicitly enable graph mode or supply invalid capacities. | Pass | 2.202 |
| [`example_and_contact_limit`](examples/support/native_routes.rs#L432) | Plan | Exercise the operator example as shipped and both ends of the contact mask. | Pass | 1.883 |
| [`maps_final_nodes_independently_of_next_hop`](examples/support/native_routes.rs#L449) | Plan | Resolve destination IPNs through a next-hop table. Changing the final destination must select the correct neighbor. | Pass | 2.464 |
| [`timed_routes_have_exact_boundaries_and_reject_overlaps`](examples/support/native_routes.rs#L459) | Plan | Probe adjacent windows at opening and closing, and reject overlapping assignments. | Pass | 2.007 |
| [`rejects_ambiguous_or_invalid_routes`](examples/support/native_routes.rs#L494) | Plan | Load conflicting or malformed table entries. Reject ambiguous destination mappings and invalid contacts. | Pass | 2.585 |

### `examples/support/video_sink.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`completes_only_after_missing_parts_arrive`](examples/support/video_sink.rs#L239) | Store | Require all parts after an early end marker and preserve ordering. | Pass | 31.952 |

### `examples/support/worker_events.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`commit_before_wait_and_stop_while_idle`](examples/support/worker_events.rs#L135) | Local | A notification between the scan and the wait must survive coalescing. The next idle wait must then block, and shutdown must interrupt it. | Pass | 22.971 |
| [`notifications_reach_independent_senders_and_expire`](examples/support/worker_events.rs#L163) | Local | Every static contact has its own cursor, including a sender still busy when the other worker consumes the same queue change. | Pass | 25.611 |
| [`listener_wakes_on_socket_and_shutdown`](examples/support/worker_events.rs#L186) | TCP | Wake a blocked listener through socket activity and through its shutdown descriptor. | Pass | 23.878 |
| [`released_or_already_due_retries_do_not_wake_idle_workers`](examples/support/worker_events.rs#L211) | Store | Due retries cannot hide the next future deadline. A matching durable release must remove its timer from the next wakeup calculation. | Pass | 6.476 |
| [`graph_shutdown_wakes_receivers_before_joining_dispatcher`](examples/support/worker_events.rs#L231) | Plan | Stop graph workers with full or waiting channels and maximum pacing. All receivers must exit before dispatcher join. | Pass | 5.972 |

### `src/bib.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`verifies_rfc9173_simple_integrity_bundle`](src/bib.rs#L371) | Local | Verifies the independently published RFC 9173 Appendix A.1 bundle. | Pass | 2.968 |
| [`full_scope_ippt_matches_rfc9173`](src/bib.rs#L403) | Local | Checks the canonical full-scope input against the RFC Appendix A.4 BIB. | Pass | 1.733 |
| [`authenticates_explicit_ipn_wire_form`](src/bib.rs#L421) | Local | Authenticate a mixed-form primary and reject substitution of an equivalent endpoint encoding even when the replacement primary has a valid CRC. | Pass | 4.67 |
| [`binds_primary_and_enforces_the_configured_scope`](src/bib.rs#L463) | Local | Exercises every defined mask and rejects a primary change under full scope. | Pass | 3.288 |
| [`removes_target_crc_and_matches_independent_hmac`](src/bib.rs#L512) | Local | Compare Rust output to full-scope MACs calculated with Python hmac, deterministic cbor2 encoding and the independent C test peer CRC function. | Pass | 3.107 |
| [`signs_crc32c_bundle_and_rejects_wrong_key_source_and_updated_crc`](src/bib.rs#L546) | Local | Verifies that signing preserves the payload and that recomputing a CRC after changing plaintext does not satisfy the BIB. | Pass | 3.068 |
| [`policy_verifies_rfc_defaults_and_rejects_ambiguous_parameters`](src/bib.rs#L598) | Local | Verify the MAC after removing or reordering parameters on the wire. | Pass | 4.406 |

### `src/bin/lunar_node.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`bounded_lunar_injection`](src/bin/lunar_node.rs#L188) | Local | Accept the boundary and reject oversize streams without reading to EOF. | Pass | 1.885 |

### `src/bpsec.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`lunar_policy_binds_source_destination_and_security_source`](src/bpsec.rs#L926) | Local | Equal keys across missions must not make other endpoint pairs acceptable. | Pass | 3.047 |
| [`plain_forwarding_applies_unknown_block_flags`](src/bpsec.rs#L960) | Local | Check unknown block retention, removal, and deletion across all CRC types. | Pass | 1.94 |
| [`protected_local_delivery_preserves_age_and_consumes_custody`](src/bpsec.rs#L991) | Local | The C source combines hop custody with Bundle Age for a clockless source. | Pass | 3.079 |
| [`relay_custody_retry_preserves_original_assignment_when_age_advances`](src/bpsec.rs#L1015) | Store | A timestamped retry may advance age without changing the protected bytes. | Pass | 10.489 |
| [`plain_forwarding_applies_age_and_hop_limits`](src/bpsec.rs#L1064) | Local | Exercise the plain relay profile with a zero creation timestamp and both mutable blocks. | Pass | 1.976 |
| [`authentication_rejects_wrong_key_and_modified_ciphertext`](src/bpsec.rs#L1101) | Local | Change the key or ciphertext of a protected fixture. Authentication must fail before plaintext delivery. | Pass | 2.988 |
| [`ciphertext_crc_profiles_are_explicit_and_incompatible`](src/bpsec.rs#L1133) | Local | Compare alternate ciphertext CRC profiles. Require the configured profile and reject the incompatible encoding. | Pass | 3.104 |
| [`crc32c_survives_custody_hop_count_and_bcb_processing`](src/bpsec.rs#L1162) | Local | Rewrites custody and Hop Count without downgrading their CRC types. | Pass | 3.153 |
| [`applies_unsupported_block_flags_without_changing_the_bcb_target`](src/bpsec.rs#L1212) | Local | Checks unsupported-block precedence and authentication after removal. | Pass | 2.929 |
| [`mutable_blocks_update_without_invalidating_bcb`](src/bpsec.rs#L1242) | Local | Update hop-local fields while preserving verification of the BCB-protected target. | Pass | 3.245 |
| [`authenticates_bcb_with_implicit_parameters`](src/bpsec.rs#L1278) | Local | Removing optional AES and scope parameters leaves the full-scope GCM ciphertext authenticatable. Corrupting the tag still blocks delivery. | Pass | 3.395 |
| [`forwards_complete_bundle_with_fragmentation_prohibited`](src/bpsec.rs#L1304) | Local | The do-not-fragment bit is valid on an ordinary, unfragmented bundle. | Pass | 2.258 |
| [`bcb_reordered_and_implicit_parameters_match_pinned_policy`](src/bpsec.rs#L1322) | Local | Check the explicit and omitted RFC 9173 AES/scope defaults and reject duplicates. | Pass | 3.049 |

### `src/bundle.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`both_crc_tables_match_serial_checksums`](src/bundle.rs#L574) | Local | Compare with the pre-optimization bit-at-a-time implementation across empty, CBOR length boundaries, and constellation-size inputs. | Pass | 4.215 |
| [`crc32c_matches_check_value_and_bundle_round_trips`](src/bundle.rs#L595) | Local | Verifies the standard Castagnoli check value and detects corruption. | Pass | 1.706 |

### `src/combined.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`validates_hdtn_previous_node_at_delivery`](src/combined.rs#L386) | Local | A relay-added IPN Previous Node must have an intact checksum and a unique number. | Pass | 3.544 |
| [`combines_integrity_and_confidentiality_without_iv_reuse`](src/combined.rs#L420) | Local | Verifies both layers, distinct nonces, and rejection before output. | Pass | 3.797 |

### `src/custody.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`reads_bundle_age_from_a_clockless_custody_signal`](src/custody.rs#L311) | Local | Decode a clockless administrative custody signal and recover the carried Bundle Age. | Pass | 1.896 |

### `src/flight_ingress.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`queues_a_decodable_bundle_and_rejects_conflicting_replays`](src/flight_ingress.rs#L43) | Store | Queue a Software Bus input, decode the resulting bundle and reject a different payload reusing its identity. | Pass | 2.748 |

### `src/pause.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`resend_interval_defaults_to_configured_lease`](src/pause.rs#L275) | Store | An omitted resend interval follows the advertised lease, including a zero lease. | Pass | 4.162 |
| [`threshold_identity_and_duration`](src/pause.rs#L300) | Local | Exercise the threshold boundaries and matching rules with serialized BP bundles. | Pass | 3.28 |

### `src/report_archive.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`distinguishes_clean_close_from_partial_transfer`](src/report_archive.rs#L300) | TCP | EOF at a transfer boundary is normal. EOF inside a segment signals data loss. | Pass | 178.11 |
| [`idle_report_sender_does_not_block_another`](src/report_archive.rs#L332) | TCP | One negotiated but idle contact must not delay another peer's committed report. | Pass | 248.692 |
| [`classifies_checked_local_report_bundles`](src/report_archive.rs#L386) | Local | Rejects corrupted, foreign, and nonreport bundles at the archive boundary. | Pass | 1.832 |

### `src/report_body.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`rejects_invalid_bodies`](src/report_body.rs#L151) | Local | Reject incomplete records, extra fields, and impossible sequence ranges. | Pass | 2.489 |

### `src/status.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`movement_assertions_preserve_subject_and_event_time`](src/status.rs#L160) | Local | Confirm each movement event is accepted by the collector and occupies its own slot. | Pass | 1.638 |
| [`encodes_lifetime_expired_with_optional_status_time`](src/status.rs#L201) | Local | Checks both RFC 9171 assertion forms against explicit CBOR bytes. | Pass | 2.533 |

### `src/stcp.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`matches_wire_format_and_round_trips`](src/stcp.rs#L84) | Local | Encode an STCP frame, compare header and payload bytes, and decode the result. | Pass | 1.535 |
| [`handles_short_writes_across_frame_boundaries`](src/stcp.rs#L92) | Local | Force short writes within and across frames. Reconstruct the stream without dropped or repeated bytes. | Pass | 1.647 |
| [`reuses_receive_capacity_and_clears_partial_frames`](src/stcp.rs#L113) | Local | Receive successive frames in the same buffer and ensure partial input cannot contaminate the next message. | Pass | 1.673 |
| [`rejects_oversize_empty_and_truncated_frames`](src/stcp.rs#L128) | Local | Feed empty, over-limit and truncated STCP frames. Reject each before accepting an incomplete payload. | Pass | 1.563 |

### `tests/bpsec_profile.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`decrypts_independently_encoded_crc_free_bcb_vector`](tests/bpsec_profile.rs#L4) | Local | Decrypt the independently encoded CRC-free BCB vector and compare the recovered data. | Pass | 2.803 |
| [`checks_lifetime_for_timestamped_and_age_based_bundles`](tests/bpsec_profile.rs#L12) | Local | Check lifetime validity with a creation timestamp and with a zero timestamp plus Bundle Age. | Pass | 1.898 |

### `tests/bpv7_receive_vectors.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`accepts_crc16_primary_and_crc32c_payload`](tests/bpv7_receive_vectors.rs#L22) | Local | Verify mixed primary/payload CRC types and exact payload delivery to the decoder. | Pass | 1.37 |
| [`accepts_crc_free_payload_in_both_data_decoders`](tests/bpv7_receive_vectors.rs#L32) | Local | RFC 9171 permits a CRC-free payload while retaining the primary CRC. | Pass | 1.122 |
| [`rejects_duplicate_singletons_at_reception_and_transit`](tests/bpv7_receive_vectors.rs#L40) | Local | Distinct block numbers cannot hide duplicate singleton extension types. | Pass | 1.631 |
| [`normalizes_ipn_allocator_encodings`](tests/bpv7_receive_vectors.rs#L64) | Local | Packed and explicit allocator fields must decode to one routing identity. | Pass | 2.276 |
| [`local_delivery_honors_unknown_block_action_and_validates_custody`](tests/bpv7_receive_vectors.rs#L93) | Local | The delivery path must honor an unknown block's delete-bundle flag and validate a custody request even when its extension CRC is absent. | Pass | 1.406 |

### `tests/build_features.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`host_policy_selection_matches_compiled_features`](tests/build_features.rs#L8) | Local | Reject a policy when the protocol was omitted, before opening a database or accepting traffic. In a standard build, the same option reaches the policy loader and an enabled=false host policy permits ordinary custody. | Pass | 4.594 |

### `tests/bundle.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`default_encoder_checksums_the_unprotected_primary`](tests/bundle.rs#L4) | Local | Encode without primary protection. Verify that the default primary carries a valid checksum. | Pass | 1.151 |
| [`primary_crc_matches_fixture_and_rejects_changed_primary_block`](tests/bundle.rs#L23) | Local | Compare the primary CRC against fixture bytes and detect a mutation in the primary. | Pass | 1.162 |
| [`payload_crc_matches_fixture_and_rejects_corruption`](tests/bundle.rs#L34) | Local | Verify the known payload checksum and reject corruption of the protected bytes. | Pass | 1.23 |
| [`reply_fixture_reverses_endpoints_and_has_its_own_sequence`](tests/bundle.rs#L47) | Local | Build a reply to the fixture and check endpoint reversal and a new sequence. | Pass | 1.062 |
| [`validates_legacy_lab_bundle_with_extensions`](tests/bundle.rs#L58) | Local | Decode the legacy lab fixture with its extension blocks and confirm the expected data. | Pass | 1.036 |

### `tests/connection.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`exchanges_wire_frames_and_closes_after_truncated_input`](tests/connection.rs#L9) | TCP | Round-trip framed data over STCP, interrupt the next frame and require the connection to close. | Pass | 1.985 |
| [`stalled_partial_frame_times_out_and_closes`](tests/connection.rs#L40) | TCP | Stop midway through an STCP frame. The read must time out and the connection must close. | Pass | 64.873 |
| [`exchange_deadline_cannot_extend_contact_lifetime`](tests/connection.rs#L88) | TCP | Bound a queued byte by the inner deadline and enforce the outer deadline after renewal. | Pass | — |
| [`socket_io_budget_does_not_reset_after_progress`](tests/connection.rs#L59) | TCP | Dribble bytes within successive read intervals. Progress cannot restart the overall I/O deadline. | Pass | 114.195 |

### `tests/custody.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`decodes_accepted_and_refused_ranges_without_expanding_gaps`](tests/custody.rs#L4) | Local | Decode accepted and refused sequence runs including gaps. Preserve the compact ranges. | Pass | 1.81 |
| [`rejects_duplicate_dispositions_and_range_overflow`](tests/custody.rs#L31) | Local | Reject repeated custody dispositions and ranges whose last sequence overflows. | Pass | 1.571 |
| [`checks_the_administrative_flag_crc_and_endpoints_before_decoding`](tests/custody.rs#L44) | Local | Corrupt administrative flags, checksums or endpoint fields. Reject invalid custody records during decoding. | Pass | 1.754 |
| [`custody_request_preserves_bundle_payload_and_encodes_contact_sequence`](tests/custody.rs#L74) | Local | Encode the custody request and verify the contact sequence and unchanged application bytes. | Pass | 1.481 |
| [`keyless_relay_rewrites_hop_custody_without_breaking_endpoint_authentication`](tests/custody.rs#L85) | Local | Rewrite hop custody without endpoint keys, then verify end-to-end authentication. | Pass | 3.219 |
| [`encodes_a_crc_checked_acceptance_addressed_to_the_upstream_custodian`](tests/custody.rs#L117) | Local | Encode an acceptance to the previous custodian and verify its CRC and destination. | Pass | 2.596 |
| [`ccsds_collections_match_only_the_reported_destination_and_runs`](tests/custody.rs#L139) | Local | CCSDS 734.6-O-1 §§3.3 and 4.2 allow multiple differently scoped sequences. | Pass | 2.987 |

### `tests/hdtn_native_custody.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`hdtn_through_native_custody`](tests/hdtn_native_custody.rs#L44) | Mixed | Offer two actual HDTN outputs upstream, refuse A twice, accept B during A's delay, then accept A before its transport ACK. Inspect the relay's durable drain. | Pass (live supervisor) | — |

### `tests/host_custody.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`borrowed_selection_respects_retry_and_does_not_pin_released_rows`](tests/host_custody.rs#L14) | Store | Borrowing a queue row must allow nested metadata reads and preserve the retry filter, early termination and owned visitor's fairness order. | Pass | 2.833 |
| [`recover_backlog_after_outage_restart_and_lost_ack`](tests/host_custody.rs#L48) | TCP | Backlog data during an outage, reopen the queue and drop an ACK. Retry must deliver the backlog without a second application admission. | Pass | 2334.214 |
| [`five_nodes_resume_after_relay_process_restart`](tests/host_custody.rs#L123) | TCP | Restart a relay in a five-node chain and verify that durable traffic resumes toward the final receiver. | Pass | 1494.21 |
| [`cleanup_preserves_pending_data_and_replay_records`](tests/host_custody.rs#L219) | Store | Compaction preserves both pending data and the acknowledged replay identity. | Pass | 39.043 |
| [`boot_era_advances_across_store_reopen_and_compaction`](tests/host_custody.rs#L251) | Store | A fresh application connection advances the durable startup counter. | Pass | 39.78 |
| [`ingress_observer_reports_accepted_and_rejected_wire_lengths`](tests/host_custody.rs#L265) | TCP | A complete conflicting retry is counted as rejected before any custody ACK. | Pass | 3.168 |
| [`ingress_observer_ignores_invalid_transport_envelopes`](tests/host_custody.rs#L301) | TCP | Transport failures and host envelopes without bundle bytes never reach admission. | Pass | 3.775 |
| [`retained_custody_retry_does_not_block_next_frame`](tests/host_custody.rs#L336) | Store | A refusal or lost CCS leaves other traffic eligible. Restart, duplicate notifications and the exact retry boundary preserve the original schedule. | Pass | 53.013 |
| [`eligible_since_time_prevents_head_of_line_starvation`](tests/host_custody.rs#L381) | Store | A slow, repeatedly refused end marker must leave room for the older waiting data it depends on. A due retry also precedes newly arriving data. | Pass | 43.625 |
| [`custody_sequence_assignment_is_durable_and_transactional`](tests/host_custody.rs#L422) | Store | A failed admission consumes no BSN. Restarts and duplicate admissions reuse exactly the previous BSN, while distinct subjects advance the same counter. | Pass | 36.02 |
| [`handoff_preserves_refreshed_signal_during_copy`](tests/host_custody.rs#L466) | Store | A concurrent readmission can refresh the staged custody signal while the handoff worker copies its old version. Both versions must survive that race. | Pass | 80.28 |
| [`aggregate_custody_release_survives_abort_and_reopen`](tests/host_custody.rs#L801) | Store | Abort the second update in a protected range. Reopen and check all payloads, peers, retry deadlines and wire images. Replay twice with a stale digest and verify retained replay markers after restart. | Pass | 47.935 |
| [`custody_offer_peers_survive_restart_until_release`](tests/host_custody.rs#L531) | Store | A delayed acceptance remains attributable after restart and through a route change. | Pass | 37.483 |
| [`accepted_frame_is_not_replaced_by_a_late_expiration_report`](tests/host_custody.rs#L567) | Store | If an asynchronous custody release wins, the expiry worker cannot publish a conflicting deletion report based on its earlier queue snapshot. | Pass | 2.55 |
| [`bounded_offer_lock_preserves_eligibility_and_retry_authority`](tests/host_custody.rs#L580) | Store | A locked source database must not consume a complete contact, authorize an unsent downstream peer, or make the retained bundle ineligible. | Pass | 37.105 |
| [`protected_wire_expiry_is_atomic_with_deletion_report`](tests/host_custody.rs#L633) | Store | Protected wire images follow the retained subject through expiry. A conflicting report must roll back retirement and all its cleanup triggers. Subsequent successful retirement must leave only the report deliverable. | Pass | 3.893 |
| [`handoff_batch_restarts_between_commits_without_duplicate_delivery`](tests/host_custody.rs#L676) | Store | Verify FIFO ordering, receipt baselines, bounded work and replay after the outbox commits but the inbox transaction fails during its second delete. | Pass | 111.978 |
| [`handoff_conflict_never_discards_or_blocks_the_valid_head`](tests/host_custody.rs#L728) | Store | A later identity collision rolls back the group. Only the valid head can advance, leaving the conflicting row and everything behind it recoverable. | Pass | 4.113 |
| [`handoff_batch_respects_destination_page_ceiling`](tests/host_custody.rs#L755) | Store | A full outbox should make progress one row at a time if only the head fits. No partial multi-row write may leak from the failed transaction. | Pass | 48.721 |

### `tests/memory.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`budget_boundaries`](tests/memory.rs#L7) | Local | Check both sides of the small-frame allowance, overflow and opt-out. | Pass | 1.369 |
| [`concurrent_workers_share_one_limit`](tests/memory.rs#L28) | Local | Hold every successful claim until all eight workers have tried to enter. | Pass | 2.068 |
| [`malformed_setting_fails_closed`](tests/memory.rs#L68) | Local | A typo must not accidentally enable unlimited operation. | Pass | 2.313 |
| [`staged_handoff_survives_pressure`](tests/memory.rs#L79) | Store | No partially copied frame or disappearing handoff when SQLite admission fails. | Pass | 4.008 |
| [`stcp_no_ack_then_retry`](tests/memory.rs#L105) | TCP | Exhaust the receive budget before STCP admission. Withhold ACK, release capacity and accept a retry. | Pass | 33.155 |
| [`tcpcl_growth_refusal_then_retry`](tests/memory.rs#L150) | Pair | Exceed the remaining budget during TCPCL reassembly. Refuse the transfer and admit it on retry. | Pass | 2.895 |
| [`outgoing_limit_scales_and_preserves_control_space`](tests/memory.rs#L240) | Local | Keep one large-frame path available even when the frame exceeds half the data allowance. Parallel senders must leave room for simultaneous ingress. | Pass | 1.334 |
| [`release_wakes_only_eligible_senders`](tests/memory.rs#L273) | Local | A late release must neither strand the sender nor become an unconditional permit. Unrelated smaller releases cannot satisfy an outbound quota. | Pass | 1.241 |
| [`bounded_admission_times_out_and_overflow_never_sleeps`](tests/memory.rs#L295) | Local | Check finite pressure timeout and impossible requests. Neither case may leak a waiter or inflate the charge of the successful worker. | Pass | 6.7 |
| [`tcpcl_release_during_admission_avoids_refusal`](tests/memory.rs#L320) | Pair | Free memory during the bounded TCPCL admission wait and require progress without a refusal. | Pass | 2.606 |
| [`crossed_tcpcl_offers_cannot_wait_for_each_others_memory`](tests/memory.rs#L367) | Pair | Cross simultaneous offers under memory pressure. Both peers must exit their bounded waits without circular blocking. | Pass | 1.635 |
| [`handoff_batch_stops_at_available_workspace`](tests/memory.rs#L434) | Store | A staged prefix must not wait for another reservation while it owns a SQLite snapshot or the first lease. Release permits even on a short batch. | Pass | 3.734 |

### `tests/relay_store.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`pending_volume_validates_each_wire_image`](tests/relay_store.rs#L49) | Store | Validate pending wire images when computing stored volume and detect corrupted data. | Pass | 10.854 |
| [`recovers_persisted_forwarding_bytes_and_rejects_conflicting_retries`](tests/relay_store.rs#L76) | Store | Reopen persisted forwarding state. Preserve exact bytes on replay and reject a conflicting retry. | Pass | 10.365 |
| [`storage_failure_does_not_return_a_custody_record`](tests/relay_store.rs#L108) | Store | Force an admission write failure and require that the caller receives no custody confirmation. | Pass | 7.707 |
| [`acceptance_survives_restart_without_requeuing_upstream_retries`](tests/relay_store.rs#L124) | Store | Restart after acceptance and retry upstream. Reuse the recorded decision without a second forwarding entry. | Pass | 13.742 |
| [`expired_terminal_record_suppresses_interrupted_pending_cleanup`](tests/relay_store.rs#L174) | Store | Simulates interruption after publishing the terminal name. Recovery must suppress forwarding even while the matching pending file still exists. | Pass | 13.782 |
| [`restores_combined_c_bundle_and_releases_matched_custody`](tests/relay_store.rs#L208) | Store | Reopen a queue containing a C-generated combined BIB/BCB bundle and verify that rewriting custody and age preserves end-to-end authentication. | Pass | 9.606 |
| [`finds_original_assignment_for_pending_and_accepted_retries`](tests/relay_store.rs#L250) | Store | An exact upstream retry retains its old downstream identity across restart, and downstream acceptance does not turn that retry into a new transfer. | Pass | 9.574 |
| [`downstream_refusal_preserves_custody_across_restart`](tests/relay_store.rs#L297) | Store | A downstream refusal keeps the exact pending bundle recoverable until acceptance. | Pass | 9.288 |
| [`relay_limit_survives_restart_and_expiry`](tests/relay_store.rs#L335) | Store | A full queue must honor duplicates while protecting persisted decisions. | Pass | 14.572 |

### `tests/report_auth.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`verifies_report_source_before_publication`](tests/report_auth.rs#L12) | Store | Reject unsigned and misattributed observations before publishing any archive file. | Pass | 20.082 |

### `tests/retention.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`migrate_and_reclaim_without_touching_pending_or_resetting_replay_early`](tests/retention.rs#L30) | Store | A delayed release must not be reaped just because receipt occurred long ago. | Pass | 53.275 |
| [`paired_transit_cleanup_preserves_sequence_across_restart`](tests/retention.rs#L61) | Store | An unflushed handoff, live downstream frame, and most recent BSN all pin history. | Pass | 102.772 |
| [`upgrade_keyless_retry_history_without_replacing_old_digests`](tests/retention.rs#L119) | Store | Upgrade a digest-only database. Check rollback, original-byte binding, unchanged receipt time and cleanup. | Pass | — |
| [`page_budget_refuses_oversized_admission_and_reuses_space`](tests/retention.rs#L183) | Store | Filled databases refuse new work without invalidating earlier durable custody. | Pass | 345.497 |
| [`refusal_history_expires_only_after_the_boundary`](tests/retention.rs#L233) | Store | Expired refusals stop consuming storage without shortening the live window. | Pass | 43.571 |
| [`reclaim_at_the_page_ceiling`](tests/retention.rs#L265) | Store | At a ceiling with no spare pages, an expired history batch must create space for the next payload before SQLite tries to allocate its overflow. | Pass | 58.726 |
| [`transit_uses_one_payload_at_the_page_ceiling`](tests/retention.rs#L305) | Store | A 256 KiB payload fits once in this 512 KiB queue. The transient second copy in records would overflow the page budget before the handoff commit. Set an earlier inbox receipt to 42 DTN ms and require it to survive restart and handoff with the single payload. | Pass | 85.311 |
| [`failed_transit_handoff_rolls_back_all_admission_state`](tests/retention.rs#L352) | Store | Fail the subject insert after the upstream reply is staged. Neither a success signal nor a replay identity can survive a failed admission. | Pass | 79.308 |
| [`transit_date_survives_switch_to_indefinite_retention`](tests/retention.rs#L395) | Store | Disabling cleanup on a migrated database must keep dating new receipts. A standalone authenticated admission without a BSN is also transit history. | Pass | 44.908 |

### `tests/sqlite_upgrade.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`existing_custody_database`](tests/sqlite_upgrade.rs#L12) | Store | Write custody queues with the former SQLite implementation, leave WAL files for recovery and reopen with the new reader. Verify pending data, retry deadlines and replay protection. | Upgrade harness | — |

### `tests/tcpcl.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`active_and_passive_exchange_parameters`](tests/tcpcl.rs#L7) | Pair | Exchange TCPCL session parameters in active and passive roles over a connected stream pair. | Pass | 1.815 |
| [`single_segment_checks_ack_id_and_length`](tests/tcpcl.rs#L37) | Pair | Check transfer ID, cumulative count and START/END flag combinations, including reserved bits. | Pass | 1.849 |
| [`receives_and_acknowledges_only_a_complete_bounded_segment`](tests/tcpcl.rs#L94) | Pair | Feed complete, truncated and oversized segments. Only complete bounded input earns the final ACK. | Pass | 1.69 |
| [`segmented_sender_checks_cumulative_acknowledgements`](tests/tcpcl.rs#L154) | Pair | Split the transfer across segments. Validate cumulative acknowledged lengths at the sender. | Pass | 1.574 |
| [`reassembles_multiple_segments_and_enforces_the_cumulative_limit`](tests/tcpcl.rs#L204) | Pair | Reassemble multiple segments and reject total size above the configured transfer limit. | Pass | 3.102 |
| [`duplex_reply_buffers_segments_without_losing_ack_framing`](tests/tcpcl.rs#L242) | Local | A peer may send a segmented bundle before acknowledging our reply. | Pass | 1.019 |
| [`control_frames_and_transfer_extensions_preserve_framing`](tests/tcpcl.rs#L303) | Local | Check RFC 9174 §5 framing and critical versus elective extensions, including type 0xfffe. | Pass | 1.17 |
| [`session_extension_criticality_selects_termination`](tests/tcpcl.rs#L362) | Local | A plaintext local policy negotiates with a TLS-capable peer. Elective items are skipped and an unknown critical session item gets a Contact Failure. | Pass | 1.237 |
| [`forwards_ten_mib_encoded_bundle_and_rejects_one_extra_byte`](tests/tcpcl.rs#L387) | Pair | Exercise the CCSDS 734.20-O-1 §3.6 total encoded bundle boundary on a segmented contact, through the actual forwarder and durable handoff queue. | Pass | 147.918 |

### `tests/tcpcl_tls.rs`

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`mutual_tls_binds_node_id_and_rejects_downgrade_or_wrong_trust_anchor`](tests/tcpcl_tls.rs#L37) | Pair | Negotiate mutual TLS using test credentials. Reject a wrong identity, untrusted root and downgrade. | Pass | 48.893 |

### Python geometry fixtures

| Test and source | Fixture | Stimulus and expected behavior | Result | Wall ms |
|---|---|---|---|---:|
| [`test_phase_and_inclination`](examples/constellation/test_geometry.py#L8) | Plan | Sample positions at 0, 500 and 5,400 s. Verify 120° lunar equatorial offsets, opposite Earth relays and polar displacement. | Pass | 28.64 |
| [`test_alaska_horizon`](examples/constellation/test_geometry.py#L18) | Plan | Generate one day of visibility. Neither equatorial Earth relay reaches Alaska. Require a lunar polar pass to Alaska and a LEO pass to Wallops. | Pass | 110.148 |
| [`test_occultation_and_contact_bounds`](examples/constellation/test_geometry.py#L24) | Plan | Reject Earth and lunar occultation. Check positive one-way delay, ordered openings and closings inside a four-hour scaled horizon. | Pass | 35.138 |

## Supervised and external tests

The [native runner](docs/validation/2026-12-12-node-load/native.sh) and [observations](docs/validation/2026-12-12-native-custody/native.csv) cover the following local tests. Timings include harness setup, builds, startup, execution and cleanup. The wall-clock timer is susceptible to host clock changes. The C integration checkout reported `700058b86b3fe64fd00392194539318991da2183`, with BPLib `7287b7d`, BPNode `6730330`, BSL `556f588`, cFS bundle `64df8fe`, cFE `724fc6a` and OSAL `4558fd3`. These identify the available source checkout. The existing native build was reused, without independent binary provenance verification. Use a compatible Linux cFE development build with the BPNode compiler flags, `core-cpu1`, table encoder, legacy Python demo support and open loopback ports. Run the harnesses sequentially. The cFS checks use a 384 KiB workspace with Pause omitted, STCP only for the Software Bus test and TCPCL only for the other native BPNode checks.

```sh
C_INTEGRATION="$HOME/src/bpsec-bplib-integration"
bash docs/validation/2026-12-12-node-load/native.sh \
  "$C_INTEGRATION" "$C_INTEGRATION/build/native" "$out/native"
```

| Run | Procedure and required observation | Result | Total ms |
|---|---|---|---:|
| [upgrade](examples/check_sqlite_upgrade.sh) | Create uncheckpointed WAL files with the published 6660fa6 writer. Reopen both in the current build and complete a live TCPCL custody retry with a matching signal. | Pass | 5648 |
| [watchdog](docs/validation/2026-12-11-source-ack/watchdog.py) | Repeat six memory, worker shutdown, lock and custody cases with a per-process deadline. | Pass | 20870 |
| [stcp](examples/check_cfs_bpnode.sh) | Start cFE, inject a Software Bus ADU, verify the exact received packet and released queues. Restart with retained databases and verify counter telemetry. | Pass | 17083 |
| [age](examples/check_cfs_bpnode_age.sh) | Forward a zero-timestamp bundle over TCPCL. Its initial 4 ms Bundle Age must advance, then an ACK retires the frame. | Pass | 5359 |
| [expiry-out](examples/check_cfs_bpnode_expiration.sh) | Let a queued subject expire offline. Restart forwarding and verify the exact report at a second cFE node. | Pass | 5170 |
| [expiry-in](examples/check_cfs_bpnode_expiration.sh) | Inject an expired inbound subject and require a single accurately archived report from the receiving node. | Pass | 3604 |
| [legacy-source](examples/check_cfs_bpnode_legacy_source.sh) | Have C BPNode protect the packet and send it to Rust cFS. Check application bytes and retained inbox replay identity. | Pass | 4889 |
| [legacy-sink](examples/check_cfs_bpnode_legacy.sh) | Start the Rust cFS sender before its C sink. Preserve the pending fixture until the sink starts, acknowledges and publishes it. | Pass | 26985 |
| [transit](examples/check_cfs_bpnode_transit.sh) | Send from Rust through native Rust cFS to C. Reopen both relay stores, reject replay resurrection and accept a fresh bundle. | Pass | 12203 |

The [watchdog](docs/validation/2026-12-11-source-ack/watchdog.py) selects exact tests and applies a separate 15 s deadline per invocation. Each run must report one success. The following maxima include process creation.

| Exact case | Runs | Longest run (s) |
|---|---:|---:|
| `crossed_tcpcl_offers_cannot_wait_for_each_others_memory` | 100 | 0.004 |
| `events::tests::graph_shutdown_wakes_receivers_before_joining_dispatcher` | 100 | 0.007 |
| `release_wakes_only_eligible_senders` | 100 | 0.004 |
| `bounded_offer_lock_preserves_eligibility_and_retry_authority` | 10 | 0.05 |
| `tests::tcpcl_retains_custody_until_matching_downstream_acceptance` | 3 | 4.591 |
| `tests::inbound_data_commits_while_outbound_ack_is_pending` | 20 | 0.237 |

## Other harnesses and variants

These launches are part of the inventory. **Not run in this comparison** means there is no current outcome or timing for the entire harness, even if an individual component above passed. Mode names identify parameterized branches and independent roles. Consult each linked launcher for required arguments and fixture construction. The [native parity guide](docs/c-rust-parity.md#december-2026-native-tcpcl-and-security-regressions) contains the longer interoperability commands. Run mixed tests on isolated Linux loopback with the named native builds, free port ranges and disposable keys. Python interoperability tools may require cbor2, cryptography and the C integration libraries.

| Launcher | Test conditions and acceptance | Current status |
|---|---|---|
| [Transport matrix](examples/check_build_features.sh) | Default, both without Pause, each single CLA with and without Pause, core alone and core with Pause. Check compiler dependencies and run eligible tests in all eight builds. | Two selections covered by narrower runs. Full matrix not run. [Earlier evidence](docs/validation/2026-12-11-storage-cla.md). |
| [Endpoint interchange](examples/check_bpnode_endpoints.sh) | C application ingress and delivery through Rust TCPCL contacts. Verify intact output and different IVs from independent Rust senders using the same test key. | Not run |
| [Legacy relay](examples/check_bpnode_relay.sh) | Put C BPNode between two Rust contacts. Check transfer and sink validation, expiration at ingress or egress, hop-limit and reception reports, and combined-security acceptance or rejection. | Not run |
| [Five-node protection](examples/check_bpsec_five_node.sh) | Rust cFE source and four C nodes. Baseline, wrong key, sink or source restart, observing, reclaiming or withholding custody, Rust relay replacement, storage failure and relay restart. Require the specified delivery, nonpublication or durable retention. | Not run |
| [Combined video](examples/check_c_source_combined.py) | C video through five nodes into Rust. Switch relay implementation, restart it with or without the upstream still running, verify byte equality and released relay custody. | Not run |
| [BIB](examples/check_cfs_bib.sh) | Native source and destination. Accepted and rejected keys under BIB or combined protection. Combined-reference mode checks each direction with the [independent peer](examples/combined_reference_peer.py). | Not run |
| [STCP module](examples/check_cfs_stcp.sh) | cFE STCP sample and a separate peer, including the optional legacy peer. Require an exact exchange before stopping the core. Distinct from the BPNode Software Bus test. | Not run |
| [Combined endpoint policy](examples/check_combined_delivery.py) | C and Rust sinks in both directions. Test valid keys, wrong integrity and encryption keys, explicit IPN and optional allocator mismatch. Only authorized output may appear. | Not run |
| [HDTN custody](examples/check_hdtn_custody.py) | C BSL input to HDTN UDP on ports 4556/4558 and native keyless Rust relay over TCPCL. Refuse A twice, accept B and eventually A. Test the type-13 conflict separately. | Pass, both accepted and both queues drained. [Adapter limitations](docs/c-rust-parity.md#reproduce-the-hdtn-custody-test). |
| [Five-node source recovery](examples/check_five_node_source_restart.py) | Restart protected C source with retained work and use HDTN plus Rust BPNode. Check recovered delivery and custody in the mixed chain. | Pass with session limits 1 and 8, exact delivery and zero outstanding custody. |
| [Plain cFE](examples/check_plain_cfs.py) | Independent BPv7 encoder. Check Previous Node handling, age, hop count, CRC-free rewriting, expired and hop-exhausted rejection, allocator 7 in both forms, and allocator mismatch. | Not run |
| [Plain mixed delivery](examples/check_plain_delivery.py) | Test CRC-free delivery across C and Rust native relays in either direction, explicit IPNs and destination allocator choices. Require correct application payload. | Not run |
| [Unknown extensions](examples/check_unknown_extensions.py) | Native C and Rust peers, each with CRC types 0, 1, 2 crossed with block flags 0, 16, 4, 20. Compare retention, removal, deletion and application payload for all 12 combinations per peer. | Not run |
| [Video recovery](examples/check_video_sink_restart.py) | Restart the Rust sink after accepting a protected part from C. Complete and replay the final record without losing the acknowledged part. | Not run |
| [Relay throughput](examples/compare_native_relay.py) | Compare C and native Rust forwarding with fixed feeder, window and session settings. Reverse order or suppress the first custody signal. Compare throughput after checking delivery and drain. | Not run |
| [Lunar file and video](examples/lunar/README.md) | Ten host processes, FFmpeg, spacepackets and 12 consecutive local ports. The sample uses 2 s orbital and 3 s rotation periods, 32,000 B/s surface ingress, a 1 s Pause and a 90 s limit. Check dispatch windows, both orbiters and ground stations and exact video, telemetry and science products. | Not run. The active Python environment lacked spacepackets. |
| [Constellation variants](examples/constellation/README.md) | Coverage uses every role. Redundant CGR permits alternate contacts and idle nodes. Vary count, payload size, time scale, queue and memory limits, session count or CLA selection. Verify destinations, releases, process shutdown and reservations. | Fixed coverage comparison and smoke run passed. Redundant sweep not repeated. |

## Performance suites and previous observations

Earlier reports use their own locked revisions, test environments and contact plans. The linked reports contain the per-run inputs and actual results. Their measurements are historical. Use the paired measurements in this revision to assess single-copy admission.

| Evidence | Comparison and acceptance |
|---|---|
| [Efficiency](docs/validation/2026-12-11-efficiency/README.md) | Codec processing cost and build footprint. Compare checked encodings and artifact sizes under the stated profile. |
| [Higher load](docs/validation/2026-12-11-higher-load/README.md) | Increase offered bundles under scheduled contacts and identify the final drain path. |
| [Session limit](docs/validation/2026-12-11-session-batching/README.md) | Four alternating pairs at 1,024 bundles. Median drain was 114.011 s with one transfer and 75.733 s with four. |
| [Event scheduling](docs/validation/2026-12-11-worker-events/README.md) | Compare worker polling and notification costs with delivery and custody checks. |
| [Workspace](docs/validation/2026-12-11-memory/README.md) | Compare unconstrained and 384 KiB workers. Include a separate 128 KiB pressure run. |
| [Backpressure](docs/validation/2026-12-11-backpressure/README.md) | Exercise simultaneous contacts, bulk scheduling, refusal recovery and bounded workspace. |
| [ACK and contact timing](docs/validation/2026-12-11-source-ack/README.md) | Compare source ACK spans, peer commits and utilization per pass with synchronized release. |
| [SQLite policies](docs/validation/2026-12-12-sqlite/README.md) | Four builds on disk and tmpfs plus four isolated backlog trials. All eight network runs drained, but the checkpoint alternatives did not justify new defaults. |
| [Local admission](docs/validation/2026-12-12-node/README.md) | Two frame sizes with four runs each. Check every stored frame, receipt and replay row. Single-copy admission reduced write-call bytes by 15.6% and 29.4%. The separate 48-subject network smoke test delivered all and drained. |
| [Original 4,096-bundle comparison](docs/validation/2026-12-12-node-load/README.md) | Matched single-copy and prior builds on disk and tmpfs, 20 nodes per trial. Compare CPU, workspace, RSS, database footprint, ACK and queue delays, throughput, exact arrivals and durable drain. |

## Alternating disk comparison and trace validation

The [Wallops investigation](docs/validation/2026-12-12-wallops/README.md) uses the same 20 processes, Linux storage, fixed relative contact plan and deterministic endpoint data as the disk arms above. A is the previous admission path and B is single-copy admission. No tmpfs trials are included in this repeat. Each run uses a fresh directory. Test probes record peer-specific negotiation, durable offers, ACK spans, custody application and final custody waits on the Wallops and Japan legs. Each run requires four sets of 1,024 correct files, all 40 queue images intact and empty of active custody, and matching normalized workload signatures across the comparison. The [trial results](docs/validation/2026-12-12-wallops/runs.csv) record CPU, delivery, drain and clock variation. The [node measurements](docs/validation/2026-12-12-wallops/nodes.csv) retain per-process results.

| Run | Order | Delivered per MOC | Outstanding custody | Elapsed s | Result |
|---|---|---:|---:|---:|---|
| A1 | Previous, position 1 | 1,024 | 0 | 293.957 | Pass |
| B1 | Single copy, position 2 | 1,024 | 0 | 294.454 | Pass |
| B2 | Single copy, position 3 | 1,024 | 0 | 210.289 | Pass |
| A2 | Previous, position 4 | 1,024 | 0 | 308.764 | Pass |

Run `python3 -B docs/validation/2026-12-12-wallops/test_analysis.py -v` from the repository root. These additional Python cases exercise the analysis offline using synthetic microsecond spans and private temporary files. No network or timing threshold is involved. They check the attribution logic separately from the earlier geometry tests. [Case definitions](docs/validation/2026-12-12-wallops/test_analysis.py)

| Case | Input and required result | Outcome |
|---|---|---|
| `test_repeated_digest_requires_unique_unused_admission` | Reuse a digest across attempts. Pair only distinct, successful, contained admissions and leave ambiguous or unmatched records out. | Pass |
| `test_overlap_and_contact_boundaries` | Cross both window edges with nested custody work. Charge each interval once and verify all eight category totals. | Pass |
| `test_empty_and_overlapping_clock_spans` | Overlap sender timestamps and supply an idle window. Utilization stays within the window length. | Pass |
| `test_empty_pass_and_failed_ack` | Start with a failed ACK, then succeed on the exact next opening and finish beyond closure. Count both openings, one failure, one success and no fabricated historical offer span. | Pass |
| `test_incomplete_period_is_not_normalized` | End the series at pass nine. Report the full first period but omit per-start averages for the incomplete next interval. | Pass |
| `test_probe_integrity_and_interleaving` | Split the sender record with a SQLite log event. Reassemble the span and reject a zero-length payload ACK. | Pass |
| `test_measurement_cannot_omit_sender_instrumentation` | Supply paired wire data without directed sender instrumentation. The extended audit must fail. | Pass |

## Native SQLite custody comparison

The [hosted runbook and results](docs/validation/2026-12-12-native-custody/README.md) identify both Ubuntu runners, trial order, commit IDs, resource ceilings, control and candidate measurements, and the per-node and per-queue acceptance rules. Each four-run comparison uses the same traffic and plan within the job. The local case timings above come from the WSL regression, independently of the hosted timings.

The [six audit cases](docs/validation/2026-12-12-native-custody/test_analysis.py) ran with Python on the local host without sockets. Each first verifies the archived control. All six passed. Run them with

```sh
python3 -B docs/validation/2026-12-12-native-custody/test_analysis.py -v
```

| Test | Input and required outcome |
|---|---|
| test_wrong_moc | Keep 4,096 total deliveries but assign 1,023 and 1,025 to two MOCs. Reject the imbalance. |
| test_duplicate_store | Duplicate one database entry while hiding another. Reject the inventory despite its correct length. |
| test_orphaned_offer | Leave a peer authorization after an otherwise clean drain. Reject the result. |
| test_same_build | Repeat a single binary digest in both arms. Reject the comparison. |
| test_missing_cost | Remove successful operations from one cost group. Reject the disagreement with the independent span count. |
| test_interrupted_trace | Insert a SQLite timing line mid-record. Recover the exact worker counters and elapsed time. |

## BPK1 package and endpoint qualification

Build the test peer with
`cargo build --locked --release --features pq --example verify_package`.
The integration runner drives it once as sender and once as receiver
against the C peer. Use disposable credentials only. The probe writes
a digest of the derived keys to stderr for comparison. It is excluded
from ordinary builds without the pq feature.

The [qualification matrix](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma10-pq.md)
covers live delivery, a ten-second outage, a truncated first package,
staged trust changes, data arriving without saved key state and eight
invalid endpoint starts per implementation. It includes the probe commands
and the distinction between package interoperation and same-stack transfers.

For the Rust regression subset, run from this checkout with the confined
binaries staged as described in the guide.

```sh
cargo check --locked --example full_endpoint
cargo test --release --locked --features pq --test connection --test host_custody
python3 examples/check_endpoint_ack.py "$RUST_BIN/full_endpoint" --confined --port 30951
```

## Plain STCP forwarding and restart safety

The five-node profile uses the minimal STCP relay and the full endpoint.
A source commits up to 16 already available frames together, flushing
before it waits for missing input. The signed package commits separately.
Source and minimal relay workers wake on admission and poll after 100 ms
if idle, including for frames enqueued by another process. A failed
forward still sleeps for one second. A new admission cannot interrupt
that sleep. PAUSE scheduling continues to use its own per-peer controls.

The two SQLite connections share a local writer lock for plain ingress
and grouped release. Neither network I/O nor waiting for another frame
holds the writer lock. Each relay still commits every incoming frame
before its individual ACK. A worker sends in order, one frame per
connection, checking each ACK before sending another. It retires up to
16 confirmed IDs and digests in a FULL transaction when the queue empties,
the group fills or a send fails. A crash can replay confirmed frames
whose local release has yet to commit. Receivers retain their digests.
The worker holds one outbound payload lease at a time.

Run from the Rust checkout on the test VM.

```sh
cargo test --locked --release --no-default-features --features stcp --test host_custody --test connection
cargo test --locked --release --features pq --test host_custody --test connection
```

- `source_group_rolls_back_on_conflicting_identity` inserts two rows and
  a conflicting duplicate. It checks rollback, replay and FIFO order.
- `plain_group_retires_only_matching_prefix_and_resumes_in_order` injects
  a stale ACK after two successes, reopens the store and drops the next
  ACK. It checks that retries start with the first unconfirmed frame, the
  16-frame limit holds and replay does not recreate a released payload.
- The [AlmaLinux report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma10-pq.md)
  records the five-node measurements and interrupted-contact procedure.

## Parallel TCPCL relay startup

The slow-peer, four-MOC handover and orbiter-loss tests launch independent
relays in parallel. Each child binds loopback port zero and reports its
actual listening address before the parent starts its traffic. The socket
stays bound throughout. Previously two probes could return the same port
before either relay started. In GitHub run 49640353389 one bind failed and
the other relay received the wrong test payload. Exercise this case with
`cargo test --locked --no-default-features --features tcpcl,pause --example cfs_bpnode_app concurrent_contacts:: -- --test-threads=3`.
Require all three cases to pass with the original deadlines, peer checks,
payload comparisons and durable custody assertions.
