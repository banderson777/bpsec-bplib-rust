# Rust DTN conformance review

## Controlling profile and evidence

For this mission, apply the CCSDS BPv7 profile first, including its explicit RFC 9171 exceptions. Apply the CCSDS custody/reporting book to those services, and the RFCs to the mechanisms the books adopt. The NASA DIG preliminary releases add mission requirements. Record deployment-specific choices in the implementation conformance statement (PICS). Both CCSDS publications used here are experimental Orange Books. [CCSDS 734.20-O-1, April 2025](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf) and [CCSDS 734.6-O-1, June 2026](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2026/06/734x6o1.pdf).

| Requirement | Rust implementation and verification | Scope |
| --- | --- | --- |
| 734.20 §3.3.1–2, creation and send indication | Native ADU admission writes source and creation identity after durable admission. The native Software Bus smoke subscriber verifies the primary and alternate ADU indications. | The sender must subscribe to the mission indication MID. |
| 734.20 §3.6, minimum supported size | The native TCPCL MIB, reassembly and forwarding parser support a 10 MiB encoded bundle. The TCPCL boundary test transfers 10,485,760 bytes in segments, compares the queued bytes and checks release. The forwarding parser rejects a bundle one byte above the supported ceiling. | Demonstrates the forwarding option. Mission packet and peer receive limits still apply. |
| 734.6 §§3.2–3.3, 4.2–4.3, custody | Native transit allocates successive BSNs under a stable BSID in the admission transaction. The CCS codec supports empty and multiple-sequence collections, scalar and alternating ranges, and destination-scoped BSNs. Acceptance must cover the stored transfer. The destination requires custody acceptance before delivery in CCSDS mode. The store coalesces pending acceptances and reissues a CCS on duplicate reception after handoff. | `tests/custody.rs`, `tests/host_custody.rs` and native BPNode restart and duplex tests. Legacy wire output is configurable for existing peers. Full type-14 reporting and management require separate verification. |
| RFC 9171 canonical blocks and DIG L6 DTN.6.06260 | Both endpoint and transit decoders reject a repeated singleton block type even with distinct block numbers. The plaintext codec accepts a permitted CRC-free canonical block. A security block goes through the security path. | The rejection tests provide partial DIG evidence. The required deletion reason and reports need end-to-end verification. |
| RFCs 9172–9173, abstract security block and default contexts | Library tests cover omitted defaults, parameter order, reserved context flag bits, duplicate parameter rejection, configured SHA variants, BCB IV bounds, and published MAC vectors. Native and peer tests additionally exercise accepted and rejected deliveries. | Local source, key, target and scope policy still bound acceptance. Out-of-profile security inputs and different peer policies remain interoperability limits. |
| RFC 9174 §§4–6, TCPCLv4 | The native transport offers mutual TLS 1.3 when credentials are provisioned. The TLS regression verifies a trusted IPN otherName, a wrong node identity, an unrelated CA and both plaintext downgrade directions. Wire tests exercise keepalive framing, extension criticality, declared transfer length, refusal and termination acknowledgment. | The native app supports bounded multi-transfer sessions, with per-transfer durable admission and custody release verified against a C peer. A [native concurrency regression](docs/c-rust-parity.md#concurrent-native-contacts) verifies independent ingress sessions, independent primary and alternate egress, and destination-scoped custody release. The [four-MOC test](docs/native-routing.md) covers independently scheduled next hops, route handover, and delayed custody signals. Long-lived contact management, every termination transition, certificate revocation policy and independent encrypted-peer interoperability need further evidence. |
| [RFC 9174 Table 6](https://www.rfc-editor.org/rfc/rfc9174.html#table-6), TCPCL resource refusal | [T462 and the admission controls](docs/assurance/tcpcl-admission/README.md#regression-evidence) exercise reason 0x02 for a complete custody signal blocked by a SQLite writer, verify the transfer ID, retain custody and accept a retry on the same connection. | A refusal does not acknowledge transfer or guarantee a retry. The original exchange deadline still bounds the next operation. |

For release qualification, complete Annex A for the shipping configuration, verify the mission IPN node and service allocations (§§3.2.3–4 and 3.5), and trace the selected roles against the DIG. The 964 indexed DIG entries are a requirements inventory. A passing suite alone cannot establish all of those requirements. The review preserves the requested fragmentation deferral. Separate evidence is needed for full CREB/CRS behavior, mission operations and performance. A recording of a peer rejection counts as an interoperability observation. See [HDTN and C peer regression](docs/peer-crc-interop.md).

The [cryptographic boundary](CRYPTO_BOUNDARY.md) enforces opaque key roles. Mission provisioning and hardware validation remain open.

Run `cargo test --locked --workspace --all-targets` and `cargo test --locked --doc` for the Rust crate. The Unix TLS test uses the OpenSSL CLI to issue disposable certificates. The live HDTN custody driver explicitly runs its environment-dependent Rust test. Use `examples/check_cfs_bpnode.sh` with the built cFE core and mission flags for send indications and restart, and the mixed C-peer and HDTN commands in the README for independent process evidence. Earlier entries below record the historical lab baseline at `95c01c1`.

## Regression record for December 10, 2026

Local Ubuntu under WSL2 ran the Rust working tree based on `94d4442`, the native C integration build from `624cc90`, and the separate Rust cFS checkout at `ba120c1`.

| Suite or peer | Observed result |
| --- | --- |
| Rust BPNode/BPLib all targets | 115 tests passed. The additional environment-dependent HDTN test ran explicitly through its driver. Documentation tests and formatting checks passed. |
| Separate Rust cFS | All 12 tests passed. These exercise the Rust framework. The native flight application tests below load Rust into the C cFE core. |
| C integration | All 38 CTest entries registered in the native build passed. |
| Native Software Bus | The app returned the two send indications, delivered the packet, released its queues and restarted. A second run with TLS credentials on the native loopback contact passed the same assertions. The telemetry oracle counts all three bundles crossing loopback, including the injected delivery fixture. |
| C peers and reporting | Verified C source to native Rust, native Rust to C, five-node byte-for-byte delivery, combined BIB/BCB in both directions, unknown extension actions, Bundle Age, inbound and outbound expiration reports, and video-sink restart. After distinguishing connection setup timeout from durable data acknowledgment, the video crash/replay test passed twice. |
| HDTN | All six expected endpoint/transit outcomes reproduced. HDTN forwarded both protected formats intact. Endpoint security policy and layout mismatches persist in the directions recorded in the [peer results](docs/peer-crc-interop.md). The native custody driver passed three consecutive runs with both subjects delivered and zero pending frames or retry rows. The driver uses small segments, disables Nagle on its TCPCL test peers and budgets five seconds for a session. |

One mixed-node test run hit its original one-second socket deadline. The regression now separates that deadline from the custody retry timer. The independent video restart harness also previously hit its connection timeout during a durable acknowledgment. These tests establish the reported outcomes under their stated deadlines. Flight timing margins and performance still require mission-specific measurement.

## NASA DTN Implementer’s Guide

The references are the supplied Level 3, 4, and 5 Preliminary Release 3
documents dated December 12, 2025, and Level 6 Preliminary Release 3 dated
January 28, 2026. The statements below apply to the lab roles exercised by
the tests.

| Recommendations | Evidence | Remaining gap |
| --- | --- | --- |
| L3 `DTN.3.00010` delivery reliability | The five-node harness compares sink output against the source. Controlled tests exercise custody recovery after a disconnect. | General service reliability, contact scheduling, and retransmission policies require verification under representative mission conditions. |
| L3 `DTN.3.00080` confidentiality and `DTN.3.00180` integrity | The lab AES-GCM BCB protects a single payload and rejects modified ciphertext or a wrong key. | The standalone BIB codec also verifies one plaintext payload against the published RFC 9173 example. Two native cFE tasks verify full-scope delivery and wrong-key rejection over loopback. Mission key management and security policy remain open. |
| L4 `DTN.4.00250` and `DTN.4.00260`, destination custody | See [Destination custody traceability](#destination-custody-traceability) for separate C and Rust evidence. | Destination acceptance and return signaling require independent verification. |
| L4 `DTN.4.00270` status return and L5 `DTN.5.00540`, `DTN.5.00550` report creation and storage | Requested lifetime-expired reports can be enabled, encoded, and committed with the expiration record. Controlled peers verify retry and delivery across two TCPCL contacts. A combined native test generates a report during Rust cFE restart recovery and receives it at `ipn:10.0` through legacy BPNode 2. | Other status types, storage admission guarantees, and management statistics remain open. |
| L5 `DTN.5.00197` ingress expiration | The Rust relay checks lifetime before upstream custody acceptance and again before forwarding. The controlled test verifies that an already-expired bundle receives no custody acceptance and a following valid bundle does. Expired records remain retired across restart. | The native ingress case also verifies that an expired bundle receives no custody acceptance. Broader lifetime policy remains open. |
| L6 `DTN.6.09040` deletion-report policy and `DTN.6.09120` authorized report-to destinations | Reporting is off by default. When enabled, the subject’s deletion-report flag, exact source EID allowlist, and report-to node allowlist control generation. Static routes independently control dispatch. | Policy uses startup configuration and the source asserted by the bundle. Live MIB updates and authenticated source authorization remain unverified. |
| L6 `DTN.6.09130` report reason and subject identity | The encoder test checks reason 1, subject source EID and creation tuple, and the optional deletion timestamp against explicit CBOR bytes. | Evidence covers lifetime expiration and hop-limit deletion. The unsupported-block deletion path also produces reason 11. Reports for frames rejected before staging remain open. |

## Protocol specifications

| Reference | Evidence | Remaining gap |
| --- | --- | --- |
| [RFC 9171 §§4 and 5](https://www.rfc-editor.org/rfc/rfc9171.html#section-4) | The lab exchanges two-component IPN bundles with CRC-16 and CRC-32C. Tests verify CRC-32C corruption detection and preservation across custody and hop-count updates. The relay removes Previous Node, updates Bundle Age and Hop Count when present, and checks expiration at egress. | General endpoint support, broader reception profiles, unsupported-block reception status reports, and expiration throughout the bundle lifecycle remain open. The checksummed lab profile handles unsupported extension retention, removal, and deletion. |
| [RFC 9171 §§5.10 and 6.1.1](https://www.rfc-editor.org/rfc/rfc9171.html#section-5.10) | Expiration removes the pending wire bytes and preserves a compact custody record. Optional deletion reports cite lifetime expired and preserve the report-to endpoint. Acknowledged dispatch retires the queued report. | Native tests cover report generation during recovery through legacy BPNode 2 and after live ingress through legacy BPNode 4. Both cases use the bounded lab routing and status policy. |
| [CCSDS 734.20-O-1, April 2025](https://ccsds.org/wp-content/uploads/gravity_forms/5-448e85c647331d9cbaf66c096458bdd5/2025/06/734x20o1.pdf) | The tested BPv7 framing, IPN addressing, extension processing, and expiration behaviors provide evidence toward selected Annex A PICS items. | A complete PICS needs deployment and protocol evidence, including the assigned IPN numbering plan and mandatory receive processing. The Orange Book leaves custody transfer to separate mechanisms. |
| [RFC 9172 §§3 and 5](https://www.rfc-editor.org/rfc/rfc9172.html#section-3) and [RFC 9173 §4](https://www.rfc-editor.org/rfc/rfc9173.html#section-4) | The Rust codec implements the single-target AES-256-GCM BCB lab policy. An independently encoded fixture exercises the RFC 9173 CRC-free target. Mixed native tests use the same CRC-free ciphertext profile; see [peer regression results](docs/peer-crc-interop.md). | The standalone BIB-HMAC-SHA-512 codec verifies the Appendix A.1 scope-zero MAC with a checksummed primary and matches the Appendix A.4 full-scope canonical input. The native BIB fixture covers two cFE tasks with a single payload target. The native combined fixture signs the payload, encrypts the payload and BIB with distinct nonces, and verifies both security layers before delivery. An independent Python peer exchanges the combined profile in both directions with native Rust cFE. Native legacy BPNode 2 forwarded the combined bundle byte for byte. In confidentiality-only mode the legacy security bridge accepted the single-BCB control and rejected the combined bundle without output. With integrity enabled, Rust and C exchanged combined fixtures and verified the original payload and primary fields. Both endpoints rejected wrong encryption and wrong integrity keys without releasing output. Broader policy and other targets remain open. See the native delivery cases below. |

## Reproducing the evidence

- Run the [native BIB fixture](examples/check_cfs_bib.sh) with a native core
  and matching cFE build flags for verified delivery and wrong-key rejection.
  Append `combined` to exercise BIB verification after BCB decryption,
  or `combined-reference` to exchange bundles with the Python peer.

- The [cryptographic boundary](CRYPTO_BOUNDARY.md) enforces opaque key roles. Mission provisioning and hardware validation remain open.

Run `cargo test --locked --workspace --all-targets` for codec, expiration, custody,
  report retry, and controlled two-hop receipt.
- Run the [five-node native harness](examples/check_bpsec_five_node.sh) in
  `rust-relay` and `restart-rust-relay` modes for the mixed custody path.
- Run the [native legacy relay probe](examples/check_bpnode_relay.sh) for
  onward report forwarding. Use the optional core and cFE flags arguments
  to run the Rust peer inside a native cFE task. Append `expiration-report`
  for native recovery and delivery, or `ingress-expiration-report` for live
  ingress and onward delivery. Use `hop-limit-report` for hop-limit deletion or `reception-report` for malformed and unsupported reception followed by valid data. Append `combined` for combined-profile transit and the legacy endpoint policy comparison.

The combined-profile legacy run used the native lab checkout at `a091313`.
The isolated TCPCL run forwarded the exact wire bytes. Earlier multi-transfer
runs also showed an egress timeout and an upstream connection close, so they
do not establish repeated-transfer reliability.

The ingress expiration and generation allowlist changes extend the evidence
from the baseline commit above. The native report tests and exact source-EID allowlist extend the evidence further.

## Nonfragmented receive and forward checks at f2db180

The independent CBOR vectors in `tests/bpv7_receive_vectors.rs` cover the
same IPN endpoints and payload with two canonical block encodings. The
checks are scoped to these wire profiles and do not complete the Annex A PICS.

| Check | Observed result |
| --- | --- |
| RFC 9171 §§4.2.1 and 4.3.2, mixed block CRC types | The lab decoder accepts a CRC-16 primary and CRC-32C payload in the same bundle and recovers the exact source, destination, and payload. |
| RFC 9171 §§4.2.1 and 4.3.2, CRC type zero on a payload with a checksummed primary | Both the two-block decoder and the legacy lab decoder accept the independent CRC-free payload vector. |
| RFC 9171 §5.6, forwarding a valid bundle following rejected ingress | The native Rust cFE relay completed a CRC-32C custody transfer through legacy BPNode 4 after the existing reception probe's two rejected inputs. The probe uses the lab custody and security profiles. |

Run the independent vectors with
`cargo test --locked --test bpv7_receive_vectors`. Run the native path
with the `reception-report` mode of `examples/check_bpnode_relay.sh`.

A second native run sent two otherwise identical plain bundles with a current
DTN timestamp. Both passed wire parsing and stopped at the lab custody check
(`missing custody block`), regardless of whether the payload carried a CRC.
The subsequent protected custody control reached the downstream peer through
legacy BPNode 4 with its payload intact. TCPCL transfer acknowledgment did
not imply custody acceptance. General plain BPv7 forwarding needs a separate
admission path from the lab's protected custody profile.

The opt-in plain forwarding mode now accepts the two CRC variants on the
native cFE relay. A Python loopback peer encoded the fixtures independently
and confirmed byte-for-byte egress and final acknowledgment ordering. This
test used the directly connected node 40 identity and a two-block IPN bundle.

The native plain forwarding regression in `examples/check_plain_cfs.py`
uses independent Python TCPCL peers and CBOR wire fixtures. It verifies a
zero creation timestamp with Bundle Age, a Hop Count increment, valid
CRC-16 and CRC-32C on the rewritten blocks, and an unchanged CRC-free
payload. It also verifies that expiration and hop-limit rejection produce
neither a downstream transfer nor a final upstream acknowledgment.

The plain relay also accepts CRC type zero on Bundle Age and Hop Count.
The native regression checks that both rewritten blocks retain CRC type
zero and that the original payload arrives intact.

### Shared native C and Rust unknown-extension matrix

The fixture generator uses the same nonfragmented type-192 extension,
payload, and CRC construction for both implementations. Destination EIDs
follow each relay's native lab route (`ipn:40.1` for Rust and `ipn:50.1`
for C BPNode 4). The test decodes the downstream bundle to distinguish
preservation from block removal and records the final TCPCL receipt
acknowledgment separately. See the README for the reproducible command.

All 24 native cases passed. For each CRC type, both implementations
preserved the unflagged extension and forwarded without the extension
when discard alone was set. Delete alone or together with discard
produced no downstream transfer during the observation window. C sent
the final TCPCL receipt acknowledgment on these delete cases, while
Rust's plain relay withheld it under its downstream-acknowledgment policy.

### Mixed C-to-Rust plain application delivery

The independent two-block fixture has a CRC-16 primary and a CRC-free
payload. C BPNode 4 forwarded it to the Rust cFE task at `ipn:50.1`.
The task completed successfully and the application output file contained
the exact fixture payload. This exercises delivery in addition to TCPCL
receipt. The reverse test used the Rust plain relay and the opt-in C BPNode 5
sink. Its captured application receipt matched the input video record
byte for byte. Both tests used CRC-free payload blocks.

### Mixed C and Rust combined application delivery

The independent native harness completed six cases. A C-protected bundle
transited C BPNode 4 and delivered its exact payload to the Rust cFE
application. A Rust-protected bundle delivered its exact application record
to C BPNode 5. Wrong integrity and wrong encryption keys each caused
an explicit endpoint rejection and no application output, in both directions.
The fixture senders use the C bridge and Rust executable, respectively.

### Full five-node combined Rust source to C sink

The native Rust application source sealed its two staged video records with
combined BIB and BCB protection. Native C BPNode instances 2 through 4
forwarded them to C node 5. The resulting segment matched the source byte
for byte. In a second run, restarting node 5 after its first durable receipt
preserved the receipt hash and produced the exact output. With a wrong
destination encryption key, both source transfers completed at the TCPCL
layer and the sink rejected both without application receipts or video.

The two-block Rust combined profile does not yet cover the custody
extension. These scenarios exercise the destination restart rather than
custody recovery at an intermediate relay. The native C video source adds Bundle Age and custody before protection.
A reverse-path native test forwarded a C-generated combined bundle through
C nodes 2–4 to the Rust cFE sink. The sink validated the actual security
block numbers, accepted the nonfragmentation flag, applied the Bundle Age
lifetime check for the zero creation timestamp, and assembled the complete
video. The native test sent two segments split across five data records
and a completion marker, and the reconstructed video matched byte for byte.
The Rust sink journals authenticated video records before TCPCL acknowledgment.
A native allocator-7 test killed the sink after its first acknowledgment,
restarted it with the same journal, completed the exact output, and replayed
the final record on a third contact. Destination BP custody signaling remains open.

The same full C-to-Rust test passed with C relay 3 restarted. All six
combined-protected records were custodial in SQLite with egress disabled.
The same count survived process shutdown. After restart, the Rust sink
assembled the exact video and the intermediate C relay released all six
custodial records. This test uses a C intermediate relay and a Rust
application sink.

Rust relay admission now validates the lab's combined security layout
before accepting custody. The relay leaves the authenticated bytes intact
and rewrites the hop-local custody block and Bundle Age. The fixture
`tests/fixtures/combined-c-bpnode-custody.cbor` was sealed by the C BSL
bridge with disposable keys. The Rust store regression reopens its saved
record, verifies the forwarded ciphertext at the endpoint, and closes
custody on a matching downstream signal.

In the native test, Rust relay 3 recovered and closed the first pending
combined bundle after process restart. A subsequent legacy upstream
contact closed before the full video completed. At that stage, the C-to-Rust run with a C intermediate relay was the
only complete native restart result. The later Rust relay results follow.

The Rust relay uses a bounded TCPCL inbox while returning upstream
custody signals. The transport regression verifies a peer transfer that
starts before the reply acknowledgment and finishes afterward. In the
native restart test with the upstream custody checkpoint, Rust node 3
recovered and closed the first bundle and closed one additional bundle
after reopening the contact. The next upstream custody reply hit a
broken pipe before the complete video arrived.

The Rust relay indexes pending and accepted records by upstream custody
identity. An exact retransmission reuses its existing downstream
assignment. A conflicting retransmission fails before an ordinal can be
allocated. On a bounded contact reopen, a failed custody reply is sent
again using the persisted assignment. The native run observed a broken
pipe on reply 2, reopened the TCPCL contact and released that record
after downstream acceptance. The store regression covers both persisted
pending and already accepted retries.

The full native Rust-relay restart run subsequently passed. It restarted
C node 2 and Rust node 3 from their existing stores, reopened the legacy
TCPCL contact on a receive deadline, and finished with six accepted Rust
records and an empty pending queue. The Rust application output matched
both source segments byte for byte.

A separate five-node run restarted only Rust node 3. The original C
node 2 process remained running throughout. The first attempt exhausted
a run-wide reconnect budget after four downstream acceptances. Resetting
the budget after each completed downstream custody transfer allowed the
remaining bundles to progress. The final run recorded all six downstream
acceptances, emptied the pending queue, and produced identical video.

### Allocator-aware IPN wire decoding

Rust and C normalize an explicit allocator, node, and service array to
the packed fully qualified node and service identity. Rust's independent
decoder fixture verifies allocator 7 in both encodings and rejects an
explicit allocator wider than 32 bits. The mixed native plain-delivery
fixture uses an explicit allocator of zero in the three primary endpoint
fields. C-to-Rust and Rust-to-C each delivered the exact CRC-free payload.
The native test covers routing under the default allocator. A Rust regression
test signs and verifies a mixed-form primary containing allocator 7, rejects
substitution of an equivalent packed endpoint after signing, and checks
byte-for-byte recovery under combined BIB and BCB protection. The native
combined-delivery fixture (`examples/check_combined_delivery.py --explicit-ipn`)
also verifies preservation of all three explicit allocator-zero endpoint fields.
The C security bridge and Rust codec each produced a protected bundle that the
opposite native sink authenticated and delivered. Both sinks rejected mismatched
integrity and encryption keys without writing application output. The native Rust plain relay forwards both encodings of
`ipn:7.40.1` over its configured TCPCL contact. With the same route it rejects
`ipn:0.40.1` before forwarding or acknowledging the transfer. Native C node 4 also forwarded both encodings of
`ipn:7.50.1` to C plain sink 5, which persisted the exact application record.
The combined BIB/BCB fixture also checks protected delivery to `ipn:7.50.1`
in both directions and both wire forms. Each native sink delivered the exact
payload with matching policy and keys. Wrong integrity keys, wrong encryption
keys, and an allocator-zero sink with correct keys each produced an explicit
rejection without application output.

The five-node combined-security video fixture also passed with destination
`ipn:7.50.1`. C node 3 retained all six bundles with its outgoing contact
disabled, recovered them after restart, and released custody. The Rust sink
authenticated the bundles and assembled both fixture segments byte for byte.
To repeat this case, set `BPNODE_DEMO_PROTECTED_DEST_ALLOCATOR=7` and
`RUST_BPSEC_PROTECTED_DEST_ALLOCATOR=7` in the environment and run
`examples/check_c_source_combined.py` with the usual stage, C checkout,
build directory, and port base, followed by `--restart-relay`.

Reference: [RFC 9758 sections 6.1–6.4](https://www.rfc-editor.org/rfc/rfc9758.html#section-6.1).

## Destination custody traceability

Sources are the supplied NASA DIG Preliminary Release 3 documents, L4 PDF page 25 and L5 PDF pages 26–27. Page numbers count from the beginning of each PDF. The obligations below are paraphrased. The five-node lab uses node 5 as destination and node 4 as its immediately preceding provider node.

| DIG item and allocation | Existing evidence | Outstanding verification |
| --- | --- | --- |
| DTN.4.00250 · destination assumes indicated custody · parent DTN.3.00010 | C delivered all payload bytes and drained custody at every node in three patched runs. Rust journaled accepted video records and recovered after a destination process restart. Both provide partial evidence. | Exercise indicated and unindicated custody separately. Interrupt the destination after acceptance and verify durable ownership and recovery for the same bundle identity. |
| DTN.4.00260 · destination returns success to the configured provider · parents DTN.3.00010 and DTN.3.00130 | The C aggregate drain check observes the eventual outcome. Rust video recovery verifies transport acknowledgment. Rust destination BP success signaling remains open. | Capture node 5’s BP custody signal at node 4. Check destination, accepted sequence and disposition. Lose the first reply, replay the bundle, and verify one application delivery and eventual release at node 4. |
| DTN.5.00390 · custody signal generation and receipt · includes DTN.4.00250 as a parent | C storage recovery regression checks encoded sequence collections. The queue-failure regression checks retention of the open signal. | Correlate a captured destination signal with the specific incoming custody identity and forwarding peer in both deployments. |
| DTN.5.00400 · initialize a signal for a new forwarding peer on acceptance · includes DTN.4.00250 as a parent | C uses peer and sequence identity to select an open signal. Destination-role coverage with two forwarding peers is unverified. | Submit indicated bundles from two peers and decode each reply. Verify that each peer receives only its own accepted identities. |
| DTN.5.00410 · initialize a signal for a new forwarding peer on refusal · includes DTN.4.00250 as a parent | C exercises refusal collections in its sender regression. Destination refusal and reason-code interoperability are unverified. | Cause a supported refusal with no open signal for the peer. Check peer, reason, sequence and absence of success acknowledgment. |

Evidence anchors are the [C integration test](https://github.com/banderson777/bpsec-bplib-integration/blob/fba13de/integration/storage_recovery_regression.c), [C custody implementation](https://github.com/banderson777/bplib/blob/a3b99575/bpa/ct/src/bplib_ct_ccs.c), and Rust destination restart fixture at revision `b347e13801bebfbd209663ba360056894ce252c9` in `examples/check_video_sink_restart.py`. The three C load trials used a locally instrumented deployment. The integration revision identifies the committed regression and its pinned library.

### Custody and delivery recovery review, December 2, 2026

The C custody admission regression injects failure when adding an acceptance to a custody signal after storage commits. It exercises the public signaling function twice, verifies that the durable bundle is counted once, and repeats delivery completion to check that the count remains zero. This covers local bookkeeping. The on-wire destination signal and lost-reply checks above remain open.

The Rust plain sink stages and syncs a private file, publishes it with a no-replace hard link, and syncs the containing directory. Its regression exercises interrupted staging, identical replay and conflicting output. A process crash may leave a private staging file. The Rust relay now validates accepted records one at a time during startup and retains their sequence numbers for consistency checks. Historical disk use and restart scan time still grow with retained records.

Validation on the local changes passed 39 C integration tests and 61 Rust all-target tests. These tests use the lab configuration. Physical power interruption and peak resident memory under a mission-sized backlog remain unmeasured.
