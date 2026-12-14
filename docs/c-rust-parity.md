# C and Rust BPNode and BPLib parity

The comparison uses the C BPNode mission dispatcher and the BPLib sources
vendored by the native integration build. The Rust comparison covers the native
BPNode shim, the Rust library, and the separate host and relay examples. A
capability exercised by an example still needs verification in BPNode itself.

See the [mixed C and Rust trials](validation/2026-12-12-c-interop/README.md) for the original findings. The [custody rerun](validation/2026-12-12-c-interop/recovery.md) covers updated C CCS decoding and Rust retry recognition.

## Remaining BPNode commands

| Area | Commands absent from the Rust flight dispatcher |
| --- | --- |
| Applications | Add All Applications, Start All Applications, Add Application, Remove Application, Set Registration State, Start Application, Stop Application |
| Counter and MIB operations | Reset Source Counters, Add MIB Array Key, Set MIB Item |
| Storage | Clean Storage |
| Housekeeping | Send Source MIB Config, Send Source MIB Counters, Send Storage, Send Node MIB Reports |

Remove MIB Array Key and Add and Remove Storage Allocation are accepted
compatibility no-ops in both flight command paths. Rust logs those directives
through the cFS system log. C issues BPLib events. Command event IDs and
diagnostics still require a separate comparison.

Reset Error Counters validates the C source MIB index range and clears the
rejected-directive and bundle generation rejection totals. Source MIB counters and the other C error totals
remain unimplemented in Rust. The native smoke test checks the index boundary,
malformed packet rejection, and directive accounting. It also verifies that
a valid error reset clears generation failures while preserving ADU receipt
counts and that an invalid index leaves generation failures intact.

Clean Storage uses SQLite VACUUM in both implementations. Rust compacts each
existing inbound and outbound queue and rejects the directive if either
compaction fails. Pending payloads and replay history survive compaction.

Storage housekeeping reports queued bundle volume in decimal kilobytes,
including pending handoffs, and SQLite database page bytes converted to decimal
kilobytes. C memory-pool statistics remain zero in the Rust packet because
the equivalent pool is absent.

Node MIB configuration housekeeping reports the active route table's local
IPN administrative endpoint and mission time fields. Under native TCPCL,
maximum bundle length reports the receive limit shared by session negotiation
and parsing. Set MIB Item accepts a matching local administrative EID pattern
and a length of 1 through 10,485,760 bytes for new TCPCL sessions. As in C,
two-component IPN patterns require both allocator bounds to be zero. This runtime
setting resets on app restart. Other policy entries are zero-filled pending implementation.

Node MIB Reports housekeeping publishes retained bundle count and mission time.
Pending handoffs count as stored rows. Replay-only records are excluded.
The uptime field uses elapsed monotonic milliseconds, matching the C calculation. Rust saturates at the mission field width. The startup count advances in the
outbound SQLite store on app initialization and survives reopen and compaction.
The native smoke restarts cFS against the same databases and checks that the
startup counter advances from one to two in the Software Bus packet.
Recovery of C-style boot-era clock correlation history remains open. Node MIB Reports includes local ADU admission and delivery bits and bundles per second over
the interval since the previous report. Bundle transport rates,
custody counts, and capacity remain open. The C baseline leaves the active
endpoint list unused.

## Remaining or partially verified capabilities

| Area | Gap and verification required |
| --- | --- |
| Application channels | Runtime registration, active and passive behavior, channel lifecycle, binding and dispatch across all configured services. Exercise native commands and exact Software Bus delivery for every state. |
| Contacts and routing | Runtime changes to the neighbor catalog, contact capacity accounting under concurrent load, inbound lifecycle, complete route-pattern matching and channel statistics. Verify forwarding and custody at each transition, including contact loss and restart. |
| Mission configuration | Equivalent C mission table schemas and update rules, source and node policy configuration, and table reload and persistence. Compare valid and invalid update vectors on both builds. |
| Accounting | Complete Node MIB fields and reset selectors, source MIB data, report counters, storage and application statistics, and time recovery. Compare packet fields and counter transitions on the same workload. |
| Storage | C storage-set selection and limits, cleanup and retention semantics, and recovery across the supported C storage modes. Compare full queues, quota boundaries, retry, exhaustion, cleanup, and restart outcomes. |
| Custody | Native Rust supports protected local custody dispositions and retains bundles with an assigned local custody block until matching CCS or expiration. Opt-in native protected transit supports downstream assignment and separate TCPCL custody signals. The five-node mixed path has been exercised with both numeric CCS layouts. General custody profiles remain open. |
| Bundle processing | Compare endpoint and block profiles, policy outcomes, status and compressed reports, lifetime, hop count, and unknown-block handling across native ingress, transit, and delivery. Fragmentation remains deferred. |
| Convergence layers | Compare the full C contact configuration and session behavior with Rust's bounded lab TCPCL sessions. Verify persistent duplex traffic, reconnection, and sustained mixed-node workloads. |
| Security integration | Compare supported BIB and BCB contexts, endpoint and relay policy, combined protection, and key configuration across native deployment paths. Use shared positive and negative vectors. |
| Platform and library interfaces | Map C public APIs and platform callbacks for memory, time, events, queues, storage, and flight integration. Verify behavioral contracts and resource limits before claiming library equivalence. |

The native smoke test validates compatible command layouts, directive counts,
contact states and destinations, route activation, and Software Bus delivery.
The native smoke verifies exact Software Bus delivery of a packet with a
1,100-byte payload. Both admission and delivery use the mission message limit.
Protocol and persistence tests cover individual Rust modules. Full parity also
requires running equivalent inputs against both implementations and comparing
observable outputs and recovery behavior.

Node MIB counters distinguish ADUs received from bundles generated successfully
or rejected during admission. The native smoke checks both outcomes and the
bundle-counter reset, including a restart run with an invalid admission lifetime.

Local delivery increments both the delivered ADU and delivered bundle counters,
as in C. The native smoke verifies that an individual bundle-delivered reset
leaves delivered ADUs intact and the bundle-counter reset clears both.

Node MIB Reports also publishes acknowledged bundle egress bits and bundles per
second. The byte count reflects the transmitted BP wire image, excluding host
transfer IDs. The native smoke checks the active and idle intervals. C counts
successful CLA egress, while Rust uses acknowledgment and local queue release.

Native ingress counts complete bundle admission decisions before transport
acknowledgment, excluding host transfer IDs. Accepted bundles feed the receive
rate and cumulative count. Complete transfers refused during admission feed
the rejection rate. Framing and session failures have no complete BP unit to
count. The native smoke verifies receive counts and independent reset.

Run the legacy-source smoke script with `RUST_BPNODE_SMOKE_REJECTION=1` to
verify the TCPCL rejection path independently of legacy delivery. The probe
checks the session identity and submits complete transfers that admission
rejects. The native Software Bus test checks both rejection rates, unchanged
accepted ingress, and zero rejection rates in the next interval.

The live legacy-source smoke waits for Rust housekeeping before starting
traffic. After exact Software Bus delivery it checks that Rust retains one
replay identity and no pending payload. In rejection mode it checks that
the inbox contains neither an identity nor a pending payload.

The Rust-to-C native smoke starts the Rust sender before the legacy sink.
It verifies a failed contact preserves the exact outbound frame, then starts
the C node and checks that TCPCL acknowledgment releases the queued payload
and that the C output matches the original bytes.

The native transit smoke restarts the Rust relay with the C sink offline.
It verifies that the outbound wire bytes survive restart, that a replay
receives a TCPCL acknowledgment and leaves one queued copy, and that the
C sink receives the exact payload while both Rust queues release it.

After the C sink acknowledges delivery, the transit smoke takes the sink
offline and replays the same bundle before and after another relay restart.
Both TCPCL transfers must be acknowledged while the inbox and outbox each
retain one replay identity and no pending payload.

The same scenario then sends a distinct second segment with the sink still
offline. The relay acknowledges and queues the new wire image. After the
C sink restarts, the test compares both output segments byte for byte and
verifies both replay identities remain in each Rust queue with no pending
payloads.

Native C and Rust BPNode read `BPNODE_WORKER_SLEEP_MS` at startup and
default to 1 ms. A value of 0 disables worker pacing. C accepts the full
unsigned 32-bit OSAL millisecond range and paces child work cycles using
bounded slices so shutdown stays responsive. Rust uses the same unsigned 32-bit range and at most 100 ms per wait
slice for ingress and egress polling. A stop signal wakes the Rust workers
immediately. Invalid settings fail startup. Protocol deadlines are
configured independently.

Native protected local delivery can opt into CCS acceptance with
`RUST_BPNODE_ACCEPT_LOCAL_CUSTODY=1`. Configure the existing inbound BCB key,
a TCPCL egress worker, and an alternate return route to the expected ingress
peer's administrative IPN EID. The bundle must target local service 1. The
alternate contact must be open for transmission. The inbox commits the
authenticated payload and stages its CCS in one SQLite transaction before
sending the final TCPCL acknowledgment. TCPCL retries before the CCS is sent
preserve one staged acceptance. This profile uses the existing 60-second
CCS lifetime and separate outbound TCPCL sessions for return traffic.

After the signal handoff, another valid upstream retry stages a fresh acceptance,
even inside the 60-second CCS lifetime. The durable replay identity prevents
a second delivery. Pending signals for the same acceptance coalesce before
handoff. CCSDS sequence collections are the native default. Use the legacy
wire setting with an explicit peer EID only for older C contacts. See the
[profile matrix](standards-profiles.md) for tested configurations.

The opt-in native protected transit profile below implements custody rewriting and downstream retention. The local custody
restart test uses the production stores and codec. C peer receipt of the CCS
requires a separate live interoperability run.

The Rust CCS codec can encode a legacy refusal using BPLib's disposition
value of -1. The relay-store regression verifies a decoded refusal leaves
the pending protected frame intact across restart and a later matching
acceptance releases it. With local custody enabled, native BPNode stages a refusal for an expired
authenticated request with a valid return route and rejects the TCPCL
transfer. The payload is never queued. A duplicate request within the
signal lifetime preserves one staged refusal, and an expired replay of
a previously accepted payload cannot reverse that acceptance. Other
refusal causes and live C peer handling remain open.

The native local custody TCPCL regression exercises protected acceptance,
expired authenticated refusal, a custodian EID mismatch, and a BCB
authentication failure over loopback sessions. It checks the transfer
acknowledgment outcome, the local delivery queue, and the decoded staged
CCS. It uses a Rust TCPCL peer.

The live endpoint smoke (`examples/check_bpnode_endpoints.sh`) sends Rust
CCS refusal and acceptance over the native C source's existing duplex TCPCL
contact. It reads the C storage database to verify that the first queued
bundle remains pending after refusal and leaves pending custody after
acceptance. The fixture uses the Rust codec and duplex TCPCL probe. Native
Rust BPNode's separate outbound CCS return route is a different path.

Native TCPCL egress retains a queued bundle with a locally assigned custody
block after the transfer acknowledgment. On the same session, a current
CCS in the configured peer format from the downstream administrative EID must accept
the matching custody sequence before egress releases the payload. Refusal,
unrelated signals, and a lost reply leave it queued. Bundle lifetime
expiration continues to retire pending payloads independently. This path
requires a trusted contact and a preassigned local custody block. The opt-in transit profile supplies that assignment and allows signals on
separate sessions. The mixed C tests below cover the duplex reply path.

Set `RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY=1` for protected keyless transit
on trusted contacts. Configure `RUST_BPNODE_RELAY_NODE` for the transit
destination, the primary TCPCL peer for downstream traffic,
`RUST_BPNODE_TCPCL_IN_PEER_EID` for the upstream peer, and either the alternate
TCPCL route back to the upstream administrative EID or duplex replies. Leave the inbound
BCB key unset at the relay. The downstream endpoint remains responsible
for authenticating the protected payload. Upstream and downstream TCPCL
identities must differ. The relay durably stages a rewritten transit
bundle and upstream acceptance in one SQLite transaction before TCPCL ACK.
Downstream CCS can arrive on the egress session or in a separate session
advertising the configured primary peer's EID. The separate path accepts
CCS only and applies matching acceptance to the configured transit route.

The regression reopens both SQLite stores, verifies a stable assignment and
unchanged endpoint authentication after rewriting, and checks that refusal,
wrong-peer CCS, and duplicate acceptance produce the correct queue outcomes.
A keyless upstream retry may advance Bundle Age. The relay checks the original
receipt deadline, requires nondecreasing age and verifies the original frame
digest after restoring just the age and its CRC. Other changes to mutable
blocks and additional native refusal causes remain outside this profile.

For a C upstream peer that expects a reply on its existing contact, set
`RUST_BPNODE_TRANSIT_DUPLEX_CCS=1` on the Rust relay. It replies after the
transit record commits, and commits concurrent inbound data before
acknowledging it. If the upstream retries after contact loss, the durable
transit identity lets the relay regenerate the acceptance. The downstream
signal's Bundle Age supplies its lifetime clock when the C peer uses a
zero creation timestamp. A missing or malformed Bundle Age still causes
a clockless signal to be rejected.

A live protected C source → native Rust relay → C sink run with duplex
upstream replies delivered the exact payload and left zero pending
custody records at the source and relay. The relay retained both replay
identities for the data and end-of-stream bundles.

Set `RUST_BPNODE_TRANSIT_RETRY_BCB_KEY_FILE` to a binary 32-byte lab BCB
key only when the relay is authorized to decrypt transit bundles. The relay
uses it to authenticate retransmissions and store a fingerprint alongside
the original custody record. A fresh IV can then match an existing
assignment even after a restart. The original protected frame remains
the one forwarded. Bundle Age may change on timestamped bundles, whose
expiration is driven by their creation time. Clockless Bundle Age and Hop
Count must match the original authenticated metadata. Keyless contacts use
the age-only exception above and require unchanged ciphertext. Changed authenticated data or expired
subjects fail admission.

The restart regression discards the first generated acceptance, reopens
the inbox, and submits a new BCB encryption of the same bundle. It checks
that acceptance is regenerated, the forwarding record is unique, and the
receipt baseline survives the handoff. The live source restart below covers recovery from an upstream storage refusal. Re-encryption at the immediately adjacent C peer after a lost Rust acceptance is covered by the store-level regression.

## December 2026 native TCPCL and security regressions

A native Rust BPNode now admits a completed inbound application transfer on an outbound TCPCL connection before acknowledging its last segment. It applies the inbound peer, BCB key, report policy, and negotiated transfer limit. A valid custody acceptance from the configured downstream peer can also arrive while the original outbound segment awaits its ACK. The socket tests check persisted data before allowing that ACK to proceed.

For custodial sends, SQLite records the next eligible send time for each retained frame. Repeated refusals preserve that deadline. The worker selects the oldest eligible frame on each route and wakes a retained frame for expiration if its lifetime ends sooner. Existing databases acquire the retry table on open. Releasing the payload clears its retry row in the same SQLite update. The restart regression checks the exact eligibility boundary and cleanup.

The standalone BIB signer preserves the primary CRC and removes the target CRC. Full-scope HMAC fixtures cover CRC-16, CRC-32C and administrative primary flags, with expected digests independently calculated using Python. The report archive test verifies a signed status report. The BCB-only endpoint policy now supports four LUN/MOC pairs. Tests reuse one key across all four pairs to check that endpoint and security-source checks still enforce isolation. [RFC 9173 §3.8.1](https://www.rfc-editor.org/rfc/rfc9173.html#section-3.8.1)

### Reproduce the HDTN custody test

Run from the Rust repository on Linux with Cargo, a built C integration checkout (including native cFS and the BSL shared library), and a built HDTN checkout. Use a Python environment with the C integration test dependencies, including `cbor2` and `cryptography`. The HDTN example uses UDP loopback ports 4556 and 4558. The script builds the native Rust cFS module, starts the peers and runs the opt-in Cargo test.

```sh
cargo test --locked --all-targets --no-fail-fast
python3 examples/check_hdtn_custody.py "$C_INTEGRATION" "$C_INTEGRATION/build/native" "$HDTN_SOURCE_ROOT"
```

On Linux under WSL2 with HDTN `f92cec5`, live HDTN forwarded the C-generated combined BIB/BCB security blocks and inserted a Previous Node block. The test adapter assigned hop-local custody after HDTN egress. The keyless native Rust relay accepted both bundles upstream, replaced custody metadata and forwarded them over TCPCL. The destination verified both layers. It refused A twice, accepted B while A waited, then accepted the retried A. The final check found two replay identities, zero pending frames and zero retry rows.

The same test offers an intact BPLib type-13 custody block to HDTN. This HDTN revision assigns type 13 to its priority extension and logs a malformed BPv7 bundle. A deployment that requires BPLib custody across that hop needs an agreed wire profile or a custody-capable adapter. The adapter in this test is a fixture. HDTN did not accept upstream custody. [HDTN block type definitions](https://github.com/nasa/HDTN/blob/f92cec5cad507cb69a3a05188334ba29ffdbbf5e/common/bpcodec/include/codec/bpv7.h)

### Five-node source recovery and relay throughput

Run these commands from the Rust checkout on Linux. Use the Python environment and native C and HDTN builds described above. Set `C_BUILD` to the native C build directory containing `install/cpu1/core-cpu1`. The HDTN tests share UDP ports 4556 and 4558 and run sequentially. Each invocation creates a fresh evidence directory and prints its location. To keep results at a specific location, pass `--run-dir` with a new directory name.

```sh
python3 examples/check_five_node_source_restart.py "$C_INTEGRATION" "$C_BUILD" "$HDTN_SOURCE_ROOT"
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD"
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD" --rust-first
```

The restart test runs C nodes 1, 2, 3 and 5, Rust node 4 inside native cFE, and an HDTN transit station between nodes 2 and 3. It gates the feeder, kills the C source after C node 2 refuses storage, and checks that restart recovers the same two durable IDs with feeding still disabled. A second fault rejects the write to the Rust inbox. C node 3 must retain both subjects while the Rust stores have no admitted records or staged handoffs. Clearing the fault lets Rust take custody. The sink stays offline until Rust holds the data and EOF with all six extension blocks. The test checks the new custodian, upstream release, exactly one byte-verified delivery, one receipt and one completion event. After drain it checks every node, including the Rust retry and handoff tables. The endpoints use combined BIB/BCB, the Rust relay is keyless, and C peers require the legacy CCS encoding. The HDTN adapter carries custody across the station as described above.

The benchmark uses five native cFE processes on loopback. The same C implementations run the source, relay 2, relay 3 and destination in both arms. Relay 4 changes between C and Rust. It uses direct TCPCL connections, bypassing the HDTN station in both arms. The default burst is 16 segments cycling through 1, 256, 1,024 and 4,096 bytes, plus an EOF bundle. Both arms have a source custody window of 32, an eight-file feeder batch and a 30-second relay custody retry interval. The JSON records peak *sampled* outstanding custody, wall time from opening the gate to full drain, and the p95 time from that same gate to observing each file. With 16 segments the nearest-rank p95 is the last observed publication. The test verifies the exact file and receipt inventories, destination bytes, and durable custody release before reporting success. Use `--segments`, `--window`, `--batch`, and `--timeout` for a different workload.

Two fixes came from these tests. Native TCPCL egress spaces failed TCP connects per contact using a monotonic clock. Set `RUST_BPNODE_TCPCL_REDIAL_MS` to a positive 32-bit millisecond interval (default 1,000). A successful dial clears that contact's delay. The custody retry deadline and bundle lifetime remain independent. SQLite now orders eligible frames by the time they became eligible, using receipt time for first sends and the persisted retry deadline for repeats. A due EOF could previously be selected repeatedly while the destination still needed an unsent data segment to finish the file. A store-reopen regression exercises ordering across that boundary.

On December 10, 2026, the local WSL2 run used C integration `700058b`, HDTN `f92cec5` for the restart fixture, and a debug Rust cFS module. Each row below represents one independent burst on fresh databases. All four trials delivered 16/16 files (21,508 bytes) with zero outstanding custody on all five nodes.

| Execution order | Relay 4 | Gate to p95 publication | Gate to custody drain | Peak observed custody at relay 4 |
| --- | --- | ---: | ---: | ---: |
| C first | C | 2.50 s | 4.04 s | 17 |
| C first | Rust | 92.89 s | 111.75 s | 9 |
| Rust first | Rust | 60.89 s | 87.67 s | 15 |
| Rust first | C | 1.21 s | 3.07 s | 17 |

The mixed route drained more slowly in both orders. Those measurements used one TCPCL session per queued transfer. The C-first mixed run recorded 15 outbound connection resets and 15 refused connects. These observations motivate measuring time in TCPCL negotiation, transfers, and custody waits while testing session reuse. Four local trials do not establish the fraction of time attributable to any one of those stages, or a hardware capacity limit.

The ten-node capacity comparison remains separate. The C benchmark reads files in batches and limits outstanding source custody. Native Rust BPNode admits software-bus ADUs. A matched comparison needs a common source workload and measurements of offered load, admitted bundles, delivery and custody drain at the same window and batch size.


### Bounded TCPCL sessions

Graph-routed sources can reuse the negotiated session for preselected, locally originated custody subjects addressed to the same destination node and service. Each member must still pass the route, contact, capacity and custody checks. A different service remains queued. Static source routing keeps its single-offer behavior. See the [source ACK trace](validation/2026-12-11-source-ack/README.md) and [protected source retry rules](storage-and-transports.md#protected-source-retries).

The native relay can now send several eligible custodial bundles on its primary contact before receiving the first custody signal. Each transfer uses a distinct TCPCL transfer ID. Its transport ACK allows the next offer. A valid downstream custody acceptance releases the matching durable record and clears its retry deadline. Refusal, disconnection and expiry retain the existing custody rules. The alternate route and noncustodial sends still use one outgoing offer. Ingress keeps segmented transfer state across duplex replies and applies the same peer policy, negotiated size limits and durable admission checks to each transfer. The receiver also services transfers already underway while sending replies.

For [persistent duplex sessions](user-manual.md#persistent-duplex-custody), set `RUST_BPNODE_TCPCL_CUSTODY_WINDOW`. See the [C peer validation](validation/2026-12-12-c-interop/rolling.md).

For fixed sessions set `RUST_BPNODE_TCPCL_SESSION_BUNDLES` to a limit from 1 to 32. The application defaults to 1. A higher value is appropriate when the peer can handle multiple transfers on one session. The limit bounds the number of outgoing subjects held for correlation. Their payloads stay in SQLite. The existing `RUST_BPNODE_TCPCL_TIMEOUT_MS` covers the entire outgoing session, including negotiation and the final wait. In-flight work can finish while a contact closes to new offers. This mode does not provide an indefinitely open, idle TCPCL connection.

For passive contacts, `RUST_BPNODE_TCPCL_INGRESS_BUNDLES` and `RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS` override the shared limits independently. The [C contact study](validation/2026-12-12-c-interop/contact.md) tests both settings individually and together. The comparison accepts `--ingress-bundles` and `--ingress-timeout-ms` because it isolates the worker from inherited node configuration.

Run the benchmark on Linux with the native build described above. Each command runs the C and mixed routes. The benchmark enables timing on the Rust relay, uses a five-second session deadline and defaults to eight offers per session. Add `--rust-first` to reverse execution order.

```sh
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD" --session-bundles 1
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD" --session-bundles 32
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD" --segments 32 --session-bundles 32
python3 examples/compare_native_relay.py "$C_INTEGRATION" "$C_BUILD" --segments 4 --session-bundles 8 --drop-first-ccs
python3 examples/check_five_node_source_restart.py "$C_INTEGRATION" "$C_BUILD" "$HDTN_SOURCE_ROOT" --session-bundles 8
```

The following local WSL2 trials used the same C file feeder and sink, a source custody window of 32, eight files per tick and a 30-second custody retry. Every trial delivered all expected bytes and drained all five stores. The data-segment count excludes one additional EOF bundle. Ranges represent observed trials.

| Data segments | Rust offers per session | Rust gate to p95 publication | Rust gate to full drain | C gate to full drain |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 1, traced control | 60.43 s | 71.94 s | 3.27 s |
| 16 | 8 | 7.93–34.87 s | 10.09–40.51 s | 3.25–5.02 s |
| 16 | 32 | 4.44–4.53 s | 6.61–6.68 s | 3.46–4.83 s |
| 32 | 8 | 38.70 s | 44.67 s | 6.86 s |
| 32 | 32 | 35.65 s | 41.50 s | 5.87 s |
| 4, one sink custody signal deliberately dropped | 8 | 6.96 s | 32.99 s | 33.56 s |

In the traced 16-segment control, 18 successful negotiations took about 5 ms in total. Waiting for custody signals on successful reads took 36.77 s, and 16 further negotiations failed. With a limit of 32, a repeat delivered the 17 bundles over two successful sessions with 4.36 s of successful custody waits. In the 32-segment run, one bundle received a transport ACK, its session timed out waiting for custody, and Rust reoffered it 31.01 s later. A valid acceptance then released it. When the sink deliberately suppressed its first signal, Rust reoffered the affected subject 30.00 s later and both implementations drained. The trace establishes the elapsed retry interval. It does not identify where the signal for the unforced case was delayed.

The Rust log records `TCPCL_TIME` phase, outcome and elapsed microseconds. The `egress_ack` phase includes writes and any reverse transfers serviced before the transport ACK. The `egress_wait_ccs` phase measures subsequent reads while custody remains outstanding. A CCS can also arrive during the ACK phase. `TCPCL_CUSTODY` records the subject identity and microseconds since the first traced custody event. The benchmark saves phase totals, distinct offered subjects and repeat-offer gaps in `results.json`. These timings describe the relay's egress work. Gate-to-drain includes all five nodes.


### Concurrent native contacts

A native BPNode owns one sender per provisioned TCPCL contact. The primary sender selects destinations outside the alternate route. The alternate sender selects only its configured destination. Each has its own SQLite connection, retry loop and TCP redial state. A separate worker moves committed handoffs from the inbox to the outbox. It retires the exact version copied so a fresh custody signal committed during the copy remains queued. Custody acceptance, bundle expiration and the existing session deadlines still govern retention.

The listener runs a fixed pool for TCPCL or the host custody transport. Each worker services one complete session using a private SQLite connection. `RUST_BPNODE_INGRESS_WORKERS` accepts 1–32 and defaults to 4. Incoming connections wait in the OS listen backlog when all workers are busy. Size the pool for the expected concurrent sessions and available memory at the configured transfer MRU. Workers finish active exchanges under their existing I/O deadlines during shutdown.

This example uses two TCPCL upstream custodians, a primary destination at node 50 and an alternate destination at node 51. Set the three socket address variables to the deployment's listen and peer addresses.

```sh
export RUST_BPNODE_LISTEN="127.0.0.1:39040"
export RUST_BPNODE_PEER="127.0.0.1:39050"
export RUST_BPNODE_ALT_PEER="127.0.0.1:39051"
export RUST_BPNODE_INGRESS_WORKERS=4
export RUST_BPNODE_TCPCL_LOCAL_EID="ipn:40.0"
export RUST_BPNODE_TCPCL_IN_PEER_EID="ipn:10.0"
export RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS="ipn:11.0"
export RUST_BPNODE_TCPCL_PEER_EID="ipn:50.0"
export RUST_BPNODE_TCPCL_ALT_PEER_EID="ipn:51.0"
export RUST_BPNODE_RELAY_NODE=50
export RUST_BPNODE_ALT_NEXT_DESTINATION=51
export RUST_BPNODE_ALT_RELAY_NODE=51
export RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY=1
export RUST_BPNODE_TRANSIT_DUPLEX_CCS=1
```

Additional inbound EIDs are comma-separated. Admission checks the actual negotiated peer for each session. A peer claiming upstream custody must name itself in the custody block. Deployments requiring peer authentication should provision the mutual TLS credentials documented in the README. The alternate contact can continue carrying originated traffic and custody replies without granting it transit permission. To enable alternate transit, its relay destination must match its configured route and differ from the primary destination. The two downstream peers must have distinct EIDs.

The regression uses protected bundles and controlled TCPCL peers on loopback. After one upstream session completes negotiation, the test holds it idle. A second upstream must receive custody acceptance before the first sends anything. A downstream peer transport-ACKs a bundle and withholds custody acceptance. The other downstream peer must decrypt and verify its exact payloads and clear their retry rows while the first bundle remains durable. The contacts exchange roles for the second round. An acceptance from the wrong route leaves the stalled bundle pending. Two concurrent submissions of an identical protected bundle get separate upstream acceptances and produce one downstream delivery. A peer outside the allowlist fails admission. The final checks require seven replay identities in each store, zero retained frames, zero retry rows and zero staged handoffs.

Run the default regression from the Rust checkout with Cargo. To exercise the loadable module inside native Linux cFE, set `C_BUILD` to the native C integration build directory and use the second invocation.

```sh
cargo test --locked --example cfs_bpnode_app concurrent_contacts

module_dir=$(mktemp -d)
make -f examples/Makefile.cfs cfs_bpnode_app \
  CFE_FLAGS="$C_BUILD/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make" \
  BPNODE_MODULE="$module_dir/rust_bpnode_app.so" \
  BPNODE_FLAGS="-DRUST_BPNODE_SOURCE=40 -DRUST_BPNODE_DEST=50 -DRUST_BPNODE_DELIVERY_MID=0x19F1"
BPNODE_TEST_NATIVE_CORE="$C_BUILD/install/cpu1/core-cpu1" \
BPNODE_TEST_NATIVE_MODULE="$module_dir/rust_bpnode_app.so" \
  cargo test --locked --example cfs_bpnode_app concurrent_contacts -- --nocapture
```

On December 11, 2026, ten consecutive native cFE runs on local WSL2 passed both stall directions and the duplicate and peer-isolation checks. The separate mixed five-node regression delivered all 32 data segments (43,016 bytes) and drained custody at all five nodes. The original two-contact fixture also runs alongside the [four-MOC timed-routing regression](native-routing.md). Five consecutive native cFE runs passed both fixtures after isolating each test host’s System V shared memory. The [optional contact graph regression](native-routing.md#optional-contact-graph-routing) adds two orbiters and verifies complete delivery and custody drain after an onward link is withdrawn.
