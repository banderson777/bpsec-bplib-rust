# C and Rust BPNode and BPLib parity

The comparison uses the C BPNode mission dispatcher and the BPLib sources
vendored by the native integration build. The Rust comparison covers the native
BPNode shim, the Rust library, and the separate host and relay examples. A
capability exercised by an example still needs verification in BPNode itself.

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
and a length of 1 through 65,536 bytes for new TCPCL sessions. As in C,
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
| Contacts and routing | Runtime provisioning beyond two preconfigured outbound slots, inbound lifecycle, complete route-pattern matching and channel statistics. Verify forwarding and custody at each transition, including contact loss and restart. |
| Mission configuration | Equivalent C mission table schemas and update rules, source and node policy configuration, and table reload and persistence. Compare valid and invalid update vectors on both builds. |
| Accounting | Complete Node MIB fields and reset selectors, source MIB data, report counters, storage and application statistics, and time recovery. Compare packet fields and counter transitions on the same workload. |
| Storage | C storage-set selection and limits, cleanup and retention semantics, and recovery across the supported C storage modes. Compare full queues, quota boundaries, retry, exhaustion, cleanup, and restart outcomes. |
| Custody | Native Rust supports protected local custody dispositions and retains bundles with an assigned local custody block until matching CCS or expiration. Opt-in native protected transit supports downstream assignment and separate TCPCL custody signals. Live mixed-node verification and general custody profiles remain open. |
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

Native protected local delivery can opt into legacy CCS acceptance with
`RUST_BPNODE_ACCEPT_LOCAL_CUSTODY=1`. Configure the existing inbound BCB key,
a TCPCL egress worker, and an alternate return route to the expected ingress
peer's administrative IPN EID. The bundle must target local service 1. The
alternate contact must be open for transmission. The inbox commits the
authenticated payload and stages its CCS in one SQLite transaction before
sending the final TCPCL acknowledgment. TCPCL retries before the CCS is sent
preserve one staged acceptance. This profile uses the existing 60-second
CCS lifetime and separate outbound TCPCL sessions for return traffic.

If the upstream retries after the 60-second CCS lifetime, the inbox can
stage a fresh acceptance with a new administrative creation time while
the subject is still valid. The replay identity prevents redelivery of the
application payload. The acceptance window survives a restart.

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
legacy CCS from the configured downstream administrative EID must accept
the matching custody sequence before egress releases the payload. Refusal,
unrelated signals, and a lost reply leave it queued. Bundle lifetime
expiration continues to retire pending payloads independently. This path
requires a trusted contact and a preassigned local custody block. The opt-in transit profile supplies that assignment and allows signals on
separate sessions. Mixed C live validation remains open.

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
Exact upstream retries are supported in this native profile. Changes to
mutable upstream blocks, additional native refusal causes, and a live C to
Rust to C run with protected custody traffic still require verification.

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
