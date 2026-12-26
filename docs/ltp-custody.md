# Protected native Rust custody over LTP

The optional native cFE BPNode profile sends a protected BPv7 bundle in
one all-red LTP service 1 block. Each signed CCSDS Compressed Custody
Signal (CCS) travels in a **separate reverse LTP session**. Choose raw
UDP or EPP protocol ID 1 on the managed IPv4 network. Both switches
default off. Ordinary LTP with no security role retains its original
noncustodial behavior.

## Shared LTP contact scheduler

The `ltp` feature includes `contact::{Service, Heads, Policy}`. Keep
one Service per shared transmitter. Supply the head size in bytes of
each nonempty queue, including headers, in science / suit / command
order. Use zero for idle. Call select only when ready to transmit
one packet. Retain its updated debt and remove only the selected
head. Idle queues cannot bank credit. Weights 1–100 split the
unreserved portion. A command reservation of 0–95 percent adds
that share to the command class. Backlogged classes borrow unused
capacity. Each packet is nonpreemptive.

Run `cargo test --release --locked --no-default-features --features software,epp,ltp --lib contact::tests`.
The integration radio links the same Rust module via
`examples/support/contact_radio.rs` with a common Linux UDP gateway.
Use the integration driver to route RUST_BPNODE_PEER and, on a
transit worker, RUST_BPNODE_LTP_UPSTREAM_PEER to that gateway.
The listener, LTP engine IDs, AES keys and authenticated custody
peers stay unchanged. The radio services both directions including
control packets. The scheduler cannot guarantee delivery during
a contact gap. See the integration report docs/alma-rover-contact.md.

## Concurrent rover workers

Set `RUST_BPNODE_ROVER_FLOW` only in the protected LTP host profile.
The following three processes share ipn:20.0 and use separate engine
IDs, ports, working directories, databases and hop credentials. This
allows independent sender, receiver and transit work without a shared
writer lock. Do not combine the selector with `RUST_BPNODE_LUNAR_PAIR`.

| Flow | LTP role at rover | Source → destination | Relay setting |
| --- | --- | --- | --- |
| science | source | 20 → 50 | unset |
| command | destination | 50 → 20 | unset |
| suit | relay | 10 → 40 | 20 on all three peers |

Set the same flow on each remote worker with its corresponding role.
The suit relay accepts only upstream 10 and downstream 40, has both
hop BIB keys and no payload key. Use a separate AES key for each
application pair. All application EIDs use service 1, custody uses 0.
The source and delivery APIs take the actual configured node numbers.
The original lunar constructor still accepts only indices 1 through 4.
The rover constructor encodes the complete security source, including
MOC 50. The regression exercises wrong-direction and tampered bundles.

The integration driver `scripts/rover.py` supplies a real LTP transport
and independent file callbacks. It terminates and reopens only the
transit worker during a router restart. It does not actuate commands
or establish a common rate limiter across the three processes.

## Serial LTP senders

Each managed data or custody-response worker owns one `ltp::Outduct`.
It connects an ephemeral UDP socket to the configured peer on demand.
A successful exchange can reuse that socket and its source port on
the next block. Budget one live descriptor and the kernel's socket
buffers per active outduct, in addition to the listening sockets.
Do not use UDP port changes as a session delimiter. A restarted worker
or a failed exchange can still change ports.

Every block starts with fresh random session and checkpoint identifiers.
The sender checks the engine, session, report scope, checkpoint and
claims before returning the socket for reuse. Cancellation, timeout
or an I/O error drops the active socket. The raw sender also reuses
one segment buffer within a block. EPI 1 framing can still allocate.
The one-shot library entry points keep no socket between calls.
Neither a report nor a transport acknowledgment releases BP custody.
A managed link still needs a trusted network and authenticated custody
signals from the configured peer.

Run the following unit test for source-port continuity, distinct sessions,
a stale receiver cancellation and socket disposal on interruption.

```bash
cargo test --locked --no-default-features --features software,ltp --lib serial_sender_reuses_only_completed_socket
```

## Pace pipelined LTP launches

A source can issue independent sessions concurrently while spacing
their launches on a constrained contact. Set these variables on the
protected LTP source before startup. The example gives science traffic
a nominal 64,000 bits/s share of a 128,000 bits/s shared radio.

```bash
export RUST_BPNODE_LTP_TX_WINDOW=3
export RUST_BPNODE_LTP_TX_BPS=64000
```

The rate is optional. Omitting it preserves simultaneous launches.
It accepts a positive decimal u64 with a window of 2 through 8. The
window defaults to 1. Use automatic worker pacing and a custody retry
of at least 1,000 ms for the pipelined source. The receiver needs room
for active sessions including receipts waiting for ACKs.

The first staged offer can go out immediately. Within the same group
the next launch waits for the preceding protected image length in bits
divided by the rate, rounded up to a nanosecond. For example, 4,096
protected bytes take 512 ms at 64,000 bits/s. Budget for bundle overhead,
transport headers and contention when choosing a rate. This is launch
spacing within a group, not a radio-wide throughput cap. Individual
offers, retries, custody responses and relay traffic keep their previous
paths. Commands on another worker keep their own priority.

The sender drops the database write turn before waiting. Shutdown
interrupts the wait. If spacing would consume the remaining staged
retry budget, the sender stops submitting the group. The stored tail
remains available for retry. The sender checks the contact, lifetime
and protected offer again before dispatch. Neither the transport
deadlines nor signed custody rules change. A missing report still
causes an ordinary checkpoint retry.

Run the focused tests from the Rust root.

```bash
cargo test --locked --release --no-default-features --features software,epp,ltp \
    --example cfs_bpnode_app -- pipeline_pacing_limits pacing_cannot_authorize
cargo test --locked --release --no-default-features --features software,epp,ltp \
    --lib missing_report_repeats_the_checkpoint
```

The implementation, examples and tests are available under the
[Apache License, Version 2.0](../LICENSE) (SPDX `Apache-2.0`).
See [NOTICE](../NOTICE) for attribution.

## Ready groups at a protected LTP source

The default remains single-record admission. Set
`RUST_BPNODE_SQL_ADMIT_GROUP` to a decimal value from 1 to 64 on
the **source**. Set `RUST_BPNODE_SQL_RELEASE_GROUP` to 1 through 32
(default 32) to bound verified custody matches in one transaction.
These settings are independent of the receiving node's reply count
and wait. Do not set either source variable on the relay or destination.

A producer that already has data available can use the synchronous C
ABI below. The payloads and the descriptor array must remain valid
and immutable until the call returns.

```c
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { const uint8_t *data; size_t len; } SourceAdu;
extern bool RustBpNode_AdmitGroup(const SourceAdu *records, size_t count,
                                  uint64_t source, uint64_t destination);
```

One call admits a nonempty group no larger than the configured limit.
Use one application pair. Submit short final groups immediately. The
producer owns the input backlog and any collection deadline. The call
does not wait for more records. The existing single-ADU and identity
APIs still admit synchronously one at a time. The cFE subscriber must
explicitly supply a group to use the new interface. The file driver
does so when the configured limit exceeds one.

The node reserves descriptor and encoding workspace, verifies each
endpoint and protected length, allocates one contiguous sequence range
and commits its frames in one IMMEDIATE transaction. No network I/O or
payload encryption takes place under that transaction. A failed build,
insert or commit prevents publishing any success or waking the sender
for a partial batch. Budget the producer's buffers separately. A 64
record producer with 4 KiB per ADU holds 256 KiB plus headers before
the call. Limit the group if admission delays other outbox writers.

Each positive custody signal must first pass the existing full-scope BIB
and peer, lifetime and range checks. The source bounds the number of
matched subjects per release commit. A failure in a later chunk leaves
earlier durable releases intact. A repeated verified acceptance can
retire the remaining offers. A release cap does not enlarge a signed
response. The per-hop reply settings below control that separately.

Run `cargo test --release --locked --no-default-features --features software,epp,ltp --lib --example cfs_bpnode_app`
to test group size validation, source sequence rollback, uncheckpointed
WAL recovery after an interrupted group, and a failed middle release
chunk followed by authenticated-path matching tests.

## LTP dispatch and immediate custody release

The source still commits the complete offer, protected retry image
and timer before attempting dispatch. A signed acceptance can reach
the source before it publishes the dispatched peer. With exactly one
dispatch and no older published offer for that peer, the source checks
the staged peer, frame ID, digest, live payload and verified signal
under one IMMEDIATE transaction. A match releases directly using
the usual cleanup triggers. This saves inserting a peer and updating
a deadline just to delete both. A suppressed release fails the
transaction. A nonmatch publishes the offer normally.

Multiple dispatches and previously published offers use the ordered
batch path. Retry and staging statements are reused across that prefix.
An unchanged deadline skips the index update. Changes to deadlines,
release authority, and rollback remain atomic. A staged but unsent
suffix cannot be released by a response for the dispatched prefix.

Run `cargo test --locked --no-default-features --features software,epp,ltp --lib`
for the staged restart, deadline, wrong peer, wrong digest, nonmatching
signal, suppressed release and rollback tests. Run
`bash examples/check_sqlite_upgrade.sh` for the older writer's WAL.

## Queue page size and continuous forwarding

For new databases opened through `Store::open` in an LTP build with
`RUST_BPNODE_LTP_ROLE` set to source, relay or destination, the default
SQLite page size is **1,024 bytes** when no page cap is configured.
Smaller pages reduce the amount of metadata written on short, frequent
custody transactions. They can increase the number of reads and writes
per payload. Measure on the intended filesystem.

* Set `RUST_BPNODE_DB_CREATE_PAGE_BYTES` to `1024`, `2048` or `4096`
  to choose the creation size explicitly. This variable applies to
  process-configured stores, including other transports. Invalid values
  fail at open. Use the same settings on every writer.
* When `RUST_BPNODE_DB_MAX_PAGES` is set, the default stays with SQLite
  unless the new variable is also set. Budget main database bytes as
  page count times the **actual** page size, plus separate WAL and
  shared-memory space. Other roles and `Store::open_with_policy` keep
  the SQLite default in the absence of a process override. The explicit
  policy API ignores both environment settings.
* The hint only affects database creation. A restart retains the old
  file's page size. Inspect it with `PRAGMA page_size`. No conversion
  or VACUUM runs on startup. WAL and `synchronous=FULL` remain enabled.

The LTP receiver appends contiguous data directly. The first overlap
or gap creates the bounded coverage map and marks all previously
received bytes. Conflicting overlaps are rejected before any new
bytes are accepted. A complete block produces the single full-range
claim without a coverage scan. The admission callback still has to
succeed before the receiver sends a positive report.

Source sequence allocation reuses prepared statements in the existing
transaction. An initial build failure rolls back table creation and
reservation together. Signed custody processing reuses the decoded
destination within a single subject check. Each subject still has
to match the peer, administrator, scope and acceptance rules.

## Delivery and trust boundaries

* The [packet custody policy](epp-custody.md#what-a-custody-acceptance-means)
  also applies here. The source commits a peer-bound offer, retry time and
  exact AES-256-GCM protected image before transmitting. One complete
  encoded block must fit 17,000 bytes, including security and custody
  overhead. The source reserves 32 bytes for replacement at a relay.
  LTP segmentation does not fragment BP bundles.
* The relay checks endpoint and predecessor identities, structure and
  forwarding eligibility, commits its handoff and forwards ciphertext.
  Only the destination can verify and open the payload with the shared
  endpoint key. The relay relies on a trusted inbound link. Engine IDs,
  IP filters, LTP control packets and EPP headers provide no authentication.
  Protect the managed network, key files and plaintext databases separately.
* The receiving BPNode returns a full-scope HMAC-SHA-512 BIB on the CCS
  after durable acceptance. Link reception reports and report acknowledgments
  cannot release BP custody. The sender verifies the BIB, custodian, lifetime
  and range against its outstanding offers. A valid matching acceptance
  releases custody. Otherwise retention continues until acceptance or BP
  expiry. Local delivery to the Software Bus is a separate step.
* The receiver polls data and reverse CCS independently of the data sender.
  A separate return worker sends one CCS at a time. By default, up to 64
  waiting responses are charged to the node memory budget. When admission to this
  queue fails the receive loop stays available and withholds successful link
  completion. A renewed BP offer regenerates the response from durable state.
  An in-progress LTP session, queued CCS and receipt cache are volatile.
  Preserve the databases, WALs, identities, keys and route across restarts.
  Drain before changing transport or credentials.

## Pin the next custodian on a longer LTP route

A protected LTP relay normally forwards directly to the final node.
When another relay follows, set `RUST_BPNODE_LTP_DOWNSTREAM_NODE` to
that neighbor's IPN node number. For the route 10 → 20 → 30 → 40 → 50,
relay 30 uses RELAY_NODE 30, UPSTREAM_NODE 20 and DOWNSTREAM_NODE 40
with the LTP prefix. Its data peer and downstream BIB key must belong
to 40. Only that peer can acknowledge its offers. The application
destination stays ipn:50.1. The setting is rejected on other roles
and cannot point at the source, local relay or preceding custodian.
Drain before changing neighbors.

## Size the signed custody reply queue

Set `RUST_BPNODE_LTP_REPLY_QUEUE` on a protected LTP destination or
relay before starting BPNode. The value is the number of waiting
committed dispositions per upstream link, in addition to the group
the worker may be processing. The default is 64. Use decimal digits from 1 through
1024. To restore the previous eight-slot limit on a small node, run

```bash
export RUST_BPNODE_LTP_REPLY_QUEUE=8
```

Both LTP/UDP and LTP over EPP use this channel. The setting is rejected
on a source, with direct EPP, without a protected LTP role, or when
empty, signed, malformed or outside the range. The receiver logs its
effective slot count at startup. Restart to change it.

A larger channel absorbs a longer burst of offers while the return path
is busy. It also allocates more channel metadata up front. Each queued
response holds a transfer memory lease through its send attempt.
`RUST_BPNODE_MEMORY_BYTES` can independently limit admission. A full
channel immediately returns WouldBlock and drops the unsent response
and lease. The source must retain its offer until authenticated acceptance
or expiry. Neither a larger buffer nor a timeout authorizes release.
This option leaves the sender burst, LTP timers and SQLite durability
unchanged. Check blocked receives, retries and peak memory under the
intended traffic before sizing a small node.

## Aggregate committed custody responses

The signed response scheduler and tests are available under the
[Apache License, Version 2.0](../LICENSE) (SPDX `Apache-2.0`).
See [NOTICE](../NOTICE) for component attribution.

LTP destinations and relays can combine several acceptances in one
CCSDS type-13 administrative bundle. Keep the settings off sources.
The default sends each response individually. Example for a low-delay
link with a one-second custody retry timer on the preceding node

```bash
export RUST_BPNODE_LTP_REPLY_BATCH=8
export RUST_BPNODE_LTP_REPLY_WAIT_MS=25
```

* `RUST_BPNODE_LTP_REPLY_BATCH` accepts decimal integers from 1 through
  32. The default is 1. The cap matches the durable release group size.
* `RUST_BPNODE_LTP_REPLY_WAIT_MS` accepts 0 through 100, default 0.
  With a count of 1 the wait must be 0. At 0 the worker takes only
  immediately available entries. With a positive wait, the worker first
  drains available entries up to the batch limit. Only an empty queue
  can trigger a timed wait. The deadline starts at enqueue of the first
  response and later arrivals never extend it. An overdue head still
  collects ready entries without sleeping. The count bounds work even
  when a producer keeps the queue full.
* Configure the count and wait separately from queue depth. The queue
  can refill while the worker holds a group. Budget up to one group
  beyond the queue, plus a small vector of entries, a 4 KiB scratch
  reservation when grouping is enabled, and memory for signing.
  Restart after changing settings. Check the startup line
  `BPNode LTP custody batch=8 wait_ms=25` on each receiver.

A long reverse LTP exchange can leave several committed responses
older than the collection deadline. Previously the worker sent these
one by one, each occupying another report round trip. On the rover's
1.3-second one-way Earth link, a 25 ms collection budget can expire
many times over during one exchange. Draining the ready backlog lets
one signed signal cover multiple offers without changing the LTP or
custody timers. The single-entry default still disables aggregation.

Run the delayed-report, mixed-authority and backpressure cases with

```bash
cargo test --release --locked --no-default-features --features software,epp,ltp \
    --example cfs_bpnode_app -- delayed_report_drains bounded_reply_collection saturated_reply_queue
```

These settings apply to protected LTP over UDP and EPI 1. Direct EPP
continues to sign a single acceptance immediately. The worker queues
only locally generated responses after durable admission.
The return worker groups single positive dispositions from
one custodian to its configured upstream peer, with the same nonzero
sequence identifier or the same exact destination EID for identifier
zero. The route already pins the application source and destination.
It sorts and deduplicates sequence numbers and encodes alternating
accepted lengths and gaps. It never fills holes. Incompatible groups
are sent as individual signed messages. Aggregate creation time is
the oldest member's timestamp and the administrative sequence derives
from a domain-separated digest of the length-prefixed member images.
The encoder is for trusted local responses only.

The return worker signs each outgoing envelope with the upstream
integrity key and full BIB scope before submission. The receiver
requires valid authentication, neighbor, lifetime, scope and durable
offer state. A failed signing operation or failed send publishes no
unauthenticated fallback. The volatile queue and in-flight group can
be lost on restart. Outstanding offers stay with the preceding node
until verified acceptance or expiry. Its retry regenerates responses
from durable state. Budget the wait below the retry interval after
allowing for round trip, storage, queueing and processing. A large wait
can cause redundant retransmissions even when the forward path is clear.

The peer-filtered SQLite queries now collect integer sequence numbers
before reading ordered frame bodies. This avoids sorting large payloads
and lets first-match lookups stop early. The same statement snapshot
and peer filter apply. Release still checks ID and digest inside the
write transaction. No migration, shared cache or change to WAL and
FULL synchronization is required.

Run the local regression checks with

```bash
cargo test --locked --features epp,ltp --lib --test custody --test host_custody --test memory --example cfs_bpnode_app
cargo test --locked --no-default-features --features software,epp,ltp --lib --example cfs_bpnode_app
```

The tests cover exact sparse ranges, duplicate offers, zero and maximum
sequence numbers, refusal and peer separation, full-scope verification,
deadlines, queue saturation, startup limits, and peer-filtered release
with large frames and reversed database IDs.

## Burst processing and durable admission

`Receiver::poll` remains the single-datagram API. The native packet
worker uses `poll_burst` for LTP over UDP and EPI 1. Each call consumes
at most 32 datagrams per induct, including invalid input and controls.
It stops on suspension, an empty socket, a local error or the first
admission. It services report deadlines as before. A replay can
regenerate the link response without invoking admission again.

In the default protected LTP profile the sender can complete up to
eight **sequential** successful offers per paced work cycle. It still
checks stop, current time, eligibility and contact state between offers.
No available work, a failed send or a clock error ends the burst.
An explicit `BPNODE_WORKER_SLEEP_MS` keeps per-offer pacing, even
when set to 1. Use this override for a mission requiring the original
spacing. After eight successful sessions a default source or relay
subtracts the work already done from the pacing interval. Failed
offers and clock errors restore normal pacing. A default relay that
finds no work can wake directly on a committed handoff or the next
dispatch deadline. Direct EPP retains its previous dispatch cadence.

### Relay scheduling and SQLite writers

On Unix with automatic pacing, sources, destinations and relays
wait on their LTP sockets. Report retry and partial session expiry
shorten the 10 ms wait cap. A closed contact, poll error, failed cycle,
non-Unix host or explicit worker sleep uses paced polling with a 1 ms
minimum. The cap bounds time asleep in poll, excluding processing and
storage. Each socket keeps its 32-datagram and one-admission limit.

For a protected LTP relay with automatic pacing and a custody retry of
at least 1,000 ms, `RUST_BPNODE_LTP_HANDOFF_MS` sets the interval
between productive handoff passes. Its default is **24 ms**. Acceptable
values are decimal integers 0–50. Omit this setting on other roles,
with an explicit worker sleep or with shorter custody retries. These
combinations fail configuration validation if the variable is present.

| Relay setting | Handoff behavior | Unix receive workers |
| --- | --- | --- |
| Omitted, eligible defaults | 24 ms, bounded prefix | Separate data and CCS |
| 1–50 | Requested interval, bounded prefix | Separate data and CCS |
| 0 | Original automatic cadence | One worker polling both inducts |
| Explicit `BPNODE_WORKER_SLEEP_MS` or shorter custody retry, handoff setting omitted | Original worker pacing | One shared worker |

A positive interval moves the existing return socket and outbox
connection to one additional worker on Unix. This costs a thread and
its stack. No extra payload channel or database connection is needed.
Independent commits can overlap. The shared worker services return
traffic first and then data. For a small platform, start with zero
and leave the Cargo feature `handoff-batching` off for single-row
handoffs. That feature can still group ready rows independently.

After idle, a committed admission wakes the handoff worker without a
batch fill wait. Each positive-interval pass takes up to eight ready
rows. Additional rows must fit the existing budget of one third of
the data workspace capped at 64 KiB across the prefix. The first row
keeps its normal allowance. A full prefix, memory pressure or a
single-row fallback after a storage conflict requests a prompt follow-up.
Otherwise work time counts against the interval. This can add latency
to later records at each hop. Check the interval against the contact
duration and bundle lifetime. A scheduled transfer never extends a
custody retry, report or checkpoint deadline.

Protected LTP relays use two local FIFO writer queues even with
explicit pacing. Incoming admission and retirement share the inbox
queue. Copying to the outbox, arming a send and applying an authenticated
custody signal share the outbox queue. The queues hold thread IDs only.
Turns on different files can overlap. The handoff snapshots its input,
takes the outbox turn, commits and releases that turn before requesting
the inbox turn. Failure between commits leaves the same identity queued
for replay. No turn spans a network send, response enqueue or socket wait.

A sender has 100 ms total for local queueing and SQLite writer
acquisition. This is not a bound on commit time. The other paths
allow ten seconds to obtain a turn. The sender rechecks time and
contact after waiting, and the receiver refreshes time for admission
and custody release. Maintenance, expiry and external writers still
use SQLite arbitration. Durability, authenticated peer matching and
the configured response and memory limits remain unchanged.

### Pacing offers after a refused UDP transfer

On automatically paced protected LTP relays with zero configured
one-way light time and a custody retry of at least 1,000 ms,
`RUST_BPNODE_LTP_REFUSED_MS` defaults to **100 ms**. Valid settings
are decimal integers from 0 to 250. Zero retains the original cadence.
Omit this variable on sources, destinations, delayed links, short
custody retries and profiles with explicit `BPNODE_WORKER_SLEEP_MS`.
An explicit value on an ineligible profile fails validation.

If a connected UDP transfer returns `ConnectionRefused`, the relay
waits at least this long before selecting another record for that
downstream peer. New arrivals cannot bypass the wait. Shutdown can
interrupt it. Once the wait ends the normal contact, lifetime and
retry checks apply. A refusal while the peer is coming back can cost
one additional pacing interval before the next opportunity. Choose
a smaller value for brief contacts or a larger one to constrain
failed attempts during longer outages.

The wait uses the existing sender and holds no writer turn. Upstream
admission and verified custody responses can continue. The sender
still reports each error. Neither a refusal nor the wait changes
a persisted retry deadline, authorizes release, or changes LTP
checkpoint and report timers. Timeouts, receiver cancellations and
local backpressure keep their existing handling. A silent packet
drop does not generate this refusal signal.

### Pairing an earlier release with the next transmission

On Unix, automatically paced protected LTP relays with separate
receive workers, zero configured one-way propagation and a custody
retry of at least 1,000 ms can share an outbox commit. With those
settings, `RUST_BPNODE_LTP_RELEASE_WAIT_US` defaults to **500**
microseconds. Acceptable values are decimal integers from 0 to 1,000.
Set it to zero to retain separate commits without changing handoff
batching. Omit it on other roles or ineligible profiles, including
`RUST_BPNODE_LTP_HANDOFF_MS=0`. An explicit value on an ineligible
profile fails validation.

After full-scope BIB verification, the response worker offers one
CCS to the active egress generation without holding a SQLite writer.
The worker retains its memory lease. The sender never waits to fill
the slot. If it finds a pending response it checks the local node,
downstream neighbor and destination, revalidates the signal envelope
and lifetime, then uses the normal acceptance and refusal rules.
Only offers already pinned to that peer can match. Matching happens
inside BEGIN IMMEDIATE before the selected frame can be armed.

One FULL commit retires up to 32 matching identities and arms the
next exact frame, retry deadline and peer. The sender releases its
writer turn before socket I/O. The response worker waits for commit
success before acknowledging LTP admission. A timeout before pairing
returns the response for ordinary processing. If a sender has claimed
the slot, the response worker waits for its definitive result even
past the configured pairing interval. The interval bounds the search
for a partner, not SQLite commit time or total response latency.

A stale selection, a response covering the selected retry, more than
32 matches or a failed arm rolls back both writes. The response can
then use the existing independent path. On process loss before the
commit, the old offer is still durable. Loss after commit but before
transmission leaves the new retry durable. No schema migration, new
thread or payload queue is needed.

### Destination writer scheduling

At the protected LTP destination, authenticated admission and retirement
after local publication use the same inbox FIFO. Decryption and the
application callback run outside the turn. Each record still has its
own FULL admission and retirement. Backpressure leaves the subject
queued. The C ABI continues to deliver at most one record per call.
The file-test subscriber's optional burst is independent of cFE task
and Software Bus pacing.

### Source admission and writer coordination

The protected packet source allocates its sequence and inserts
its frame in one SQLite FULL transaction. An encoding or insertion
failure rolls back both. A sequence from a failed transaction must
never leave the builder. Identity output and the sender notification
follow a successful commit. Arming the peer offer, retry and exact
ciphertext still commits separately before sending.

A running protected LTP source reuses one admission connection for
its egress generation. This avoids reopening the database and running
schema setup for every application call. A failed insert discards the
connection. A new generation starts with an empty slot. Before startup
and on direct EPP the application opens a connection per call. As for
the other workers, restart the node after changing database policy.
Only the connection is cached. Admission remains synchronous.

The source orders local admission, offer arming and authenticated
custody release through a FIFO. A queued sender shares its 100 ms
writer acquisition budget between the FIFO and SQLite. Timing out
removes that waiter and leaves the frame for another attempt. Admission
and release allow up to ten seconds for a turn. SQLite separately
arbitrates maintenance, expiry and other processes. The turn ends
before network transmission. After waiting the source refreshes time
for expiry, retry scheduling and signal freshness. The contact gate
still applies before arming.

This trades some admission latency for progress by waiting senders
and receipt handlers. Each admission still has a FULL commit.
The FIFO contains no payloads or keys.

### Durable source bursts

On protected LTP sources with zero configured one-way propagation,
default pacing and a BP retry of at least 1,000 ms, the worker stages
two to eight eligible first offers in one SQLite FULL transaction.
The bound is the remaining space in the current eight-session burst.
Each frame uses a normal outbound memory reservation. An unavailable
reservation shortens the prefix. Single offers, retransmissions,
explicit pacing, shorter retries, nonzero propagation, relays and
direct EPP use individual commits.

The group transaction checks each exact frame and pins its protected
image, retry and intended peer. A stale member rolls the group back.
The `ltp_staged` table holds provisional peer bindings. These
cannot satisfy a CCS. The worker rechecks the clock, contact, lifetime,
current frame, ciphertext, peer and retry before each serial handoff.
A successful first data send records the ID, digest and individual retry
deadline in the current egress generation. No notification occurs on
cancellation before sending. The sender publishes the started prefix
at the end of the burst. A concurrently verified CCS can publish
started entries and release up to 32 matching subjects in the same
FULL transaction. The receiver verifies the BIB and checks the signal
envelope and lifetime before taking dispatch entries. Publication
rechecks the staged peer and digest. Only published offers can match
the destination and custody acceptance predicate. Failure rolls back
that transaction, leaving staged entries retryable. Larger releases
continue in bounded groups. No socket processing occurs inside the
transaction.

Packet selection limits the sorted result to one eligible subject or
the requested source prefix up to eight. It retains the existing
time-waiting and sequence order. Route-filtered scans can still visit
the full queue. Cached SQLite statements cover sequence allocation,
retry updates and provisional peer removal.

A crash or interrupted burst can leave provisional entries with the
original group deadline. If the volatile notification is lost, a late
CCS alone cannot release such an entry. At the deadline the ordinary
retry path authenticates the pinned image and arms the individual
offer. An interruption may therefore cause a duplicate transfer.
Normal release and expiry remove provisional state. The extra table
and cleanup trigger are created automatically on a burst-enabled
source. No manual database conversion is needed.

See the [sync measurements, safeguards and test procedure](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-ltp-gaps.md).

### Custody release

The common native custody handler releases validated matches for a
single CCS in groups of at most 32. Selection checks the offering
peer, endpoint policy, custodian and accepted range. The write checks
each ID and immutable digest again. Each group commits independently,
including cleanup triggers. An interrupted release can leave later
matches pending for replay. The receiver still verifies the signed
CCS before this path. The change also applies to other native callers
of the same custody handler.

See the [source timing comparison and regression checks](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-ltp-source.md).

See the [single-hop measurements, regression tests and build procedure](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/wsl-rust-ltp.md).

## Three-node configuration

Build with `make -f examples/Makefile.cfs cfs_bpnode_app` using the mission
flags described in the [native example](epp-custody.md#deployment-example)
and `BPNODE_LTP=1 BPNODE_EPP=0 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_PAUSE=0`.
For encapsulated LTP build with `BPNODE_EPP=1` too and set
`RUST_BPNODE_EPP=1` on every node. Omit that environment variable for raw UDP.
Use the following settings for lunar pair 1. A dash means omit the variable.
Use private absolute paths to binary keys in place of the three file names.

| Environment variable | Source | Relay | Destination |
| --- | --- | --- | --- |
| `RUST_BPNODE_LUNAR_PAIR` | 1 | 1 | 1 |
| `RUST_BPNODE_LTP_ROLE` | source | relay | destination |
| `RUST_BPNODE_LTP_RELAY_NODE` | 20 | 20 | 20 |
| `RUST_BPNODE_LISTEN` | 127.0.0.1:32001 | 127.0.0.1:32003 | 127.0.0.1:32004 |
| `RUST_BPNODE_PEER` | 127.0.0.1:32002 | 127.0.0.1:32004 | 127.0.0.1:32003 |
| `RUST_BPNODE_LTP_ENGINE_ID` | 100 | 101 | 102 |
| `RUST_BPNODE_LTP_PEER_ID` | 101 | 102 | 101 |
| `RUST_BPNODE_LTP_PEER_IP` | 127.0.0.1 | 127.0.0.1 | 127.0.0.1 |
| `RUST_BPNODE_LTP_UPSTREAM_LISTEN` | — | 127.0.0.1:32002 | — |
| `RUST_BPNODE_LTP_UPSTREAM_PEER` | — | 127.0.0.1:32001 | — |
| `RUST_BPNODE_LTP_UPSTREAM_PEER_ID` | — | 100 | — |
| `RUST_BPNODE_LTP_BCB_KEY_FILE` | payload | — | payload |
| `RUST_BPNODE_LTP_UPSTREAM_BIB_KEY_FILE` | — | hop1 | hop2 |
| `RUST_BPNODE_LTP_DOWNSTREAM_BIB_KEY_FILE` | hop1 | hop2 | — |

Use 32 random bytes for `payload` and independent 64-byte random keys for
`hop1` and `hop2`. Omit the relay ID for direct operation and point the
endpoints at one another. `RUST_BPNODE_LTP_UPSTREAM_NODE` optionally selects
the immediate preceding IPN custodian at a relay, defaulting to the source.
Engine IDs are independent of IPN numbers. The upstream IP comes from
the upstream peer address. Senders use ephemeral ports. Allow the return
traffic for both LTP sessions. Configure both directions even at a source.
Mixing direct EPP security settings with LTP roles, leaving orphaned keys,
reusing neighboring engine IDs or omitting required keys fails startup.

Use the [propagation and segment options](ltp-lunar.md) for the entire
node. The relay shares one contact gate and timing policy across its two
legs. Default BP retry is the greater of 1,000 ms and twice the longer
resolved LTP checkpoint or report timer. `RUST_BPNODE_CUSTODY_RETRY_MS`
overrides that value. Allow for serialization, queues, repairs and reverse
traffic when selecting a mission value.

## Reproduction and results

Run in the Rust checkout with a compatible Linux cFE core and generated
BPNode compiler flags from the [C mission build](ltp.md). Set `native`
to the absolute build directory. Each command creates temporary directories,
random keys and three independent cFE processes. Only the endpoint modules
receive the AES key path. The simulator uses actual loopback datagrams.

```sh
core="$native/install/cpu1/core-cpu1"
flags="$native/cfs/native/default/apps/bpnode/CMakeFiles/bpnode.dir/flags.make"
for mode in udp epp; do
  python3 examples/check_cfs_epp.py "$core" "$flags" --ltp "$mode"
  python3 examples/check_cfs_epp.py "$core" "$flags" --ltp "$mode" --disrupt
done
python3 examples/check_cfs_epp.py "$core" "$flags"
```

Local Ubuntu 26.04 WSL2 validation used IPN nodes 10, 20 and 50 and
three distinct 1,024-byte application patterns. The fault adapter checks
the first hop for exposed runs of 64 pattern bytes. This is a fixture
check with limited coverage.

| Test | Observed result |
| --- | --- |
| Raw LTP and EPI 1, 256-byte segments | Both passed exact Software Bus delivery of all three messages with six databases drained. |
| Each LTP mode with `--disrupt` | Both passed. The adapter delayed the first hop by 1,300 ms each way, discarded one nonfinal data segment, observed selective repair and changed the first HMAC byte of returning CCS bundles. Three source frames, retry entries, peer bindings and protected images remained after delivery and link acknowledgments. Restoring the return path let retries drain all six stores. |
| Direct EPI 4 control | All three messages arrived and all six stores drained. |
| Policy and queue checks | Invalid roles, engine/IP mismatches, missing or mixed keys and queue saturation exercised by the native Rust example tests. |

The disrupted runs used 500 ms margin, one additional LTP retry and a
14,000 ms BP retry at source and relay. The supervisor requires the expected
receipt counts in source, relay and destination outbox/inbox pairs
(3/0, 3/3 and 0/3) and zero frames, retries, offer peers, protected images,
pending acceptances and handoffs in every store. This establishes a
three-node Rust host result. See [the mixed C/Rust mission](ltp-interop.md)
for additional LTP interoperability and endpoint restart tests. Independent
contact gates and real AOS/USLP bearers still require verification.
