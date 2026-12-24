# Rust BPNode performance user manual

Use this guide to size a native Rust BPNode and to decide when a network change is worth testing. Start by measuring a single node with a known input, a reachable receiver and a fixed contact plan. Change one setting per test. Verify recovery and custody drain before deploying a faster configuration.

The [test case register](../TEST-CASES.md) lists the checks to repeat when changing a profile. In the [4,096-bundle comparison](validation/2026-12-12-node-load/README.md), the single-copy build used 8.5% less aggregate CPU on disk but took four more Wallops passes. The [alternating disk trials](validation/2026-12-12-wallops/README.md) show how to distinguish a missed pass from a persistent change in processing cost. Include contact utilization and the final custody inventory in a deployment decision.

## Diagnose custody write latency

The store caches offer and release statements on each SQLite connection. A matched range of accepted offers still in one TCPCL session shares a durable transaction. Single offers remain individually durable before send. A TCPCL ACK alone cannot release custody. No database migration, policy change or new tuning flag is required.

Use the [native Ubuntu comparison](validation/2026-12-12-native-custody/README.md) to separate writer contention from durable commit latency. Compare the operation totals and commit counts in the worker costs table against the transfer and session counts. A longer session can still receive a separate custody signal per bundle. If WAL commits dominate, test the deployment volume under concurrent durable writes and inspect checkpoint tails. Preserve FULL synchronization. If acknowledgement latency dominates, inspect the receiving node and contact schedule separately before changing routing or retry settings.

## Choose a node profile

See the [optional LTP/UDP guide](ltp.md) for payload limits, UDP ports and configurable light time. The [protected LTP runbook](ltp-custody.md) covers encrypted source data, relay custody and authenticated return signals.

The out-of-the-box build keeps STCP, TCPCLv4, Pause capability, one handoff per worker pass, SQLite WAL with FULL synchronization, and a 1 ms worker pacing floor. New transit custody admissions keep one durable inbox payload in the forwarding queue and a replay digest in the inbox record. This saves local writes without changing wire bytes or custody policy. See the [node benchmark](validation/2026-12-12-node/README.md).

Apply the following **examples** to the environment of the individual process before startup. The page calculations assume 4 KiB SQLite pages. A node operating both queues needs room for two main images plus additional space. The workspace is shared by all transfer workers in that node. It excludes other process memory.

| Starting point | Transfer workspace in bytes | Single TCPCL wire ceiling from workspace alone | Pages per database | Two main images | Pacing |
|---|---:|---:|---:|---:|---:|
| Small, intermittent source with small frames | 131072 | 28,656 B | 8192 | 64 MiB | 1 ms |
| Relay with 8 KiB payloads | 393216 | 86,000 B | 32768 | 256 MiB | 1 ms |
| Ground relay with concurrent large frames | 4194304 | 1,032,176 B | 262144 | 2 GiB | 1 ms |

These are starting values for capacity tests. The negotiated MRU, actual encoded size and competing transfers can lower the usable ceiling. In the [20-node memory study](validation/2026-12-11-memory/README.md), 128 KiB produced frequent denials at cloud relays. The 384 KiB configuration showed no denials in the paired runs. The 4 MiB row is a sizing example with no corresponding benchmark. Never reduce a running installation to a budget smaller than the frames it must recover.

For example, start a relay with these values in its existing launch environment.

```sh
export RUST_BPNODE_MEMORY_BYTES=393216
export RUST_BPNODE_DB_MAX_PAGES=32768
export BPNODE_WORKER_SLEEP_MS=1
```

Use matching storage policy on every writer to a given database, including enqueue tools. Stop writers before changing the policy. Preserve existing custody data. Save the prior configuration and inspect the largest pending frame and image sizes before a rollback. The [storage reference](storage-and-transports.md) covers valid ranges and error behavior.

## Size the node from measured resources

### RAM and concurrency

1. Measure peak RSS with realistic TLS, BPSec, stacks, cFE services and queue sizes. Leave room for the operating system, other applications and restart. `RUST_BPNODE_MEMORY_BYTES` bounds active transfer reservations and does not bound RSS. Omission removes the workspace cap and its usage accounting. The minimum configured budget is 65,536 bytes.
2. Measure the largest encoded bundle including extension and security blocks. For a budget `B`, the bulk allowance is `D = B - min(floor(B / 8), 65536)`. A TCPCL wire image must fit `floor(D / 4) - 16` bytes. The 16 bytes cover the local store ID. Use actual frame sizes when sizing concurrent work. Four copies of each reserved capacity are charged. Reassembly growth, inflight replies and staged queue reads also consume space.
3. A single large outbound request can use the available data allowance. Additional simultaneous bulk sends must fit together within half of it. For example, two 65,536-byte wire images require at least `2 × 4 × (65536 + 16) = 524416` charged bytes. To send both concurrently, plan for at least twice that much bulk allowance, plus the reserve. Test simultaneous inbound transfers too.
4. Watch peak, waits, denied attempts and actual TCPCL refusals. Repeated waits alongside an active backlog justify testing a larger workspace if RSS permits. If RAM is fixed, reduce application payload size or simultaneous source work. One denied reservation can be retried many times. Count unique verified deliveries separately.

### Persistent storage and outage duration

Measure database growth during a representative outage. Include pending custody, forwarded copies, protected retry images, metadata, security overhead and control messages. For example, 50 frames/s at 8,320 bytes for 600 seconds is 249,600,000 bytes (about 238 MiB) of frames alone. A 128 MiB outbox cannot cover that outage, even if the inbox is empty. Size each queue separately.

Inspect the actual database files in the node's working directory with the SQLite 3 command-line client in read-only mode. Run this for both existing files. Keep diagnostic reads short so they do not delay WAL recycling.

```sh
for db in rust-bpnode-in.db rust-bpnode.db; do
    test -f "$db" || continue
    echo "$db"
    sqlite3 -readonly -header -column "$db" '
      PRAGMA page_size;
      PRAGMA page_count;
      PRAGMA freelist_count;
      SELECT count(*) AS pending, max(length(frame)) AS largest_pending FROM records WHERE frame IS NOT NULL;
      SELECT count(*) AS staged, max(length(frame)) AS largest_staged FROM report_handoff;
      SELECT count(*) AS retries FROM custody_retry;
      SELECT count(*) AS offers FROM custody_offer_peers;
      SELECT count(*) AS protected FROM custody_protected_wire;'
done
```

Multiply page count by page size for the main image. Free-list pages are reusable inside that image. `RUST_BPNODE_DB_MAX_PAGES` applies per database and defaults to no application cap. Deduct WAL, shared memory, reporting folders, application files, maintenance space and a safety margin from available disk before distributing the balance across images. Leave enough free pages for new signals, releases and recovery. A full queue can prevent these operations. Raise capacity before restarting and keep the database and its WAL together.

Leave `RUST_BPNODE_REPLAY_SECONDS` unset for indefinite duplicate history unless the mission bounds lifetime, outage, retry and clock uncertainty. Only then set a positive retention interval exceeding that horizon. Cleanup frees eligible historical records over time. It cannot clear live custody. Lowering retention can allow late duplicates to be readmitted. Never disable FULL synchronization to improve ACK times.

### CPU, storage latency and build size

| Observation | First node-level experiment | Check before keeping it |
|---|---|---|
| CPU saturated while useful work is queued | Use a release build. Disable diagnostic tracing after capture. Compare 1 and 5 ms worker pacing with fixed input. | Measure CPU seconds per verified bundle, p95 latency and backlog growth. Longer sleeps can miss contact opportunities. |
| Spare CPU with high per-pass delay | Compare 1 ms with 0 ms on the affected node. Zero removes the pacing floor. Event waits still apply. | Check idle CPU, concurrent ingress, shutdown and missed deadlines. |
| Durable admission dominates ACK time | Move the queue to faster durable local storage and stop long-lived readers. Measure commit and checkpoint p95 under concurrent traffic. | Preserve WAL and FULL sync. Verify restart after a staged handoff. |
| Sustained handoff backlog | For [protected LTP relays](ltp-custody.md#relay-scheduling-and-sqlite-writers), compare the default with `RUST_BPNODE_LTP_HANDOFF_MS=0`. For other paths compare single-row operation with the Cargo feature `handoff-batching` on an isolated relay. | Measure competing ingress latency too. [Earlier tests](validation/2026-12-12-sqlite/README.md) drained an isolated backlog faster but took longer across 20 nodes. |
| Executable footprint is limiting | Compare release and compact builds, compiling only required CLAs and Pause support. | Verify interoperability with each required peer and compare CPU and RSS on the target. |

`BPNODE_WORKER_SLEEP_MS` accepts decimal 0 through 4294967295. Large legal values can effectively stop service. Check that active work meets latency requirements under the selected pacing. For native cFE, use `BPNODE_PROFILE=release` or `BPNODE_PROFILE=compact` with the [build instructions](storage-and-transports.md). Removing a transport requires a rebuild to restore it.

## Network tuning for operators

Network choices depend on the peer, delay and contact plan. Apply these separately after establishing a node baseline. The settings below are for native TCPCL.

| Opportunity | How to test it | Risk or stop condition |
|---|---|---|
| Reuse custody contacts | [Configure a rolling window](#persistent-duplex-custody) per sender. | Check that the peer can serve reverse signals throughout a long contact. |
| Amortize session negotiation | `RUST_BPNODE_TCPCL_SESSION_BUNDLES` defaults to 1. Try 4 at compatible peers before increasing toward 32. | Some peers close after one transfer. Check custody response latency and fairness when many bundles share a contact. |
| Keep an active C sender connected | Set `RUST_BPNODE_TCPCL_INGRESS_BUNDLES` (1–4096) and `RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS` (1–4294967295). Each defaults to its corresponding session value. The [128-file run](validation/2026-12-12-c-interop/contact.md) used 256 and 30000 with 32 outbound offers and a 5000 ms ordinary timeout. | A completed admission can renew the shorter exchange deadline within the absolute lifetime. Partial input cannot. Include initial idle time in planning and reserve workers for other senders. Inspect `TCPCL_INGRESS` and custody counters before increasing limits. |
| Slow or long-delay contacts | `RUST_BPNODE_TCPCL_TIMEOUT_MS` defaults to 1000. Both timeout and retry accept 1 to 4294967295 milliseconds. Budget for setup, serialization, propagation, peer durable admission and replies. | A short timeout creates reconnects. A long timeout holds resources during a failed exchange. Measure p95 and the slowest successful exchange. |
| Avoid premature retries | `RUST_BPNODE_CUSTODY_RETRY_MS` defaults to 1000. Compare it to observed custody round trips including return-contact gaps. | Excess retries consume contact capacity. Excess delay slows recovery. Verify outstanding offers and late valid signals. |
| Recover missed passes | Review the [timed route table and contact graph](native-routing.md). Check clock synchronization, window boundaries, neighbor availability, direction, rates and one-way delays. Model the return path. | Simulate downlink loss after custody has been accepted. A new route at the source cannot move bundles already held downstream. |
| Limit congestion across hops | Pace source injection, stagger bursts and test alternate paths. Only use [experimental Pause](pause-bundles.md) on supported applications and provisioned peers. | Verify that ordinary custody acceptance continues even when a peer ignores Pause. Never assume that compiling Pause enables end-to-end flow control. |

The [one-versus-four comparison](validation/2026-12-11-session-batching/README.md) measured a median change from 114.011 to 75.733 seconds in a specific 1,024-bundle scenario. Session size is independent of SQLite handoff batching. Use successful bundles per open contact, retransmissions, end-to-end drain time and delivery per destination to assess a network change.

### Connect a Rust custodian to C BPNode

On a trusted duplex contact, configure the upstream administrative identity,
enable protected transit custody and use `RUST_BPNODE_TRANSIT_DUPLEX_CCS=1`.
The updated C decoder accepts the Rust default `RUST_BPNODE_CCS_FORMAT=ccsds`
for the numeric streams it assigns. For older direct-triple peers select
`legacy` and set `RUST_BPNODE_LEGACY_CCS_PEER=ipn:30.0` for that one
peer. Other contacts stay strict. For current deployments see the
[security and custody matrix](standards-profiles.md). Verify the C
installation actually includes the rebuilt BPLib module before switching.

Drain queues before upgrading where possible. The Rust SQLite upgrade adds
a small table keyed by transit identity and a cleanup trigger. Allow space
under the configured page cap. Existing digests without age metadata require
an exact replay to establish the baseline. A new age alone cannot prove a
match against that older digest. Never erase custody state to force a drain.
See [recovery tests](validation/2026-12-12-c-interop/recovery.md).

### Diagnose a slow scheduled downlink

Compare identical contact numbers before comparing the overall drain time. Record how many subjects were waiting when each window opened, when the first successful transfer started, how many completed and which contact carried the last subject. An empty queue points upstream. If work is waiting, compare the duration of the local durable offer with the peer's admission time and the transport ACK. A custody response for an earlier subject can overlap the next ACK. Counting both durations as serial work overstates utilization.

Keep the offered load, relative plan, security policy and clock configuration fixed. Run the builds in both orders with separate stores. Compare each build to itself across repetitions. If the same executable varies substantially, measure host write latency, scheduling and clock drift before changing routing, pacing or custody timers. Never weaken durable admission to meet a contact target.

## Validate and roll back

For a short diagnostic run set `RUST_BPNODE_TCPCL_TRACE=1` before starting a TCPCL node. Inspect `TCPCL_TIME` records by phase, status and elapsed microseconds. Logging adds overhead. Repeat without tracing before deployment. Compare runs in alternating order under identical traffic, contact phases and storage conditions.

Run the [single-node comparison](validation/2026-12-12-node/README.md) for storage changes. For a network smoke test from the repository root, use a new private directory.

```sh
run=$(mktemp -d)
python3 examples/constellation/scenario.py "$run/coverage" \
    --count 12 --bytes 8192 --memory-bytes 393216 --db-max-pages 8192
```

The [20-node supervisor](../examples/constellation/README.md) clears inherited node settings. It sets 5 ms pacing, a 3,000 ms timeout and a 5,000 ms retry interval. Use its CLI options for limits and session count. Inspect `result.json`, `samples.csv` and `memory.csv`. Keep the run directory private because it contains test keys.

For a finite test with no planned expiry, stop injection and allow all planned contacts to drain. Require exact payloads at the intended destinations, no pending frames, retries, outstanding offers, staged handoffs or protected retry images in either database, and no active reservations. Retained digests are expected. If any check fails or latency, resource use or missed contacts increase beyond mission limits, restore the previous compatible settings and retest with the same traffic. Never delete custody records to make a test pass.

## Persistent duplex custody

Enable this on the sending Rust BPNode when the adjacent TCPCLv4 peer
can process many transfers on the same socket and return custody signals
on that connection. The native C sink in the [five-node comparison](validation/2026-12-12-c-interop/rolling.md)
supports this mode. Start with these local test settings.

```bash
export RUST_BPNODE_TCPCL_CUSTODY_WINDOW=32
export RUST_BPNODE_TCPCL_TIMEOUT_MS=5000
export RUST_BPNODE_TCPCL_EGRESS_TIMEOUT_MS=120000
```

* The window permits 1 to 4096 simultaneous custody offers per sender.
  One is stop-and-wait on a reusable connection. The window overrides the
  fixed outbound count for custody traffic. The source feeder window,
  passive listener limits and durable custody retry remain independent.
* Allow for round-trip time, storage, scheduling and signal aggregation.
  The exchange timeout defaults to 1000 ms. Idle sessions wait up to
  this timeout after a successful exchange. Later offers cannot renew
  an older missing response. The hard lifetime defaults to 120000 ms
  including negotiation. Both timers accept 1 through 4294967295 ms.
  Configure the egress lifetime only with a window. Allow enough time
  for the final offer. Invalid combinations fail egress startup.
* A TCPCL transfer ACK leaves custody outstanding. Valid positive
  responses retire matching durable subjects and free slots. Refusal
  stops refill. Disconnect, shutdown or a lost response leaves unconfirmed
  offers subject to durable retry and expiry. The worker services reverse
  transfers during and between sends. It observes stop between exchanges
  and during idle waits. A partial exchange remains timeout bounded.
* SQLite holds the payloads. Size memory for compact receipt metadata
  per worker in addition to the frame workspace. The window bounds
  outstanding offers, not queued storage. Route eligibility, exact wire
  size and contact availability are checked for each new offer. A different
  destination sharing the same worker can end a session.
* With `RUST_BPNODE_TCPCL_TRACE=1`, compare negotiated session counts,
  repeated offers, elapsed time and memory. Rolling mode measures socket
  waits in `egress_idle` when slots remain and `egress_window_full` when
  full. The remaining `egress_wait_ccs` covers receive processing. Fixed
  sessions can wait directly inside the receive operation.

To restore fixed batches unset both `RUST_BPNODE_TCPCL_CUSTODY_WINDOW`
and `RUST_BPNODE_TCPCL_EGRESS_TIMEOUT_MS`, then restart the application.
The fixed session count defaults to one.
