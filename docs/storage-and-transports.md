# Choosing transports and bounding durable queues

These are separate choices: Cargo features determine what gets compiled. Storage limits are runtime policy. Defaults keep STCP and TCPCLv4, the existing Pause capability and indefinite replay history. Existing deployments do not silently start deleting history.

## Cargo and cFE

| Target | Required transport |
| --- | --- |
| Native `cfs_bpnode_app` | Any of STCP, TCPCLv4, [LTP/UDP](ltp.md) and [EPP](epp.md) |
| `custody_node`, `lunar_node`, STCP smoke/peer/chain and `cfs_stcp_app` | `stcp` |
| Report collector, TCPCL probe, legacy source, expiration report and TCPCL relay examples | `tcpcl` |
| Five-node live TCPCL relay and combined/plain TCPCL receivers in the STCP lab app | STCP and TCPCLv4 |
| Bundle codec, BPSec, local report archive, custody database | None |

```sh
# STCP, TCPCLv4 and Pause (default)
cargo build --locked --release --example cfs_bpnode_app
# All supported CLAs without Pause
cargo build --locked --profile compact --no-default-features --features software,stcp,tcpcl,ltp,epp --example cfs_bpnode_app
# TCPCLv4, including its TLS support, without STCP or Pause
cargo build --locked --profile compact --no-default-features --features software,tcpcl --example cfs_bpnode_app
# STCP with Pause, without TCPCL
cargo build --locked --profile compact --no-default-features --features software,stcp,pause --bins
# Core library, no CLA or Pause
cargo build --locked --profile compact --no-default-features --lib
```

Select any combination of the four transport features, plus `pause` if desired. The internal `native-node` target marker is selected by any transport. Cargo features are additive: adding `--features tcpcl` alone does not remove STCP. In a dependent project use `default-features = false` and check the resolved feature graph. Use different target directories for variants to avoid accidentally deploying an old executable that Cargo skipped.

```sh
# Native TCPCL-only module; CFE_FLAGS names the generated BPNode flags.make.
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$CFE_FLAGS" \
    BPNODE_PROFILE=compact BPNODE_STCP=0 BPNODE_TCPCL=1 BPNODE_PAUSE=0
```

The independent `BPNODE_LTP` and `BPNODE_EPP` switches default to 0. STCP, TCPCL and Pause switches default to 1. Each accepts only 0 or 1. Set [LTP engine IDs](ltp.md) for LTP and `RUST_BPNODE_EPP=1` for [encapsulation](epp.md). The native build needs a transport. A TCPCL-only deployment needs TCPCL identities for configured workers. Without TCPCL identities, LTP or EPP settings the host profile selects STCP. A worker configured for a missing transport fails startup rather than silently changing the wire protocol. TLS is never substituted by STCP. The host framing uses an ID prefix and ACK1; it is not TCPCLv4.

For resource profiles, sizing examples, and deployment checks, see the [BPNode user manual](user-manual.md).

For [protected direct EPP](epp-custody.md), assign a role and configure
the endpoint and per-hop keys. Size storage for pending source ciphertext,
relay handoffs and duplicate history. Keep the databases across restarts.

## Queue limits

Set variables **before starting the node**, consistently on every process that writes the same queue, including enqueue tools. Stop all writers before changing policy. Embedded applications can use `Store::open_with_policy` or `RelayStore::open_with_limit`. Omitted settings preserve the original behavior. Zero and invalid values are rejected.

| Environment variable | Unit and scope | What happens at the boundary |
| --- | --- | --- |
| `RUST_BPNODE_DB_MAX_PAGES` | Positive SQLite page count **per database** | Enforces `max_page_count` on every Store connection. A write requiring extra pages fails. No successful admission ACK for an uncommitted frame. |
| `RUST_BPNODE_REPLAY_SECONDS` | Positive u32 seconds, after release | Allows bounded batches of eligible historical identities to be reclaimed. This is a minimum retention time, not a deletion deadline. |
| `RUST_BPSEC_RELAY_MAX_RECORDS` | Positive number of decisions per serialized legacy relay directory | New decisions are refused when full. Exact retries are still recognized. Pending, accepted and expired states count. |

```sh
# Example: 32 MiB per SQLite image with 4096-byte pages.
export RUST_BPNODE_DB_MAX_PAGES=8192
# Example only: enable if seven days exceeds the mission replay horizon.
export RUST_BPNODE_REPLAY_SECONDS=604800
# Independent limit for the legacy filesystem relay:
export RUST_BPSEC_RELAY_MAX_RECORDS=10000
```

Size the page limit using `PRAGMA page_size`, `page_count` and `freelist_count`. An 8,192-page limit at 4 KiB means up to 64 MiB for **two** main database images. It is not a whole-filesystem quota. Reserve extra room for WAL, shared memory, checkpointing, migration, metadata, reports, application files and compaction. A long-running reader can delay WAL recycling. An existing image larger than the configured limit fails to open under that policy. Never count a hard page ceiling as reserved space for control traffic: if a transaction cannot fit, even a report or release may have to retry. Raise the limit or provision more capacity and restart; do not delete live custody databases. The existing cleanup directive can compact unused pages; ordinary deletion makes pages reusable without shrinking the file.

Set a replay interval only after bounding bundle lifetime, network outages, retransmission delays and clock uncertainty. The clock is SQLite UTC wall time, in seconds. A forward clock step can shorten actual protection; a rollback delays reclamation. Outside the interval a duplicate whose history was removed can be admitted again. For unbounded outages or unreliable time, leave replay cleanup unset and monitor capacity. The first opt-in migration dates previously released identities at migration time. Disabling cleanup again preserves remaining history; it cannot restore purged identities.

### Cleanup and recovery rules

- An indexed, connection-local trigger reclaims up to 64 eligible released identities before admission. Reclamation rolls back with a failed insert. The incoming ID and highest queue sequence are protected. Cleanup skips a queue with unfinished report handoffs. Refusal windows expire strictly after their existing boundary; a new refusal checks up to 64 expired windows. No queued report is removed by this cleanup.
- An active native handoff owner checks up to 64 old transit identities per second. It defers cleanup until the outbox no longer holds the identity, including its own replay record. The greatest assigned custody sequence remains as a durable high-water mark. If the owner is stopped, or handoffs never drain, history may remain longer. Custom paired queues must call `input.prune_transit_history(&output)` from their single handoff owner with the matching outbox. The page budget is the backstop when reclamation cannot keep up.
- The separate lab relay counts files during new admission under its existing single-writer contract. Interrupted publication pairs count conservatively until recovery. Accepted files contain the original data needed for retry checks; these files are **not** aged out. Provision for the entire run or start a new directory only after retiring the old run and reconciling its sequence space. Temporary files, saved report archives and delivered application data require separate lifecycle management.

## Verification

```sh
bash examples/check_build_features.sh
BP_TEST_RETENTION_SOAK=1 cargo test --locked --test retention
# Verify an older writer's actual database + uncheckpointed WAL:
RUST_BPNODE_DB_MAX_PAGES=8192 RUST_BPNODE_REPLAY_SECONDS=604800 bash examples/check_sqlite_upgrade.sh
# Same environment for the native tests; supply absolute paths and a free port range.
export RUST_BPNODE_DB_MAX_PAGES=8192 RUST_BPNODE_REPLAY_SECONDS=604800
BPNODE_TCPCL=0 BPNODE_PAUSE=0 bash examples/check_cfs_bpnode.sh "$CORE" "$CFE_FLAGS" "$ELF2CFETBL"
BPNODE_STCP=0 BPNODE_PAUSE=0 bash examples/check_cfs_bpnode_legacy_source.sh "$LEGACY" "$NATIVE_BUILD" 45430 "$CFE_FLAGS"
```

The build matrix inspects Cargo's compiler dependency file for STCP, TCPCL, TLS, LTP, EPP and Pause, then runs all eligible test targets for each selection. The native checks exercise the C shim and actual Linux cFE processes separately. See [the validation record](validation/2026-12-11-storage-cla.md).

## Native BPNode transfer memory

Set `RUST_BPNODE_MEMORY_BYTES` in the node's environment **before startup**. All native worker threads share one pool for the life of that loaded Rust node. Each process gets its own allowance. Omit the setting for unrestricted admission and no usage accounting. Use an integer byte count from 65,536 through the target platform's `usize::MAX`. Blank, zero, negative, overflowing and malformed values fail startup. Restart the process to change the setting.

```sh
export RUST_BPNODE_MEMORY_BYTES=393216
```

This example allows 384 KiB of charged transfer workspace. It bounds concurrent admissions. It does **not** cap process resident memory or preallocate 384 KiB. SQLite pages and WAL, thread stacks, allocator overhead, TLS and other library internals, small control structures, socket buffers and caller-owned data remain outside the pool. Size the host separately and measure RSS with the actual workload. Use an OS-level memory controller for hard process or container isolation, leaving headroom for recovery. The queue page limit and replay policy remain independent.

### Sizing and pressure

* A reservation charges four times the frame capacity as an allowance for the frame, encoding, forwarding and protection work. This is a conservative policy estimate, not an allocation trace. Flight input budgets the ADU plus 256 bytes. SQLite copies include the 16-byte host ID. TCPCL charges reassembly capacity before reading segment data, including geometric growth. Workers release reservations on completion, refusal teardown or error.
* Frames over 4,096 bytes may consume at most the total minus `min(total / 8, 65536)` in aggregate with existing charges. Smaller requests can use the remainder for custody and other short messages. Eligibility depends on size, so small data can also consume the reserve. This does not guarantee a control slot.
* TCPCL advertises at most `floor((total - reserve) / 4) - 16` wire bytes, subject to the existing configured MRU. At 384 KiB the budget allows 86,000 wire bytes per transfer. Allow space for simultaneous contacts, handoffs, batch selection and duplex replies. A budget that cannot accommodate even one existing queue entry can stall that queue. Raise the budget and restart before retrying. Reducing the limit never authorizes deletion of accepted custody.
* Workers release database rows before waiting on memory. If pressure persists, they decline additional work. TCPCL sends [XFER_REFUSE reason 0x02](https://www.rfc-editor.org/rfc/rfc9174.html) and discards the failed session without a final ACK. STCP closes without an admission ACK. Durable records and staged handoffs remain available for retry. A full outbound batch can end early to service custody signals. Flight callers must retry a declined admission.
* The scope is the native BPNode data path. Standalone codecs and caller-managed buffers do not implicitly acquire a node reservation. Custom TCPCL integrations can pass a shared `Budget` to `DuplexInbox::with_budget` and use the commit callback to keep the lease through processing. For returning APIs the caller takes responsibility for the returned bytes.

Inspect `Budget::node()?.usage()` for current and peak charges in bytes and denied attempts. A denial can occur during scheduling, so it is not a lost bundle count. In the [twenty-node lab](../examples/constellation/README.md), set `--memory-bytes 393216` explicitly. See [the pressure tests and paired measurements](validation/2026-12-11-memory/README.md).

### Memory-aware scheduling and backpressure

Setting `RUST_BPNODE_MEMORY_BYTES` also enables admission-aware dispatch. There is no extra feature flag or dependency. With the variable unset, workers skip budget waits and apply no new concurrency limits.

| Worker | Behavior when memory is scarce |
| --- | --- |
| Bulk senders | The first frame over 4,096 bytes can use the full data allowance if it fits. Additional simultaneous bulk sends must fit together within half the data allowance. Every admission is still subject to the pool's overall ceiling. |
| Contact graph dispatcher | Skip candidates that cannot be copied now, keep scanning for smaller work, then recheck after the SQLite read snapshot closes. The sender rechecks the selected row and route before transmission. |
| Queue workers | A local capacity error carries the original request size and direction. Retry after a release or return to the existing pacing, contact and retry schedule. The capacity wait is bounded at 10 ms. |
| TCPCL and STCP receivers | On fresh admission, delay reading the body by at most 25 ms or a tenth of the applicable timeout, whichever is shorter. The original socket deadline still applies. A partial TCPCL transfer never waits to grow. |
| Constellation source | Wait for the capacity predicate instead of polling every 5 ms. The existing five-second fixture admission deadline still applies. |

For example, with 128 KiB total, the small-message reserve is 16 KiB. Half of the remaining 112 KiB is 56 KiB. One 8,320-byte frame charges 33,280 bytes and a second simultaneous bulk send would exceed the share. At 384 KiB, five such frames fit the outbound share. This is local resource scheduling. It does not send a Pause Bundle or require changes on a peer.

TCPCL drops the current data buffers after the transfer ACK and before selecting another subject or waiting for custody. Queued custodial bytes stay durable until a valid custody disposition or expiry. An admitted partial transfer never waits on itself. On timeout the original refusal and retry rules still apply. Large individual transfers can use more than the half-share when alone, so the scheduler does not guarantee that every simultaneous peer can make progress.

`Budget::usage()` reports `outbound` for active bulk-send charges, `waiting` for currently sleeping workers and `waits` for cumulative waits. A wait may succeed or time out. `denied` counts actual failed reservations. Neither counter measures unique bundles or loss. The [paired pressure and load comparison](validation/2026-12-11-backpressure/README.md) includes replay commands and final database checks.

### Protected source retries

A TCPCL transfer ACK can arrive even if the downstream custody signal is lost. A relay without the endpoint key can recognize a replay of the same encrypted bytes. Encrypting the same plaintext again generates a new random IV and changes those bytes. The relay must still reject conflicting data under a known identity.

For a timestamped, locally protected custodial source subject with an unchanged wire image before protection, native TCPCL now saves the first encrypted bundle in `custody_protected_wire`. It writes the retry deadline, authorized peer when routing tables apply, and protected bytes in the same transaction before transmission. A retry after restart authenticates the stored bundle with the current key and endpoint policy and checks the original primary block, extensions and plaintext payload. Only the original ciphertext is resent. A conflicting key, subject or downgrade fails closed. The relay receives no new keys. Forwarded traffic and clockless subjects with changing Bundle Age retain their previous processing.

Allow space for up to one extra protected wire image per such pending source subject plus SQLite and WAL overhead. This shares the configured database page limit. The stored plaintext still needs local filesystem protection. A successful release or expiry clears the wire image in the same transaction. Rolling back a failed deletion report also rolls back this cleanup. Replay identities retain their separate lifetime. Opening an existing database adds the table and trigger. Drain protected offers before upgrading or rotating keys when possible. The upgrade cannot reconstruct IVs already sent by older builds.

### Source sessions and writer contention

With `RUST_BPNODE_TCPCL_SESSION_BUNDLES` above one, a graph sender can use subsequent eligible subjects from the same source batch. It verifies exact protected size and route eligibility individually. No additional payload queue is kept in memory. The default remains one and the maximum remains 32.

A TCPCL custody offer waits for the SQLite writer for at most the smaller of 25 ms and one tenth of the configured session timeout. This busy timeout bounds lock acquisition only. Durable writes can take longer. On contention a first offer stays eligible. A later contention ends the batch and allows outstanding signals to be processed. After a successful commit the sender rechecks contact and route before starting transmission. If the route closed, the subject remains armed until retry or expiration. SQLite still uses WAL with FULL synchronization. The `arm` phase in `RUST_BPNODE_TCPCL_TRACE` includes setup, writer acquisition and durable commit.

See the [source ACK and contact analysis](validation/2026-12-11-source-ack/README.md) for the tests and deployment tradeoffs.

### Handoff batches and WAL checkpoint timing

The native worker normally moves one row per pass. [Protected LTP relays](ltp-custody.md#relay-scheduling-and-sqlite-writers) have a bounded automatic batch mode with a configurable interval. The optional Cargo feature `handoff-batching` groups queued rows to reduce the number of durable commits. The feature shortened the isolated queue test but increased end-to-end drain time in the measured 20-node trials. Benchmark the deployed storage and contact plan before enabling it. To build the native library with the default transports and batching, run `cargo build --locked --release --features handoff-batching --example cfs_bpnode_app`.

With batching enabled the worker takes up to eight rows that are already waiting in the inbox. It does not wait to fill a batch. Additional rows must fit within the smaller of 64 KiB and a third of the transfer budget's data allowance, measured in wire bytes across the batch. A single larger frame keeps its usual eligibility. At a 384 KiB budget the scenario can copy three 8 KiB subjects together. The existing single-row APIs are still available.

The worker ends the read snapshot before taking a writer. It preserves receipt times and commits the outbox before retiring exact matches from the inbox. A failed retirement can safely replay already copied rows. If the group cannot fit or a later identity conflicts, the valid head can still advance alone. A concurrent refresh survives retirement of an older signal.

Native queues use SQLite's write-ahead log (WAL) with FULL synchronization and the bundled automatic checkpoint threshold of 1,000 pages. That is roughly 4 MiB of page data with 4 KiB pages. A large transaction or a reader holding an older snapshot can grow the WAL beyond this threshold. Two experimental policies that changed when writers checkpointed increased disk drain time in the 20-node workload. The application keeps the standard SQLite policy in both builds.

See the [SQLite latency comparison](validation/2026-12-12-sqlite/README.md) for the test procedure, resource tradeoffs and delivery checks.
