# Choosing transports and bounding durable queues

These are separate choices: Cargo features determine what gets compiled. Storage limits are runtime policy. Defaults keep both transports, the existing Pause capability and indefinite replay history. Existing deployments do not silently start deleting history.

## Cargo and cFE

| Target | Required transport |
| --- | --- |
| Native `cfs_bpnode_app` | STCP, TCPCLv4 or both |
| `custody_node`, `lunar_node`, STCP smoke/peer/chain and `cfs_stcp_app` | `stcp` |
| Report collector, TCPCL probe, legacy source, expiration report and TCPCL relay examples | `tcpcl` |
| Five-node live TCPCL relay and combined/plain TCPCL receivers in the STCP lab app | Both |
| Bundle codec, BPSec, local report archive, custody database | Neither |

```sh
# All supported CLAs and Pause (default)
cargo build --locked --release --example cfs_bpnode_app
# All supported CLAs without Pause
cargo build --locked --profile compact --no-default-features --features stcp,tcpcl --example cfs_bpnode_app
# TCPCLv4, including its TLS support, without STCP or Pause
cargo build --locked --profile compact --no-default-features --features tcpcl --example cfs_bpnode_app
# STCP with Pause, without TCPCL
cargo build --locked --profile compact --no-default-features --features stcp,pause --bins
# Core library, no CLA or Pause
cargo build --locked --profile compact --no-default-features --lib
```

Use one or both transport feature names, plus `pause` if desired. The internal `native-node` target marker is selected by either transport. Cargo features are additive: adding `--features tcpcl` alone does not remove STCP. In a dependent project use `default-features = false` and check the resolved feature graph. Use different target directories for variants to avoid accidentally deploying an old executable that Cargo skipped.

```sh
# Native TCPCL-only module; CFE_FLAGS names the generated BPNode flags.make.
make -f examples/Makefile.cfs cfs_bpnode_app CFE_FLAGS="$CFE_FLAGS" \
    BPNODE_PROFILE=compact BPNODE_STCP=0 BPNODE_TCPCL=1 BPNODE_PAUSE=0
```

Each Make switch defaults to 1 and accepts only 0 or 1. The native build needs a transport. A TCPCL-only deployment needs TCPCL identities for configured workers. Without them the existing host profile selects STCP. A worker configured for a missing transport fails startup rather than silently changing the wire protocol. TLS is never substituted by STCP. The host framing uses an ID prefix and ACK1; it is not TCPCLv4.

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

The build matrix inspects Cargo's compiler dependency file for STCP, TCPCL, TLS and Pause, then runs all eligible test targets for each selection. The native checks exercise the C shim and actual Linux cFE processes separately. See [the validation record](validation/2026-12-11-storage-cla.md).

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
* Under temporary pressure workers decline more work instead of waiting while holding a database row or outstanding ACK. TCPCL sends [XFER_REFUSE reason 0x02](https://www.rfc-editor.org/rfc/rfc9174.html) and discards the failed session without a final ACK. STCP closes without an admission ACK. Durable records and staged handoffs remain available for retry. A full outbound batch can end early to service custody signals. Flight callers must retry a declined admission.
* The scope is the native BPNode data path. Standalone codecs and caller-managed buffers do not implicitly acquire a node reservation. Custom TCPCL integrations can pass a shared `Budget` to `DuplexInbox::with_budget` and use the commit callback to keep the lease through processing. For returning APIs the caller takes responsibility for the returned bytes.

Inspect `Budget::node()?.usage()` for current and peak charges in bytes and denied attempts. A denial can occur during scheduling, so it is not a lost bundle count. In the [twenty-node lab](../examples/constellation/README.md), set `--memory-bytes 393216` explicitly. See [the pressure tests and paired measurements](validation/2026-12-11-memory/README.md).
