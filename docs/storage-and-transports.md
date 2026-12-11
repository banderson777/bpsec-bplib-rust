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
