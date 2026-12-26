# Durable destination publication

26 December 2026 UTC · [Apache License 2.0](../LICENSE)

The Linux file-receiver fixture in `examples/support/secure_epp_tests.rs` now writes
complete BPD1/BPE1 ADUs through `host_custody::delivery::publish`. Ordinary callback
delivery uses one record. A failed write returns zero so the native callback dispatcher
keeps the inbox record. The file fixture also marks the run as failed. The cFE Software
Bus ABI, expiry policy, and wire processing are unchanged.

For a dedicated destination only, set `RUST_BPNODE_FILE_GROUP` to 1 through 8 in the
mixed file fixture. Use one consumer and a private, per-transfer directory on a local
filesystem with hard links and directory sync. Never share its namespace with another
writer. Use the ordinary dispatcher for transit or expiration reporting. Only available
rows are gathered, with no fill delay. Each frame keeps its queue memory reservation
through publication. Reduce the limit for large frames and tight memory budgets.

1. Read committed rows, check lifetime, route, destination and application record header.
2. Write a new exclusive temporary file, sync its data, link it to its final name
   without replacement and unlink the temporary name. Refuse a conflicting output.
   After a restart, discard stale temporaries and verify exact length and content of
   every existing regular output. Reapply its file barrier.
3. Sync the directory once. A reader may see a prefix before the barrier. A visible
   filename alone does not signal completion of a group.
4. Acquire the inbox writer gate. `Store::release_local_group` matches each exact
   ID and frame, retiring the group in one transaction. Any mismatch rolls it back.
   Retry with the original pending rows after an interrupted commit. No writer gate
   or SQLite cursor spans file I/O. This API is only for local delivery. Authorized
   remote custody releases still use the authenticated offer path.

On AlmaLinux 10.3, three 4 MiB encrypted LTP/UDP trials per profile returned median
8.541 Mbps with cap one and 13.160 with cap eight. The original unsynced fixture
measured 12.390. These are application rates through both drains on one VM.
See the [measurement report](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-delivery.md)
for the transfer scripts and limitations.

```bash
cargo test --release --locked --features epp,ltp --lib --test tcpcl --test tcpcl_tls
cargo test --release --locked --no-default-features --features software,epp,ltp --example cfs_bpnode_app
```

The library tests cover prefix replay, stale files, conflicting contents, symlinks,
group limits, duplicate retirement and rollback. The ignored mixed file test needs
real peer processes, keys and an isolated lab. Run it through the integration driver.
