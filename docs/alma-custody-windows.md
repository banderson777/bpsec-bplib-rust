# Grouped SQLite custody on Linux

26 December 2026 UTC · [Apache License 2.0](../LICENSE)

## Direct offers

`Store::admit_protected_offers` accepts 1–8 newly prepared (frame, ciphertext) pairs.
Validate security policy and protect each complete input first. Call this method only for
direct offers whose peer is authorized at admission. Send only after success. Each
transaction inserts the subject, retry deadline, exact ciphertext and authorized peer.
The whole group fails on duplicate identities, stale tombstones or a suppressed write.
Retry with the saved ciphertext after a restart. Do not create a new offer for the same ID.

`Store::release_verified_offers` takes 1–32 exact subjects for a single peer. Before
calling, verify every acceptance's BIB, security source, lifetime, destination, sequence
and accepted disposition. This storage method is downstream of authentication.
It checks the peer binding, digest and exact live bytes in the same transaction.
One wrong, stale, missing or duplicate member rolls everything back. A valid replay
of an already retired group is therefore an error at this strict interface.

The fixture's `--custody-window 4` uses a bounded set of outstanding offers. The
receiver verifies plaintext and identity, commits all delivered records and only then
sends the individual authenticated CCS messages. A batch of four offers needs three
application commits across the two endpoints. A single rejected response prevents
the entire batch from being released. Keep the caller's durable input until success.
Choose a window that fits the retry budget and available memory. A larger group can
increase latency for the first record.

## Native LTP

Continue using `stage_ltp` and dispatch publication for native LTP. An undispatched
staged frame must never acquire release authority through the direct API.
When a verified response covers a dispatched prefix and no older offer exists for that
peer, `publish_ltp_and_release_limited` avoids publishing timer and peer index updates
for the entries immediately released in the transaction. Unmatched dispatched offers
are published. Stale or wrong-peer entries cannot grant authority. Older outstanding
offers and smaller release caps use the existing ordered path. The destination
`accept_batch` also hashes the first eight frames before taking the writer lock.

No queue limit, checkpoint, custody timer, durability setting or verification policy
changed. Independent producers can prepare groups concurrently. SQLite serializes
the writer. Avoid a network wait inside any transaction.

## Regression

Run `cargo test --locked --release --features ltp,epp --lib --test tcpcl --test tcpcl_tls`.
The AlmaLinux run passed 98 tests including competing file-backed writers, conflicting
IDs, group rollback, preserved retry images, dispatch prefixes, stale digests and peer
isolation. The [integration measurements](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-custody-windows.md)
separate application windows from native LTP, with byte counts, resource samples
and host contention recorded.
