# Returning signed custody acceptances through ION

[Apache License 2.0](../LICENSE) · [AlmaLinux orbital evidence and reproduction](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-return.md)

For a durable receipt with nonzero bundle sequence identifier, use
`custody::encode_routed_acceptance` at the accepting endpoint. Pass the result to
`bib::add_payload_bib_with_scope` with the administrative security source, a
dedicated integrity key and `IntegrityScope::FULL`. The receipt belongs after
durable storage and any required file publication. Transport acknowledgment
alone never transfers custody.

### Why the origin matters

The direct CCS encoder emits a null report-to as `ipn:0.0`. In a live
19-link return path ION serialized that field as `dtn:none`. This changes
the protected primary bytes even though the mission treats both values as
null. The new opt-in encoder selects `dtn:none` before primary CRC generation
and signing. Direct CCS, refusals, aggregated signals and legacy encodings
retain their existing behavior. A verifier never rewrites an incoming primary
to rescue a failed MAC.

### Verification boundary

The relay chain placed a Previous Node block (type 6, number 3, flags 16)
and Bundle Age (type 7, number 4, flags 1) between the original BIB number 2
and the payload. The receiver recognizes this exact ordered, CRC-free pair
under the full-scope HMAC-SHA-512 profile. It validates a complete nonzero
IPN node with service zero, one unsigned age and the exact payload header.
For administrative bundles the age must be below the lifetime. Extra,
duplicate or truncated blocks cannot replace the authenticated target.

These mutable blocks confer no identity or authority. The intact primary,
BIB header, payload header and payload must verify with the configured
source key. The caller separately enforces local time, endpoints, signal
format, an exact pending offer and the expected disposition before release.
The orbital driver also reopens both stores after the exchange.

### Tests

```bash
cargo test --release --locked --features ltp,epp --lib routed_ccs
cargo test --release --locked --features ltp,epp
```

The focused test covers both null forms, a changed primary with its own valid
CRC, duplicate and missing metadata, expired age, invalid EID service,
wrong block numbers, damaged payload and MAC, wrong expected signer and
scope mismatch. The example `mixed_cla_peer` accepts the test-only
`timed` and `reverse` service selectors at relay nodes 11–28. They timestamp
completed receipts and preserve the real node IDs on reverse sessions.
The integration lab runs a separate worker for each direction. These selectors
do not configure a production route or add timers to a deployed node.

## Bounded LTP relay forwarding

The fixed-route Linux mixed peer can receive while its LTP or LTP/EPP
outduct waits for reports. For the [20-node integration driver](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/alma-forward-queues.md)
pass `--routed --forward-slots 16`. When starting the peer directly, use
`BPLTP_FORWARD_SLOTS`. Unset or `0` keeps serial processing. A positive
integer from 1 through 64 enables one forwarding worker per eligible
process. Use the same setting on C and Rust peers for matched comparisons.
The driver explicitly sets the environment from its command line.

* The original thread owns reception. One scoped worker creates and owns
  the outduct. It sends one bundle at a time in receive order. This retains
  the existing session timers and does not share a non-Send transport
  object across threads.
* A bounded channel passes owned frames. A second channel circulates one
  credit per slot. The receiver takes a credit **before** calling the CLA.
  The worker drops the frame and returns its credit only after successful
  transfer. The bound includes the active send. One slot therefore allows
  no read-ahead. Queue capacity and the source's custody window are
  independent.
* Closing the input drains submitted work before join. Outduct failures
  disconnect blocked channel operations and propagate to the caller. A
  receive already in progress is subject to the native CLA timeout.
  The queue holds transient bytes. The source still retains durable
  custody until signed acceptance from the final destination.
* The peer caps frames at 17,000 bytes. Allow for channel storage, vector
  allocation, worker stack, socket buffers and CLA state in addition to
  queued bytes. A full queue pauses reads. UDP can still drop traffic
  after its kernel buffers fill. This setting does not change the cFS
  mission workers or the number of simultaneous LTP sessions.

The `timed` and `reverse` test modes print arrival and forwarding timestamps
and a final capacity and stall count. Use the integration repository's
`demo/test_forward_queue.py` with both port-bound binaries to check FIFO
order, wraparound, invalid configurations and failure with a full queue.
