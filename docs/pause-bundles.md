# Experimental Pause Bundle v2

## Compile-time selection

The `pause` Cargo feature is enabled by default. Runtime `enabled=false` disables a policy in a capable host; it does not remove code. `--no-default-features --features stcp,tcpcl` omits the module, policy parser, limiter, Pause authentication/encryption, controlled send/receive APIs and live relay notification path. It preserves ordinary custody ACKs, TCPCL custody signals, scheduled routing and BPSec. A peer that requires Pause behavior must use a capable build. A smaller build does not negotiate this feature with peers.

```sh
# Standard release with no experimental Pause protocol
cargo build --locked --release --no-default-features --features stcp,tcpcl --bins
# Compact host with Pause explicitly included
cargo build --locked --profile compact --no-default-features --features software,stcp,tcpcl,pause --bins
# Verify all eight combinations of transport and Pause features
bash examples/check_build_features.sh
```

See [transport selection](storage-and-transports.md) for builds with a single CLA. Use separate `--target-dir` paths when keeping both variants of the same profile. For Cargo consumers, set `default-features = false` on this dependency and check that no other dependency enables `pause`. With STCP enabled use `Store::forward_one`, `forward_wire_len`, `receive_one` or `receive_measured` with or without Pause. `forward_controlled`, `forward_measured`, `receive_controlled` and `RelayStore::pending_wire_bytes` require the feature.

For either `cfs_bpnode_app` or `cfs_stcp_app` in `examples/Makefile.cfs`, `BPNODE_PAUSE=0` omits the feature and `1` retains it. `BPNODE_PROFILE` applies to the BPNode target only. The STCP live relay is the native path that sends optional Pause notifications. The standalone BPNode module does not enable a Pause scheduler just because the library was built with the feature.

Minimal deployments must omit the final policy argument to `custody_node run`, omit `pause.conf` from `lunar_node run` directories and unset `RUST_BPSEC_RELAY_PAUSE_CONFIG` for the live relay. Supplying any of these inputs, even a disabled policy file, fails startup rather than silently removing mission behavior. The ten-node `examples/lunar` supervisor generates and verifies Pause policies and requires the default build. The 20-node constellation can run without them.

## Deployment and configuration

Run `custody_node run DB LISTEN NEXT_ADDR_OR_sink pause.conf`. Omit the final argument or use a file containing `enabled=false` to disable generation, processing and alternate routing. Configuration is read at startup. Enabled peers use the Rust host custody transport. The native Rust cFE custody relay can send a separate TCPCL Pause after upstream CCS acceptance when RUST_BPSEC_RELAY_PAUSE_CONFIG names a policy file. Its correlation field contains the upstream custody sequence ID and number as two big-endian u64 values. Legacy C peers acknowledge TCPCL transfers and have no Pause scheduler.

Example for a relay between nodes 1 and 3:

```ini
enabled=true
local_node=2
upstream_node=1
downstream_node=3
storage_bytes=67108864
storage_percent=75
ingress_bytes_per_second=1048576
ingress_percent=85
pause_seconds=2
# pause_min_interval_seconds=30  # Optional override
max_pause_seconds=5
# encryption_key_file=adjacency.key
# Optional preconfigured second path to the same destination
# alternate_addr=127.0.0.1:5014
# alternate_node=4
```

Omit `pause_min_interval_seconds` to use the configured `pause_seconds` as the minimum time between notifications to each peer. An explicit override must be positive. A zero pause period with no override allows a notification on every qualifying transfer. Set a positive override to rate-limit that case. Each peer has its own monotonic timer, reserved before sending, including failed attempts. Reconnects preserve the timer and process restart resets it. Normal custody acknowledgments continue throughout suppression.

IDs are positive packed IPN node numbers. Configure the adjacent sender's downstream ID to match the receiver's local ID. Each receiver in v2 has one configured upstream identity. At chain endpoints the unused adjacent ID may be a positive placeholder. Percentages are integers 1–100. Budgets are positive bytes and bytes per second. Pause durations and receiver caps are unsigned 64-bit whole seconds, inclusive of zero and 18446744073709551615. Zero requests no hold. A lease starts upon receipt. Configure both peers with seconds fields when upgrading from the experimental millisecond profile. Configure alternate paths to reach the same destination without loops. The sink retains delivered frames until the application manages storage.

## Behavioral requirements

1. After durable admission, the receiver checks pending frame bytes in SQLite and accepted ingress frame bytes in the current one-second metering interval. Each frame includes its 16-byte transfer ID. Either metric reaching its threshold requests a pause. Storage utilization measures logical retained payload against a configured budget. SQLite index, WAL and free filesystem capacity are separate. The ingress meter measures offered traffic successfully admitted, including retries. Intervals restart at the next connection after one second elapses.
2. The sender honors a valid request from its current downstream neighbor for the lesser of the advertised duration and its local cap. A monotonic deadline excludes that neighbor from new transmissions. Ingress and other eligible routes continue. At expiry the preferred neighbor becomes eligible automatically. Sustained pressure can request another lease after the next transfer.
3. A receiver accepts the triggering frame before sending the request. Custody release still requires the matching durable ACK. Losing a pause permits another transfer. Losing the ACK retains data for retry. Control state expires on process restart. Budget headroom must accommodate in-flight data.
4. A configured alternate may serve subsequent frames while the primary is paused or cooling down after an I/O failure. If all routes are unavailable the sender retains pending frames. An ambiguous failure followed by rerouting can deliver a duplicate by another path. Deploy an idempotent destination keyed on the producer transfer ID.
5. The extension is intended for trusted adjacent links with synchronized clocks. Plain mode uses CRC and peer-ID checks. Encrypted mode authenticates the control payload and associated header fields. Use an authenticated channel before enabling this control on an untrusted network.

## Interface control document

One data transfer per TCP connection. Receiver sends the existing STCP-framed 20-byte ACK (`ACK1` plus transfer ID). On congestion it appends one separately STCP-framed BPv7 application bundle on the same connection, then closes. A legacy sender can close immediately after ACK. An enabled sender reads at most one optional control frame (256-byte ceiling) with the transport deadline. EOF, malformed or stale control has no scheduling effect.

The producer uses the two-block IPN BPv7 codec with CRC-32C on both blocks, source and destination service 65000 (private deployment convention), no report destination, current DTN creation time, a local sequence, and a fixed control-message lifetime of 60 seconds, independent of the requested pause. The plaintext payload is exactly 29 bytes.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | ASCII DPA2, version discriminator |
| 4 | 1 | Reason bit 0 storage, bit 1 ingress. At least one must be set. |
| 5 | 8 | Requested pause in seconds, unsigned 64-bit network byte order |
| 13 | 16 | ID of the just-acknowledged transfer |

Control travels only on the returning hop. It is never enqueued for forwarding and solicits no acknowledgment or nested pause. The sender checks the endpoint pair, validity interval, reason bits, duration and transfer ID before scheduling. This experimental profile uses no allocated BP administrative-record type.

Operator acceptance checks include normal legacy delivery with the feature disabled, independent storage and ingress crossings, automatic resumption, stale or mismatched signals, alternate-path delivery during a lease, and custody recovery after lost ACK.

## Optional payload encryption

Set `encryption_key_file` to a file containing exactly 32 random binary bytes on both peers. Relative paths resolve beside the configuration file. Provision the shared key privately with restricted permissions. The current policy uses the same key for configured adjacencies. Coordinate key rotation and disable alternate routes outside the key trust group.

With a key configured, the payload is 57 bytes: a fresh 12-byte random nonce, 29 bytes of AES-256-GCM ciphertext, then a 16-byte authentication tag. The encrypted fields include the reason, requested seconds and transfer ID. Associated data is the ASCII string `DTN-Pause-v2` followed by nine big-endian u64 values: source node and service, destination node and service, report-to node and service, creation milliseconds, sequence and bundle lifetime. The receiver requires successful authentication before applying a lease. Key mismatch or mixed clear/encrypted mode leaves scheduling unchanged. This envelope is specific to the experimental host profile.

The visible lifetime limits how long a signal may be accepted. BP addresses, service number, transport endpoints, frame sizes, the preceding ACK and traffic timing remain observable, so the envelope conceals the requested duration but cannot prevent node discovery or timing inference.
