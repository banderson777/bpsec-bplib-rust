# Configuring a BPNode worker in Rust

Use the library for BPv7 processing, the cFS adapter for a managed node, or the standalone programs for host experiments. The same forwarding role can run on a satellite, a gateway or a server. Position, contact availability and capacity belong in deployment configuration.

## Choose an application

| Goal | Entry point | What to provide |
|---|---|---|
| Build an application around BPv7 | [Library](../src/lib.rs) and [security policy](../src/bpsec.rs) | Bundle identifiers, provider-backed keys, local admission and storage policy |
| Run with cFS | [cFS interface](../examples/cfs_bpnode_app.c) and [worker implementation](../examples/cfs_bpnode_app.rs) | Mission tables, storage directory, addresses, transport features and node credentials |
| Test custody or scheduled forwarding | [Custody service](../src/bin/custody_node.rs) and [scheduled scenario](../src/bin/lunar_node.rs) | Separate stores and explicit peers. See [standalone tests](../tests/standalone.rs) |
| Exercise file delivery | [Endpoint example](../examples/full_endpoint.rs) | Private input and output paths, selected protection mode, framing and contact configuration |
| Model a mission | [Scenario guide](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/user-guide.md) | Select topology, rates, service and destinations in the lab |

## Build and run on Linux

Use Git, Python 3, a C toolchain, pkg-config, SQLite development files, OpenSSL development files, Cargo and a recent stable Rust compiler. Install Clippy for the lint gate. The measured VM used Rust 1.100.1 and OpenSSL 3.5.10. The post-quantum tests need a CLI and provider that support ML-KEM-768 and ML-DSA-65. Use a private writable directory and unprivileged loopback sockets. A basic host run requires neither cFS nor CUDA.

```bash
git clone https://github.com/banderson777/bpsec-bplib-rust.git
cd bpsec-bplib-rust
cargo fetch --locked
cargo build --locked --features epp,ltp,spp,pq --bins
cargo test --offline --locked --workspace --all-targets --features epp,ltp,spp,pq
python3 examples/check_node_roles.py --nodes 101 77 4021 --port 46100
```

The last command starts the destination, relay and source as separate processes. Its arguments are in **forwarding order**. It uses the native Rust workers with the file test adapter, an ephemeral directory, four UDP ports starting at 46100, fresh test keys and one-second checkpoint, report and custody timers. It requires four 4,136-byte records to match and both forwarding outboxes to drain. It prints a summary and removes the temporary files. It exercises neither the flight software bus nor power interruption.

For deployment, follow the [native loader setup](../README.md#native-cfe-loader-smoke-test). For a minimal host transport example, run `cargo run --locked --no-default-features --features stcp --example stcp_chain -- 3 8192 trace`. That example does not exercise encrypted LTP.

## Configure a protected flow

Select a directed pair with `EndpointPair::nodes(101, 4021)?`. Pass it to `protect_for_pair` at the source and `unprotect_for_pair` at delivery. Call `pin_transit_policy` before accepting traffic at a relay. The cFS worker resolves this from local configuration. Both application IDs must be distinct, positive 32-bit allocator-zero IPN node numbers. Application data uses service 1 and administrative traffic uses service 0.

Set `RUST_BPNODE_SOURCE_NODE=101`, `RUST_BPNODE_DESTINATION_NODE=4021` and `RUST_BPNODE_LTP_RELAY_NODE=77` across this three-worker example. For direct delivery omit the relay ID on both endpoints. Never supply one endpoint alone or combine numeric endpoints with a named preset. A process pins one association. To change it, drain outstanding work and restart with the intended store and keys. For independent concurrent associations use separate workers with separate persistent stores.

The table omits the common `RUST_BPNODE_` prefix. All addresses below are loopback examples. Use routed interface addresses on separate hosts.

| Setting | Source | Relay | Destination |
|---|---|---|---|
| LTP_ROLE | source | relay | destination |
| LTP_ENGINE_ID | 801 | 802 | 803 |
| LTP_PEER_ID | 802 | 803 | 802 |
| LTP_PEER_IP | 127.0.0.1 | 127.0.0.1 | 127.0.0.1 |
| LISTEN | 127.0.0.1:46100 | 127.0.0.1:46102 | 127.0.0.1:46103 |
| PEER | 127.0.0.1:46101 | 127.0.0.1:46103 | 127.0.0.1:46102 |
| LTP_UPSTREAM_LISTEN | omit | 127.0.0.1:46101 | omit |
| LTP_UPSTREAM_PEER | omit | 127.0.0.1:46100 | omit |
| LTP_UPSTREAM_PEER_ID | omit | 801 | omit |
| LTP_BCB_KEY_FILE | payload key | omit | same payload key |
| LTP_UPSTREAM_BIB_KEY_FILE | omit | hop 1 | hop 2 |
| LTP_DOWNSTREAM_BIB_KEY_FILE | hop 1 | hop 2 | omit |

Use paths to owner-only binary key files. Install a 32-byte AES key only at the endpoints and a distinct 64-byte integrity key at each hop for custody responses. No secret is learned from the wire. A keyless relay checks addressing and framing and preserves ciphertext. It relies on trusted upstream admission. It cannot prove payload authenticity. For additional LTP relays, configure immediate neighbors with `LTP_UPSTREAM_NODE` and `LTP_DOWNSTREAM_NODE`, with matching peer IDs and links. See the [role validator](../examples/support/secure_epp.rs).

### TCPCL custody signals during storage contention

There is no extra switch to enable. A receiver that cannot release a recorded
offer because another SQLite writer is active returns a TCPCL resource refusal
(`XFER_REFUSE`, reason `0x02`). It retains the pending record. A peer can retry
with a new transfer ID while the contact is usable. Never treat refusal as
proof of delivery. Frequent refusals warrant checking queue size, concurrent
writers and storage sync latency. See the [measured behavior and test
procedure](assurance/tcpcl-admission/README.md).

## Select a deployment

| Role | Configuration decisions |
|---|---|
| Source | Bind the producing application to the source ID. Allocate durable space for unacknowledged bundles. Bound the transmission window and input rate. |
| Space relay | Select relay, set both neighboring custodians and provision store capacity for missed contacts. Drive availability from the mission contact plan and validate propagation and blackout behavior. |
| Ground relay | Select relay and map the incoming link to a separate backhaul contact. Check the return path and authenticate peers at both interfaces. |
| Cloud node | Select source, relay or destination according to the workload. Use persistent volumes, a single owner per store and explicit peer addresses. Scope ingress at the network boundary. Exercise restart and loss of connectivity before scaling. |
| Destination | Select destination, install the payload key and upstream integrity key and attach a durable delivery consumer. Check duplicate deliveries and handle storage exhaustion. |

For constrained systems start with `RUST_BPNODE_LTP_TX_WINDOW=1` at the source. Size sessions, queues and disk against measured outages. Set `RUST_BPNODE_CUSTODY_RETRY_MS`, `RUST_BPNODE_LTP_CHECKPOINT_TIMEOUT_MS` and `RUST_BPNODE_LTP_REPORT_TIMEOUT_MS` explicitly for repeatable tests. Review [transport features and storage limits](../README.md#select-convergence-layers-pause-and-storage-limits). Link changes require compatible adapters on both sides. This numeric example qualifies a protected LTP profile only.

## Troubleshooting and evidence

* Check the selected feature set and matching engine IDs if startup fails. Check port conflicts, file permissions and reserved key roles before modifying retry settings.
* An LTP report confirms link-layer reception. Outstanding custody needs an authenticated downstream acceptance. Inspect stored pending frames and return-path configuration before restarting.
* Named presets are isolated in [library compatibility](../src/bpsec/legacy_profiles.rs) and [application compatibility](../examples/support/legacy_profiles.rs). Omitting both numeric IDs retains the older profile. The default application pair remains 10 to 50.
* See the [joint RVTM and test results](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/rvtm/README.md), [NPR class views](assurance/README.md) and [measured qualification baseline](npr7150/README.md). The host tests are engineering evidence. Mission hardware, scheduling, link budgets and operational acceptance require project verification.
