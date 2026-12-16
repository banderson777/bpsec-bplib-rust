# Protected custody over direct EPP

This opt-in Rust BPNode profile carries one complete BPv7 bundle in
each EPI 4 packet. It supports one lunar source and its matching MOC,
with optional trusted transit. The [mixed C and Rust test guide](epp-interop.md)
extends the three-node example to five nodes. It uses the [existing EPP packet service](epp.md)
and the existing BPNode custody databases. Other profiles keep their
previous defaults. Use TCPCL for dynamic routing. For EPI 1 use the separate
[protected LTP role](ltp-custody.md). Neither role handles AOS/USLP frames. The underlying host channel is IPv4 UDP on an isolated
network.

## What a custody acceptance means

1. The source assigns a durable sequence number and adds a custody
   transfer block. Admission checks the final encrypted size against
   17,000 bytes. A relay route reserves 32 additional bytes for growth
   in the replacement block. Local Rust sources require a positive
   lifetime and creation time with no Report-to endpoint. Received data
   may instead name the source administrative EID for reports. Creation
   time zero requires a valid Bundle Age within the lifetime.
2. The source applies an AES-256-GCM payload BCB with the configured
   lunar pair policy. Before transmitting, it commits the exact protected
   image, peer identity and retry deadline in one database transaction.
   A retry checks the stored image with the current key. Preserve the
   same keys, configuration, databases and WALs across restarts.
3. The relay verifies framing, endpoints, custody predecessor, security
   block structure and forwarding eligibility. It assigns its own stable
   custody sequence and checks the new packet fits. It commits the
   forwarding handoff and replay identity before replying. The handoff
   worker copies pending data to the outbox. The relay never receives
   the payload key. It trusts the data link for upstream admission.
4. The destination verifies the BCB and removes the hop custody block.
   It persists the plaintext for local delivery before accepting custody.
   The Software Bus separately checks that the message size and MID
   match its local mission contract. BP acceptance does not confirm
   application consumption.
5. Each accepting node returns a CCSDS custody signal on the same
   channel. A full-scope HMAC-SHA-512 BIB binds the administrative
   payload and headers. The sender requires the configured BIB signer,
   CCS author and recipient, valid lifetime and a matching accepted
   range for an actual offer to that peer. A datagram write, a refusal
   or a malformed signal cannot release custody. Lost replies are
   regenerated when an offer repeats. An expired subject is eligible for
   deletion under the existing BP lifetime policy.

The BCB protects application data end to end. It cannot authenticate
hop-mutable custody fields. The relay validates structure without
checking the payload authentication tag. A compromised or spoofable
upstream link could therefore cause it to take responsibility for a
bundle the MOC will reject. Use a trusted, integrity-protected bearer,
protect local plaintext storage, dedicate keys to their roles and
preserve sequence history. Never reuse the same keys and sequence space
after resetting a database. Drain before changing roles, keys or peers.

## Deployment example

Build with `cargo build --locked --no-default-features --features epp --example cfs_bpnode_app`.
For native cFE set `BPNODE_EPP=1 BPNODE_STCP=0 BPNODE_TCPCL=0 BPNODE_LTP=0 BPNODE_PAUSE=0`
in the invocation of `make -f examples/Makefile.cfs cfs_bpnode_app`.
Supply the matching `CFE_FLAGS` and mission `BPNODE_FLAGS`. Configure
`RUST_BPNODE_DELIVERY_MID` at compile time on **every** node to enable
ingress for reverse custody traffic. The source's `RUST_BPNODE_ADU_MID`
must match the destination delivery MID. Omit the alternate ADU MID.
The route table or build defaults must match the deployment. The
native test uses MID `0x19F0` and IPN node defaults 10, 20 and 50.

Use a separate working directory for each process. Set these environment
variables before launching cFE. A dash means the variable must be absent.
The key names below stand for paths to provisioned binary files.

| Variable | Source | Relay | Destination |
| --- | --- | --- | --- |
| `RUST_BPNODE_EPP` | 1 | 1 | 1 |
| `RUST_BPNODE_EPP_ROLE` | source | relay | destination |
| `RUST_BPNODE_LUNAR_PAIR` | 1 | 1 | 1 |
| `RUST_BPNODE_EPP_RELAY_NODE` | 20 | 20 | 20 |
| `RUST_BPNODE_LISTEN` | 127.0.0.1:32001 | 127.0.0.1:32003 | 127.0.0.1:32004 |
| `RUST_BPNODE_PEER` | 127.0.0.1:32002 | 127.0.0.1:32004 | 127.0.0.1:32003 |
| `RUST_BPNODE_EPP_UPSTREAM_NODE` | — | optional, defaults to source | — |
| `RUST_BPNODE_EPP_UPSTREAM_LISTEN` | — | 127.0.0.1:32002 | — |
| `RUST_BPNODE_EPP_UPSTREAM_PEER` | — | 127.0.0.1:32001 | — |
| `RUST_BPNODE_EPP_BCB_KEY_FILE` | payload | — | payload |
| `RUST_BPNODE_EPP_UPSTREAM_BIB_KEY_FILE` | — | hop1 | hop2 |
| `RUST_BPNODE_EPP_DOWNSTREAM_BIB_KEY_FILE` | hop1 | hop2 | — |

An endpoint sets the relay ID to its adjacent custodian. The Rust
relay uses its own ID and routes to the destination. If preceded by
another relay, set its upstream node to that neighbor’s IPN node number.

Use 32 random bytes for the shared endpoint BCB key and 64 random bytes
per independent neighboring pair for each BIB key. No hexadecimal
encoding or trailing newline. Provision only the listed files at each
node. For a direct source-to-MOC contact omit the relay variable,
configure reciprocal primary endpoints and use a single shared hop
key. Lunar pairs 1–4 select source nodes 10–13 and destinations 50–53
respectively, service 1 for data and service 0 for custody signals.

The role selects the custody policy. Omit TCPCL, LTP, legacy CCS,
explicit acceptance, transit, expiration-report and routing-table
settings. The primary contact schedule gates data egress. Reverse
signals use the receiving channel at admission time. Set
`RUST_BPNODE_CUSTODY_RETRY_MS` for the link round trip and storage
latency. The default of 1,000 ms is for the lab. Peers require compatible
CCSDS type-13 signals and full-scope signed replies. The plain C echo
fixture does not supply them.

## Verification

Run in the Rust checkout. Use the core and flags from the
[Linux mission build](epp.md). The native supervisor builds three
modules and generates temporary keys and isolated SQLite files.

```bash
cargo test --locked --no-default-features --features epp \
  --example cfs_bpnode_app secure_epp:: -- --nocapture
python3 examples/check_cfs_epp.py "$core" "$flags"
```

Local evidence from December 15, 2026 on Ubuntu 26.04 under WSL2.
These are IPv4 loopback checks with no scheduled outage, light-time
delay, RF channel or throughput requirement.

| Case | Result |
| --- | --- |
| `protected_chain` | Passed. Three Rust processes carried 29, 512 and 16,500-byte application payloads over two observed packet links. The source rejected a 17,000-byte ADU before queueing. During the first run, the test replaced all valid signals with damaged copies. Each sender retained three offers. After orderly restart, all six retransmissions exactly matched the original packets and the MOC delivered each payload once. |
| `only_a_fresh_signed_acceptance_for_an_actual_offer_releases` | Passed. Unoffered, unsigned, wrong-key, weak-scope, expired, wrong-author, refused and unrelated signals retained the subject. A valid acceptance released it and a duplicate was harmless. |
| `admission_failures_are_atomic` | Passed. Plaintext, wrong key, altered ciphertext, expiry and wrong predecessor produced no delivery. A too-small relay limit left no handoff. A subsequent valid attempt succeeded. |
| `check_cfs_epp.py` | Passed. Three native cFE cores, two Software Buses and one relay. Three distinct 1,024-byte application bodies arrived intact. The supervisor checked receipts and zero pending frames, retry deadlines, peer associations, protected copies and handoffs across all six databases. |
| Release regression | 205 tests passed, excluding nested replays. Four driver-specific cases were skipped. The original C echo checks passed in both packet modes. |

Replay receipts and transit identity history may remain in the databases
after drain. Keep these for duplicate suppression. The restart test
does not establish exactly-once delivery across a power failure during
a Software Bus callback.
