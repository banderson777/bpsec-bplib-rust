# Protected custody between C and Rust over LTP

## Result and scope

The five-node mission exercised BPv7 traffic in both directions between
the C BSL bridge and Rust BPNode, on Ubuntu 26.04 WSL2, December 16, 2026.
The lab uses a fixed IPv4 loopback path, independent processes, per-node
SQLite databases and ephemeral test keys. The contact engines are
2,097,153 through 2,097,157. The IPN nodes are 10 → 20 → 30 → 40 → 50.
Each LTP session carries one all-red service 1 block using 256-byte data
segments. Run both raw UDP and CCSDS EPP protocol ID 1. Direct BP in
EPP protocol ID 4 is a separate control.

These tests require the matching changes in all three projects. The earlier
standalone Rust LTP release alone cannot enable signed custody on C peers.
The scope is the Linux five-node lab. It excludes BP fragmentation, dynamic
routing, authentication of LTP control traffic, physical space links and
flight qualification. Simulated propagation applies only to the explicitly
disrupted mixed contact.

For a separate test with AOS framing on the mixed hop, see the
[paired C and Rust frame adapters](aos-packet-service.md).

## Policy and implementation

* The source encrypts application payloads with AES-256-GCM. Only endpoints
  load the same 32-byte payload key. The trusted transit nodes see ciphertext.
  Each neighboring pair uses an independent 64-byte HMAC key. The receiver
  signs a type-13 compressed custody signal (CCS) with a full-scope
  HMAC-SHA-512 BIB and sends it in a new reverse LTP session.
* On C select `BPNODE_DEMO_LTP=1`. Set `BPNODE_DEMO_EPP=1` only for EPI 1.
  Specify `BPNODE_DEMO_LTP_UPSTREAM_BIB_KEY_FILE` to sign toward the preceding
  custodian and `BPNODE_DEMO_LTP_DOWNSTREAM_BIB_KEY_FILE` to verify the next
  custodian. The source only verifies, the destination only signs and a relay
  needs both. Files contain raw binary keys. Do not mix direct EPP and LTP
  key settings. Omitting both hop keys retains the legacy unsigned C profile.
  Keep the lab isolated. Engine numbers and addresses cannot authenticate a
  data sender at a keyless relay.
* The C mission calls `BPNode_DemoPacketPolicy` on a complete block before
  segmentation and after reassembly, outside the LTP lifecycle lock. The
  bridge retains its original `BPLib_BSL_EppInit` and `BPLib_BSL_EppCcs`
  API names. A rejected signal never reaches BPLib. Failed admission calls
  `BP_LtpFinish` with failure. An LTP report alone cannot release BP custody.
* On Rust use `RUST_BPNODE_LTP_ROLE` and the corresponding
  `RUST_BPNODE_LTP_UPSTREAM_BIB_KEY_FILE` and
  `RUST_BPNODE_LTP_DOWNSTREAM_BIB_KEY_FILE`. Provision
  `RUST_BPNODE_LTP_BCB_KEY_FILE` only at endpoints. The driver configures
  peer IPs, engines, listeners and role-specific IPN neighbors. The Rust
  relay at node 40 has a separate upstream contact with node 30.
* The C mission sends clockless bundles. After a corrupted return signal
  the C custodian refreshes Bundle Age on retransmission. The original Rust
  inbox hashed the entire opened wire image and recorded **five receipts
  for four ADUs**. The file subscriber rejected a second delivery.
  Rust now identifies these nonfragmented local packet deliveries by source
  and creation tuple. It restores the original age and CRC for full digest
  comparison, keeps the highest age and checks expiry against both received
  age and local residence. The transaction rolls back on conflicting content.
  A repeat after consumption produces another CCS without publishing the ADU
  again. The new unit test also checks that a different sequence is deliverable.
  Preserve sender sequence uniqueness, receipt rows, WALs, keys and endpoint
  identities. Drain before upgrading. Historical full-wire receipts cannot be
  reconstructed from a digest alone.

## Repeat the tests

Use the Linux prerequisites in [the LTP guide](ltp.md) and the
[direct EPP mixed build guide](epp-interop.md). Start with absolute
`BPSEC_WORKSPACE` (C integration) and `RUST_WORKSPACE` (Rust) paths.
Use fresh build directories. The Rust file driver needs both features
compiled because it also hosts the existing EPP fixture. The raw test omits
the EPP selector. The raw C build and Rust cFE modules exclude EPP.

```bash
set -eu
cd "$BPSEC_WORKSPACE"
. .venv/bin/activate
work=$(mktemp -d)
python demo/five_node.py build --ltp --build-dir "$work/udp"
python demo/five_node.py build --ltp --epp --build-dir "$work/epp"
cd "$RUST_WORKSPACE"
for mode in udp epp; do
  check() {
    python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$work/$mode" --ltp "$mode" "$@"
  }
  check --case all
  check --case sink --append-tag
  check --case relay --append-tag
  check --case relay --drop-ccs
  check --case relay --append-tag --drop-ccs
  check --case source --drop-ccs
  for role in source sink; do
    check --case "$role" --disrupt
    check --case "$role" --disrupt --restart
  done
done
python examples/check_mixed_epp.py "$BPSEC_WORKSPACE" "$work/epp" --case all
```

Keep the default port range free or use `--base` with 112 ports of
headroom. Run the native missions serially. The driver normally discards
temporary keys, logs, databases and plaintext. Never publish a directory
created with `--evidence`.

## Acceptance checks

| Cases per LTP mode | What is exercised |
| --- | --- |
| 4 regular placements | Rust at both endpoints, at relay 40, only at the source or only at the destination. |
| 2 appended-tag cases | A C source appends its AES-GCM tag with Rust at the destination or at relay 40. Default cases carry the tag in the security block. |
| 3 lost-signal cases | Drop the first C sink CCS with Rust at relay 40 under both tag layouts, then with Rust at source 10. The last case loses a C-to-C response. |
| 2 disrupted exchanges | At either mixed endpoint add 1,300 ms each way, discard one nonfinal data segment, require selective repair, and flip one HMAC byte on reverse custody signals until delivery and retention are verified. |
| 2 disrupted exchanges with restart | Repeat the previous tests and kill only the Rust test endpoint after proving retention. Restart with its existing databases and no new application submission before allowing valid signals. |

In the delayed cases the selected link uses a 500 ms processing margin,
one extra LTP retry and a 3,100 ms timer. The Rust BP retry is 18 seconds.
The C mission retains its 30-second BP retry. Before the return path
recovers, a Rust source must retain four frames, retry records, peer
bindings and protected images. A C sender at node 40 must retain four
custodial rows. The adapter checks actual repair and link acknowledgments
and requires a rejection in the receiving process log.

Both-endpoint cases use three distinct 1,024-byte Software Bus patterns
through three C relays. The Rust relay cases use native cFE and the C file
application. Single Rust endpoints run the native workers with a test-only
file adapter. File cases compare 64-, 1,024- and 4,096-byte segments and
the end record. Duplicate Rust file delivery fails the test. The driver
requires C signing and verification on each applicable contact, no remaining
C custodial rows, and the expected Rust receipts with no live frames,
retries, offer peers, protected images, handoffs or pending acceptances,
both before and after shutdown.

## Validation record

All 26 mixed LTP cases passed after resolving the duplicate delivery.
The 13 cases on each framing delivered the exact expected data and drained
all custody. The four direct EPP placement controls also passed. The two
three-node Rust-only disruption controls retained all three protected
offers during MAC corruption and then drained all six stores.

The C suite passed 58 tests with both CLAs and the extended interoperability
fixtures, 40 in the raw LTP build and 38 with both optional CLAs off.
The Rust all-feature release suite passed 218 tests with five separate
driver cases ignored by Cargo. The mixed file driver invokes one of those
ignored entry points explicitly. These are local results. The preceding
public Rust workflow covered the standalone implementation before these
mixed changes. No throughput or flight qualification claim is made.
