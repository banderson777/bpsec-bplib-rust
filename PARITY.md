# C BPNode and BPLib compatibility work list

Work from the top down. Each row identifies an observable C behavior and how to verify it in Rust. Close a row when the positive, failure and recovery cases applicable to that behavior pass. Record the source revisions, command and result when updating the evidence. The reference is the integrated C checkout, including its local changes.

| Order | Behavior | Current evidence | Remaining acceptance work |
| --- | --- | --- | --- |
| 1 | BPv7 encoding and reception | Verified two-component IPN data on the native source and sink. Rust accepts report-to `dtn:none`, preserves it through protected forwarding, and suppresses requested deletion reports. Native BPNode relayed a checksummed null-address bundle back to Rust. Rust fixture tests also cover truncation and extension-bearing data. | CRC-free application payload reception verified through native BPNode 2. Continue with contact and route changes in row 2. Fragmentation and reassembly are deferred. |
| 2 | Routing and extension processing | Rust node 3 retains unrouted data and follows a replacement exact-node route over an established contact. Rust retries an interrupted node 4 custody exchange on a replacement contact. The five-node C outage test recovered nine records. | Replay route withdrawal and replacement in native C. Compare destination ranges and service matching, and admit Rust upstream traffic when the downstream contact is already offline at startup. |
| 3 | Convergence layers | STCP framing and TCPCL session tests exist. Native TCPCL endpoints exchanged application data in both directions. | Inventory enabled C adapters and options. Compare segmentation, limits, refusal, disconnect and reconnection with each side as sender. |
| 4 | End-to-end BPSec | Native single-BCB endpoint exchange passed. Rust also has BIB and combined-profile tests. | Compare C policy, accepted targets, key loading and rejection behavior. Verify wrong keys and modified ciphertext produce no delivery. Preserve Rust-only BIB and combined coverage separately. |
| 5 | Custody and durable storage | Rust custody, host custody and relay store suites cover selected acceptance and recovery paths. Mixed restart harness exists. | Compare all four hop acknowledgments, rejection on failed commit, duplicates, replay, restart before/after acceptance and cleanup. Repeat mixed restart runs to resolve the intermittent timeout recorded in CONFORMANCE.md. |
| 6 | Administrative records and reporting | Rust encodes compressed custody signals and selected deletion reports. | Compare supported request flags, reason codes, report destinations and suppression against C. Keep Rust-only reporting cases independently verified. |
| 7 | BPNode and cFS operations | Rust native cFE application harnesses exist. The separate cfs-rust project implements a subset of the framework. | Inventory C commands, tables, housekeeping, events and startup/shutdown behavior. Exercise matching commands and failure paths in each node and compare externally visible state. Track framework substitution separately from Rust running inside C cFE. |
| 8 | Five-node video delivery | The C demo and mixed Rust source/relay harnesses exist. | Run all five Rust roles with endpoint-only keys. Assert custody at every hop, opaque payloads at relays, byte-identical reconstructed segments, EOF, viewer-readable output and recovery after a relay restart. |

## Reproducing the first checks

From the integrated checkout in Linux or WSL, with the native C build in
`build/native` and a free loopback port range starting at 36700, run

```sh
(cd rust-rewrite && cargo test --locked --all-targets)
bash rust-rewrite/examples/check_bpnode_endpoints.sh . build/native 36700
```

On December 4, 2026 all 46 Rust tests passed on Ubuntu with Rust 1.83.0,
including the regression for a wider CBOR unsigned integer encoding of the IPN
scheme in each primary endpoint. The native endpoint harness delivered the exact C source
ADU to Rust and the exact Rust payload to the C sink. Separate Rust sender
processes also produced distinct IVs with the same test key. Source checkouts
were BPNode `d3f10d0`, BPLib `fd4173dd` and Rust `59fcb0a` with local
changes. These results cover the lab profile and one segment.

### Null report destination

The native relay check below sends a checksummed bundle with report-to
`dtn:none` through legacy BPNode 2 and compares the received primary fields
and payload in Rust. The return contact also carries an IPN-addressed report.

```sh
bash rust-rewrite/examples/check_bpnode_relay.sh . build/native 36800
```

The Rust API uses `None` for the null endpoint and `Some(Ipn(node, service))`
for IPN, including `ipn:0.0`. Source and destination still require IPN.
The Rust forwarding test protects the payload, changes custody without a key,
forwards and decrypts it, and checks that an enabled deletion policy produces
no report for the null destination.

The legacy encrypted sink now decodes and encodes the integer-zero SSP for
`dtn:none`. On December 4, 2026, Node 5 decrypted the Rust-generated bundle
and published the exact application payload with this report destination.
Append `--null-report-to` to the native endpoint command above to repeat the
byte comparison. All 13 C mock BPA codec tests passed, including round trips
for the null and text forms and rejection of invalid integer SSPs.

### Primary flags and fragment reception

On December 4, 2026 all 49 Rust tests passed. The flag regression checks
1,024 combinations against the C source rules for nonfragmented data and
administrative records, including an unknown high bit. A BCB round trip
preserves the data flags. Status-report generation is tracked separately in
row 6.

The native relay command above now sends a CRC-16 fragment (one payload byte
of a two-byte ADU), then a complete bundle requesting application
acknowledgment and all four status reports. The first bundle received onward
was the complete bundle, byte-identical with flags 0x74064. The C primary
decoder expects a CRC immediately after lifetime and has no fragment-field
decoder. Rust rejects the fragment at reception. Reassembly is outside
the verified lab profile.

### Canonical block counts, numbering and flags

The lab allows five extensions followed by payload block 1. A BCB consumes
one of those five slots. Rust checks the limit before adding a BCB and on
reception, rejects zero and colliding block numbers, and checks Previous
Node, Bundle Age and Hop Count for duplicates before forwarding.

On December 4, 2026 all 52 Rust tests passed. The C canonical decoder's
`cbor_bounds_regression` accepted the last legal slots and rejected excess
extensions. The mixed endpoint command above delivered a Rust-encrypted
bundle with payload flags 4 to native Node 5 and compared the published
bytes. A Rust regression changed the payload flags and recomputed the block
CRC, then verified that BCB authentication failed.

### CRC-free extensions on data and administrative bundles

All 54 Rust tests passed on December 4, 2026. A keyless Rust relay replaced
the custody block, advanced Bundle Age and Hop Count, and retained CRC type
zero on all three. The Rust sink authenticated and decrypted the forwarded
payload. Custody-signal tests covered malformed extension data, mismatched
CRC fields, unsupported blocks requesting deletion and unprocessed security
blocks before accepting the administrative record.

The native relay command in the null-destination section also sends a
deletion report with a CRC-free Hop Count block from Rust through C BPNode 2.
Rust verified the returned report fields and payload, and the exact canonical
block with count incremented from zero to one and CRC type still zero.

### CRC-free application payload reception

On December 4, 2026, the native relay command above forwarded a separate
cleartext data bundle with a CRC-16 primary and a CRC-free payload. Rust
compared the entire returned bundle and decoded application data with the
source. The regression also checks mismatched CRC declarations and block
lengths. The legacy receive profile still requires a primary CRC.

When Rust protects a CRC-free plaintext payload for the legacy encrypted
profile, it adds CRC-16 to the ciphertext target. The RFC 9173 profile emits
a CRC-free target. Tests decrypt both and check that each receiver rejects
the other profile's target encoding.

### Route withdrawal with custody pending

C BPLib's queue manager matches destination EID patterns against contact
configuration and considers the contact run state before choosing egress.
Its storage path retains custodial bundles. The Rust lab now consults the
destination before sending data to peer 20 or 40.

On December 4, 2026 the Rust suite passed 57 tests. In the TCPCL loopback
regression, node 3 accepted custody, the route for node 50 via node 40 was
withdrawn, and the record stayed pending. Installing a route through node
20 on the same running task delivered the protected payload and a matching
custody signal retired the record. Both contacts were established throughout.
Run `cargo test --locked --example cfs_stcp_app withdrawn_route` from
`rust-rewrite` to reproduce it. The C behavior here was reviewed in source.

### Restoring the node 3 to node 4 contact

On December 4, 2026 all 57 Rust tests passed. The relay recovery regression
closed the node 4 socket after TCPCL acknowledged a transfer and before
custody acceptance. A replacement peer claiming node 99 was rejected and
the record stayed pending across restart. On a subsequent disconnect the
same running node 3 established a new node 4 session, replayed the pending
bundle with its assigned custody ID, and retired it after node 4 accepted.
Run `cargo test --locked --example cfs_stcp_app recovers_after_downstream_disconnect`.

The native C scenario `demo/test_five_node_faults.py --edge 3-4` held node 4
offline and observed nine retained records at node 3. With the source stopped,
the harness started node 4 and restarted node 3. Node 5 produced one segment
matching the source byte for byte, and all running nodes held zero outstanding
custody records for six seconds. The C run exercises restart recovery. The
Rust live reconnect case starts with both contacts established.
