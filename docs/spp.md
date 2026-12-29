# Standalone Space Packet Protocol CLA

Enable the optional `spp` feature. The [library](../src/spp.rs) works without
allocating packet storage. Use `Channel::new` to configure a direction,
prefix the bytes returned by `header` on transmit and use `receive` to
obtain a sequence count and a borrowed bundle slice on receive.

```bash
cargo test --locked --no-default-features --features spp --lib
cargo build --locked --release --no-default-features --features spp --example spp_peer
peer=target/release/examples/spp_peer
python3 ../bpsec-bplib-integration/demo/check_spp.py --peer "$peer"
```

The channel uses the six-byte [CCSDS Space Packet Protocol primary header](https://ccsds.org/Pubs/133x0b2e2.pdf)
and a single serialized BP bundle as its entire data field. Configure the same
APID (0–2046) and packet type (0 telemetry, 1 telecommand) at both ends.
Native contacts share one [sequence counter per sending APID](packet-profile.md#spp-application-identity)
within a process, including across channel reopens. The standalone tool
uses its explicit starting value.

Version is zero, secondary header absent, sequence flags 11 (unsegmented).
The 16-bit length encodes data bytes minus one. The adapter accepts 1–65,536
data bytes. The tested ION FIFO supports at most 65,536 bytes **including**
the header, so limit the serialized bundle to 65,530 bytes with that peer.
Account for BP headers and security blocks before choosing application sizes.

Run one stream per channel. Both sides of the executable use a four-byte
big-endian record size followed by exactly that many bytes. The size prefix
belongs to the stream provider and stays outside the space packet.

```text
spp_peer tx APID TYPE INITIAL_SEQUENCE   bundle records -> packet records
spp_peer rx APID TYPE INITIAL_SEQUENCE   packet records -> bundle records
```

Transmit increments the 14-bit count modulo 16,384 within the process.
Manage restart state externally. The receiver checks the configuration and
packet layout, but does not enforce continuity or suppress duplicates.
Invalid records terminate the peer with nonzero status before releasing the
bad record. The adapters leave BP parsing, CRC checks, BPSec, replay policy
and custody to the bundle agent. They do not segment bundles, drive a radio
or change any existing flight contact table.

## AlmaLinux 10.3 results

The [stream peer](../examples/spp_peer.rs) passed 18 packet round trips
and 34 rejection cases. All five directed combinations involving Rust passed
with four BPv7 payload sizes each, including both directions with ION.
The [complete matrix and reproduction steps](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/spp.md)
describe the ION provider and validation boundaries. The test used APID 123
and type 0 with ION. Type 1 was exercised by packet vectors only.

## Native cFE contacts

The flight adapter shares the connected UDP packet service and bounded
direct workers with EPP. Select `BPNODE_SPP=1` in
[Makefile.cfs](../examples/Makefile.cfs). This compiles both framing
implementations. Setting `RUST_BPNODE_SPP_CONTACTS` selects SPP alone.
Leave `RUST_BPNODE_EPP` unset. Explicit EPP framing, LTP options and
a stream routing table conflict with this packet profile.

The [contact loader](../examples/support/spp_contacts.rs) reads a private
file of at most 4,096 bytes. Rows give contact ID, local IPv4 socket, peer
IPv4 socket, APID, packet type and optional `ion` on the return link.
For example, the tested ipn:40 relay used these bindings.

```text
0 127.0.0.1:36115 127.0.0.1:36105 123 0
1 127.0.0.1:36104 127.0.0.1:36114 123 0 ion
```

Contact 0 is the primary service. Relays require contact 1 for the upstream
link. The table provisions the native cFE Contacts mask. The primary enables
forwarding and the upstream bit gates relay offers and replies. Use the
existing direct security settings `RUST_BPNODE_EPP_ROLE`, key files and
custodian IDs. Set LISTEN and PEER and, on relays, EPP_UPSTREAM_LISTEN and
EPP_UPSTREAM_PEER under the RUST_BPNODE_ prefix to match the table exactly.
Mismatches, duplicate IDs, idle APID and missing roles fail startup.
The native channel retains its APID count across contact reopens in
the same process. Maximum serialized BP length is 17,000 bytes.

The optional `ion` profile chooses dtn:none and a process-local 32-bit
administrative count **before** full-scope BIB signing. ION preserves these
primary fields when forwarding. The full custody sequence and durable
receipt identity remain independent. Use a reliable DTN clock on restart.
The [AlmaLinux five-node test](https://github.com/banderson777/bpsec-bplib-integration/blob/main/docs/spp-flight.md)
uses C nodes 10 and 20, forwarding-only ION 30, Rust 40 and the live
C COSMOS MOC 50. Only endpoints receive payload keys.
