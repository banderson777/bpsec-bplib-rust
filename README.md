# BPSec and BPLib integration in Rust

This is the starting point for a Rust rewrite of the
[original integration](https://github.com/banderson777/bpsec-bplib-integration).
It implements bounded STCP framing and tests the existing wire layout.

Run `cargo test --locked` to check framing. Protocol and deployment parity
remain open, including BPv7, BPSec, TCPCLv4, routing, durable custody, the
five-node runtime, video tools, and the original fault and interoperability tests.

## Deployment target

The five-node DTN lab targets cFS deployment. The application port must retain
the mission startup and lifecycle integration and use cFS services at the
application boundary. The separately maintained
[cFS Rust rewrite](https://github.com/banderson777/cfs-rust) will provide a
second runtime target once it implements and validates those services.

`StcpConnection` sends and receives bounded frames on an owned TCP socket. It
closes the session after a receive or socket-write error so the caller can
reconnect on a clean frame boundary. The loopback test checks bytes directly
against the legacy wire framing. A monotonic timeout applies to each complete frame, including its header and payload.

## Native cFE loader smoke test

On Linux x86-64, build the probe with
`cargo build --locked --example cfs_stcp_smoke`. In a fresh staging directory
with a `cf` subdirectory, copy in a native cFS `core-cpu1` executable. Copy
`target/debug/examples/libcfs_stcp_smoke.so` to `cf/rust_stcp.so` and
`examples/cfs_stcp_smoke.scr` to `cf/cfe_es_startup.scr`. Run `./core-cpu1`
from that directory. Look for the `RUST_STCP` framing self-check marker and
the cFE `OPERATIONAL` state. Stop the isolated instance after verification.

This probe is a cFE startup library. It verifies native loading and the Rust
framing codec. The BPNode application lifecycle and five-node transfers remain
separate milestones.

## Native cFE application task smoke test

After building native cFS with the Unix Makefiles generator, run
`make -f examples/Makefile.cfs CFE_FLAGS=/path/to/sample_app.dir/flags.make`
from this repository. Use the flags generated for the same native CPU build as
the executable. The make target links the Rust work step into a cFE module
whose C entry point calls Executive Services using the mission headers.

Use a fresh staging directory as above, with `target/rust_stcp_app.so` copied
into `cf/` and `examples/cfs_stcp_app.scr` installed as `cf/cfe_es_startup.scr`.
After starting the core, check for the Rust work-step marker and
`Exit Application RUST_STCP_APP Success`. This test exchanges two STCP frames over loopback TCP
on a real cFE application task.

To exercise a separate process, build it in advance with
`cargo build --locked --example cfs_stcp_peer`. Run the resulting peer in
one terminal and start the staged core in a second terminal with
`RUST_STCP_PEER=127.0.0.1:PORT ./core-cpu1`, using the address printed
by the peer. The peer waits up to ten seconds for a connection, checks the
request's wire bytes, sends the response, and exits. Omit the variable for
the self-contained task test.

To build, stage, and verify the two-process exchange in one command, run
`bash examples/check_cfs_stcp.sh /path/to/core-cpu1 /path/to/sample_app.dir/flags.make`.
Use matching files from the same native cFS build. The command prints its
temporary directory and retains both process logs there for inspection.

The separate-peer smoke test exchanges a BPv7 bundle derived from
[RFC 9173 Appendix A.1.1.3](https://www.rfc-editor.org/rfc/rfc9173.html#appendix-A.1.1.3).
The original vector captures an intermediate bundle before protection is
added. The smoke test adds CRC-16 checksums to both blocks for validation by both codecs. Unit
tests cover the original, primary-only, and both-block vectors.

Pass a recursive clone of the legacy integration repository as a third
argument to `examples/check_cfs_stcp.sh` to build the original C STCP
adapter and BPLib/QCBOR codec as the peer. Both decoders verify the
endpoints and payload. The legacy encoder rebuilds both blocks and
computes fresh CRC-16 values for the response. The C fixture provides a bounded node config and
rejects extension storage allocations. Live legacy BPNode delivery and
BPSec remain open.

The legacy peer returns a distinct BPv7 reply with swapped source and
destination, a report-to endpoint matching the reply source, and sequence 41.
The standalone Rust peer returns a matching wire fixture. The cFE application
checks the decoded reply fields and payload.

The TCPCLv4 startup module exchanges contact headers and session parameters
for the legacy BPNode mission's plain-TCP loopback profile. The caller supplies
a stream with timeouts. Bundle segments, acknowledgements, and session lifetime
handling remain separate from this handshake.

To verify session startup against a running legacy BPNode relay, prepare and
start node 2 with the legacy five-node lab commands. Then run
`cargo run --locked --example tcpcl_probe -- 127.0.0.1:4602 ipn:20.0`.
For a custom port base, use that base plus two. The probe verifies the peer's
node ID, prints its advertised limits, and closes the socket.

Append `tests/fixtures/bpv7-block-crc16.cbor` to the probe command to send
one complete TCPCLv4 segment and check the peer's transfer ID and cumulative
length acknowledgement. The acknowledgement verifies transport receipt.
Application delivery is a separate check.

The TCPCLv4 module can also receive one complete segment and acknowledge its
transfer ID and length. It checks both the advertised limits and a separate
allocation limit before reading the payload. Application validation starts
after transport acknowledgement. The multi-segment receiver also checks cumulative size and transfer IDs.

Verify live legacy relay forwarding with
`bash examples/check_bpnode_relay.sh LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE`.
Use a native build of the legacy five-node lab and an unused loopback port
base. The check starts legacy node 2, injects a fresh bundle at its inbound
contact, and compares the bundle delivered on its outbound contact with the
original endpoints, timestamp, and payload. The Rust contacts run in one
host process. The command retains the probe and relay logs in a temporary
directory. This covers one unprotected relay hop. The Rust sender uses 32-byte segments
and validates each cumulative acknowledgement. The Rust receiver advertises a 32-byte segment limit and reassembles
the relay’s outbound transfer.

Append the native `core-cpu1` executable and its matching
`sample_app.dir/flags.make` to the relay check command to run both Rust
contacts on a native cFE application task. The harness starts a separate
legacy cFE process for BPNode and checks the Rust application's success
marker and Executive Services exit status. Both cFE logs are retained.

The relay probe uses a separate monotonic deadline for each TCPCLv4 handshake
and complete transfer. Receiving or acknowledging a segment consumes the same
budget as the rest of that transfer.

Run the legacy application endpoint checks with
`bash examples/check_bpnode_endpoints.sh LEGACY_CHECKOUT LEGACY_NATIVE_BUILD PORT_BASE`.
The harness queues a unique ADU through legacy node 1, verifies its exact
bytes and endpoints in Rust, then generates a distinct ADU and bundle in Rust
for node 5. The legacy C BSL bridge protects the Rust-generated bundle. The
harness compares the file published by node 5 with the distinct Rust input. The isolated source fixture
uses the lab's existing plaintext test mode. Rust runs as a host peer for
this endpoint check. The legacy sink retains its normal BPSec validation.
The separate relay harness covers the Rust cFE task.
