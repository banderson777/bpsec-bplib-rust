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

The separate-peer smoke test exchanges the BPv7 reference vector from
[RFC 9173 Appendix A.1.1.3](https://www.rfc-editor.org/rfc/rfc9173.html#appendix-A.1.1.3),
also shipped in the legacy BSL decoder corpus. This vector is the intermediate
bundle before security is added. The peer checks the raw bytes and native cFE
checks the decoded fields. The Rust codec currently supports this limited
two-block IPN profile. Live legacy BPNode interoperability and BPSec remain open.

Pass the legacy integration checkout as a third argument to
`examples/check_cfs_stcp.sh` to compile and run the original C STCP adapter
as the peer. The C peer compares the received bundle with the reference
fixture and returns it using the adapter. This checks cross-language
transport and the Rust decoder. The C peer performs fixture comparison;
live legacy BPNode delivery and C-side BPv7 decoding remain open.
