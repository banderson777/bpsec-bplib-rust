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
against the legacy wire framing. Socket timeouts apply per blocking operation.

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
