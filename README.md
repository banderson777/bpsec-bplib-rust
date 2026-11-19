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
