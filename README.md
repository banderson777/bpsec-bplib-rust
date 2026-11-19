# BPSec and BPLib integration in Rust

This is the starting point for a Rust rewrite of the
[original integration](https://github.com/banderson777/bpsec-bplib-integration).
It implements bounded STCP framing and tests the existing wire layout.

Run `cargo test --locked` to check framing. Protocol and deployment parity
remain open, including BPv7, BPSec, TCPCLv4, routing, durable custody, the
five-node runtime, video tools, and the original fault and interoperability tests.
