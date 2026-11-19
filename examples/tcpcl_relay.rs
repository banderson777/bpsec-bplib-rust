//! Runs the legacy BPNode forwarding check as a standalone host process.

#[path = "support/relay.rs"]
mod relay;

/// Parses the port base and runs the two-contact check.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let base = args.next().ok_or("usage: tcpcl_relay PORT_BASE")?.parse()?;
    if args.next().is_some() {
        return Err("expected one port base".into());
    }
    relay::verify(base)
}
