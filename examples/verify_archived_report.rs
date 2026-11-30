//! Validate one report from stdin for the native BPNode pre-ACK callback.
use bpsec_bplib_rust::{
    bundle::Ipn,
    report_archive::{verify_report, REPORT_LIMIT},
};
use std::{
    env,
    io::{self, Read},
};

/// Require the configured reporter keyring and a full-scope BIB for this endpoint.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let node = args
        .next()
        .ok_or("usage: verify_archived_report NODE")?
        .parse()?;
    if args.next().is_some() || node == 0 || env::var_os("RUST_BPSEC_REPORT_KEYS").is_none() {
        return Err("expected destination node and RUST_BPSEC_REPORT_KEYS".into());
    }
    let mut wire = Vec::new();
    io::stdin()
        .take(REPORT_LIMIT as u64 + 1)
        .read_to_end(&mut wire)?;
    verify_report(&wire, Ipn(node, 0))?;
    Ok(())
}
