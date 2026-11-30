//! Standalone Rust destination for standard and compressed bundle reports.

use bpsec_bplib_rust::{
    bundle::Ipn,
    report_archive::{serve, ReportArchive},
};
use std::{
    env,
    net::{Ipv4Addr, TcpListener},
    path::Path,
};

/// Runs the destination with saving enabled unless explicitly disabled.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let port: u16 = args
        .next()
        .ok_or("usage: report_collector PORT [NODE] [DIRECTORY]")?
        .parse()?;
    let endpoint = Ipn(args.next().map_or(Ok(50), |node| node.parse())?, 0);
    let directory = args.next().unwrap_or_else(|| "bundle-reports".into());
    if args.next().is_some() || endpoint.0 == 0 {
        return Err("expected a valid node and at most three arguments".into());
    }
    let archive = match env::var("RUST_BPSEC_SAVE_REPORTS").as_deref() {
        Ok("0") => None,
        Ok("1") | Err(env::VarError::NotPresent) => {
            Some(ReportArchive::open(Path::new(&directory), endpoint)?)
        }
        _ => return Err("RUST_BPSEC_SAVE_REPORTS must be 0 or 1".into()),
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    println!(
        "Report collector at {} for ipn:{}.0",
        listener.local_addr()?,
        endpoint.0
    );
    serve(listener, endpoint, archive.as_ref())?;
    Ok(())
}
