//! Test-only peer for the integration repository's check_pq_interop.py.
use bpsec_crypto::bpk1 as pq;
use std::io::{Read, Write};

/// Exchange a single fixed-size packet on standard I/O and compare only the
/// key digest on stderr. Run in an isolated directory with fresh lab keys.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session: [u8; 16] = std::fs::read("session")?
        .try_into()
        .map_err(|_| "invalid session")?;
    let keys = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [mode] if mode == "send" => {
            let (packet, digest) = pq::probe(&session, None)?;
            std::io::stdout().write_all(&packet)?;
            digest
        }
        [] => {
            let mut packet = Vec::new();
            std::io::stdin()
                .take((pq::SIZE + 1) as u64)
                .read_to_end(&mut packet)?;
            pq::probe(&session, Some(&packet))?.1
        }
        _ => return Err("usage: verify_package [send]".into()),
    };
    for byte in keys {
        eprint!("{byte:02x}");
    }
    eprintln!();
    Ok(())
}
