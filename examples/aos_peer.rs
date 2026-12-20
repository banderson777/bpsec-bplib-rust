//! Binary pipe test driver for the mixed C/Rust AOS adapter. Pipe headers
//! are local test controls and are never copied to the simulated space link.
use bpsec_bplib_rust::{
    aos::{Channel, MAX_PACKET},
    epp::Protocol,
};
use std::io::{self, Read, Write};

/// Parse one required decimal option, rejecting missing or out-of-range values.
fn arg<T: std::str::FromStr>(args: &mut impl Iterator<Item = String>) -> io::Result<T> {
    args.next()
        .and_then(|s| s.parse().ok())
        .ok_or(io::ErrorKind::InvalidInput.into())
}

/// Accept encode, idle or receive requests and flush a length-prefixed reply.
/// An all-ones result length signals rejection. Never read unbounded input.
fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let scid = arg(&mut args)?;
    let vc = arg(&mut args)?;
    let size = arg(&mut args)?;
    let protocol = match arg::<u8>(&mut args)? {
        1 => Protocol::Ltp,
        4 => Protocol::Bundle,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut channel = Channel::new(scid, vc, size, protocol, arg(&mut args)?)?;
    let (mut rx, mut tx) = (io::stdin().lock(), io::stdout().lock());
    let mut command = [0u8; 3];
    while rx.read(&mut command[..1])? != 0 {
        rx.read_exact(&mut command[1..])?;
        let len = u16::from_be_bytes([command[1], command[2]]) as usize;
        // Permit one oversize test vector so the codec itself can reject it.
        if len > MAX_PACKET + 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut data = vec![0; len];
        rx.read_exact(&mut data)?;
        let result = match command[0] {
            b'E' => channel.encode(&data),
            b'I' if len == 0 => Ok(channel.idle()),
            b'D' => channel.receive(&data).map(Option::unwrap_or_default),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        };
        match result {
            Ok(out) => {
                tx.write_all(&(out.len() as u32).to_be_bytes())?;
                tx.write_all(&out)?;
            }
            Err(_) => tx.write_all(&u32::MAX.to_be_bytes())?,
        }
        tx.flush()?;
    }
    Ok(())
}
