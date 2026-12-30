// SPDX-License-Identifier: Apache-2.0
//! Single-channel stream provider. Record lengths are outside the SPP packet.
use bpsec_bplib_rust::spp::{Channel, HEADER, MAX_DATA, MAX_PACKET};
use std::io::{self, Read, Write};

// Construct an invalid-input error for rejected peer settings.
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SPP record or channel")
}

// Parse a numeric setting within the supported range.
fn number(s: &str) -> io::Result<u16> {
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map_err(|_| invalid())
}

// Run the configured SPP peer and report failure to the caller.
fn main() -> io::Result<()> {
    let configuration = || {
        let args: Vec<_> = std::env::args().collect();
        if args.len() != 5 || !matches!(args[1].as_str(), "tx" | "rx") {
            eprintln!("usage: spp_peer tx|rx APID TYPE INITIAL_SEQUENCE");
            return Err(invalid());
        }
        let tx = args[1] == "tx";
        let c = Channel::new(
            number(&args[2])?,
            number(&args[3])?.try_into().map_err(|_| invalid())?,
        )
        .ok_or_else(invalid)?;
        let seq = number(&args[4])?;
        if seq >= 16384 {
            return Err(invalid());
        }
        Ok::<_, io::Error>((tx, c, seq))
    };
    let (tx, c, mut seq) = configuration()?;
    let mut buf = vec![0u8; MAX_PACKET];
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut size = [0; 4];
    while input.read(&mut size[..1])? != 0 {
        input.read_exact(&mut size[1..])?;
        let n = u32::from_be_bytes(size) as usize;
        if !valid_length(n, tx) {
            return Err(invalid());
        }
        let data = if tx {
            buf[..HEADER].copy_from_slice(&c.header(seq, n).ok_or_else(invalid)?);
            input.read_exact(&mut buf[HEADER..HEADER + n])?;
            &buf[..HEADER + n]
        } else {
            input.read_exact(&mut buf[..n])?;
            c.receive(&buf[..n]).ok_or_else(invalid)?.1
        };
        output.write_all(&(data.len() as u32).to_be_bytes())?;
        output.write_all(data)?;
        output.flush()?;
        seq = (seq + 1) & 0x3fff;
    }
    Ok(())
}

// Check the packet size against the managed length limit.
fn valid_length(n: usize, tx: bool) -> bool {
    n != 0 && n <= if tx { MAX_DATA } else { MAX_PACKET }
}
