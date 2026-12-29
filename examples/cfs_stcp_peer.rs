//! Standalone raw TCP peer for the native cFE STCP smoke application.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    time::{Duration, Instant},
};

/// Announces an ephemeral loopback address, then verifies one STCP exchange.
fn main() -> io::Result<()> {
    let mut peer = accept_peer()?;
    let fixture = include_bytes!("../tests/fixtures/bpv7-block-crc16.cbor");
    let mut length = [0; 4];
    peer.read_exact(&mut length)?;
    if u32::from_be_bytes(length) as usize != fixture.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected frame length",
        ));
    }
    let mut request = [0; include_bytes!("../tests/fixtures/bpv7-block-crc16.cbor").len()];
    peer.read_exact(&mut request)?;
    if &request != fixture {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected bundle bytes",
        ));
    }
    let response = include_bytes!("../tests/fixtures/bpv7-reply-crc16.cbor");
    peer.write_all(&(response.len() as u32).to_be_bytes())?;
    peer.write_all(response)?;
    println!("STCP peer verified request and sent response");
    Ok(())
}

fn accept_peer() -> io::Result<std::net::TcpStream> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    println!("{}", listener.local_addr()?);
    io::stdout().flush()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let peer = loop {
        match listener.accept() {
            Ok((peer, _)) => break peer,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    };
    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    peer.set_write_timeout(Some(Duration::from_secs(2)))?;
    Ok(peer)
}
