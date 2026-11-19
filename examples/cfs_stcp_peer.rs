//! Standalone raw TCP peer for the native cFE STCP smoke application.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    time::{Duration, Instant},
};

/// Announces an ephemeral loopback address, then verifies one STCP exchange.
fn main() -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    println!("{}", listener.local_addr()?);
    io::stdout().flush()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut peer = loop {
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
    let mut request = [0; 7];
    peer.read_exact(&mut request)?;
    if &request != b"\0\0\0\x03DTN" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected request bytes",
        ));
    }
    peer.write_all(b"\0\0\0\x03ACK")?;
    println!("STCP peer verified request and sent response");
    Ok(())
}
