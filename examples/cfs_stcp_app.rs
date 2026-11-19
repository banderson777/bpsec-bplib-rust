//! Rust work step called by the native cFE application shim.

use bpsec_bplib_rust::connection::StcpConnection;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

/// Verifies an STCP exchange on the cFE task and returns zero on success.
/// Catches Rust panics before control returns to Executive Services.
#[no_mangle]
pub extern "C" fn RustStcp_AppStep() -> i32 {
    if matches!(std::panic::catch_unwind(check_connection), Ok(Ok(()))) {
        0
    } else {
        -1
    }
}

/// Exchanges one frame in each direction with a raw TCP peer on loopback.
/// The raw peer verifies the legacy wire bytes independently of the codec.
fn check_connection() -> io::Result<()> {
    let timeout = Duration::from_secs(2);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let socket = TcpStream::connect_timeout(&listener.local_addr()?, timeout)?;
    let (mut peer, _) = listener.accept()?;
    peer.set_read_timeout(Some(timeout))?;
    peer.set_write_timeout(Some(timeout))?;
    let mut session = StcpConnection::new(socket, 3, timeout)?;

    session.send(b"DTN")?;
    let mut wire = [0; 7];
    peer.read_exact(&mut wire)?;
    if &wire != b"\0\0\0\x03DTN" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected STCP wire bytes",
        ));
    }
    peer.write_all(b"\0\0\0\x03ACK")?;
    if session.receive()? != b"ACK" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected STCP response",
        ));
    }
    Ok(())
}
