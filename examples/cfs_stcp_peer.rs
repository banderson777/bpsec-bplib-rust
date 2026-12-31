//! Standalone raw TCP peer for the native cFE STCP smoke application.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    time::{Duration, Instant},
};

/// Announces an ephemeral loopback address, then verifies one STCP exchange.
fn main() -> io::Result<()> {
    serve(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?, io::stdout())
}

/// Verify a single peer and send readiness and completion messages to the caller.
fn serve(listener: TcpListener, mut output: impl Write) -> io::Result<()> {
    let mut peer = accept_peer(listener, &mut output)?;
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
    writeln!(output, "STCP peer verified request and sent response")?;
    Ok(())
}

// Wait for an inbound loopback peer until the fixture deadline.
fn accept_peer(listener: TcpListener, mut output: impl Write) -> io::Result<std::net::TcpStream> {
    listener.set_nonblocking(true)?;
    writeln!(output, "{}", listener.local_addr()?)?;
    output.flush()?;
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

// Supplemental dispatch qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod dispatch_checks {
    use super::*;
    // [T549] Check complete STCP fixture and advertised length over loopback.
    #[test]
    fn peer_checks_length_and_exact_fixture() {
        use std::net::TcpStream;
        for mode in ["ok", "short", "changed"] {
            // Test-harness prefixes and capture settings must never govern readiness.
            std::thread::scope(|scope| {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let addr = listener.local_addr().unwrap();
                let server = scope.spawn(move || {
                    let mut report = Vec::new();
                    let r = serve(listener, &mut report);
                    match mode {
                        "ok" => r.unwrap(),
                        "short" => {
                            assert_eq!(r.unwrap_err().to_string(), "unexpected frame length")
                        }
                        _ => assert_eq!(r.unwrap_err().to_string(), "unexpected bundle bytes"),
                    };
                    let mut expected = format!("{addr}\n");
                    if mode == "ok" {
                        expected.push_str("STCP peer verified request and sent response\n");
                    }
                    assert_eq!(report, expected.as_bytes());
                });
                let mut socket = TcpStream::connect(addr).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut fixture =
                    include_bytes!("../tests/fixtures/bpv7-block-crc16.cbor").to_vec();
                if mode == "short" {
                    fixture.clear()
                } else if mode == "changed" {
                    fixture[0] ^= 1;
                }
                socket
                    .write_all(&(fixture.len() as u32).to_be_bytes())
                    .unwrap();
                socket.write_all(&fixture).unwrap();
                let mut reply = Vec::new();
                socket.read_to_end(&mut reply).unwrap();
                if mode == "ok" {
                    assert_eq!(reply[..4], ((reply.len() - 4) as u32).to_be_bytes());
                    assert_eq!(
                        &reply[4..],
                        include_bytes!("../tests/fixtures/bpv7-reply-crc16.cbor")
                    );
                } else {
                    assert!(reply.is_empty());
                }
                server.join().unwrap();
            });
        }
    }
}

// Supplemental resilience qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod resilience_checks {
    use super::*;
    // [T605] Bound the STCP fixture lifetime when no source connects.
    #[test]
    fn stcp_peer_expires_without_a_source() {
        let start = Instant::now();
        let e = accept_peer(
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            io::sink(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(start.elapsed() >= Duration::from_secs(10));
    }
}

// Supplemental contact qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod contact_checks {
    use super::*;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/listener_stop.rs"
    ));
    /// Require the listener to report shutdown immediately instead of waiting for the deadline.
    #[test]
    fn closed_stcp_listener_is_terminal() {
        check_listener(
            "contact_checks::closed_stcp_listener_is_terminal",
            false,
            || {
                accept_peer(
                    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
                    io::sink(),
                )
                .unwrap_err()
            },
        );
    }
}
