//! Verify an ADU queued by the legacy BPNode source reaches a Rust socket.

use bpsec_bplib_rust::bundle::{Bundle, Ipn};

use bpsec_bplib_rust::connection::DeadlineStream;
use bpsec_bplib_rust::tcpcl::{handshake, receive_bundle, SessionInit};
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    time::{Duration, Instant},
};

/// Accept one isolated legacy source contact and verify its first application bundle.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args
        .next()
        .ok_or("usage: tcpcl_legacy_source PORT EXPECTED_ADU OUTPUT")?
        .parse()?;
    let expected_adu = std::fs::read(args.next().ok_or("expected ADU path")?)?;
    let output = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or("expected capture path")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    let timeout = Duration::from_secs(8);
    let deadline = Instant::now() + timeout;
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    };
    socket.set_nonblocking(false)?;
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
        node_id: "ipn:20.0".into(),
    };
    let peer = handshake(
        &mut DeadlineStream::new(&mut socket, timeout)?,
        false,
        &local,
    )?;
    if peer.node_id != "ipn:10.0" {
        return Err("unexpected legacy source identity".into());
    }
    let (_, wire) = receive_bundle(
        &mut DeadlineStream::new(&mut socket, timeout)?,
        &local,
        17000,
    )?;
    let bundle = Bundle::decode_legacy_lab(&wire)?;
    if bundle.source != Ipn(10, 1)
        || bundle.destination != Ipn(50, 1)
        || bundle.payload != expected_adu
    {
        return Err("legacy endpoint IDs or application payload mismatch".into());
    }
    std::fs::write(output, wire)?;
    println!("Delivered exact legacy BPNode ADU from ipn:10.1 to ipn:50.1");
    Ok(())
}
