//! Verifies that a live legacy BPNode relay forwards a Rust-generated bundle.

use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(4);

/// Opens the two contacts, sends a fresh bundle, and checks the forwarded ADU.
pub fn verify(base: u16) -> Result<(), Box<dyn std::error::Error>> {
    if !(1024..=65530).contains(&base) {
        return Err("expected a port base in 1024..=65530".into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, base + 3))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + TIMEOUT;
    let mut receiver = loop {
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
    receiver.set_nonblocking(false)?;
    let sink = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 32,
        transfer_mru: 17000,
        node_id: "ipn:30.0".into(),
    };
    if handshake(
        &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
        false,
        &sink,
    )?
    .node_id
        != "ipn:20.0"
    {
        return Err("unexpected outbound relay identity".into());
    }

    let mut sender = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, base + 2).into(), TIMEOUT)?;
    let source = SessionInit {
        node_id: "ipn:10.0".into(),
        keepalive_seconds: sink.keepalive_seconds,
        segment_mru: sink.segment_mru,
        transfer_mru: sink.transfer_mru,
    };
    let relay = handshake(
        &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
        true,
        &source,
    )?;
    if relay.node_id != "ipn:20.0" {
        return Err("unexpected inbound relay identity".into());
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let timestamp = now
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?;
    let payload = format!("Rust relay probe {}", now.as_nanos());
    let bundle = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Ipn(10, 1),
        creation_time_ms: timestamp.as_millis().try_into()?,
        sequence: 0,
        lifetime_ms: 60_000,
        payload: payload.as_bytes(),
    };
    send_bundle(
        &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
        &relay,
        1,
        32,
        &bundle.encode_with_block_crcs(),
    )?;
    println!("Legacy relay acknowledged the segmented inbound transfer");
    let (_, wire) = receive_bundle(
        &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
        &sink,
        17000,
    )?;
    let received = Bundle::decode(&wire)?;
    if received != bundle {
        return Err("forwarded endpoint, timestamp, or payload mismatch".into());
    }
    println!("Legacy relay forwarded exact Rust payload from ipn:10.1 to ipn:50.1");
    Ok(())
}
