//! Verifies that a live legacy BPNode relay forwards a Rust-generated bundle.

use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    tcpcl::{handshake, receive_single_segment, send_single_segment, SessionInit},
};
use std::{
    env, io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(4);

/// Applies bounded host socket waits to a probe connection.
fn configure(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))
}

/// Opens the two contacts, sends a fresh bundle, and checks the delivered ADU.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let base: u16 = args.next().ok_or("usage: tcpcl_relay PORT_BASE")?.parse()?;
    if !(1024..=65530).contains(&base) || args.next().is_some() {
        return Err("expected one port base in 1024..=65530".into());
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
    configure(&receiver)?;
    let sink = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
        node_id: "ipn:30.0".into(),
    };
    if handshake(&mut receiver, false, &sink)?.node_id != "ipn:20.0" {
        return Err("unexpected outbound relay identity".into());
    }

    let mut sender = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, base + 2).into(), TIMEOUT)?;
    configure(&sender)?;
    let source = SessionInit {
        node_id: "ipn:10.0".into(),
        ..sink
    };
    let relay = handshake(&mut sender, true, &source)?;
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
    send_single_segment(&mut sender, &relay, 1, &bundle.encode_with_block_crcs())?;
    println!("Legacy relay acknowledged the inbound transfer");
    let (_, wire) = receive_single_segment(&mut receiver, &source, 17000)?;
    let received = Bundle::decode(&wire)?;
    if received != bundle {
        return Err("forwarded endpoint, timestamp, or payload mismatch".into());
    }
    println!("Legacy relay forwarded exact Rust payload from ipn:10.1 to ipn:50.1");
    Ok(())
}
