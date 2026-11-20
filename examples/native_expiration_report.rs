//! Seeds and verifies the native cFE deletion-report interoperability scenario.

use bpsec_bplib_rust::{
    bpsec::protect,
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::CustodyTransfer,
    relay_store::RelayStore,
    status::{encode_deletion_report, DeletionReason, DeletionSubject},
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    io::{self, Read},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(14);
const SUBJECT: DeletionSubject = DeletionSubject {
    source: Ipn(10, 1),
    report_to: Ipn(10, 0),
    creation_time_ms: 1,
    sequence: 7,
};
const UPSTREAM: CustodyTransfer = CustodyTransfer {
    admin: Ipn(20, 0),
    sequence_id: 1,
    sequence_number: 0,
};

/// Builds the protected expired fixture with the selected report destination.
fn fixture_wire(
    identity: DeletionSubject,
    reason: DeletionReason,
) -> Result<Vec<u8>, &'static str> {
    let subject = Bundle {
        source: identity.source,
        destination: Ipn(50, 1),
        report_to: identity.report_to,
        creation_time_ms: identity.creation_time_ms,
        sequence: identity.sequence,
        lifetime_ms: match reason {
            DeletionReason::LifetimeExpired => 1,
            DeletionReason::HopLimitExceeded => u64::MAX,
        },
        payload: b"expired native interoperability fixture",
    };
    let mut wire = subject.encode_with_deletion_request(UPSTREAM, true);
    if reason == DeletionReason::HopLimitExceeded {
        // CRC-16 canonical block 3 carries [hop limit 1, hop count 1].
        let hop_count = [0x86, 10, 3, 0, 1, 0x43, 0x82, 1, 1, 0x42, 0xed, 0x20];
        let custody = wire
            .windows(3)
            .position(|bytes| bytes == [0x86, 13, 2])
            .ok_or("fixture custody block is missing")?;
        wire.splice(custody..custody, hop_count);
    }
    protect(&[7; 32], &wire)
}

/// Stages the expired record for the Rust relay to recover.
fn seed(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let wire = fixture_wire(SUBJECT, DeletionReason::LifetimeExpired)?;
    RelayStore::open(directory)?.accept(
        &wire,
        CustodyTransfer {
            admin: Ipn(30, 0),
            sequence_id: 30,
            sequence_number: 0,
        },
    )?;
    Ok(())
}

/// Advertises the TCPCL limits and identity of one controlled neighboring node.
fn session(node: u64) -> SessionInit {
    SessionInit {
        node_id: format!("ipn:{node}.0"),
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
    }
}

/// Accepts a single bounded loopback contact.
fn accept(port: u16) -> io::Result<TcpStream> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + TIMEOUT;
    let downstream = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    };
    downstream.set_nonblocking(false)?;
    Ok(downstream)
}

/// Connects to a lab process that may still be starting.
fn connect(port: u16) -> io::Result<TcpStream> {
    let deadline = Instant::now() + TIMEOUT;
    let address = (Ipv4Addr::LOCALHOST, port).into();
    loop {
        match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
            Ok(socket) => return Ok(socket),
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Opens the idle downstream contact and verifies the report received from node 2.
fn verify(base: u16) -> Result<(), Box<dyn std::error::Error>> {
    let mut downstream = accept(base + 4)?;
    let peer = handshake(
        &mut DeadlineStream::new(&mut downstream, TIMEOUT)?,
        false,
        &session(40),
    )?;
    if peer.node_id != "ipn:30.0" {
        return Err("unexpected Rust relay identity".into());
    }
    let mut upstream = connect(base + 2)?;
    let local = session(10);
    let mut stream = DeadlineStream::new(&mut upstream, TIMEOUT)?;
    if handshake(&mut stream, true, &local)?.node_id != "ipn:20.0" {
        return Err("unexpected legacy BPNode identity".into());
    }
    let (_, wire) = receive_bundle(&mut stream, &local, 17000)?;
    verify_report(&wire, SUBJECT, DeletionReason::LifetimeExpired)?;
    println!("Rust cFE expiration report reached ipn:10.0 through native BPNode 2");
    Ok(())
}

/// Sends an expired bundle to the running Rust relay and checks both contacts.
fn verify_ingress(base: u16, reason: DeletionReason) -> Result<(), Box<dyn std::error::Error>> {
    let mut destination = accept(base + 5)?;
    let sink = session(50);
    let mut sink_stream = DeadlineStream::new(&mut destination, TIMEOUT)?;
    if handshake(&mut sink_stream, false, &sink)?.node_id != "ipn:40.0" {
        return Err("unexpected legacy BPNode identity".into());
    }
    let mut upstream = connect(base + 3)?;
    let mut source = DeadlineStream::new(&mut upstream, TIMEOUT)?;
    let relay = handshake(&mut source, true, &session(20))?;
    if relay.node_id != "ipn:30.0" {
        return Err("unexpected Rust relay identity".into());
    }
    let subject = DeletionSubject {
        report_to: Ipn(50, 1),
        ..SUBJECT
    };
    send_bundle(
        &mut source,
        &relay,
        1,
        4096,
        &fixture_wire(subject, reason)?,
    )?;

    let (_, wire) = receive_bundle(&mut sink_stream, &sink, 17000)?;
    verify_report(&wire, subject, reason)?;
    if source.read(&mut [0])? != 0 {
        return Err("relay sent an unexpected message after the expired ingress transfer".into());
    }
    println!("Rust cFE ingress deletion report ({reason:?}) reached ipn:50.1 through native BPNode 4 without a custody acceptance");
    Ok(())
}

/// Compares the received status payload and bundle identity with the fixture.
fn verify_report(
    wire: &[u8],
    subject: DeletionSubject,
    reason: DeletionReason,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = Bundle::decode_legacy_admin(wire)?;
    let expected = encode_deletion_report(
        Ipn(30, 0),
        subject,
        report.creation_time_ms,
        1 << 63,
        60_000,
        Some(report.creation_time_ms),
        reason,
    )?;
    if report != Bundle::decode_legacy_admin(&expected)? {
        return Err("received deletion report does not match the expired subject".into());
    }
    Ok(())
}

/// Selects queue preparation or destination verification.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    match args.as_slice() {
        [_, mode, directory] if mode == "seed" => seed(Path::new(directory)),
        [_, mode, base] if matches!(mode.as_str(), "verify" | "verify-ingress" | "verify-hop-limit") => {
            let base = base.parse()?;
            if !(1024..=65530).contains(&base) {
                return Err("expected a port base in 1024..=65530".into());
            }
            match mode.as_str() {
                "verify-ingress" => verify_ingress(base, DeletionReason::LifetimeExpired),
                "verify-hop-limit" => verify_ingress(base, DeletionReason::HopLimitExceeded),
                _ => verify(base),
            }
        }
        _ => Err(
            "usage: native_expiration_report seed DIRECTORY | verify|verify-ingress|verify-hop-limit PORT_BASE"
                .into(),
        ),
    }
}
