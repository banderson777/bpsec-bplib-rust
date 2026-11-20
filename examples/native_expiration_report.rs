//! Seeds and verifies the native cFE deletion-report interoperability scenario.

use bpsec_bplib_rust::{
    bpsec::protect,
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::CustodyTransfer,
    relay_store::RelayStore,
    status::{encode_lifetime_expired, DeletionSubject},
    tcpcl::{handshake, receive_bundle, SessionInit},
};
use std::{
    io,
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

/// Stages an already expired protected record for the Rust relay to recover.
fn seed(directory: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let subject = Bundle {
        source: SUBJECT.source,
        destination: Ipn(50, 1),
        report_to: SUBJECT.report_to,
        creation_time_ms: SUBJECT.creation_time_ms,
        sequence: SUBJECT.sequence,
        lifetime_ms: 1,
        payload: b"expired native interoperability fixture",
    };
    let wire = protect(
        &[7; 32],
        &subject.encode_with_deletion_request(UPSTREAM, true),
    )?;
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

/// Opens the idle downstream contact and verifies the report received from node 2.
fn verify(base: u16) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, base + 4))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + TIMEOUT;
    let mut downstream = loop {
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
    downstream.set_nonblocking(false)?;
    let peer = handshake(
        &mut DeadlineStream::new(&mut downstream, TIMEOUT)?,
        false,
        &session(40),
    )?;
    if peer.node_id != "ipn:30.0" {
        return Err("unexpected Rust relay identity".into());
    }
    let address = (Ipv4Addr::LOCALHOST, base + 2).into();
    let mut upstream = loop {
        match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
            Ok(socket) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    };
    let local = session(10);
    let mut stream = DeadlineStream::new(&mut upstream, TIMEOUT)?;
    if handshake(&mut stream, true, &local)?.node_id != "ipn:20.0" {
        return Err("unexpected legacy BPNode identity".into());
    }
    let (_, wire) = receive_bundle(&mut stream, &local, 17000)?;
    let report = Bundle::decode_legacy_admin(&wire)?;
    let expected = encode_lifetime_expired(
        Ipn(30, 0),
        SUBJECT,
        report.creation_time_ms,
        1 << 63,
        60_000,
        Some(report.creation_time_ms),
    )?;
    if report != Bundle::decode_legacy_admin(&expected)? {
        return Err("received deletion report does not match the expired subject".into());
    }
    println!("Rust cFE expiration report reached ipn:10.0 through native BPNode 2");
    Ok(())
}

/// Selects queue preparation or destination verification.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    match args.as_slice() {
        [_, mode, directory] if mode == "seed" => seed(Path::new(directory)),
        [_, mode, base] if mode == "verify" => {
            let base = base.parse()?;
            if !(1024..=65530).contains(&base) {
                return Err("expected a port base in 1024..=65530".into());
            }
            verify(base)
        }
        _ => Err("usage: native_expiration_report seed DIRECTORY | verify PORT_BASE".into()),
    }
}
