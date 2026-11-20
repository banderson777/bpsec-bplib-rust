//! Runs a full-scope payload BIB exchange on native cFE application tasks.

use bpsec_bplib_rust::{
    bib::{add_payload_bib_with_scope, verify_payload_bib_with_scope, IntegrityScope},
    bundle::{Bundle, Ipn},
    connection::StcpConnection,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(8);
const SOURCE: Ipn = Ipn(10, 0);
const DESTINATION: Ipn = Ipn(50, 1);
const PAYLOAD: &[u8] = b"native cFE full-scope payload BIB";

/// Loads the fixture key and runs the configured source or destination task.
pub fn run(role: &str) -> Result<(), Box<dyn std::error::Error>> {
    let key_path = std::env::var_os("RUST_BPSEC_BIB_KEY_FILE").ok_or("missing BIB key file")?;
    let mut key_file = File::open(key_path)?;
    let mut key = [0; 64];
    key_file.read_exact(&mut key)?;
    if key_file.read(&mut [0])? != 0 {
        return Err("expected a 64-byte BIB fixture key".into());
    }
    match role {
        "source" => send(&key, false),
        "source-expect-rejection" => send(&key, true),
        "destination" => receive(&key),
        _ => Err("unknown native BIB fixture role".into()),
    }
}

/// Signs the fixed plaintext fixture and checks the destination response.
fn send(key: &[u8; 64], expect_rejection: bool) -> Result<(), Box<dyn std::error::Error>> {
    let peer: SocketAddr = std::env::var("RUST_BPSEC_BIB_PEER")?.parse()?;
    if !peer.is_ipv4() || !peer.ip().is_loopback() {
        return Err("BIB fixture requires a loopback IPv4 peer".into());
    }
    let creation_time_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?
        .as_millis()
        .try_into()?;
    let bundle = Bundle {
        source: SOURCE,
        destination: DESTINATION,
        report_to: SOURCE,
        creation_time_ms,
        sequence: 0,
        lifetime_ms: 60_000,
        payload: PAYLOAD,
    };
    let wire = add_payload_bib_with_scope(
        &bundle.encode_with_crc32c(),
        key,
        SOURCE,
        IntegrityScope::FULL,
    )?;
    let mut session =
        StcpConnection::new(TcpStream::connect_timeout(&peer, TIMEOUT)?, 1024, TIMEOUT)?;
    session.send(&wire)?;
    match session.receive() {
        Ok(payload) if !expect_rejection && payload == PAYLOAD => {
            writeln!(io::stdout(), "BIB source received the verified payload")?;
            Ok(())
        }
        Err(error) if expect_rejection && error.kind() == io::ErrorKind::UnexpectedEof => {
            writeln!(
                io::stdout(),
                "BIB source received no payload after rejection"
            )?;
            Ok(())
        }
        Err(error) => Err(error.into()),
        Ok(_) => Err("unexpected BIB destination response".into()),
    }
}

/// Delivers the payload to the echo step only after full-scope verification.
fn receive(key: &[u8; 64]) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    writeln!(
        io::stdout(),
        "BIB destination listening on {}",
        listener.local_addr()?
    )?;
    let deadline = Instant::now() + TIMEOUT;
    let socket = loop {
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
    let mut session = StcpConnection::new(socket, 1024, TIMEOUT)?;
    let wire = session.receive()?;
    let plain = verify_payload_bib_with_scope(&wire, key, SOURCE, IntegrityScope::FULL)?;
    let bundle = Bundle::decode(&plain)?;
    if bundle.destination != DESTINATION || bundle.source != SOURCE {
        return Err("unexpected verified BIB bundle endpoints".into());
    }
    session.send(bundle.payload)?;
    writeln!(
        io::stdout(),
        "BIB destination delivered the verified payload"
    )?;
    Ok(())
}
