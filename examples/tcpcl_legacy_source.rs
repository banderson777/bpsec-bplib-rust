//! Verify an ADU queued by the legacy BPNode source reaches a Rust socket.

use bpsec_bplib_rust::bpsec::unprotect;
use bpsec_bplib_rust::bundle::{Bundle, Ipn};

use bpsec_bplib_rust::connection::DeadlineStream;
use bpsec_bplib_rust::tcpcl::{handshake, receive_bundle, DuplexInbox, SessionInit};
use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    time::{Duration, Instant},
};

/// Accept one isolated legacy source contact and verify its first application bundle.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = || {
        let mut args = std::env::args().skip(1);
        let port: u16 = args
            .next()
            .ok_or("usage: tcpcl_legacy_source PORT EXPECTED_ADU OUTPUT [KEY [CUSTODY_DB]]")?
            .parse()?;
        let expected_adu = std::fs::read(args.next().ok_or("expected ADU path")?)?;
        let output = args.next().ok_or("expected capture path")?;
        let key_path = args.next();
        let custody_db = args.next();
        if args.next().is_some() {
            return Err("unexpected argument".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((port, expected_adu, output, key_path, custody_db))
    };
    let (port, expected_adu, output, key_path, custody_db) = arguments()?;
    let accept_source = || {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        let timeout = Duration::from_secs(8);
        let deadline = Instant::now() + timeout;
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
        socket.set_nonblocking(false)?;
        Ok::<_, Box<dyn std::error::Error>>((socket, timeout))
    };
    let (mut socket, timeout) = accept_source()?;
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
    let validate_delivery = || {
        let plain = if let Some(key_path) = key_path {
            let key = bpsec_crypto::SoftwareCryptoProvider::load(
                key_path,
                bpsec_crypto::Usage::Confidentiality,
            )?;
            unprotect(&key, &wire)?
        } else {
            wire.clone()
        };
        let bundle = Bundle::decode_legacy_lab(&plain)?;
        if bundle.source != Ipn(10, 1)
            || bundle.destination != Ipn(50, 1)
            || bundle.payload != expected_adu
        {
            return Err("legacy endpoint IDs or application payload mismatch".into());
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    validate_delivery()?;
    std::fs::write(output, &wire)?;
    if let Some(path) = custody_db {
        verify_custody(&mut socket, &local, &peer, &wire, &path)?;
    }
    println!("Delivered exact legacy BPNode ADU from ipn:10.1 to ipn:50.1");
    Ok(())
}

/// Return refusal and acceptance over the live C source contact and inspect its durable state.
fn verify_custody(
    socket: &mut std::net::TcpStream,
    local: &SessionInit,
    peer: &SessionInit,
    wire: &[u8],
    path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use bpsec_bplib_rust::custody::{encode_acceptance, encode_refusal};
    use rusqlite::{Connection, OpenFlags, OptionalExtension};

    let transfer = bpsec_bplib_rust::bpsec::custody_transfer(wire)?
        .ok_or("C source did not request custody")?;
    if transfer.admin != Ipn(10, 0) {
        return Err("unexpected C custody administrator".into());
    }
    let lookup_record = || {
        let database = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        database.busy_timeout(Duration::from_secs(1))?;
        let id: u64 = database.query_row(
        "SELECT bundle_id FROM bundle_data WHERE is_custodial=1 AND egress_attempted=0 ORDER BY id LIMIT 1",
        [],
        |row| row.get(0),
    )?;
        Ok::<_, Box<dyn std::error::Error>>((database, id))
    };
    let (database, id) = lookup_record()?;
    let pending = || -> rusqlite::Result<bool> {
        Ok(database
            .query_row(
                "SELECT egress_attempted FROM bundle_data WHERE bundle_id=? AND is_custodial=1",
                [id],
                |row| row.get::<_, u32>(0),
            )
            .optional()?
            == Some(0))
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("time before DTN epoch")?;
    let now = u64::try_from(now.as_millis())?;
    let sender = Ipn(20, 0);
    let timeout = Duration::from_secs(3);
    let mut verify_refusal = || {
        let refusal = encode_refusal(sender, transfer, now, 1)?;
        let mut inbox = DuplexInbox::default();
        inbox.send_reply(
            &mut DeadlineStream::new(socket, timeout)?,
            local,
            peer,
            17000,
            101,
            &refusal,
        )?;
        // Allow several native scheduler cycles to apply the refusal before testing acceptance.
        let deadline = Instant::now() + Duration::from_millis(750);
        while Instant::now() < deadline {
            if !pending()? {
                return Err("C released custody after a refusal".into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok::<_, Box<dyn std::error::Error>>(inbox)
    };
    let mut inbox = verify_refusal()?;
    println!("C acknowledged the Rust CCS refusal and retained custody");

    let acceptance = encode_acceptance(sender, transfer, now, 2)?;
    inbox.send_reply(
        &mut DeadlineStream::new(socket, timeout)?,
        local,
        peer,
        17000,
        102,
        &acceptance,
    )?;
    let deadline = Instant::now() + timeout;
    while pending()? {
        if Instant::now() >= deadline {
            return Err("C did not release custody after the Rust CCS acceptance".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    println!("C released custody after the Rust CCS acceptance");
    Ok(())
}
