//! Seeds and verifies the native cFE deletion-report interoperability scenario.

use bpsec_bplib_rust::{
    bpsec::{protect, replace_custody, unprotect},
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::{decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    relay_store::RelayStore,
    status::{encode_deletion_report, DeletionReason, DeletionSubject},
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    io::{self, Read},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(25);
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

const UNSUPPORTED: &[u8] = &[0x86, 0x18, 0xc0, 3, 4, 1, 0x41, 0xf6, 0x42, 0x55, 0xe3];

/// Builds the protected expired fixture with the selected report destination.
fn fixture_wire(
    identity: DeletionSubject,
    reason: DeletionReason,
) -> Result<Vec<u8>, &'static str> {
    let subject = Bundle {
        source: identity.source,
        destination: Ipn(50, 1),
        report_to: Some(identity.report_to),
        creation_time_ms: identity.creation_time_ms,
        sequence: identity.sequence,
        lifetime_ms: match reason {
            DeletionReason::LifetimeExpired => 1,
            _ => u64::MAX,
        },
        payload: b"expired native interoperability fixture",
    };
    let mut wire = subject.encode_with_deletion_request(UPSTREAM, true);
    let extension: Option<&[u8]> = match reason {
        // CRC-16 block 3, Hop Count [limit 1, count 1].
        DeletionReason::HopLimitExceeded => {
            Some(&[0x86, 10, 3, 0, 1, 0x43, 0x82, 1, 1, 0x42, 0xed, 0x20])
        }
        // CRC-16 block 3, private block type 192 with delete-on-unsupported set.
        DeletionReason::BlockUnsupported => Some(UNSUPPORTED),
        _ => None,
    };
    if let Some(extension) = extension {
        let custody = wire
            .windows(3)
            .position(|bytes| bytes == [0x86, 13, 2])
            .ok_or("fixture custody block is missing")?;
        wire.splice(custody..custody, extension.iter().copied());
    }
    protect(&bpsec_crypto::SoftwareCryptoProvider::lab_vector(), &wire)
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
    let mut identify_sink = || {
        if handshake(&mut sink_stream, false, &sink)?.node_id != "ipn:40.0" {
            return Err("unexpected legacy BPNode identity".into());
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    identify_sink()?;
    let mut upstream = connect(base + 3)?;
    let mut source = DeadlineStream::new(&mut upstream, TIMEOUT)?;
    let mut identify_relay = || {
        let relay = handshake(&mut source, true, &session(20))?;
        if relay.node_id != "ipn:30.0" {
            return Err("unexpected Rust relay identity".into());
        }
        Ok::<_, Box<dyn std::error::Error>>(relay)
    };
    let relay = identify_relay()?;
    let subject = DeletionSubject {
        report_to: Ipn(50, 1),
        ..SUBJECT
    };
    let wire = fixture_wire(subject, reason)?;
    if reason == DeletionReason::BlockUnsupported {
        verify_reception(&mut source, &relay, &mut sink_stream, &sink, subject, &wire)?;
    } else {
        send_bundle(&mut source, &relay, 1, 4096, &wire)?;
        let (_, report) = receive_bundle(&mut sink_stream, &sink, 17000)?;
        verify_report(&report, subject, reason)?;
    }
    if source.read(&mut [0])? != 0 {
        return Err("relay sent an unexpected message after the ingress exchange".into());
    }
    println!(
        "Rust cFE ingress deletion report ({reason:?}) reached ipn:50.1 through native BPNode 4"
    );
    Ok(())
}

/// Compares plain BPv7 with and without a payload CRC against the protected custody profile.
fn verify_reception(
    source: &mut DeadlineStream<'_>,
    relay: &SessionInit,
    sink: &mut DeadlineStream<'_>,
    sink_session: &SessionInit,
    subject: DeletionSubject,
    unsupported: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut send_invalid_cases = || {
        let mut corrupt = unsupported.to_vec();
        // RFC 9173 ciphertext has no payload CRC. Target the unsupported
        // extension's own CRC, leaving the encrypted target untouched.
        let last_crc_byte = corrupt
            .windows(UNSUPPORTED.len())
            .position(|window| window == UNSUPPORTED)
            .ok_or("missing unsupported extension")?
            + UNSUPPORTED.len()
            - 1;
        corrupt[last_crc_byte] ^= 1;
        send_bundle(source, relay, 1, 4096, &corrupt)?;
        send_bundle(source, relay, 2, 4096, unsupported)?;
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    send_invalid_cases()?;
    let valid = Bundle {
        source: SUBJECT.source,
        destination: Ipn(50, 1),
        report_to: Some(SUBJECT.report_to),
        creation_time_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .checked_sub(Duration::from_secs(946_684_800))
            .ok_or("host time precedes DTN epoch")?
            .as_millis()
            .try_into()?,
        sequence: 8,
        lifetime_ms: 60_000,
        payload: b"valid data after rejected bundles",
    };
    // Both bundles share the same primary and payload. Only their payload CRC differs.
    let mut verify_acceptance = || {
        send_bundle(source, relay, 3, 4096, &valid.encode_with_primary_crc())?;
        send_bundle(source, relay, 4, 4096, &valid.encode_with_block_crcs())?;
        let protected = protect(
            &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
            &valid.encode_with_custody_crc32c(CustodyTransfer {
                sequence_number: 1,
                ..UPSTREAM
            }),
        )?;
        send_bundle(source, relay, 5, 4096, &protected)?;
        let (transfer, ccs) = receive_bundle(source, &session(20), 17000)?;
        let signals = decode_ccs_bundle(&ccs, Ipn(30, 0), UPSTREAM.admin)?;
        if transfer != 2
            || signals.len() != 1
            || !signals[0].accepted
            || signals[0].sequence_id != 1
            || signals[0].ranges.as_slice() != std::slice::from_ref(&(1..=1))
        {
            return Err("relay did not limit custody acceptance to the valid bundle".into());
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    verify_acceptance()?;

    let mut received_data = false;
    let mut received_report = false;
    for ordinal in 0..8 {
        let (_, wire) = receive_bundle(sink, sink_session, 17000)?;
        if Bundle::decode_legacy_admin(&wire).is_ok() {
            verify_report(&wire, subject, DeletionReason::BlockUnsupported)?;
            received_report = true;
        } else {
            let mut accept_valid_delivery = || {
                let plaintext =
                    unprotect(&bpsec_crypto::SoftwareCryptoProvider::lab_vector(), &wire)?;
                if Bundle::decode_legacy_lab(&plaintext)? != valid {
                    return Err("forwarded data did not match the valid ingress bundle".into());
                }
                let (transfer, _) = replace_custody(&wire, UPSTREAM)?;
                let ccs = encode_acceptance(Ipn(50, 0), transfer, valid.creation_time_ms, ordinal)?;
                send_bundle(sink, &session(40), ordinal + 1, 4096, &ccs)?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            accept_valid_delivery()?;
            received_data = true;
        }
        if received_data && received_report {
            break;
        }
    }
    if !received_data || !received_report {
        return Err("expected both the valid bundle and the unsupported-block report".into());
    }
    println!("Valid protected CRC-32C data followed four rejected ingress transfers through native BPNode 4");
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
        [_, mode, base] if matches!(mode.as_str(), "verify" | "verify-ingress" | "verify-hop-limit" | "verify-reception") => {
            let base = base.parse()?;
            if !(1024..=65530).contains(&base) {
                return Err("expected a port base in 1024..=65530".into());
            }
            match mode.as_str() {
                "verify-ingress" => verify_ingress(base, DeletionReason::LifetimeExpired),
                "verify-reception" => verify_ingress(base, DeletionReason::BlockUnsupported),
                "verify-hop-limit" => verify_ingress(base, DeletionReason::HopLimitExceeded),
                _ => verify(base),
            }
        }
        _ => Err(
            "usage: native_expiration_report seed DIRECTORY | verify|verify-ingress|verify-hop-limit|verify-reception PORT_BASE"
                .into(),
        ),
    }
}
