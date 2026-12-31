//! Verifies that a live legacy BPNode relay forwards a Rust-generated bundle.

use bpsec_bplib_rust::{
    bpsec::protect,
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    experimental_combined,
    status::{encode_lifetime_expired, DeletionSubject},
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(4);

/// Checks native relay forwarding in both directions using data and a deletion report.
pub fn verify(base: u16) -> Result<(), Box<dyn std::error::Error>> {
    let (inbound, outbound) = contact_addresses(base)?;
    verify_contacts(TcpListener::bind(outbound)?, inbound)
}

/// Map the native relay's fixed port offsets only after validating the base.
fn contact_addresses(base: u16) -> Result<(SocketAddr, SocketAddr), Box<dyn std::error::Error>> {
    if !(1024..=65530).contains(&base) {
        return Err("expected a port base in 1024..=65530".into());
    }
    Ok((
        (Ipv4Addr::LOCALHOST, base + 2).into(),
        (Ipv4Addr::LOCALHOST, base + 3).into(),
    ))
}

/// Own the listening socket through accept so no other test can claim its port.
fn accept_outbound(
    listener: TcpListener,
) -> Result<(TcpStream, SessionInit, SessionInit), Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    // The native BPNode process initializes cFE and its storage before
    // opening this contact, which takes longer than a transfer on loopback.
    let deadline = Instant::now() + Duration::from_secs(12);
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
    let outbound_relay = handshake(
        &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
        false,
        &sink,
    )?;
    if outbound_relay.node_id != "ipn:20.0" {
        return Err("unexpected outbound relay identity".into());
    }
    Ok((receiver, sink, outbound_relay))
}

/// Verify both directions using an already bound outbound listener and the relay's inbound address.
fn verify_contacts(
    listener: TcpListener,
    inbound: SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut receiver, sink, outbound_relay) = accept_outbound(listener)?;

    let open_source = || {
        let mut sender = TcpStream::connect_timeout(&inbound, TIMEOUT)?;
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
        Ok::<_, Box<dyn std::error::Error>>((sender, source, relay))
    };
    let (mut sender, source, relay) = open_source()?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let timestamp = now
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?;
    let payload = format!("Rust relay probe {}", now.as_nanos());
    let bundle = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: None,
        creation_time_ms: timestamp.as_millis().try_into()?,
        sequence: 0,
        lifetime_ms: 60_000,
        payload: payload.as_bytes(),
    };
    if let Some(directory) = std::env::var_os("RUST_TCPCL_COMBINED_FIXTURE_DIR") {
        let write_combined_fixture = || {
            // Keep the interoperability fixture on a fresh pair of contacts.
            let (integrity, encryption) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
            let plaintext = bundle.encode_with_block_crcs();
            let wire =
                experimental_combined::seal(&plaintext, &integrity, &encryption, Ipn(10, 0))?;
            let directory = std::path::Path::new(&directory);
            fs::write(directory.join("combined.cbor"), &wire)?;
            fs::write(directory.join("combined-plaintext.cbor"), &plaintext)?;
            fs::write(
                directory.join("single-bcb.cbor"),
                protect(&encryption, &plaintext)?,
            )?;
            Ok::<_, Box<dyn std::error::Error>>((integrity, encryption, wire))
        };
        let (integrity, encryption, wire) = write_combined_fixture()?;
        let mut verify_combined = || {
            send_bundle(
                &mut DeadlineStream::new(&mut sender, Duration::from_secs(8))?,
                &relay,
                1,
                32,
                &wire,
            )?;
            println!("Legacy BPNode acknowledged the combined fixture at TCPCL ingress");
            let (_, received) = receive_bundle(
                &mut DeadlineStream::new(&mut receiver, Duration::from_secs(8))?,
                &sink,
                17000,
            )?;
            if received != wire {
                return Err("legacy BPNode changed the combined BPSec wire bytes".into());
            }
            let decoded =
                experimental_combined::open(&received, &integrity, &encryption, Ipn(10, 0))?;
            check_opened(&decoded, &bundle)?;
            println!("Legacy BPNode forwarded the combined BPSec bundle byte for byte");
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        verify_combined()?;
        return Ok(());
    }
    // Exercise the application acknowledgment and all four status requests
    // together with the do-not-fragment and status-time bits.
    let mut verify_flags = || {
        let flagged = bundle.encode_legacy_data(0x74064)?;
        // TCPCL acknowledges complete frames before BPv7 reception. The first
        // onward bundle must be the valid control, never this one-byte fragment.
        send_bundle(
            &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
            &relay,
            1,
            32,
            include_bytes!("../../tests/fixtures/bpv7-fragment-crc16.cbor"),
        )?;
        send_bundle(
            &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
            &relay,
            2,
            32,
            &flagged,
        )?;
        println!("Legacy relay acknowledged the segmented inbound transfer");
        let (_, wire) = receive_bundle(
            &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
            &sink,
            17000,
        )?;
        let (received, flags) = Bundle::decode_legacy_data_with_flags(&wire)?;
        if received != bundle || flags != 0x74064 || wire != flagged {
            return Err("forwarded endpoint, timestamp, or payload mismatch".into());
        }
        println!("Legacy relay forwarded exact Rust payload from ipn:10.1 to ipn:50.1");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    verify_flags()?;
    // A distinct creation tuple prevents duplicate suppression from masking
    // the independent cleartext payload-CRC case.
    let mut verify_crc_free = || {
        let crc_free = Bundle {
            sequence: bundle.sequence + 1,
            ..bundle
        };
        let plain = crc_free.encode_with_primary_crc();
        send_bundle(
            &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
            &relay,
            3,
            32,
            &plain,
        )?;
        let (_, forwarded) = receive_bundle(
            &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
            &sink,
            17000,
        )?;
        check_plain(&forwarded, &plain, &crc_free)?;
        println!("Legacy BPNode forwarded the CRC-free application payload byte for byte");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    verify_crc_free()?;
    // Node 2 routes traffic for ipn:10.0 back over its upstream contact.
    let mut verify_deletion = || {
        let timestamp_ms = bundle.creation_time_ms;
        let mut report = encode_lifetime_expired(
            Ipn(30, 0),
            DeletionSubject {
                source: Ipn(10, 0),
                report_to: Ipn(10, 0),
                creation_time_ms: timestamp_ms,
                sequence: 0,
            },
            timestamp_ms,
            1,
            60_000,
            Some(timestamp_ms),
        )?;
        // Insert a five-field (CRC-free) Hop Count block before this fixture's
        // checksummed payload. The sink must still recognize the returned report.
        let payload = report
            .windows(5)
            .position(|bytes| bytes == [0x86, 1, 1, 0, 1])
            .ok_or("missing report payload header")?;
        report.splice(payload..payload, [0x85, 10, 3, 0, 0, 0x43, 0x82, 10, 0]);
        send_bundle(
            &mut DeadlineStream::new(&mut receiver, TIMEOUT)?,
            &outbound_relay,
            1,
            32,
            &report,
        )?;
        let (_, received_report) = receive_bundle(
            &mut DeadlineStream::new(&mut sender, TIMEOUT)?,
            &source,
            17000,
        )?;
        if Bundle::decode_legacy_admin(&received_report)? != Bundle::decode_legacy_admin(&report)? {
            return Err("forwarded deletion report envelope or payload mismatch".into());
        }
        let hop_after_relay = [0x85, 10, 3, 0, 0, 0x43, 0x82, 10, 1];
        if !received_report
            .windows(hop_after_relay.len())
            .any(|field| field == hop_after_relay)
        {
            return Err("expected CRC-free Hop Count increment on the forwarded report".into());
        }
        println!("Legacy relay forwarded the BPv7 deletion report from ipn:30.0 to ipn:10.0");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    verify_deletion()?;
    Ok(())
}

/// Compare authenticated output to the originating bundle independently of
/// the earlier protected-wire equality check.
fn check_opened(decoded: &[u8], bundle: &Bundle<'_>) -> Result<(), &'static str> {
    if Bundle::decode(decoded)? != *bundle {
        return Err("combined BPSec payload or primary fields changed");
    }
    Ok(())
}

/// Require exact bytes and the expected decoded subject for the plain control.
fn check_plain(forwarded: &[u8], plain: &[u8], crc_free: &Bundle<'_>) -> Result<(), &'static str> {
    if forwarded != plain || Bundle::decode_legacy_lab(forwarded)? != *crc_free {
        return Err("CRC-free application bundle changed in transit");
    }
    Ok(())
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
    // Obtain the identity used to correlate incoming data.
    fn identity(id: u64) -> SessionInit {
        SessionInit {
            node_id: format!("ipn:{id}.0"),
            segment_mru: 32,
            transfer_mru: 17000,
            keepalive_seconds: 0,
        }
    }
    /// Let the OS choose each contact and keep both sockets open until their owners accept.
    fn bind_contacts() -> io::Result<(TcpListener, TcpListener)> {
        Ok((
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
        ))
    }

    /// [T653, T654] Check port arithmetic separately from the live test's two exclusive sockets.
    #[test]
    fn reserved_contacts_cannot_be_rebound() {
        for base in [1024, 65530] {
            assert_eq!(
                contact_addresses(base).unwrap(),
                (
                    (Ipv4Addr::LOCALHOST, base + 2).into(),
                    (Ipv4Addr::LOCALHOST, base + 3).into()
                )
            );
        }
        for base in [1023, 65531] {
            assert!(contact_addresses(base).is_err());
        }
        let (first, second) = bind_contacts().unwrap();
        let inbound = first.local_addr().unwrap();
        let outbound = second.local_addr().unwrap();
        assert_ne!(inbound, outbound);
        for addr in [inbound, outbound] {
            assert_eq!(
                TcpListener::bind(addr).unwrap_err().kind(),
                io::ErrorKind::AddrInUse
            );
        }
    }

    /// Exercise one relay configuration with no port probe or startup sleep.
    fn trial(mode: &str) -> Result<(), Box<dyn std::error::Error>> {
        let (listener, outbound) = bind_contacts()?;
        let inbound = listener.local_addr()?;
        let peer = outbound.local_addr()?;
        listener.set_nonblocking(true)?;
        std::thread::scope(|scope| {
            let relay = scope.spawn(move || {
                let deadline = Instant::now() + TIMEOUT;
                let mut tx = TcpStream::connect_timeout(&peer, TIMEOUT).unwrap();
                let mut out = DeadlineStream::new(&mut tx, TIMEOUT).unwrap();
                let sink = handshake(
                    &mut out,
                    true,
                    &identity(if mode == "out" { 21 } else { 20 }),
                )
                .unwrap();
                if mode == "out" {
                    return;
                }
                let mut rx = loop {
                    if let Ok((sock, _)) = listener.accept() {
                        break sock;
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(2));
                };
                let mut input = DeadlineStream::new(&mut rx, TIMEOUT).unwrap();
                let relay = identity(if mode == "in" { 21 } else { 20 });
                let src = handshake(&mut input, false, &relay).unwrap();
                if mode == "in" {
                    return;
                }
                let read = |r: &mut DeadlineStream<'_>| receive_bundle(r, &relay, 17000).unwrap().1;
                if mode.starts_with("protected") {
                    let mut data = read(&mut input);
                    if mode == "protected-change" {
                        *data.last_mut().unwrap() ^= 1;
                    }
                    send_bundle(&mut out, &sink, 1, 32, &data).unwrap();
                    return;
                }
                let fragment = read(&mut input);
                assert!(Bundle::decode(&fragment).is_err());
                let mut flagged = read(&mut input);
                if mode == "flags" || mode == "payload" {
                    let (b, _) = Bundle::decode_legacy_data_with_flags(&flagged).unwrap();
                    flagged = if mode == "flags" {
                        b.encode_legacy_data(0).unwrap()
                    } else {
                        Bundle {
                            payload: b"changed",
                            ..b
                        }
                        .encode_legacy_data(0x74064)
                        .unwrap()
                    };
                }
                // Preserve flags and decoded data but change the payload CRC encoding.
                if mode == "wire" {
                    let (b, _) = Bundle::decode_legacy_data_with_flags(&flagged).unwrap();
                    let alternate = b.encode();
                    let original = b.encode_with_block_crcs();
                    let start = original
                        .iter()
                        .zip(&alternate)
                        .position(|(x, y)| x != y)
                        .unwrap();
                    let end = flagged.len() - (original.len() - start);
                    flagged.splice(end.., alternate[start..].iter().copied());
                    Bundle::decode_legacy_data_with_flags(&flagged).unwrap();
                }
                send_bundle(&mut out, &sink, 1, 32, &flagged).unwrap();
                if matches!(mode, "flags" | "payload" | "wire") {
                    return;
                }
                let mut plain = read(&mut input);
                if mode == "crc" {
                    plain = Bundle::decode(&plain).unwrap().encode_with_block_crcs();
                }
                send_bundle(&mut out, &sink, 2, 32, &plain).unwrap();
                if mode == "crc" {
                    return;
                }
                let mut report = read(&mut out);
                let hop = [0x85, 10, 3, 0, 0, 0x43, 0x82, 10, 0];
                let start = report.windows(hop.len()).position(|b| b == hop).unwrap();
                if mode != "hop" {
                    report[start + 8] = 1;
                }
                if mode == "report" {
                    report = encode_lifetime_expired(
                        Ipn(30, 0),
                        DeletionSubject {
                            source: Ipn(10, 0),
                            report_to: Ipn(10, 0),
                            creation_time_ms: 1,
                            sequence: 1,
                        },
                        2,
                        2,
                        60000,
                        None,
                    )
                    .unwrap();
                }
                send_bundle(&mut input, &src, 1, 32, &report).unwrap();
            });
            let result = verify_contacts(outbound, inbound);
            relay.join().unwrap();
            result
        })
    }
    // [T559] Check relay identity and forward payload flags plus reverse deletion report contents and hop advancement.
    #[test]
    fn reverse_report_and_forwarding_contract() {
        // Simulate a stale expected subject without changing any authenticated bytes.
        let wire = include_bytes!("../../tests/fixtures/bpv7-primary-crc16.cbor");
        let control = Bundle::decode(wire).unwrap();
        check_opened(wire, &control).unwrap();
        check_plain(wire, wire, &control).unwrap();
        let stale = Bundle {
            sequence: control.sequence ^ 1,
            ..control
        };
        assert_eq!(
            check_opened(wire, &stale),
            Err("combined BPSec payload or primary fields changed")
        );
        assert_eq!(
            check_plain(wire, wire, &stale),
            Err("CRC-free application bundle changed in transit")
        );
        if let Ok(mode) = std::env::var("VERIFY_RELAY_CHILD") {
            let r = trial(&mode);
            if mode == "protected" {
                r.unwrap();
            } else {
                assert!(r.unwrap_err().to_string().contains("changed"));
            }
            return;
        }
        assert!(verify(0).is_err());
        for (mode, error) in [
            ("out", "outbound relay identity"),
            ("in", "inbound relay identity"),
            ("payload", "payload mismatch"),
            ("wire", "payload mismatch"),
            ("flags", "payload mismatch"),
            ("crc", "CRC-free application"),
            ("hop", "Hop Count"),
            ("report", "report envelope"),
        ] {
            let e = trial(mode).unwrap_err().to_string();
            assert!(e.contains(error), "{mode}: {e}");
        }
        trial("valid").unwrap();
        for mode in ["protected", "protected-change"] {
            let dir = std::env::temp_dir().join(format!("fixture-{}-{mode}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("reverse_report_and_forwarding_contract")
                .env("RUST_TCPCL_COMBINED_FIXTURE_DIR", &dir)
                .env("VERIFY_RELAY_CHILD", mode)
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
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
    // [T603] Bound the wait for an absent relay contact before verifying forwarded bundles.
    #[test]
    fn relay_requires_an_outbound_contact() {
        let start = Instant::now();
        let e = {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            accept_outbound(listener)
                .unwrap_err()
                .downcast::<io::Error>()
                .unwrap()
        };
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(start.elapsed() >= Duration::from_secs(12));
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
    fn closed_relay_listener_is_terminal() {
        check_listener(
            "relay::contact_checks::closed_relay_listener_is_terminal",
            false,
            || {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                *accept_outbound(listener)
                    .unwrap_err()
                    .downcast::<io::Error>()
                    .unwrap()
            },
        );
    }
}
