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
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(4);

/// Checks native relay forwarding in both directions using data and a deletion report.
pub fn verify(base: u16) -> Result<(), Box<dyn std::error::Error>> {
    if !(1024..=65530).contains(&base) {
        return Err("expected a port base in 1024..=65530".into());
    }
    let accept_outbound = || {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, base + 3))?;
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
        Ok::<_, Box<dyn std::error::Error>>((receiver, sink, outbound_relay))
    };
    let (mut receiver, sink, outbound_relay) = accept_outbound()?;

    let open_source = || {
        let mut sender =
            TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, base + 2).into(), TIMEOUT)?;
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
            if Bundle::decode(&decoded)? != bundle {
                return Err("combined BPSec payload or primary fields changed".into());
            }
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
        if forwarded != plain || Bundle::decode_legacy_lab(&forwarded)? != crc_free {
            return Err("CRC-free application bundle changed in transit".into());
        }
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
