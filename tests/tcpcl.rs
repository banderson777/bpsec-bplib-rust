#![cfg(unix)]

use bpsec_bplib_rust::tcpcl::{handshake, SessionInit};
use std::{os::unix::net::UnixStream, time::Duration};

/// Validate both active and passive advertisements during session setup.
#[test]
fn active_and_passive_exchange_parameters() {
    let (mut active, mut passive) = UnixStream::pair().unwrap();
    for socket in [&active, &passive] {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let source = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 128,
        transfer_mru: 1024,
        node_id: "ipn:10.0".into(),
    };
    let sink = SessionInit {
        keepalive_seconds: 5,
        segment_mru: 64,
        transfer_mru: 2048,
        node_id: "ipn:50.0".into(),
    };
    std::thread::scope(|scope| {
        let other = scope.spawn(|| handshake(&mut passive, false, &sink).unwrap());
        assert_eq!(handshake(&mut active, true, &source).unwrap(), sink);
        assert_eq!(other.join().unwrap(), source);
    });
}

/// Require both the transfer identifier and byte count to match the acknowledgment.
#[test]
fn single_segment_checks_ack_id_and_length() {
    use bpsec_bplib_rust::tcpcl::send_single_segment;
    use std::io::{ErrorKind, Read, Write};

    let limits = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 3,
        transfer_mru: 3,
        node_id: String::new(),
    };
    // Compare the C socket-pair fixture. START and END must describe
    // this segment. Ignore reserved bits while checking ID and byte count.
    for (id, count, flags, succeeds) in [
        (9_u64, 3_u64, 3, true),
        (8, 3, 3, false),
        (9, 2, 3, false),
        (9, 3, 0, false),
        (9, 3, 1, false),
        (9, 3, 2, false),
        (9, 3, 0x83, true),
    ] {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        for socket in [&sender, &receiver] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        assert_eq!(
            send_single_segment(&mut sender, &limits, 9, b"long")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut segment = [0; 25];
                receiver.read_exact(&mut segment).unwrap();
                assert_eq!(
                    segment,
                    *b"\x01\x03\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\0\0\0\0\0\x03DTN"
                );
                receiver.write_all(&[2, flags]).unwrap();
                receiver.write_all(&id.to_be_bytes()).unwrap();
                receiver.write_all(&count.to_be_bytes()).unwrap();
            });
            assert_eq!(
                send_single_segment(&mut sender, &limits, 9, b"DTN").is_ok(),
                succeeds
            );
        });
    }
}

/// Prevent acknowledgment before a complete segment passes receive limits.
#[test]
fn receives_and_acknowledges_only_a_complete_bounded_segment() {
    use bpsec_bplib_rust::tcpcl::{receive_single_segment, send_single_segment};
    use std::io::Write;
    use std::net::Shutdown;

    let limits = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 8,
        transfer_mru: 8,
        node_id: String::new(),
    };
    let (mut sender, mut receiver) = UnixStream::pair().unwrap();
    for socket in [&sender, &receiver] {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    std::thread::scope(|scope| {
        let sending = scope.spawn(|| send_single_segment(&mut sender, &limits, 17, b"bundle"));
        assert_eq!(
            receive_single_segment(&mut receiver, &limits, 8).unwrap(),
            (17, b"bundle".to_vec())
        );
        sending.join().unwrap().unwrap();
    });

    // Announce three bytes but supply only one. The receiver must never ACK it.
    sender
        .write_all(b"\x01\x03\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\0\0\0\0\0\x03B")
        .unwrap();
    sender.shutdown(Shutdown::Write).unwrap();
    assert_eq!(
        receive_single_segment(&mut receiver, &limits, 8)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    drop(receiver);
    let mut ack = [0];
    assert_eq!(std::io::Read::read(&mut sender, &mut ack).unwrap(), 0);

    let (mut oversized, mut receiver) = UnixStream::pair().unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    oversized
        .write_all(b"\x01\x03\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\0\0\0\0\0\x09")
        .unwrap();
    assert_eq!(
        receive_single_segment(&mut receiver, &limits, 8)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}

/// Check cumulative progress across multiple segment acknowledgments.
#[test]
fn segmented_sender_checks_cumulative_acknowledgements() {
    use bpsec_bplib_rust::tcpcl::send_bundle;
    use std::io::{Read, Write};
    let (mut sender, mut peer) = UnixStream::pair().unwrap();
    for socket in [&sender, &peer] {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    let limits = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 2,
        transfer_mru: 5,
        node_id: String::new(),
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for (index, (flags, bytes, cumulative)) in [
                (2, &b"ab"[..], 2_u64),
                (0, &b"cd"[..], 4),
                (1, &b"e"[..], 5),
            ]
            .into_iter()
            .enumerate()
            {
                let length_at = if index == 0 { 14 } else { 10 };
                let mut header = [0; 22];
                peer.read_exact(&mut header[..length_at + 8]).unwrap();
                assert_eq!(header[..2], [1, flags]);
                assert_eq!(header[2..10], 17_u64.to_be_bytes());
                assert_eq!(
                    header[length_at..length_at + 8],
                    (bytes.len() as u64).to_be_bytes()
                );
                let mut data = [0; 2];
                peer.read_exact(&mut data[..bytes.len()]).unwrap();
                assert_eq!(&data[..bytes.len()], bytes);
                peer.write_all(&[2, flags]).unwrap();
                peer.write_all(&17_u64.to_be_bytes()).unwrap();
                peer.write_all(&cumulative.to_be_bytes()).unwrap();
            }
        });
        send_bundle(&mut sender, &limits, 17, 3, b"abcde").unwrap();
    });
}

/// Enforce the complete transfer bound while reassembling individual segments.
#[test]
fn reassembles_multiple_segments_and_enforces_the_cumulative_limit() {
    use bpsec_bplib_rust::tcpcl::{receive_bundle, send_bundle};
    let limits = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 3,
        transfer_mru: 8,
        node_id: String::new(),
    };
    for cap in [8, 4] {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        for socket in [&sender, &receiver] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        std::thread::scope(|scope| {
            let sending = scope.spawn(|| send_bundle(&mut sender, &limits, 11, 3, b"12345678"));
            let received = receive_bundle(&mut receiver, &limits, cap);
            drop(receiver);
            if cap == 8 {
                assert_eq!(received.unwrap(), (11, b"12345678".to_vec()));
                sending.join().unwrap().unwrap();
            } else {
                assert_eq!(
                    received.unwrap_err().kind(),
                    std::io::ErrorKind::InvalidData
                );
                assert!(sending.join().unwrap().is_err());
            }
        });
    }
}

/// A peer may send a segmented bundle before acknowledging our reply.
#[test]
fn duplex_reply_buffers_segments_without_losing_ack_framing() {
    use bpsec_bplib_rust::tcpcl::DuplexInbox;
    use std::io::Cursor;

    let mut wire = Vec::new();
    for (kind, flags, id, count) in [(1, 2, 9u64, 2u64), (2, 3, 4, 1), (1, 1, 9, 2)] {
        wire.extend([kind, flags]);
        wire.extend(id.to_be_bytes());
        if flags == 2 {
            wire.extend([0; 4]);
        }
        wire.extend(count.to_be_bytes());
        if kind == 1 {
            wire.extend(if flags == 2 { b"DT" } else { b"N!" });
        }
    }
    let mut contact = Contact {
        inbound: Cursor::new(wire),
        outbound: Vec::new(),
    };
    let local = SessionInit {
        node_id: "ipn:30.0".into(),
        keepalive_seconds: 0,
        segment_mru: 16,
        transfer_mru: 64,
    };
    let mut inbox = DuplexInbox::default();
    inbox
        .send_reply(&mut contact, &local, &local, 64, 4, b"A")
        .unwrap();
    assert_eq!(
        inbox.receive(&mut contact, &local, 64).unwrap(),
        (9, b"DTN!".to_vec())
    );
    assert_eq!(&contact.outbound[23..25], &[2, 2]);
    assert_eq!(&contact.outbound[41..43], &[2, 1]);
}

use std::io::{Cursor, Read, Write};

/// Scripted wire peer which records all local acknowledgments and refusals.
struct Contact {
    inbound: Cursor<Vec<u8>>,
    outbound: Vec<u8>,
}
impl Read for Contact {
    /// Supply scripted peer input to the transport state machine.
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.inbound.read(bytes)
    }
}
impl Write for Contact {
    /// Capture the local transport response for wire-level assertions.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.outbound.write(bytes)
    }
    /// The fixture keeps all output in memory and needs no flush.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Pins RFC 9174 §5 framing and the disposition sent before closing a refused transfer.
#[test]
fn control_frames_and_transfer_extensions_preserve_framing() {
    use bpsec_bplib_rust::tcpcl::receive_bundle_with_commit;
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 16,
        transfer_mru: 16,
        node_id: String::new(),
    };
    let mut length = vec![1, 0, 1, 0, 8];
    length.extend(2_u64.to_be_bytes());
    let mut excessive = length.clone();
    excessive[12] = 17;
    let mut mismatch = length.clone();
    mismatch[12] = 1;
    for (items, reason) in [
        (vec![0, 0, 99, 0, 1, 88], 0),
        // Match the noncritical and critical extension in the C probe.
        (vec![0, 0xff, 0xfe, 0, 1, 88], 0),
        (vec![1, 0xff, 0xfe, 0, 1, 88], 5),
        (length, 0),
        (vec![1, 0, 99, 0, 0], 5),
        (excessive, 2),
        (mismatch, 4),
    ] {
        let mut wire = vec![4, 4, 1, 0x83];
        wire.extend(19_u64.to_be_bytes());
        wire.extend((items.len() as u32).to_be_bytes());
        wire.extend(items);
        wire.extend(2_u64.to_be_bytes());
        wire.extend(b"bp");
        let mut io = Contact {
            inbound: Cursor::new(wire),
            outbound: vec![],
        };
        let mut committed = false;
        let result = receive_bundle_with_commit(&mut io, &local, 16, |wire| {
            assert_eq!(wire, b"bp");
            committed = true;
            Ok(())
        });
        assert_eq!(result.is_ok(), reason == 0);
        assert_eq!(committed, reason == 0);
        assert_eq!(
            &io.outbound[..2],
            if reason == 0 { [2, 3] } else { [3, reason] }
        );
        assert_eq!(&io.outbound[2..10], 19_u64.to_be_bytes());
    }
    let mut io = Contact {
        inbound: Cursor::new(vec![4, 5, 0, 2]),
        outbound: vec![],
    };
    assert!(receive_bundle_with_commit(&mut io, &local, 16, |_| panic!()).is_err());
    assert_eq!(io.outbound, [5, 1, 2]);
}

/// A plaintext local policy negotiates with a TLS-capable peer. Elective items
/// are skipped and an unknown critical session item gets a Contact Failure.
#[test]
fn session_extension_criticality_selects_termination() {
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4,
        transfer_mru: 4,
        node_id: "ipn:10.0".into(),
    };
    for critical in [0, 1] {
        let mut wire = b"dtn!\x04\x81".to_vec();
        wire.extend([7, 0, 0]);
        wire.extend(4_u64.to_be_bytes());
        wire.extend(4_u64.to_be_bytes());
        wire.extend([0, 0, 0, 0, 0, 6, critical, 0, 42, 0, 1, 8]);
        let mut io = Contact {
            inbound: Cursor::new(wire),
            outbound: vec![],
        };
        assert_eq!(handshake(&mut io, true, &local).is_ok(), critical == 0);
        assert_eq!(io.outbound.ends_with(&[5, 0, 4]), critical == 1);
    }
}

/// Exercise the CCSDS 734.20-O-1 §3.6 total encoded bundle boundary on a
/// segmented contact, through the actual forwarder and durable handoff queue.
#[test]
fn forwards_ten_mib_encoded_bundle_and_rejects_one_extra_byte() {
    use bpsec_bplib_rust::{
        bpsec::prepare_plain_forwarding,
        bundle::{Bundle, Ipn, CCSDS_BUNDLE_LIMIT},
        host_custody::Store,
        tcpcl::{receive_bundle_with_commit, send_bundle},
    };
    let data = vec![0xab; CCSDS_BUNDLE_LIMIT];
    let make = |size| {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 100,
            sequence: 1,
            lifetime_ms: 10000,
            payload: &data[..size],
        }
        .encode_with_crc32c()
    };
    let overhead = make(100_000).len() - 100_000;
    let wire = make(CCSDS_BUNDLE_LIMIT - overhead);
    assert_eq!(wire.len(), CCSDS_BUNDLE_LIMIT);
    assert!(prepare_plain_forwarding(&make(data.len() - overhead + 1), 50, 0, 101).is_err());
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 65536,
        transfer_mru: wire.len() as u64,
        node_id: String::new(),
    };
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    std::thread::scope(|s| {
        let sender = s.spawn(|| send_bundle(&mut tx, &local, 1, 65_536, &wire));
        receive_bundle_with_commit(&mut rx, &local, wire.len(), |bytes| {
            let forwarded =
                prepare_plain_forwarding(bytes, 50, 0, 101).map_err(std::io::Error::other)?;
            store.accept(&[&[0; 16][..], &forwarded].concat())
        })
        .unwrap();
        sender.join().unwrap().unwrap();
    });
    let staged = store.oldest().unwrap().unwrap();
    assert_eq!(staged[16..], wire);
    store.release_local(&staged).unwrap();
    assert!(store.oldest().unwrap().is_none());
}
