#![cfg(unix)]

use bpsec_bplib_rust::tcpcl::{handshake, SessionInit};
use std::{os::unix::net::UnixStream, time::Duration};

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
    for (id, count, succeeds) in [(9_u64, 3_u64, true), (8, 3, false), (9, 2, false)] {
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
                receiver.write_all(&[2, 3]).unwrap();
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
    use std::io::{Cursor, Read, Write};

    struct Contact {
        inbound: Cursor<Vec<u8>>,
        outbound: Vec<u8>,
    }
    impl Read for Contact {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.inbound.read(bytes)
        }
    }
    impl Write for Contact {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.outbound.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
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
