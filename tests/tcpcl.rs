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
