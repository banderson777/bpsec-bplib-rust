// SPDX-License-Identifier: Apache-2.0
//! Public bounded LTP window API. Run with --features ltp,epp.
#![cfg(feature = "ltp")]
use bpsec_bplib_rust::ltp::{Options, Outduct, Receiver, MAX_BLOCK, WINDOW_MAX};
use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    thread,
    time::{Duration, Instant},
};

// Create a local socket endpoint for an isolated exchange.
fn local() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
}

// [LTP08] Validate the entire send window before transmission.
#[test]
fn validates_entire_window_before_sending() {
    let sock = std::net::UdpSocket::bind(local()).unwrap();
    sock.set_nonblocking(true).unwrap();
    let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
        unreachable!()
    };
    let mut sender = Outduct::new(addr, 10, false, Options::default()).unwrap();
    for frames in [
        vec![],
        vec![&b"a"[..]; WINDOW_MAX + 1],
        vec![b"a", b""],
        vec![b"a", &[0; MAX_BLOCK + 1]],
    ] {
        assert_eq!(
            sender.send_window(&frames).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        sock.recv(&mut [0; 64]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

// [T293] Reuse sessions after a full window.
#[test]
fn full_window_then_reuse() {
    let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 10).unwrap();
    rx.configure(Options {
        sessions: WINDOW_MAX,
        ..Default::default()
    })
    .unwrap();
    let SocketAddr::V4(addr) = rx.local_addr().unwrap() else {
        unreachable!()
    };
    let worker = thread::spawn(move || {
        let mut sender = Outduct::new(addr, 10, false, Options::default()).unwrap();
        let data: Vec<_> = (0..WINDOW_MAX).map(|i| vec![i as u8; 64]).collect();
        let frames: Vec<_> = data.iter().map(Vec::as_slice).collect();
        sender.send_window(&frames).unwrap();
        sender.send_window(&frames[..2]).unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut count = 0;
    while count < WINDOW_MAX + 2 {
        assert!(Instant::now() < deadline);
        rx.wait_readable(Duration::from_millis(50)).unwrap();
        rx.poll_burst(|wire| {
            assert_eq!(wire, &[(count % WINDOW_MAX) as u8; 64]);
            count += 1;
            Ok(())
        })
        .unwrap();
    }
    worker.join().unwrap();
}

/// Lose all reports, then the first cancellation. The peer returns CAS on
/// the second CS. A cancellation must never count as a completed transfer.
#[test]
fn window_exhaustion_retransmits_cancellation() {
    let sock = std::net::UdpSocket::bind(local()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
        unreachable!()
    };
    let worker = thread::spawn(move || {
        let mut sender = Outduct::new(
            addr,
            10,
            false,
            Options {
                checkpoint_ms: 50,
                max_retries: 1,
                ..Options::default()
            },
        )
        .unwrap();
        sender.send_window(&[b"abc"]).unwrap_err().kind()
    });
    let mut buf = [0; 96];
    let (n, remote) = sock.recv_from(&mut buf).unwrap();
    let cp = buf[..n].to_vec();
    assert_eq!(&cp[..2], &[3, 10]);
    let end = 3 + cp[2..].iter().position(|b| *b < 128).unwrap();
    let n = sock.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], cp);
    let mut cancel = cp[..=end].to_vec();
    cancel[0] = 12;
    cancel.push(2);
    for _ in 0..2 {
        let n = sock.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], cancel);
    }
    cancel.pop();
    cancel[0] = 13;
    sock.send_to(&cancel, remote).unwrap();
    assert_eq!(worker.join().unwrap(), ErrorKind::TimedOut);
}
