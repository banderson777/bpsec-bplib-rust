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

fn local() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
}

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
