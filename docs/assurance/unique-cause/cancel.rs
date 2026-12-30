// SPDX-License-Identifier: Apache-2.0
// The only callback sampled by this campaign returns its preassigned Boolean.
// Production callbacks remain opaque, including for all other tests.
thread_local! {
    static UC_LIVE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Exercise both engines with both callback values. The wrong engine must not
/// call the callback. Only a matching live session can trigger a cancellation ACK.
#[test]
fn uc74_cancel_liveness() {
    let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(peer) = remote.local_addr().unwrap() else { unreachable!() };
    let mut out = Outduct::new(peer, 1, false, Options::default()).unwrap();
    let io = SenderIo::take(&mut out).unwrap();
    for engine in [2, 1] {
        for live in [false, true] {
            let mut called = false;
            UC_LIVE.with(|s| s.set(Some(live)));
            let result = io.check_cancel(&header(CR, &[engine, 4, 1]), |session| {
                assert_eq!(session, 4);
                called = true;
                live
            });
            UC_LIVE.with(|s| s.set(None));
            assert_eq!(called, engine == 1);
            if engine == 1 && live {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::ConnectionAborted);
            } else {
                result.unwrap();
            }
        }
    }
    remote.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut buf = [0; 128];
    let (n, _) = remote.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], header(CAR, &[1, 4]));
    remote.set_nonblocking(true).unwrap();
    assert_eq!(remote.recv_from(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}
