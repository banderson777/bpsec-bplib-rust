use bpsec_bplib_rust::connection::StcpConnection;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

/// Check real socket exchange and teardown after a truncated frame.
#[test]
fn exchanges_wire_frames_and_closes_after_truncated_input() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut session = StcpConnection::new(stream, 8, Duration::from_secs(2)).unwrap();

    assert_eq!(
        session.send(b"too large").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    session.send(b"BP").unwrap();
    let mut wire = [0; 6];
    peer.read_exact(&mut wire).unwrap();
    assert_eq!(&wire, b"\0\0\0\x02BP");

    peer.write_all(b"\0\0\0\x03DTN\0\0\0\x02B").unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(session.receive().unwrap(), b"DTN");
    assert_eq!(
        session.receive().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        session.receive().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(peer.read(&mut wire).unwrap(), 0);
}

/// Bound a peer that sends an incomplete frame and then stalls.
#[test]
fn stalled_partial_frame_times_out_and_closes() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.write_all(b"\0\0\0\x02B").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut session = StcpConnection::new(stream, 8, Duration::from_millis(60)).unwrap();
    assert_eq!(
        session.receive().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        session.receive().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

/// Verify partial progress cannot restart the overall I/O deadline.
#[test]
fn socket_io_budget_does_not_reset_after_progress() {
    use bpsec_bplib_rust::connection::DeadlineStream;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.write_all(b"AB").unwrap();

    let mut operation = DeadlineStream::new(&mut stream, Duration::from_millis(100)).unwrap();
    let mut byte = [0];
    operation.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'A']);
    std::thread::sleep(Duration::from_millis(110));
    assert_eq!(
        operation.read_exact(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );

    // The second byte was queued throughout, and a new operation can read it.
    DeadlineStream::new(&mut stream, Duration::from_secs(2))
        .unwrap()
        .read_exact(&mut byte)
        .unwrap();
    assert_eq!(byte, [b'B']);
}

/// A completed exchange may advance the inner deadline, but even queued data
/// cannot be read once the immutable outer deadline has elapsed.
#[test]
fn exchange_deadline_cannot_extend_contact_lifetime() {
    use bpsec_bplib_rust::connection::DeadlineStream;
    use std::{sync::Mutex, time::Instant};
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.write_all(b"AB").unwrap();
    let end = Mutex::new(Instant::now());
    let mut contact = DeadlineStream::new(&mut stream, Duration::from_millis(200))
        .unwrap()
        .with_exchange_deadline(&end);
    let mut byte = [0];
    assert_eq!(
        contact.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    *end.lock().unwrap() = Instant::now() + Duration::from_secs(5);
    contact.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'A']);
    std::thread::sleep(Duration::from_millis(220));
    assert_eq!(
        contact.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}
