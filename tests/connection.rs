use bpsec_bplib_rust::connection::StcpConnection;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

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
