// SPDX-License-Identifier: Apache-2.0
/// A Transfer Length extension has semantics only in a transfer context.
#[test]
fn uc74_transfer_extension() {
    let list = [0,0,0,13, 0,0,1,0,8, 0,0,0,0,0,0,0,9];
    for transfer in [false, true] {
        let mut wire = list.as_slice();
        let info = read_extensions(&mut wire, transfer).unwrap();
        assert_eq!(info.length, transfer.then_some(9));
        assert!(wire.is_empty());
    }
}

/// Zero length fails before writing. A one-byte segment reaches the I/O path.
#[test]
fn uc74_empty_segment() {
    let peer = SessionInit {
        keepalive_seconds: 0, segment_mru: 32, transfer_mru: 32, node_id: "ipn:2.0".into(),
    };
    let mut stream = std::io::Cursor::new(Vec::new());
    assert_eq!(send_single_segment(&mut stream, &peer, 9, b"").unwrap_err().kind(),
               io::ErrorKind::InvalidInput);
    assert_eq!(stream.position(), 0);
    assert_eq!(send_single_segment(&mut stream, &peer, 9, b"x").unwrap_err().kind(),
               io::ErrorKind::UnexpectedEof);
    assert!(stream.position() > 0);
}
