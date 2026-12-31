// SPDX-License-Identifier: Apache-2.0
/// Show a stale out-of-scope bit cannot extend the emitted reception claim.
#[test]
fn uc76_claim() {
    let mut b = Block::new("127.0.0.1:9".parse().unwrap(), 2);
    assert!(b.insert(2, b"ab"));
    let scope = b.bytes.len();
    assert_eq!(scope, 4);
    assert!(!b.have[scope]);
    let normal = b.claims(1, 3, 4).unwrap();
    assert_eq!(normal, header(REPORT, &[1, 2, 4, 3, 4, 0, 1, 2, 2]));
    // Simulate stale metadata in already allocated storage. Never index MAX_BLOCK.
    b.have[scope] = true;
    assert_eq!(b.claims(1, 3, 4).unwrap(), normal);
    assert_eq!(b.count, 2);
}

/// A delayed report at a reset slot must never trigger empty-block admission.
/// This direct component fault cannot be constructed by a legal data segment.
#[test]
fn uc76_reset_slot() {
    let endpoint = "127.0.0.1:0".parse::<SocketAddrV4>().unwrap();
    let peer = UdpSocket::bind(endpoint).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let src = peer.local_addr().unwrap();
    let mut rx = Receiver::bind(endpoint, Ipv4Addr::LOCALHOST, 1).unwrap();
    let reset = std::env::var("UC_CASE").unwrap() == "reset";
    let mut block = Block::new(src, 2);
    let d = RedData {
        kind: RED,
        extent: 0..2,
        bytes: b"ok",
        cp: 8,
        trigger: 0,
    };
    assert!(block.accept_segment(&d, &rx.socket).unwrap());
    let receipt = block.checkpoint(d, 1, Link::Raw).unwrap().unwrap();
    assert_eq!(block.count, block.size);
    assert_eq!(block.size, 2);
    if reset {
        block = Block::new(src, 2);
    }
    rx.blocks.push(block);
    let mut admitted = 0;
    let delivered = rx
        .respond(0, receipt, |bytes| {
            assert_eq!(bytes, b"ok");
            admitted += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(admitted, usize::from(!reset));
    assert_eq!(delivered, !reset);
    assert_eq!(rx.blocks[0].admitted, !reset);
    let mut buf = [0; 128];
    let (n, addr) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(addr, rx.local_addr().unwrap());
    assert!(n > 0 && buf[0] == REPORT);
    // Check the real decoder rejects a zero-length final checkpoint.
    assert!(RedData::decode(&header(RED, &[1, 2, 1, 0, 0, 8, 0]), RED, 1).is_none());
}
