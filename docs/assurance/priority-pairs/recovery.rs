// SPDX-License-Identifier: Apache-2.0
/// Exercise initial insertion, missing-prefix reports, retransmission, ACK and cancellation.
#[test]
fn uc75_ltp_recovery() {
    let local = "127.0.0.1:0".parse::<SocketAddrV4>().unwrap();
    let peer = UdpSocket::bind(local).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let src = peer.local_addr().unwrap();
    let mut rx = Receiver::bind(local, Ipv4Addr::LOCALHOST, 1).unwrap();
    let address = rx.local_addr().unwrap();
    let recv = || {
        let mut buf = [0; 128];
        let (n, addr) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(addr, address);
        buf[..n].to_vec()
    };
    // An unsolicited repair must not populate a new session.
    for trigger in [9, 0] {
        let mut block = Block::new(src, 2);
        let d = RedData {
            kind: REPAIR,
            extent: 0..2,
            bytes: b"ab",
            cp: 7,
            trigger,
        };
        assert_eq!(block.accept_segment(&d, &rx.socket).unwrap(), trigger == 0);
        assert_eq!(block.count, if trigger == 0 { 2 } else { 0 });
        assert_eq!(block.bytes.is_empty(), trigger != 0);
    }
    // A non-final checkpoint may report a gap but must not cause delivery.
    let mut partial = Block::new(src, 2);
    let d = RedData {
        kind: REPAIR,
        extent: 2..4,
        bytes: b"cd",
        cp: 7,
        trigger: 0,
    };
    assert!(partial.accept_segment(&d, &rx.socket).unwrap());
    let report = partial.checkpoint(d, 1, Link::Raw).unwrap().unwrap();
    rx.blocks.push(partial);
    assert!(!rx.respond(0, report, |_| panic!("missing prefix")).unwrap());
    assert_eq!(recv()[0], REPORT);
    assert_eq!(rx.blocks[0].size, 0);
    rx.blocks.clear();
    let stale = rx.idle_ttl() + Duration::from_secs(2);
    // Idle incomplete sessions cancel. Admitted blocks retain replay protection.
    for (admitted, idle) in [(false, false), (true, true), (false, true)] {
        let mut b = Block::new(src, 2);
        assert!(b.insert(0, b"ab"));
        if admitted {
            b.size = 2;
        }
        b.admitted = admitted;
        if idle {
            b.touched -= stale;
        }
        rx.blocks.push(b);
        rx.maintain().unwrap();
        assert_eq!(rx.blocks[0].cancellation.is_some(), idle && !admitted);
        if idle && !admitted {
            assert_eq!(recv(), header(CR, &[1, 2, 2]));
            rx.control(Control::CancelAck, Some(0), 2, src).unwrap();
            assert!(rx.blocks.is_empty());
        }
        rx.blocks.clear();
    }
    // Use the receiver's own report, with an outstanding prefix. Age only its timer.
    let overdue = Duration::from_millis(u64::from(rx.options.report_ms) + 2000);
    for ack in [true, false] {
        let mut b = Block::new(src, 2);
        let d = RedData {
            kind: RED,
            extent: 2..4,
            bytes: b"cd",
            cp: 8,
            trigger: 0,
        };
        assert!(b.accept_segment(&d, &rx.socket).unwrap());
        let report = b.checkpoint(d, 1, Link::Raw).unwrap().unwrap();
        let serial = report.serial;
        rx.blocks.push(b);
        assert!(!rx
            .respond(0, report, |_| panic!("incomplete admission"))
            .unwrap());
        let first = recv();
        assert_eq!(first[0], REPORT);
        let r = rx.blocks[0].reply.as_mut().unwrap();
        r.remaining = 1;
        r.sent -= overdue;
        rx.maintain().unwrap();
        assert_eq!(recv(), first);
        if ack {
            rx.control(Control::Ack(serial), Some(0), 2, src).unwrap();
        }
        let r = rx.blocks[0].reply.as_mut().unwrap();
        assert_eq!(r.remaining, 0);
        assert_eq!(r.awaiting == 0, ack);
        r.sent -= overdue;
        rx.maintain().unwrap();
        assert_eq!(rx.blocks[0].cancellation.is_some(), !ack);
        if !ack {
            assert_eq!(recv(), header(CR, &[1, 2, 2]));
            rx.control(Control::CancelAck, Some(0), 2, src).unwrap();
            assert!(rx.blocks.is_empty());
        }
        rx.blocks.clear();
    }
}
