//! Admission limits must survive concurrent workers, incomplete transfers and retries.
use bpsec_bplib_rust::memory::Budget;
use std::{io, sync::Barrier, thread};

/// Check both sides of the small-frame allowance, overflow and opt-out.
#[test]
fn budget_boundaries() {
    assert!(Budget::new(65535).is_err());
    let b = Budget::new(65536).unwrap();
    assert_eq!(b.wire_limit(u32::MAX), 14320);
    assert_eq!(b.wire_limit(1234), 1234);
    let bulk = b.reserve(14336).unwrap();
    assert!(b.reserve(4097).is_err());
    let control = b.reserve(2048).unwrap();
    assert!(b.reserve(1).is_err());
    assert!(b.reserve(usize::MAX).is_err());
    assert_eq!(b.usage().current, 65536);
    drop((bulk, control));
    assert_eq!(b.usage().current, 0);
    assert_eq!(b.usage().denied, 3);
    let unlimited = Budget::default();
    assert_eq!(unlimited.wire_limit(u32::MAX), u32::MAX);
    assert!(unlimited.reserve(usize::MAX).is_ok());
}

/// Hold every successful claim until all eight workers have tried to enter.
#[test]
fn concurrent_workers_share_one_limit() {
    let b = Budget::new(65536).unwrap();
    let gate = Barrier::new(8);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                gate.wait();
                let permit = b.reserve(7168);
                gate.wait();
                drop(permit);
            });
        }
    });
    assert_eq!(b.usage().peak, 57344);
    assert_eq!(b.usage().denied, 6);
    assert_eq!(b.usage().current, 0);
    assert!(b.reserve(14336).is_ok());
}

/// Test each startup policy in a fresh process so the cached configuration
/// cannot depend on test order or affect another worker.
fn isolated(name: &str, setting: &str) -> bool {
    if std::env::var_os("BPNODE_MEMORY_TEST_CHILD").is_some() {
        return true;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env("BPNODE_MEMORY_TEST_CHILD", "1")
        .env("RUST_BPNODE_MEMORY_BYTES", setting)
        .output()
        .unwrap();
    assert!(
        result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
        "{result:?}"
    );
    false
}

/// A typo must not accidentally enable unlimited operation.
#[test]
fn malformed_setting_fails_closed() {
    if isolated("malformed_setting_fails_closed", "64KiB") {
        assert_eq!(
            Budget::node().err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

/// No partially copied frame or disappearing handoff when SQLite admission fails.
#[test]
fn staged_handoff_survives_pressure() {
    use bpsec_bplib_rust::host_custody::Store;
    if !isolated("staged_handoff_survives_pressure", "65536") {
        return;
    }
    let b = Budget::node().unwrap();
    let input = Store::open(":memory:".as_ref()).unwrap();
    let output = Store::open(":memory:".as_ref()).unwrap();
    let frame = vec![7; 8192];
    input.accept(&frame).unwrap();
    let hold = b.reserve(8192).unwrap();
    assert!(input.reserved_frame(None).is_err());
    input.stage_transit_handoff(&frame).unwrap();
    assert!(input.try_flush_report_handoff(&output).is_err());
    assert!(output.oldest().unwrap().is_none());
    drop(hold);
    assert!(input.try_flush_report_handoff(&output).unwrap());
    assert!(!input.try_flush_report_handoff(&output).unwrap());
    assert_eq!(output.oldest().unwrap().unwrap(), frame);
    assert_eq!(b.usage().current, 0);
}

/// Simulate a constrained receiver after the sender has read a durable frame.
/// In this loopback test both endpoints deliberately share one pool.
#[cfg(feature = "stcp")]
#[test]
fn stcp_no_ack_then_retry() {
    use bpsec_bplib_rust::host_custody::Store;
    use std::{net::TcpListener, time::Duration};
    if !isolated("stcp_no_ack_then_retry", "65536") {
        return;
    }
    let b = Budget::node().unwrap();
    let source = Store::open(":memory:".as_ref()).unwrap();
    let mut sink = Store::open(":memory:".as_ref()).unwrap();
    let frame = vec![9; 6000];
    source.accept(&frame).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let timeout = Duration::from_secs(3);
    for congested in [true, false] {
        let hold = congested.then(|| b.reserve(4096).unwrap());
        thread::scope(|scope| {
            let rx = scope.spawn(|| {
                let db = &mut sink;
                db.receive_one(listener.accept().unwrap().0, timeout)
            });
            let sent = source.forward_one(addr, timeout);
            if congested {
                assert!(sent.is_err());
                assert_eq!(
                    rx.join().unwrap().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            } else {
                assert!(sent.unwrap());
                rx.join().unwrap().unwrap();
            }
        });
        drop(hold);
        assert_eq!(source.is_pending(&frame).unwrap(), congested);
        assert_eq!(sink.oldest().unwrap(), (!congested).then(|| frame.clone()));
        assert_eq!(b.usage().current, 0);
    }
    assert_eq!(b.usage().denied, 1);
}

/// A refusal on the last segment must not commit or ACK the partial transfer.
/// After discarding that session, retry the same bytes on a new contact.
#[cfg(all(feature = "tcpcl", unix))]
#[test]
fn tcpcl_growth_refusal_then_retry() {
    use bpsec_bplib_rust::tcpcl::{send_bundle, DuplexInbox, SessionInit};
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    let budget = Budget::new(65536).unwrap();
    let hold = budget.reserve(8192).unwrap();
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 8192,
        node_id: "ipn:1.0".into(),
    };
    let payload = vec![11; 8192];
    let id = 37u64.to_be_bytes();
    let len = 4096u64.to_be_bytes();
    let pair = || {
        let (a, b) = UnixStream::pair().unwrap();
        for stream in [&a, &b] {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        (a, b)
    };
    {
        let (mut tx, mut rx) = pair();
        let mut inbox = DuplexInbox::with_budget(&budget);
        for bytes in [
            &[1, 2][..],
            &id,
            &[0; 4],
            &len,
            &payload[..4096],
            &[1, 1],
            &id,
            &len,
        ] {
            tx.write_all(bytes).unwrap();
        }
        let error = inbox
            .receive_with_commit(&mut rx, &local, &mut |_| panic!("partial commit"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        let mut reply = [0; 28];
        tx.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..], &[&[2, 2][..], &id, &len, &[3, 2], &id].concat());
        assert_eq!(budget.usage().current, 49152);
    }
    drop(hold);
    assert_eq!(budget.usage().current, 0);
    let (mut tx, mut rx) = pair();
    let mut deliveries = 0;
    thread::scope(|scope| {
        let sender = scope.spawn(|| send_bundle(&mut tx, &local, 37, 4096, &payload));
        DuplexInbox::with_budget(&budget)
            .receive_with_commit(&mut rx, &local, &mut |data| {
                assert_eq!(data, payload);
                assert_eq!(budget.usage().current, 32768);
                deliveries += 1;
                Ok(())
            })
            .unwrap();
        sender.join().unwrap().unwrap();
    });
    assert_eq!(deliveries, 1);
    assert_eq!(budget.usage().denied, 1);
    assert_eq!(budget.usage().current, 0);
}
