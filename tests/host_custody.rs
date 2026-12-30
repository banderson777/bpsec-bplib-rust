use bpsec_bplib_rust::host_custody::Store;
#[cfg(feature = "stcp")]
use bpsec_bplib_rust::{connection::StcpConnection, host_custody::MAX_FRAME};
#[cfg(feature = "stcp")]
use std::net::TcpListener;
use std::{
    fs, thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Borrowing a queue row must allow nested metadata reads and preserve the
/// retry filter, early termination and owned visitor's fairness order.
#[test]
fn borrowed_selection_respects_retry_and_does_not_pin_released_rows() {
    let queue = Store::open(std::path::Path::new(":memory:")).unwrap();
    let frames = [vec![1; 8192], vec![2; 8192], vec![3; 8192]];
    for frame in &frames {
        queue.accept(frame).unwrap();
    }
    queue.arm_custody_retry(&frames[0], 5, 100).unwrap();
    let mut seen = Vec::new();
    queue
        .visit_eligible_ref(99, |seq, frame| {
            assert!(queue.receipt_time_ms(frame).unwrap().is_some());
            assert_eq!(frame, frames[1]);
            seen.push(seq);
            false
        })
        .unwrap();
    assert_eq!(seen.len(), 1);
    queue.release_local(&frames[1]).unwrap();
    let mut owned = Vec::new();
    queue
        .visit_eligible(100, |_, frame| {
            owned.push(frame);
            true
        })
        .unwrap();
    assert_eq!(owned, [frames[0].clone(), frames[2].clone()]);
    assert_eq!(
        queue.oldest_eligible(100, |f| f[0] == 3).unwrap().unwrap(),
        frames[2]
    );
}

/// Track durable ownership through outage, process restart and a missing ACK.
#[test]
#[cfg(feature = "stcp")]
fn recover_backlog_after_outage_restart_and_lost_ack() {
    let timeout = Duration::from_secs(5);
    for count in [1u128, 32, 512] {
        let root = std::env::temp_dir().join(format!(
            "rust-custody-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            count
        ));
        fs::create_dir(&root).unwrap();
        let src = root.join("source.db");
        let dst = root.join("sink.db");
        let frame = |n: u128| [n.to_be_bytes().as_slice(), b"example payload"].concat();
        let source = Store::open(&src).unwrap();
        source.accept(&frame(0)).unwrap();
        // The peer accepts the frame durably, then disconnects before sending its ACK.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut conn =
                    StcpConnection::new(listener.accept().unwrap().0, MAX_FRAME, timeout).unwrap();
                Store::open(&dst)
                    .unwrap()
                    .accept(&conn.receive().unwrap())
                    .unwrap();
            });
            assert!(source.forward_one(addr, timeout).is_err());
        });
        drop(listener);
        assert!(source.forward_one(addr, timeout).is_err());
        for n in 1..count {
            source.accept(&frame(n)).unwrap();
        }
        drop(source);
        let source = Store::open(&src).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                let sink = Store::open(&dst).unwrap();
                for _ in 0..count {
                    sink.receive_one(listener.accept().unwrap().0, timeout)
                        .unwrap();
                }
            });
            for _ in 0..count {
                assert!(source.forward_one(addr, timeout).unwrap());
            }
        });
        source.accept(&frame(0)).unwrap();
        assert!(source.oldest().unwrap().is_none());
        let mut conflicting = frame(0);
        conflicting.push(1);
        assert!(source.accept(&conflicting).is_err());
        let db = rusqlite::Connection::open(&dst).unwrap();
        let rows: Vec<Vec<u8>> = db
            .prepare("SELECT frame FROM records ORDER BY sequence")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, (0..count).map(frame).collect::<Vec<_>>());
        drop(db);
        drop(source);
        fs::remove_dir_all(root).unwrap();
    }
}

/// Exercise a real five-process chain and require recovery of the failed relay.
#[test]
#[cfg(feature = "stcp")]
fn five_nodes_resume_after_relay_process_restart() {
    use std::{
        path::Path,
        process::{Child, Command, Stdio},
        time::Instant,
    };
    // Hold the state of one simulated custody participant.
    struct Node(Child);
    impl Drop for Node {
        /// Reap the fixture processes even when a test assertion fails.
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    /// Bound the wait for an observable custody checkpoint on a monotonic clock.
    fn wait_for(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for custody transfer"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
    /// Count retained payloads. An unreadable database cannot prove an empty queue.
    fn held(db: &Path) -> Option<usize> {
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|c| {
                c.query_row(
                    "SELECT count(*) FROM records WHERE frame IS NOT NULL",
                    [],
                    |r| r.get(0),
                )
            })
            .ok()
    }
    let root = std::env::temp_dir().join(format!(
        "custody-chain-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let listeners: Vec<_> = (0..5)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<_> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string())
        .collect();
    let dbs: Vec<_> = (0..5).map(|i| root.join(format!("node{i}.db"))).collect();
    let start = |i: usize| {
        Node(
            Command::new(env!("CARGO_BIN_EXE_custody_node"))
                .arg("run")
                .arg(&dbs[i])
                .arg(&addrs[i])
                .arg(addrs.get(i + 1).map(String::as_str).unwrap_or("sink"))
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    drop(listeners);
    let payloads: Vec<_> = (0u128..32)
        .map(|i| [i.to_be_bytes().as_slice(), b"five hops"].concat())
        .collect();
    let src = Store::open(&dbs[0]).unwrap();
    let n1 = start(0);
    let n2 = start(1);
    let n3 = start(2);
    for frame in &payloads {
        src.accept(frame).unwrap();
    }
    wait_for(|| {
        held(&dbs[2]) == Some(payloads.len())
            && src.oldest().unwrap().is_none()
            && held(&dbs[1]) == Some(0)
    });
    drop((n1, n2, n3, src));
    let nodes = [start(4), start(3), start(2)];
    wait_for(|| {
        held(&dbs[4]) == Some(payloads.len())
            && held(&dbs[2]) == Some(0)
            && held(&dbs[3]) == Some(0)
    });
    drop(nodes);
    let sink = rusqlite::Connection::open(&dbs[4]).unwrap();
    let received: Vec<Vec<u8>> = sink
        .prepare("SELECT frame FROM records ORDER BY sequence")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(received, payloads);
    drop(sink);
    fs::remove_dir_all(root).unwrap();
}

/// Compaction preserves both pending data and the acknowledged replay identity.
#[test]
fn cleanup_preserves_pending_data_and_replay_records() {
    use bpsec_bplib_rust::host_custody::Store;
    let mut random = [0; 8];
    bpsec_crypto::random(&mut random).unwrap();
    let path = std::env::temp_dir().join(format!("bp-cleanup-{}.db", u64::from_be_bytes(random)));
    Store::compact_existing(&path).unwrap();
    assert!(!path.exists());
    {
        let store = Store::open(&path).unwrap();
        let pending = [1; 17];
        let released = [2; 17];
        store.accept(&released).unwrap();
        store.release_local(&released).unwrap();
        store.accept(&pending).unwrap();
        let (_, bytes, count) = Store::storage_usage(&path).unwrap();
        assert_eq!((bytes, count), (1, 1));
        Store::compact_existing(&path).unwrap();
        let (_, bytes, count) = Store::storage_usage(&path).unwrap();
        assert_eq!((bytes, count), (1, 1));
        assert!(Store::storage_usage(&path).unwrap().0 >= 4096);
        store.accept(&released).unwrap();
        assert_eq!(store.oldest().unwrap().as_deref(), Some(pending.as_slice()));
        store.stage_transit_handoff(&pending).unwrap();
        assert!(store.oldest().unwrap().is_none());
        let (_, bytes, count) = Store::storage_usage(&path).unwrap();
        assert_eq!((bytes, count), (1, 1));
    }
    std::fs::remove_file(path).unwrap();
}

/// A fresh application connection advances the durable startup counter.
#[test]
fn boot_era_advances_across_store_reopen_and_compaction() {
    use bpsec_bplib_rust::host_custody::Store;
    let mut random = [0; 8];
    bpsec_crypto::random(&mut random).unwrap();
    let path = std::env::temp_dir().join(format!("bp-boot-era-{}.db", u64::from_be_bytes(random)));
    assert_eq!(Store::open(&path).unwrap().advance_boot_era().unwrap(), 1);
    Store::compact_existing(&path).unwrap();
    assert_eq!(Store::open(&path).unwrap().advance_boot_era().unwrap(), 2);
    std::fs::remove_file(path).unwrap();
}

/// A complete conflicting retry is counted as rejected before any custody ACK.
#[test]
#[cfg(feature = "stcp")]
fn ingress_observer_reports_accepted_and_rejected_wire_lengths() {
    use bpsec_bplib_rust::{connection::StcpConnection, host_custody::Store};
    use std::{
        net::{TcpListener, TcpStream},
        path::Path,
        thread,
        time::Duration,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let timeout = Duration::from_secs(2);
    let receiver = thread::spawn(move || {
        let store = Store::open(Path::new(":memory:")).unwrap();
        for (length, accepted) in [(1, true), (2, false)] {
            let (socket, _) = listener.accept().unwrap();
            let mut observed = None;
            let result =
                store.receive_observed(socket, timeout, |bytes, ok| observed = Some((bytes, ok)));
            assert_eq!(observed, Some((length, accepted)));
            assert_eq!(result.is_ok(), accepted);
        }
        assert_eq!(store.oldest().unwrap().unwrap(), vec![7; 17]);
    });
    for (frame, accepted) in [(vec![7; 17], true), (vec![7; 18], false)] {
        let socket = TcpStream::connect(address).unwrap();
        let mut link = StcpConnection::new(socket, 256, timeout).unwrap();
        link.send(&frame).unwrap();
        assert_eq!(link.receive().is_ok(), accepted);
    }
    receiver.join().unwrap();
}

/// Transport failures and host envelopes without bundle bytes never reach admission.
#[test]
#[cfg(feature = "stcp")]
fn ingress_observer_ignores_invalid_transport_envelopes() {
    use std::{io::Write, net::TcpStream, path::Path};

    let timeout = Duration::from_secs(2);
    for (declared, body) in [
        (16u32, &[7; 16][..]),
        (17, &[7; 16][..]),
        (MAX_FRAME as u32 + 1, &[][..]),
    ] {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sender.write_all(&declared.to_be_bytes()).unwrap();
        sender.write_all(body).unwrap();
        sender.shutdown(std::net::Shutdown::Write).unwrap();

        let (receiver, _) = listener.accept().unwrap();
        let result = store.receive_observed(receiver, timeout, |_, _| {
            panic!("an invalid transport envelope reached bundle admission");
        });
        assert!(
            result.is_err(),
            "accepted frame with declared length {declared}"
        );
        assert!(store.oldest().unwrap().is_none());
        assert!(StcpConnection::new(sender, 256, timeout)
            .unwrap()
            .receive()
            .is_err());
    }
}

/// A refusal or lost CCS leaves other traffic eligible. Restart, duplicate
/// notifications and the exact retry boundary preserve the original schedule.
#[test]
fn retained_custody_retry_does_not_block_next_frame() {
    let root = std::env::temp_dir().join(format!(
        "rust-retry-{:032x}",
        u128::from_be_bytes({
            let mut bytes = [0; 16];
            bpsec_crypto::random(&mut bytes).unwrap();
            bytes
        })
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("out.db");
    let first = [vec![1; 16], vec![42]].concat();
    let second = [vec![2; 16], vec![43]].concat();
    {
        let store = Store::open(&path).unwrap();
        store.accept(&first).unwrap();
        store.accept(&second).unwrap();
        store.arm_custody_retry(&first, 10, 110).unwrap();
        store.arm_custody_retry(&first, 55, 155).unwrap();
    }
    let store = Store::open(&path).unwrap();
    assert_eq!(store.oldest_eligible(109, |_| true).unwrap(), Some(second));
    assert_eq!(
        store.oldest_eligible(110, |_| true).unwrap(),
        Some(first.clone())
    );
    store.arm_custody_retry(&first, 110, 210).unwrap();
    assert!(store
        .oldest_eligible(209, |f| f == first)
        .unwrap()
        .is_none());
    store.release_local(&first).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let count: u64 = db
        .query_row("SELECT count(*) FROM custody_retry", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(db);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

/// A slow, repeatedly refused end marker must leave room for the older
/// waiting data it depends on. A due retry also precedes newly arriving data.
#[test]
fn eligible_since_time_prevents_head_of_line_starvation() {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("bpnode-fair-{}-{suffix}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("scheduler.db");
    let frames = [[1u8; 17], [2; 17], [3; 17]];
    let store = Store::open(&path).unwrap();
    for frame in &frames {
        store.accept(frame).unwrap();
    }
    let db = rusqlite::Connection::open(&path).unwrap();
    for (frame, time) in frames.iter().zip([100, 150, 350]) {
        db.execute(
            "UPDATE receipt_times SET dtn_ms=? WHERE id=?",
            rusqlite::params![time, &frame[..16]],
        )
        .unwrap();
    }
    store.arm_custody_retry(&frames[0], 100, 200).unwrap();
    drop(store);
    let store = Store::open(&path).unwrap();
    // The bounded head and prefix must agree with a full ordered scan,
    // both before and after the older frame becomes retryable.
    for now in [199, 200, 400] {
        let mut all = Vec::new();
        store
            .visit_eligible(now, |_, f| {
                all.push(f);
                true
            })
            .unwrap();
        assert_eq!(store.first_eligible(now).unwrap().unwrap().as_ref(), all[0]);
        let prefix = store.ltp_prefix(now, 2).unwrap();
        assert_eq!(prefix.len(), 2);
        for (f, want) in prefix.iter().zip(&all) {
            assert_eq!(f.as_ref(), want);
        }
    }
    assert_eq!(
        store.oldest_eligible(400, |_| true).unwrap().unwrap(),
        frames[1]
    );
    store.release_local(&frames[1]).unwrap();
    assert_eq!(
        store.oldest_eligible(400, |_| true).unwrap().unwrap(),
        frames[0]
    );
    drop(db);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

/// A failed admission consumes no BSN. Restarts and duplicate admissions reuse
/// exactly the previous BSN, while distinct subjects advance the same counter.
#[test]
fn custody_sequence_assignment_is_durable_and_transactional() {
    let dir = std::env::temp_dir().join(format!("bpnode-counter-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("counter.db");
    let store = Store::open(&db).unwrap();
    assert!(store
        .with_transit_sequence(&[2; 16], 44, |_, _| Err::<(), _>(std::io::Error::other(
            "rejected admission"
        )))
        .is_err());
    assert_eq!(
        store
            .with_transit_sequence(&[1; 16], 45, |id, n| Ok((id, n)))
            .unwrap(),
        (1, 0)
    );
    drop(store);
    let store = Store::open(&db).unwrap();
    assert_eq!(
        store
            .with_transit_sequence(&[2; 16], 44, |id, n| Ok((id, n)))
            .unwrap(),
        (1, 1)
    );
    assert_eq!(
        store
            .with_transit_sequence(&[1; 16], 45, |id, n| Ok((id, n)))
            .unwrap(),
        (1, 0)
    );
    store.accept(&[3; 17]).unwrap();
    assert_eq!(
        store
            .with_transit_sequence(&[3; 16], 98, |id, n| Ok((id, n)))
            .unwrap(),
        (98, 1)
    );
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

/// A concurrent readmission can refresh the staged custody signal while the
/// handoff worker copies its old version. Both versions must survive that race.
#[test]
fn handoff_preserves_refreshed_signal_during_copy() {
    let mut suffix = [0; 16];
    bpsec_crypto::random(&mut suffix).unwrap();
    let root = std::env::temp_dir().join(format!(
        "bpnode-refresh-{:032x}",
        u128::from_be_bytes(suffix)
    ));
    fs::create_dir(&root).unwrap();
    let input_path = root.join("input.db");
    let output_path = root.join("output.db");
    {
        let input = Store::open(&input_path).unwrap();
        let output = Store::open(&output_path).unwrap();
        let old = [1u8; 17];
        let refreshed = [2u8; 17];
        let subject = [3u8; 17];
        input.accept(&subject).unwrap();
        input.stage_report_handoff(&subject, &old).unwrap();
        let reader = Store::open(&output_path).unwrap();
        let mut writer = rusqlite::Connection::open(&input_path).unwrap();
        let refresh = writer
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(
            refresh
                .execute(
                    "UPDATE report_handoff SET frame=? WHERE frame=?",
                    rusqlite::params![refreshed.as_slice(), old.as_slice()]
                )
                .unwrap(),
            1
        );
        let copy = thread::spawn(move || {
            assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 1);
            (input, output)
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while reader.oldest().unwrap().is_none() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let copied = reader.oldest().unwrap();
        refresh.commit().unwrap();
        let (input, output) = copy.join().unwrap();
        assert_eq!(copied.as_deref(), Some(old.as_slice()));
        input.flush_report_handoff(&output).unwrap();
        assert_eq!(
            output
                .oldest_matching(|f| f == refreshed)
                .unwrap()
                .as_deref(),
            Some(refreshed.as_slice())
        );
        assert_eq!(
            writer
                .query_row("SELECT count(*) FROM report_handoff", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    fs::remove_dir_all(root).unwrap();
}

/// A delayed acceptance remains attributable after restart and through a route change.
#[test]
fn custody_offer_peers_survive_restart_until_release() {
    let path = std::env::temp_dir().join(format!(
        "bpnode-offers-{}-{}.db",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let frame = [7; 32];
    {
        let store = Store::open(&path).unwrap();
        store.accept(&frame).unwrap();
        assert!(store.arm_peer_offer(&frame, "ipn:70.0", 20, 50).unwrap());
        assert!(!store.arm_peer_offer(&frame, "ipn:71.0", 49, 80).unwrap());
    }
    let store = Store::open(&path).unwrap();
    let offered = |peer| {
        store
            .oldest_offered_match(peer, |f| f == frame)
            .unwrap()
            .is_some()
    };
    assert!(offered("ipn:70.0"));
    assert!(!offered("ipn:71.0"));
    assert!(store.arm_peer_offer(&frame, "ipn:71.0", 50, 80).unwrap());
    assert!(offered("ipn:70.0") && offered("ipn:71.0"));
    store.release_local(&frame).unwrap();
    assert!(!offered("ipn:70.0") && !offered("ipn:71.0"));
    drop(store);
    fs::remove_file(path).unwrap();
}

/// If an asynchronous custody release wins, the expiry worker cannot publish
/// a conflicting deletion report based on its earlier queue snapshot.
#[test]
fn accepted_frame_is_not_replaced_by_a_late_expiration_report() {
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let subject = [7; 32];
    let report = [8; 32];
    store.accept(&subject).unwrap();
    store.release_local(&subject).unwrap();
    store.replace_with_report(&subject, &report).unwrap();
    assert!(store.oldest().unwrap().is_none());
}

/// A locked source database must not consume a complete contact, authorize
/// an unsent downstream peer, or make the retained bundle ineligible.
#[test]
fn bounded_offer_lock_preserves_eligibility_and_retry_authority() {
    let path = std::env::temp_dir().join(format!(
        "bpnode-busy-{}-{}.db",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = Store::open(&path).unwrap();
    let frame = [23; 128];
    store.accept(&frame).unwrap();
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let peer = "ipn:70.0";
    let start = std::time::Instant::now();
    let error = store
        .arm_peer_offer_with_wait(&frame, peer, 10, 60, Duration::from_millis(5))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(store.oldest_eligible(10, |_| true).unwrap().unwrap(), frame);
    assert!(store
        .oldest_offered_match(peer, |_| true)
        .unwrap()
        .is_none());
    other.execute_batch("ROLLBACK").unwrap();
    assert!(store
        .arm_peer_offer_with_wait(&frame, peer, 11, 61, Duration::ZERO)
        .unwrap());
    drop(other);
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert!(reopened.oldest_eligible(60, |_| true).unwrap().is_none());
    assert_eq!(
        reopened
            .oldest_offered_match(peer, |_| true)
            .unwrap()
            .unwrap(),
        frame
    );
    assert_eq!(
        reopened.oldest_eligible(61, |_| true).unwrap().unwrap(),
        frame
    );
    drop(reopened);
    fs::remove_file(path).unwrap();
}

/// Protected wire images follow the retained subject through expiry. A
/// conflicting report must roll back retirement and all its cleanup triggers.
/// Subsequent successful retirement must leave only the report deliverable.
#[test]
fn protected_wire_expiry_is_atomic_with_deletion_report() {
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let subject = [51; 128];
    let wire = [84; 192];
    let peer = "ipn:20.0";
    store.accept(&subject).unwrap();
    for invalid in [&[][..], &[0; 385][..]] {
        assert!(store
            .arm_transmission(&subject, Some(peer), 1, 50, Duration::ZERO, Some(invalid))
            .is_err());
        assert!(store.protected_retry(&subject).unwrap().is_none());
        assert_eq!(store.next_retry_after(0).unwrap(), None);
    }
    assert!(store
        .arm_transmission(&subject, Some(peer), 1, 50, Duration::ZERO, Some(&wire))
        .unwrap());

    let mut conflicting = subject;
    conflicting[32] ^= 1;
    assert!(store.replace_with_report(&subject, &conflicting).is_err());
    assert!(store.is_pending(&subject).unwrap());
    assert_eq!(store.protected_retry(&subject).unwrap().unwrap(), wire);
    assert_eq!(store.next_retry_after(0).unwrap(), Some(50));
    assert_eq!(
        store.oldest_offered_match(peer, |_| true).unwrap().unwrap(),
        subject
    );

    let report = [52; 128];
    store.replace_with_report(&subject, &report).unwrap();
    assert_eq!(store.oldest().unwrap().unwrap(), report);
    assert!(!store.is_pending(&subject).unwrap());
    assert!(store.protected_retry(&subject).unwrap().is_none());
    assert_eq!(store.next_retry_after(0).unwrap(), None);
    assert!(store
        .oldest_offered_match(peer, |_| true)
        .unwrap()
        .is_none());
}

/// Verify FIFO ordering, receipt baselines, bounded work and replay after
/// the outbox commits but the inbox transaction fails during its second delete.
#[test]
fn handoff_batch_restarts_between_commits_without_duplicate_delivery() {
    let mut suffix = [0; 16];
    bpsec_crypto::random(&mut suffix).unwrap();
    let dir = std::env::temp_dir().join(format!("bp-batch-{:032x}", u128::from_be_bytes(suffix)));
    fs::create_dir(&dir).unwrap();
    let inbox = dir.join("in.db");
    let outbox = dir.join("out.db");
    let frames: Vec<_> = (1..=10).map(|n| [n; 256]).collect();
    {
        let input = Store::open(&inbox).unwrap();
        let output = Store::open(&outbox).unwrap();
        for frame in &frames {
            input.accept(frame).unwrap();
            input.stage_transit_handoff(frame).unwrap();
        }
        let sql = rusqlite::Connection::open(&inbox).unwrap();
        sql.execute_batch(
            "UPDATE receipt_times SET dtn_ms=42;
            CREATE TRIGGER fail_retire BEFORE DELETE ON report_handoff
            WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT,'interrupted'); END;",
        )
        .unwrap();
        assert!(input.flush_ready_handoffs(&output).is_err());
        let retained: i64 = sql
            .query_row("SELECT count(*) FROM report_handoff", [], |r| r.get(0))
            .unwrap();
        assert_eq!(retained, 10);
        assert_eq!(output.pending_sequences(0, 12).unwrap().len(), 8);
        // The first copy was consumed before the inbox could retire it.
        output.release_local(&frames[0]).unwrap();
        sql.execute_batch("DROP TRIGGER fail_retire").unwrap();
    }
    {
        let input = Store::open(&inbox).unwrap();
        let output = Store::open(&outbox).unwrap();
        assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 8);
        assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 2);
        assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 0);
        assert!(!output.is_pending(&frames[0]).unwrap());
        for frame in &frames[1..] {
            assert_eq!(output.oldest().unwrap().unwrap(), *frame);
            assert_eq!(output.receipt_time_ms(frame).unwrap(), Some(42));
            output.release_local(frame).unwrap();
        }
        assert!(output.oldest().unwrap().is_none());
    }
    fs::remove_dir_all(dir).unwrap();
}

/// A missed writer turn before copy or retirement must preserve the head.
/// A single test mutex also proves that the turns never overlap.
#[test]
fn coordinated_handoff_replays_after_missed_turn() {
    use std::{io, sync::Mutex};
    let input = Store::open(":memory:".as_ref()).unwrap();
    let output = Store::open(":memory:".as_ref()).unwrap();
    let gate = Mutex::new(());
    let enter = || {
        gate.try_lock()
            .map_err(|_| io::Error::other("nested turns"))
    };
    let busy = || Err::<(), _>(io::Error::from(io::ErrorKind::WouldBlock));
    let frames = [[1; 40], [2; 40]];
    for frame in &frames {
        input.accept(frame).unwrap();
        input.stage_transit_handoff(frame).unwrap();
    }
    assert_eq!(
        input
            .flush_coordinated_handoffs(&output, false, busy, enter)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!output.is_pending(&frames[0]).unwrap());
    assert_eq!(
        input
            .flush_coordinated_handoffs(&output, false, enter, busy)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(output.is_pending(&frames[0]).unwrap());
    assert!(!output.is_pending(&frames[1]).unwrap());
    assert_eq!(
        input
            .flush_coordinated_handoffs(&output, true, enter, enter)
            .unwrap(),
        2
    );
    assert!(output.is_pending(&frames[1]).unwrap());
    assert_eq!(
        input
            .flush_coordinated_handoffs(&output, true, busy, busy)
            .unwrap(),
        0
    );
}

/// A full prefix must bypass the coalescing interval. An empty pass
/// must let the worker return to its idle wait.
#[test]
fn handoff_pass_reports_saturation() {
    let input = Store::open(":memory:".as_ref()).unwrap();
    let output = Store::open(":memory:".as_ref()).unwrap();
    let pass = || {
        input
            .handoff_pass(&output, true, || Ok(()), || Ok(()))
            .unwrap()
    };
    assert_eq!(pass(), (0, false));
    for n in 1..=9 {
        let f = [n; 40];
        input.accept(&f).unwrap();
        input.stage_transit_handoff(&f).unwrap();
    }
    assert_eq!(pass(), (8, true));
    assert_eq!(pass(), (1, false));
    assert_eq!(pass(), (0, false));
}

/// A later identity collision rolls back the group. Only the valid head can
/// advance, leaving the conflicting row and everything behind it recoverable.
#[test]
fn handoff_conflict_never_discards_or_blocks_the_valid_head() {
    let input = Store::open(":memory:".as_ref()).unwrap();
    let output = Store::open(":memory:".as_ref()).unwrap();
    let frames = [[1; 40], [2; 40], [3; 40]];
    for frame in &frames {
        input.accept(frame).unwrap();
        input.stage_transit_handoff(frame).unwrap();
    }
    let mut different = frames[1];
    different[24] ^= 1;
    output.accept(&different).unwrap();
    assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 1);
    assert!(output.is_pending(&frames[0]).unwrap());
    assert!(output.is_pending(&different).unwrap());
    assert!(!output.is_pending(&frames[2]).unwrap());
    assert_eq!(
        input.flush_ready_handoffs(&output).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let recovered = Store::open(":memory:".as_ref()).unwrap();
    assert_eq!(input.flush_ready_handoffs(&recovered).unwrap(), 2);
    assert_eq!(recovered.oldest().unwrap().unwrap(), frames[1]);
}

/// A full outbox should make progress one row at a time if only the head
/// fits. No partial multi-row write may leak from the failed transaction.
#[test]
fn handoff_batch_respects_destination_page_ceiling() {
    use bpsec_bplib_rust::host_custody::StoragePolicy;
    let mut suffix = [0; 16];
    bpsec_crypto::random(&mut suffix).unwrap();
    let path = std::env::temp_dir().join(format!(
        "bp-limited-{:032x}.db",
        u128::from_be_bytes(suffix)
    ));
    let input = Store::open(":memory:".as_ref()).unwrap();
    let a = vec![1; 30000];
    let b = vec![2; 30000];
    for frame in [&a, &b] {
        input.accept(frame).unwrap();
        input.stage_transit_handoff(frame).unwrap();
    }
    // Fix the page size before schema creation so the capacity is portable.
    let setup = rusqlite::Connection::open(&path).unwrap();
    setup.pragma_update(None, "page_size", 4096).unwrap();
    setup.execute_batch("VACUUM").unwrap();
    drop(Store::open(&path).unwrap());
    let pages: u32 = setup
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .unwrap();
    drop(setup);
    {
        let policy = StoragePolicy {
            max_pages: (pages + 10).try_into().ok(),
            replay_seconds: None,
        };
        let output = Store::open_with_policy(&path, policy).unwrap();
        assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 1);
        assert!(output.is_pending(&a).unwrap());
        assert!(!output.is_pending(&b).unwrap());
        assert!(input.flush_ready_handoffs(&output).is_err());
    }
    let output = Store::open(&path).unwrap();
    assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 1);
    assert!(output.is_pending(&a).unwrap());
    assert!(output.is_pending(&b).unwrap());
    drop(output);
    fs::remove_file(path).unwrap();
}

/// A failed aggregate must restore the first release and all its triggers.
/// Retry the same prepared statements after rollback and after replay.
#[test]
fn aggregate_custody_release_survives_abort_and_reopen() {
    use sha2::{Digest, Sha256};
    let dir = std::env::temp_dir().join(format!(
        "custody-batch-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("queue.db");
    let frames = [[1; 64], [2; 64], [3; 64]];
    let mut receipts = frames.map(|f| (f[..16].try_into().unwrap(), Sha256::digest(f).into()));
    receipts[2].1 = [0; 32]; // same ID, wrong digest
    let peer = "ipn:41.0";
    let sql = rusqlite::Connection::open(&path).unwrap();
    {
        let store = Store::open(&path).unwrap();
        for f in &frames {
            store.accept(f).unwrap();
            assert!(store
                .arm_transmission(f, Some(peer), 10, 20, Duration::ZERO, Some(f))
                .unwrap());
        }
        let mut stale = frames[0];
        stale[63] ^= 1;
        assert!(!store
            .arm_transmission(&stale, Some(peer), 20, 30, Duration::ZERO, Some(&stale))
            .unwrap());
        sql.execute_batch(
            "CREATE TRIGGER stop_second BEFORE UPDATE OF frame ON records
            WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT, 'stop'); END;",
        )
        .unwrap();
        assert!(store.release_custody_batch(&receipts).is_err());
        sql.execute_batch("DROP TRIGGER stop_second").unwrap();
    }
    let store = Store::open(&path).unwrap();
    let check = |frame: &[u8], pending| {
        assert_eq!(store.is_pending(frame).unwrap(), pending);
        assert_eq!(store.protected_retry(frame).unwrap().is_some(), pending);
        assert_eq!(
            store
                .oldest_offered_match(peer, |f| f == frame)
                .unwrap()
                .is_some(),
            pending
        );
        assert_eq!(
            sql.query_row(
                "SELECT EXISTS(SELECT 1 FROM custody_retry WHERE id=? AND due_ms=20)",
                [&frame[..16]],
                |r| r.get::<_, bool>(0)
            )
            .unwrap(),
            pending
        );
    };
    for f in &frames {
        check(f, true);
    }
    store.release_custody_batch(&[]).unwrap();
    for _ in 0..2 {
        store.release_custody_batch(&receipts).unwrap();
        check(&frames[0], false);
        check(&frames[1], false);
        check(&frames[2], true);
    }
    drop(store);
    drop(sql);
    let recovered = Store::open(&path).unwrap();
    assert_eq!(recovered.oldest().unwrap().unwrap(), frames[2]);
    for f in &frames[..2] {
        recovered.accept(f).unwrap();
        assert!(!recovered.is_pending(f).unwrap());
    }
    drop(recovered);
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

/// Verify that one conflicting ID rolls back all admissions in a source batch.
#[test]
fn source_group_rolls_back_on_conflicting_identity() {
    let queue = Store::open(std::path::Path::new(":memory:")).unwrap();
    let frames = vec![vec![1; 64], vec![2; 64]];
    let mut bad = frames[0].clone();
    bad[63] ^= 1;
    queue.accept_batch(&[]).unwrap();
    assert!(queue
        .accept_batch(&[frames[0].clone(), frames[1].clone(), bad])
        .is_err());
    assert!(queue.oldest().unwrap().is_none());
    queue.accept_batch(&frames).unwrap();
    queue.accept_batch(&frames).unwrap();
    assert_eq!(queue.pending_sequences(0, 32).unwrap().len(), 2);
    assert_eq!(queue.oldest().unwrap().unwrap(), frames[0]);
}

/// Confirm only the acknowledged prefix retires and the unconfirmed suffix retries in order.
#[cfg(feature = "stcp")]
#[test]
fn plain_group_retires_only_matching_prefix_and_resumes_in_order() {
    let root = std::env::temp_dir().join(format!(
        "plain-prefix-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("queue.db");
    let frames: Vec<_> = (1..=20).map(|v| vec![v; 64]).collect();
    let timeout = Duration::from_secs(5);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let ingress = Store::open(&path).unwrap();
    let out = ingress.plain_forwarder().unwrap();
    ingress.accept_batch(&frames).unwrap();
    // The peer acknowledges two frames, then returns a stale ACK for the third.
    thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..3 {
                let mut link =
                    StcpConnection::new(listener.accept().unwrap().0, MAX_FRAME, timeout).unwrap();
                assert_eq!(link.receive().unwrap(), frames[i]);
                link.send(&[&b"ACK1"[..], &frames[i.min(1)][..16]].concat())
                    .unwrap();
            }
        });
        assert!(out.forward_plain_batch(peer, timeout).is_err());
    });
    drop(out);
    drop(ingress);
    let out = Store::open(&path).unwrap();
    assert_eq!(out.oldest().unwrap().unwrap(), frames[2]);
    assert_eq!(out.pending_sequences(0, 32).unwrap().len(), 18);
    thread::scope(|scope| {
        scope.spawn(|| {
            // Lose the ACK for the third frame and require that same ID on retry.
            let mut link =
                StcpConnection::new(listener.accept().unwrap().0, MAX_FRAME, timeout).unwrap();
            assert_eq!(link.receive().unwrap(), frames[2]);
            drop(link);
            for frame in &frames[2..] {
                let mut link =
                    StcpConnection::new(listener.accept().unwrap().0, MAX_FRAME, timeout).unwrap();
                assert_eq!(&link.receive().unwrap(), frame);
                link.send(&[&b"ACK1"[..], &frame[..16]].concat()).unwrap();
            }
        });
        assert!(out.forward_plain_batch(peer, timeout).is_err());
        assert!(out.forward_plain_batch(peer, timeout).unwrap());
        assert_eq!(out.oldest().unwrap().unwrap(), frames[18]);
        assert!(out.forward_plain_batch(peer, timeout).unwrap());
        assert!(!out.forward_plain_batch(peer, timeout).unwrap());
    });
    out.accept_batch(&frames).unwrap();
    assert!(out.oldest().unwrap().is_none());
    drop(out);
    fs::remove_dir_all(root).unwrap();
}

/// All connections can be outstanding together. A bad second reply must not
/// retire that row or any later ID, even if the third peer processed it.
#[cfg(feature = "stcp")]
#[test]
fn window_retires_only_confirmed_prefix_and_replays_suffix() {
    let root = std::env::temp_dir().join(format!(
        "window-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("queue.db");
    let frames: Vec<_> = (1..=17).map(|i| vec![i; 64]).collect();
    let timeout = Duration::from_secs(5);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let store = Store::open(&path).unwrap();
    store.accept_batch(&frames).unwrap();
    let receive = |expected: &[Vec<u8>]| {
        let mut links = Vec::new();
        for frame in expected {
            let mut link =
                StcpConnection::new(listener.accept().unwrap().0, MAX_FRAME, timeout).unwrap();
            assert_eq!(&link.receive().unwrap(), frame);
            links.push(link);
        }
        links
    };
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut links = receive(&frames[..16]);
            let ack = [&b"ACK1"[..], &frames[0][..16]].concat();
            links[0].send(&ack).unwrap();
            links[2]
                .send(&[&b"ACK1"[..], &frames[2][..16]].concat())
                .unwrap();
            links[1].send(&ack).unwrap();
        });
        assert!(store.forward_plain_window(peer, timeout).is_err());
    });
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(store.pending_sequences(0, 32).unwrap().len(), 16);
    assert_eq!(store.oldest().unwrap().unwrap(), frames[1]);
    thread::scope(|scope| {
        scope.spawn(|| {
            for (mut link, frame) in receive(&frames[1..]).into_iter().zip(&frames[1..]) {
                link.send(&[&b"ACK1"[..], &frame[..16]].concat()).unwrap();
            }
        });
        assert!(store.forward_plain_window(peer, timeout).unwrap());
    });
    assert!(!store.forward_plain_window(peer, timeout).unwrap());
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

/// A conflicting final member must roll back the complete receive window
/// without waking the forwarder or confirming even the valid prefix.
#[cfg(feature = "stcp")]
#[test]
fn ready_window_commits_before_ack_and_rolls_back_conflicts() {
    if std::env::var_os("RUST_BPNODE_MEMORY_BYTES").is_some() {
        return; // This profile deliberately admits one frame at a time.
    }
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let timeout = Duration::from_secs(3);
    let send = |frame: &[u8]| {
        let stream = std::net::TcpStream::connect(peer).unwrap();
        let mut link = StcpConnection::new(stream, MAX_FRAME, timeout).unwrap();
        link.send(frame).unwrap();
        link
    };
    let a = [1; 64];
    let b = [2; 64];
    let mut conflict = a;
    conflict[33] ^= 1;
    let mut first = send(&a);
    let mut second = send(&conflict);
    let error = store
        .receive_plain_window(&listener, listener.accept().unwrap().0, timeout, || {
            panic!("woke worker on rollback")
        })
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(first.receive().is_err() && second.receive().is_err());
    assert!(store.oldest().unwrap().is_none());
    for _ in 0..2 {
        let mut first = send(&a);
        let mut second = send(&b);
        let mut woke = false;
        store
            .receive_plain_window(&listener, listener.accept().unwrap().0, timeout, || {
                assert_eq!(store.pending_sequences(0, 16).unwrap().len(), 2);
                woke = true;
            })
            .unwrap();
        assert!(woke);
        for (link, bytes) in [(&mut first, a), (&mut second, b)] {
            assert_eq!(
                link.receive().unwrap(),
                [&b"ACK1"[..], &bytes[..16]].concat()
            );
        }
    }
}

/// Keep 16 unacknowledged connections at most. Refill after eight ACKs
/// and retain the complete suffix after a mismatch beyond the first window.
#[cfg(feature = "stcp")]
#[test]
fn ready_window_refills_before_tail_ack_and_replays_after_mismatch() {
    use std::collections::VecDeque;
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let frames: Vec<_> = (1..=40).map(|i| vec![i; 64]).collect();
    store.accept_batch(&frames).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let timeout = Duration::from_secs(5);
    listener.set_nonblocking(true).unwrap();
    let receive = |index: usize| {
        let until = std::time::Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    let mut link = StcpConnection::new(socket, MAX_FRAME, timeout).unwrap();
                    assert_eq!(link.receive().unwrap(), frames[index]);
                    break link;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < until =>
                {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(e) => panic!("missing frame {index}: {e}"),
            }
        }
    };
    let ack = |mut link: StcpConnection, index: usize| {
        link.send(&[&b"ACK1"[..], &frames[index][..16]].concat())
            .unwrap();
    };
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut waiting: VecDeque<_> = (0..16).map(receive).collect();
            for base in [0, 8, 16] {
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                for i in base..base + 8 {
                    ack(waiting.pop_front().unwrap(), i);
                }
                waiting.extend((base + 16..base + 24).map(receive));
            }
            ack(waiting.pop_front().unwrap(), 24);
            // The later valid ACK cannot cover the missing one.
            ack(waiting.remove(1).unwrap(), 26);
            ack(waiting.pop_front().unwrap(), 24);
        });
        assert_eq!(
            store
                .forward_ready_window(peer, timeout)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    });
    assert_eq!(store.pending_sequences(0, 64).unwrap().len(), 15);
    assert_eq!(store.oldest().unwrap().unwrap(), frames[25]);
    thread::scope(|scope| {
        scope.spawn(|| {
            for index in 25..40 {
                ack(receive(index), index);
            }
        });
        assert!(store.forward_ready_window(peer, timeout).unwrap());
    });
    assert!(store.oldest().unwrap().is_none());
}

// [T287] Hand off a full four MiB window before accepting the next connection.
#[cfg(feature = "stcp")]
#[test]
fn ready_window_hands_off_at_four_mib_before_the_next_connection() {
    if std::env::var_os("RUST_BPNODE_MEMORY_BYTES").is_some() {
        return;
    }
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let timeout = Duration::from_secs(5);
    // Queue all connections before reading so listener readiness cannot
    // split a group before the exact byte boundary.
    let links: Vec<_> = (0..3)
        .map(|_| {
            StcpConnection::new(
                std::net::TcpStream::connect(peer).unwrap(),
                MAX_FRAME,
                timeout,
            )
            .unwrap()
        })
        .collect();
    let sender = std::thread::spawn(move || {
        let mut links = links;
        for (link, byte) in links.iter_mut().zip(1..=3u8) {
            link.send(&vec![byte; if byte == 3 { 64 } else { 2 * 1024 * 1024 }])
                .unwrap();
        }
        for (mut link, byte) in links.into_iter().zip(1..=3u8) {
            assert_eq!(
                link.receive().unwrap(),
                [&b"ACK1"[..], &[byte; 16]].concat()
            );
        }
    });
    for expected in [2, 3] {
        store
            .receive_plain_window(&listener, listener.accept().unwrap().0, timeout, || {
                assert_eq!(store.pending_sequences(0, 16).unwrap().len(), expected);
            })
            .unwrap();
    }
    sender.join().unwrap();
}

/// Peer matching must use queue order even if the ID index is in reverse order.
#[test]
fn peer_lookup_orders_large_frames_and_skips_retired_rows() {
    let db = Store::open(":memory:".as_ref()).unwrap();
    let peer = "ipn:20.0";
    for n in (1..=6).rev() {
        let frame = vec![n; 8192];
        db.accept(&frame).unwrap();
        if n != 4 {
            assert!(db
                .arm_peer_offer(&frame, if n == 5 { "ipn:30.0" } else { peer }, 10, 1010)
                .unwrap());
        }
    }
    let mut visited = Vec::new();
    let frame = db
        .oldest_offered_match(peer, |b| {
            visited.push(b[0]);
            b[0] == 3
        })
        .unwrap()
        .unwrap();
    assert_eq!(visited, [6, 3]);
    assert_eq!(frame, vec![3; 8192]);
    let (id, _) = db.matching_subject(Some(peer), |_| true).unwrap().unwrap();
    assert_eq!(id, [6; 16]);
    db.release_matching_offers(peer, |b| b[0] >= 3).unwrap();
    let (id, _) = db.matching_subject(Some(peer), |_| true).unwrap().unwrap();
    assert_eq!(id, [2; 16]);
    for n in [4, 5] {
        assert!(db.is_pending(&vec![n; 8192]).unwrap());
    }
}
