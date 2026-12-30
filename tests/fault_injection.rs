// SPDX-License-Identifier: Apache-2.0
//! Faults are confined to disposable WAL stores and private loopback ports.
#![cfg(feature = "ltp")]
use bpsec_bplib_rust::{
    host_custody::{StoragePolicy, Store},
    ltp::{Availability, Options, Outduct, Receiver},
};
use rusqlite::{Connection, ErrorCode};
use std::{
    fs, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    num::NonZeroU32,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

// Hold pending work in insertion order.
struct Queue(PathBuf);

impl Queue {
    // Initialize the fault fixture before injecting errors.
    fn new() -> Self {
        let mut nonce = [0; 8];
        bpsec_crypto::random(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("bp-fault-{}", u64::from_ne_bytes(nonce)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    // Obtain the isolated database used for this test.
    fn db(&self) -> PathBuf {
        self.0.join("test.db")
    }
    // Initialize the requested resource before processing records.
    fn open(&self) -> Store {
        Store::open_with_policy(&self.db(), StoragePolicy::default()).unwrap()
    }
    // Check whether the current contact still has work awaiting completion.
    fn pending(&self) -> Vec<Vec<u8>> {
        let db = self.open();
        db.pending_sequences(-1, 10)
            .unwrap()
            .into_iter()
            .map(|s| db.pending_frame(s).unwrap().unwrap())
            .collect()
    }
}

impl Drop for Queue {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}

// Extract the SQLite error code for fault assertions.
fn sqlite_code(error: &io::Error) -> ErrorCode {
    error
        .get_ref()
        .unwrap()
        .downcast_ref::<rusqlite::Error>()
        .unwrap()
        .sqlite_error_code()
        .unwrap()
}

/// Force a real SQLITE_FULL on the second member without filling the host
/// disk. The first member cannot survive the failed transaction.
#[test]
fn fault_full_store_rolls_back_group_then_reopens() {
    let q = Queue::new();
    let before = vec![1; 64];
    q.open().accept(&before).unwrap();
    let limited = Store::open_with_policy(
        &q.db(),
        StoragePolicy {
            max_pages: NonZeroU32::new(128),
            ..Default::default()
        },
    )
    .unwrap();
    let group = [vec![2; 64], vec![3; 1024 * 1024]];
    let error = limited.accept_batch(&group).unwrap_err();
    assert_eq!(sqlite_code(&error), ErrorCode::DiskFull);
    drop(limited);
    assert_eq!(q.pending(), [before.as_slice()]);
    q.open().accept_batch(&group).unwrap();
    assert_eq!(q.pending(), [before.as_slice(), &group[0], &group[1]]);
}

/// Abort the second retirement after the first UPDATE. The prior member
/// must remain available for an authorized retry after reopening the WAL.
#[test]
fn fault_release_statement_preserves_whole_batch() {
    let q = Queue::new();
    let frames = [vec![1; 64], vec![2; 64]];
    let keys = frames
        .each_ref()
        .map(|f| (f[..16].try_into().unwrap(), bpsec_crypto::sha256(f)));
    let store = q.open();
    store.accept_batch(&frames).unwrap();
    let inject = Connection::open(q.db()).unwrap();
    inject
        .execute_batch(
            "CREATE TRIGGER fail_release BEFORE UPDATE OF frame ON records
        WHEN NEW.frame IS NULL AND OLD.sequence=2
        BEGIN SELECT RAISE(ABORT,'injected release failure'); END;",
        )
        .unwrap();
    let error = store.release_custody_batch(&keys).unwrap_err();
    assert_eq!(sqlite_code(&error), ErrorCode::ConstraintViolation);
    assert!(error.to_string().contains("injected release failure"));
    drop(store);
    drop(inject);
    assert_eq!(q.pending(), frames);
    Connection::open(q.db())
        .unwrap()
        .execute_batch("DROP TRIGGER fail_release")
        .unwrap();
    q.open().release_custody_batch(&keys).unwrap();
    assert!(q.pending().is_empty());
}

// Create a local socket endpoint for an isolated exchange.
fn local() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
}

/// Prevent the first durable admission. No LTP report may leave the
/// receiver until the same checkpoint is replayed and the commit succeeds.
#[test]
fn fault_admission_aborts_before_report_then_recovers() {
    let q = Queue::new();
    let db = q.open();
    let inject = Connection::open(q.db()).unwrap();
    inject
        .execute_batch(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON records
        BEGIN SELECT RAISE(ABORT,'injected admission failure'); END;",
        )
        .unwrap();
    let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 7).unwrap();
    let peer = UdpSocket::bind(local()).unwrap();
    peer.connect(rx.local_addr().unwrap()).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let frame = [42; 32];
    let mut packet = vec![3, 7, 1, 0, 1, 0, 32, 1, 0];
    packet.extend(frame);
    peer.send(&packet).unwrap();
    assert!(rx.wait_readable(Duration::from_secs(2)).unwrap());
    let error = rx.poll(|data| db.accept(data)).unwrap_err();
    assert!(error.to_string().contains("injected admission failure"));
    let mut buf = [0; 128];
    assert!(matches!(
        peer.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ));
    assert!(q.pending().is_empty());
    inject.execute_batch("DROP TRIGGER fail_insert").unwrap();
    peer.send(&packet).unwrap();
    assert!(rx.wait_readable(Duration::from_secs(2)).unwrap());
    assert!(rx.poll(|data| db.accept(data)).unwrap());
    let n = peer.recv(&mut buf).unwrap();
    assert!(n > 4 && buf[0] == 8);
    drop(db);
    drop(inject);
    assert_eq!(q.pending(), [frame]);
}

/// A known blackout begins immediately after the only checkpoint is sent.
/// With no retry credit, receipt after a blackout longer than the timer
/// still completes the session. A closed local gate does not mean custody.
#[test]
fn fault_blackout_freezes_checkpoint_budget() {
    let mut rx = Receiver::bind(local(), Ipv4Addr::LOCALHOST, 7).unwrap();
    let SocketAddr::V4(addr) = rx.local_addr().unwrap() else {
        unreachable!()
    };
    let mut tx = Outduct::new(
        addr,
        7,
        false,
        Options {
            max_retries: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(tx.options().checkpoint_ms, 1000);
    let (notify, started) = std::sync::mpsc::channel();
    let (resume, open) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let sent = std::cell::Cell::new(false);
        let mut paused = false;
        tx.transfer_started(
            b"camera",
            || {
                if !sent.get() {
                    return Availability::Open;
                }
                if !paused {
                    notify.send(()).unwrap();
                    paused = true;
                }
                match open.try_recv() {
                    Ok(()) => {
                        sent.set(false);
                        Availability::Open
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => Availability::Paused,
                    Err(_) => Availability::Stop,
                }
            },
            || sent.set(true),
        )
    });
    started.recv_timeout(Duration::from_secs(3)).unwrap();
    let since = Instant::now();
    thread::sleep(Duration::from_millis(1150));
    assert!(!worker.is_finished());
    assert!(rx
        .poll(|data| {
            assert_eq!(data, b"camera");
            Ok(())
        })
        .unwrap());
    assert!(since.elapsed() > Duration::from_secs(1));
    resume.send(()).unwrap();
    worker.join().unwrap().unwrap();
}
