// SPDX-License-Identifier: Apache-2.0
//! Standalone checks linked to the measured workspace libraries.
use bpsec_bplib_rust::{
    host_custody::Store,
    tcpcl::{receive_bundle_with_commit, SessionInit, StorageBusy},
};
use rusqlite::Connection;
use std::{
    io::{self, Read, Write},
    path::Path,
};

/// Fail the first release in the second group and verify complete rollback
/// after reopening. A retry can retire only offers associated with this peer.
#[test]
fn release_is_atomic_across_groups() {
    let path = Path::new("atomic.db");
    let db = Store::open(path).unwrap();
    let frames: Vec<Vec<u8>> = (1..=34).map(|i| vec![i; 20]).collect();
    db.accept_batch(&frames).unwrap();
    for (n, frame) in frames.iter().enumerate() {
        let peer = if n == 33 { "ipn:11.0" } else { "ipn:10.0" };
        assert!(db.arm_peer_offer(frame, peer, 1, 1001).unwrap());
    }
    drop(db);
    let control = Connection::open(path).unwrap();
    control
        .execute_batch(
            "CREATE TRIGGER fail_release BEFORE UPDATE OF frame ON records
        WHEN NEW.frame IS NULL AND OLD.sequence=(SELECT max(sequence)-1 FROM records)
        BEGIN SELECT RAISE(ABORT,'release group two'); END;",
        )
        .unwrap();
    let mut examined = 0;
    let error = Store::release_tcpcl_offers(path, "ipn:10.0", |_| {
        examined += 1;
        true
    })
    .unwrap_err();
    assert_eq!(examined, 33);
    assert!(error.to_string().contains("release group two"));
    let db = Store::open(path).unwrap();
    assert!(frames.iter().all(|f| db.is_pending(f).unwrap()));
    control.execute_batch("DROP TRIGGER fail_release").unwrap();
    Store::release_tcpcl_offers(path, "ipn:10.0", |_| true).unwrap();
    drop(db);
    let db = Store::open(path).unwrap();
    assert!(frames[..33].iter().all(|f| !db.is_pending(f).unwrap()));
    assert!(db.is_pending(&frames[33]).unwrap());
}

/// Handle missing and legacy associations without initializing a file or
/// accepting a foreign database as a queue. No selector should be called.
#[test]
fn classify_existing_outbox() {
    let path = Path::new("old.db");
    let release = || Store::release_tcpcl_offers(path, "ipn:10.0", |_| panic!("no offer"));
    release().unwrap();
    assert!(!path.exists());
    let control = Connection::open(path).unwrap();
    control.execute_batch("BEGIN IMMEDIATE").unwrap();
    release().unwrap();
    control
        .execute_batch("ROLLBACK; CREATE TABLE records(id BLOB)")
        .unwrap();
    release().unwrap();
    control
        .execute_batch("ALTER TABLE records RENAME TO other")
        .unwrap();
    assert_eq!(release().unwrap_err().kind(), io::ErrorKind::InvalidData);
    control
        .execute_batch("CREATE TABLE custody_offer_peers(id BLOB)")
        .unwrap();
    assert_eq!(release().unwrap_err().kind(), io::ErrorKind::InvalidData);
}

/// Keep scripted peer input independent of all protocol output.
#[derive(Default)]
struct Peer {
    input: std::collections::VecDeque<u8>,
    output: Vec<u8>,
}

impl Peer {
    /// Add one byte in a START, END or complete segment.
    fn segment(&mut self, flags: u8, id: u64, value: u8) {
        self.input.extend([1, flags]);
        self.input.extend(id.to_be_bytes());
        if flags & 2 != 0 {
            self.input.extend([0; 4]);
        }
        self.input.extend(1u64.to_be_bytes());
        self.input.push_back(value);
    }
}
impl Read for Peer {
    /// Consume input in wire order without reading back acknowledgments.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}
impl Write for Peer {
    /// Collect every response octet for the exact wire comparison.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    /// A memory transcript has no pending output.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Advertise room for the two single-byte segments used by the scripted peer.
fn local() -> SessionInit {
    SessionInit {
        keepalive_seconds: 0,
        segment_mru: 1,
        transfer_mru: 2,
        node_id: "ipn:50.0".into(),
    }
}

/// Only the first segment gets an ACK before refusal. The next ID must
/// start with an empty buffer, intact MRU and a new cumulative length.
#[test]
fn refuse_consumed_multi_segment_then_continue() {
    let mut peer = Peer::default();
    peer.segment(2, 7, 17);
    peer.segment(1, 7, 18);
    peer.segment(3, 8, 27);
    let mut seen = Vec::new();
    let received = receive_bundle_with_commit(&mut peer, &local(), 2, |data| {
        seen.push(data.to_vec());
        if data.len() == 2 {
            Err(io::Error::new(io::ErrorKind::WouldBlock, StorageBusy))
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(seen, vec![vec![17, 18], vec![27]]);
    assert_eq!(received, (8, vec![27]));
    let mut expected = vec![2, 2];
    expected.extend(7u64.to_be_bytes());
    expected.extend(1u64.to_be_bytes());
    expected.extend([3, 2]);
    expected.extend(7u64.to_be_bytes());
    expected.extend([2, 3]);
    expected.extend(8u64.to_be_bytes());
    expected.extend(1u64.to_be_bytes());
    assert_eq!(peer.output, expected);
}

/// Generic backpressure, bad data and authorization failures are never
/// converted to a recoverable SQLite refusal by matching error text.
#[test]
fn ordinary_errors_still_abort() {
    use io::ErrorKind::*;
    for kind in [WouldBlock, InvalidData, PermissionDenied, TimedOut, Other] {
        let mut peer = Peer::default();
        peer.segment(3, 7, 17);
        let error = receive_bundle_with_commit(&mut peer, &local(), 2, |_| {
            Err(io::Error::new(kind, "TCPCL admission storage busy"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert!(peer.output.is_empty());
    }
}
