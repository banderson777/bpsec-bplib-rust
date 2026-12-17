//! Exercise retention with real WAL databases and deterministic aged releases.
use bpsec_bplib_rust::host_custody::{StoragePolicy, Store};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

/// Private database directory; remove WAL and shared-memory files after closing.
struct Dir(PathBuf);
impl Dir {
    /// Allocate a fresh database directory with an unpredictable test-specific name.
    fn new() -> Self {
        let mut nonce = [0; 8];
        bpsec_crypto::random(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("retention-{}", u64::from_le_bytes(nonce)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Dir {
    /// Remove the fixture and its SQLite sidecars after use.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const POLICY: StoragePolicy = StoragePolicy {
    max_pages: std::num::NonZeroU32::new(128),
    replay_seconds: std::num::NonZeroU32::new(3600),
};

/// A delayed release must not be reaped just because receipt occurred long ago.
#[test]
fn migrate_and_reclaim_without_touching_pending_or_resetting_replay_early() {
    let dir = Dir::new();
    let path = dir.0.join("queue");
    let old = Store::open_with_policy(&path, StoragePolicy::default()).unwrap();
    let frame = [1; 17];
    old.accept(&frame).unwrap();
    old.release_local(&frame).unwrap();
    old.accept(&[2; 17]).unwrap();
    drop(old);
    let queue = Store::open_with_policy(&path, POLICY).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE receipt_times SET dtn_ms=1", []).unwrap();
    queue.accept(&[3; 17]).unwrap();
    queue.accept(&frame).unwrap();
    let mut collision = frame;
    collision[16] = 4;
    assert!(queue.accept(&collision).is_err());
    assert_eq!(queue.oldest().unwrap().unwrap(), [2; 17]);
    db.execute("UPDATE replay_release SET released=0", [])
        .unwrap();
    queue.accept(&[4; 17]).unwrap();
    assert_eq!(queue.receipt_time_ms(&frame).unwrap(), None);
    assert_eq!(queue.oldest().unwrap().unwrap(), [2; 17]);
    queue.accept(&collision).unwrap();
    drop(queue);
    let queue = Store::open_with_policy(&path, POLICY).unwrap();
    assert!(queue.accept(&frame).is_err());
}

/// An unflushed handoff, live downstream frame, and most recent BSN all pin history.
#[test]
fn paired_transit_cleanup_preserves_sequence_across_restart() {
    let dir = Dir::new();
    let path = dir.0.join("in");
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    let output = Store::open_with_policy(&dir.0.join("out"), POLICY).unwrap();
    let db = Connection::open(&path).unwrap();
    for n in 1..=3u8 {
        input
            .with_transit_sequence(&[n; 16], 99, |_, seq| {
                assert_eq!(seq, u64::from(n - 1));
                input.stage_transit_custody(&[n; 17], None, &[n; 16], 0, Some(&[n; 32]))
            })
            .unwrap();
    }
    db.execute("UPDATE replay_release SET released=0", [])
        .unwrap();
    assert_eq!(input.prune_transit_history(&output).unwrap(), 0);
    for _ in 0..3 {
        input.flush_report_handoff(&output).unwrap();
    }
    assert_eq!(input.prune_transit_history(&output).unwrap(), 0);
    output.release_local(&[1; 17]).unwrap();
    Connection::open(dir.0.join("out"))
        .unwrap()
        .execute("UPDATE replay_release SET released=0", [])
        .unwrap();
    output.accept(&[4; 17]).unwrap();
    db.execute("UPDATE replay_release SET released=0", [])
        .unwrap();
    assert_eq!(input.prune_transit_history(&output).unwrap(), 1);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM transit_custody_fingerprints",
            [],
            |r| r.get::<_, usize>(0)
        )
        .unwrap(),
        2
    );
    drop(input);
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    assert_eq!(
        input
            .with_transit_sequence(&[2; 16], 99, |_, s| Ok(s))
            .unwrap(),
        1
    );
    assert_eq!(
        input
            .with_transit_sequence(&[5; 16], 99, |_, s| Ok(s))
            .unwrap(),
        3
    );
}

/// Upgrade a queue containing a released pre-age replay identity. A changed
/// candidate cannot establish its own baseline. Only an exact replay can.
#[test]
#[cfg(feature = "software")]
fn upgrade_keyless_retry_history_without_replacing_old_digests() {
    use bpsec_bplib_rust::{
        bpsec::{protect, update_forwarding_blocks},
        bundle::{Bundle, Ipn},
    };
    let dir = Dir::new();
    let path = dir.0.join("old-inbox");
    let key = [4; 16];
    let bundle = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Some(Ipn(0, 0)),
        creation_time_ms: 0,
        sequence: 1,
        lifetime_ms: 60_000,
        payload: b"retained",
    };
    let mut plain = bundle.encode_with_custody(1, 7, Ipn(40, 0));
    let offset = plain.windows(3).position(|w| w == [0x86, 13, 2]).unwrap();
    plain.splice(offset..offset, [0x85, 7, 3, 0, 0, 0x41, 13]);
    let wire = protect(
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
        &plain,
    )
    .unwrap();
    let frame = [key.as_slice(), &wire].concat();
    let original = Store::open_with_policy(&path, POLICY).unwrap();
    original
        .with_transit_sequence(&key, 1, |_, _| {
            original.stage_transit_custody(&frame, None, &key, 0, None)
        })
        .unwrap();
    let out = Store::open_with_policy(&dir.0.join("out"), POLICY).unwrap();
    original.flush_report_handoff(&out).unwrap();
    out.release_local(&frame).unwrap();
    let received = original.receipt_time_ms(&frame).unwrap();
    drop(original);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP TRIGGER clear_transit_age; DROP TABLE transit_retry_age;")
        .unwrap();
    let store = Store::open_with_policy(&path, POLICY).unwrap();
    let replay = |ms| {
        let candidate = update_forwarding_blocks(&wire, ms).unwrap();
        let mut copy = [key.as_slice(), &candidate].concat();
        store.with_transit_sequence(&key, 1, |_, _| {
            store.restore_transit_age(&mut copy)?;
            store.stage_transit_custody(&copy, None, &key, ms, None)
        })
    };
    let ages = || {
        db.query_row("SELECT count(*) FROM transit_retry_age", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert!(replay(1000).is_err());
    assert_eq!(ages(), 0);
    replay(0).unwrap();
    replay(1000).unwrap();
    assert_eq!(ages(), 1);
    assert_eq!(store.receipt_time_ms(&frame).unwrap(), received);
    assert!(!store.try_flush_report_handoff(&out).unwrap());
    db.execute("DELETE FROM records WHERE id=?", [key]).unwrap();
    assert_eq!(ages(), 0);
}

/// Filled databases refuse new work without invalidating earlier durable custody.
#[test]
fn page_budget_refuses_oversized_admission_and_reuses_space() {
    let dir = Dir::new();
    let path = dir.0.join("queue");
    let store = Store::open_with_policy(&path, POLICY).unwrap();
    let frame = vec![8; 65536];
    store.accept(&frame).unwrap();
    assert!(store.accept(&vec![9; 1024 * 1024]).is_err());
    drop(store);
    assert!(Store::open_with_policy(
        &path,
        StoragePolicy {
            max_pages: std::num::NonZeroU32::new(2),
            ..POLICY
        }
    )
    .is_err());
    let store = Store::open_with_policy(&path, POLICY).unwrap();
    assert_eq!(store.oldest().unwrap().unwrap(), frame);
    store.release_local(&frame).unwrap();
    let db = Connection::open(path).unwrap();
    // Exercise five aging cycles normally, and 64 for the full soak.
    let frames = if std::env::var_os("BP_TEST_RETENTION_SOAK").is_some() {
        2048
    } else {
        160
    };
    for n in 0u64..frames {
        let mut payload = vec![0; 8192];
        payload[..8].copy_from_slice(&n.to_be_bytes());
        store.accept(&payload).unwrap();
        store.release_local(&payload).unwrap();
        if n % 32 == 0 {
            db.execute("UPDATE replay_release SET released=0", [])
                .unwrap();
        }
    }
    assert!(
        db.query_row("SELECT count(*) FROM records", [], |r| r.get::<_, usize>(0))
            .unwrap()
            <= 32
    );
    assert!(
        db.query_row("PRAGMA page_count", [], |r| r.get::<_, usize>(0))
            .unwrap()
            <= 128
    );
}

/// Expired refusals stop consuming storage without shortening the live window.
#[test]
fn refusal_history_expires_only_after_the_boundary() {
    use bpsec_bplib_rust::custody::ACCEPTANCE_LIFETIME_MS;
    let dir = Dir::new();
    let path = dir.0.join("queue");
    let queue = Store::open_with_policy(&path, POLICY).unwrap();
    let db = Connection::open(path).unwrap();
    for (n, now) in [
        (1, 0),
        (2, ACCEPTANCE_LIFETIME_MS),
        (3, ACCEPTANCE_LIFETIME_MS + 1),
    ] {
        queue
            .stage_custody_disposition(&[n; 17], &[n + 20; 17], &[n; 16], now, false)
            .unwrap();
        let count: usize = db
            .query_row("SELECT count(*) FROM custody_reply_windows", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, usize::from(n).min(2));
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM report_handoff", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        3
    );
}

/// At a ceiling with no spare pages, an expired history batch must create
/// space for the next payload before SQLite tries to allocate its overflow.
#[test]
fn reclaim_at_the_page_ceiling() {
    let dir = Dir::new();
    let path = dir.0.join("full");
    let queue = Store::open_with_policy(&path, POLICY).unwrap();
    let db = Connection::open(&path).unwrap();
    // Seed a dense queue of terminal IDs in a single transaction.
    db.execute_batch("WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<512)
        INSERT INTO records(id,digest,frame) SELECT CAST(printf('%016d',n) AS BLOB),zeroblob(32),zeroblob(17) FROM ids;
        UPDATE records SET frame=NULL;
        VACUUM;").unwrap();
    drop(queue);
    let pages = db
        .query_row("PRAGMA page_count", [], |r| r.get::<_, u32>(0))
        .unwrap();
    let queue = Store::open_with_policy(
        &path,
        StoragePolicy {
            max_pages: std::num::NonZeroU32::new(pages),
            ..POLICY
        },
    )
    .unwrap();
    let payload = vec![9; 4096];
    assert!(queue.accept(&payload).is_err());
    db.execute("UPDATE replay_release SET released=0", [])
        .unwrap();
    queue.accept(&payload).unwrap();
    assert_eq!(queue.oldest().unwrap().unwrap(), payload);
    assert_eq!(
        db.query_row("SELECT count(*) FROM replay_release", [], |r| r
            .get::<_, usize>(0))
            .unwrap(),
        448
    );
}

/// A 256 KiB payload fits once in this 512 KiB queue. The transient second
/// copy in records would overflow the page budget before the handoff commit.
/// Reopen both stores to ensure the one remaining copy can still be forwarded.
#[test]
fn transit_uses_one_payload_at_the_page_ceiling() {
    let dir = Dir::new();
    let path = dir.0.join("in");
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    let frame = vec![17; 256 * 1024];
    let id = [17; 16];
    input
        .with_transit_sequence(&id, 9, |_, _| {
            input.stage_transit_custody(&frame, None, &id, 0, None)
        })
        .unwrap();
    // The handoff preserves the earlier of the two database receipt times.
    // Stage a known older inbox receipt so a host wall-clock correction
    // between admission and forwarding cannot invert this test's premise.
    assert!(input.receipt_time_ms(&frame).unwrap().unwrap() > 0);
    let received = 42u64;
    assert_eq!(
        Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE receipt_times SET dtn_ms=? WHERE id=?",
                rusqlite::params![received, id.as_slice()],
            )
            .unwrap(),
        1
    );
    drop(input);
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    assert!(input.oldest().unwrap().is_none());
    let mut changed = frame.clone();
    changed[16] ^= 1;
    assert!(input
        .stage_transit_custody(&changed, None, &id, 1, None)
        .is_err());
    input
        .stage_transit_custody(&frame, None, &id, 2, None)
        .unwrap();
    let output = Store::open_with_policy(&dir.0.join("out"), POLICY).unwrap();
    assert!(input.try_flush_report_handoff(&output).unwrap());
    assert!(!input.try_flush_report_handoff(&output).unwrap());
    assert_eq!(output.oldest().unwrap().unwrap(), frame);
    assert_eq!(output.receipt_time_ms(&frame).unwrap(), Some(received));
}

/// Fail the subject insert after the upstream reply is staged. Neither a
/// success signal nor a replay identity can survive a failed admission.
#[test]
fn failed_transit_handoff_rolls_back_all_admission_state() {
    let dir = Dir::new();
    let path = dir.0.join("in");
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_subject BEFORE INSERT ON report_handoff
         WHEN length(NEW.frame)>100 BEGIN SELECT RAISE(ABORT,'subject failed'); END;",
    )
    .unwrap();
    let admit = || {
        input.with_transit_sequence(&[7; 16], 17, |_, seq| {
            assert_eq!(seq, 0);
            input.stage_transit_custody(&[7; 256], Some(&[8; 40]), &[7; 16], 99, Some(&[42; 32]))
        })
    };
    assert!(admit().unwrap_err().to_string().contains("subject failed"));
    for table in [
        "records",
        "receipt_times",
        "replay_release",
        "report_handoff",
        "transit_sequence_assignments",
        "pending_acceptances",
        "transit_custody_fingerprints",
    ] {
        let count: u32 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    db.execute_batch("DROP TRIGGER reject_subject").unwrap();
    admit().unwrap();
    let output = Store::open_with_policy(&dir.0.join("out"), POLICY).unwrap();
    assert_eq!(input.flush_ready_handoffs(&output).unwrap(), 2);
    assert_eq!(output.oldest().unwrap().unwrap(), [8; 40]);
    output.release_local(&[8; 40]).unwrap();
    assert_eq!(output.oldest().unwrap().unwrap(), [7; 256]);
}

/// Disabling cleanup on a migrated database must keep dating new receipts.
/// A standalone authenticated admission without a BSN is also transit history.
#[test]
fn transit_date_survives_switch_to_indefinite_retention() {
    let dir = Dir::new();
    let path = dir.0.join("in");
    drop(Store::open_with_policy(&path, POLICY).unwrap());
    let input = Store::open_with_policy(&path, StoragePolicy::default()).unwrap();
    input
        .stage_transit_custody(&[7; 40], None, &[7; 16], 0, Some(&[2; 32]))
        .unwrap();
    drop(input);
    let input = Store::open_with_policy(&path, POLICY).unwrap();
    let db = Connection::open(&path).unwrap();
    let dated: i64 = db
        .query_row(
            "SELECT released FROM replay_release WHERE transit=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(dated > 0);
    assert!(input
        .stage_transit_custody(&[7; 40], None, &[7; 16], 1, Some(&[3; 32]))
        .is_err());
    let count: u32 = db
        .query_row("SELECT count(*) FROM report_handoff", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}
