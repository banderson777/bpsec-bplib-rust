//! Exercise retention with real WAL databases and deterministic aged releases.
use bpsec_bplib_rust::host_custody::{StoragePolicy, Store};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

/// Private database directory; remove WAL and shared-memory files after closing.
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let mut nonce = [0; 8];
        openssl::rand::rand_bytes(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("retention-{}", u64::from_le_bytes(nonce)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Dir {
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
