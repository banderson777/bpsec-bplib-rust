//! Durable hop-by-hop transfer for the Rust host profile.
//! A data frame starts with a globally unique, producer-assigned 16-byte ID.
pub mod delivery;
#[cfg(feature = "stcp")]
use crate::connection::StcpConnection;
use rusqlite::{params, Connection, OptionalExtension};
#[cfg(feature = "stcp")]
use std::net::{SocketAddr, TcpStream};
use std::{io, path::Path, time::Duration};

/// Maximum host frame in bytes including the identifier and excluding transport framing.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
const ID_BYTES: usize = 16;
/// Normal wait for writers outside time-sensitive contact admission.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "stcp")]
const ACK: &[u8] = b"ACK1";

// Retain custody response state until it can be sent.
#[cfg(feature = "stcp")]
struct PendingAck {
    link: StcpConnection,
    key: [u8; ID_BYTES],
    digest: [u8; 32],
}

#[cfg(feature = "stcp")]
impl PendingAck {
    // Validate the returned acknowledgment against the outstanding transfer identity.
    fn confirm(mut self) -> io::Result<([u8; ID_BYTES], [u8; 32])> {
        if self.link.receive_bounded(20)?.strip_prefix(ACK) != Some(self.key.as_slice()) {
            return Err(invalid("incorrect custody ACK"));
        }
        Ok((self.key, self.digest))
    }
}

/// Classify malformed frames separately from local database or transport failures.
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Borrow the producer ID only after bounding the complete frame and requiring a body.
fn id(frame: &[u8]) -> io::Result<&[u8]> {
    if frame.len() <= ID_BYTES || frame.len() > MAX_FRAME {
        return Err(invalid(
            "expected a 16-byte ID followed by a bounded payload",
        ));
    }
    Ok(&frame[..ID_BYTES])
}

/// Arm only a still-pending subject whose prior retry deadline has elapsed.
const ARM_RETRY: &str =
    "INSERT INTO custody_retry(id, due_ms) SELECT id, ?2 FROM records WHERE id=?1 AND frame=?3
     ON CONFLICT(id) DO UPDATE SET due_ms=excluded.due_ms WHERE custody_retry.due_ms<=?4";

mod retention;
pub use retention::StoragePolicy;

/// Owned SQLite frame plus its node-wide transfer reservation. A borrowed
/// row is inspected first, so a refused read never makes a Rust payload copy.
pub struct QueuedFrame {
    bytes: Vec<u8>,
    _lease: crate::memory::Lease,
}
impl std::ops::Deref for QueuedFrame {
    type Target = [u8];
    /// Borrow the queued bytes while their memory reservation remains live.
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl AsRef<[u8]> for QueuedFrame {
    /// Expose a read-only slice without copying or releasing the reservation.
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl QueuedFrame {
    /// Keep temporary pressure distinguishable from malformed or missing rows.
    fn copy(frame: &[u8], outbound: bool) -> rusqlite::Result<Self> {
        let lease = crate::memory::Budget::node()
            .and_then(|b| {
                if outbound {
                    b.reserve_outbound(frame.len())
                } else {
                    b.reserve(frame.len())
                }
            })
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(e),
                )
            })?;
        Ok(Self {
            bytes: frame.to_vec(),
            _lease: lease,
        })
    }
}

/// A durable queue. Each writer must use the same mission policy.
pub struct Store(
    Connection,
    StoragePolicy,
    std::sync::Arc<std::sync::Mutex<()>>,
);

/// A relay can retire an earlier verified offer in the transaction that
/// arms the next frame. Source staging is deliberately a distinct mode.
enum ArmMode<'a> {
    Ordinary,
    Staged,
    Relay(&'a mut dyn FnMut(&[u8]) -> bool),
}

/// A creation hint only. Leave the SQLite default alone for page-capped
/// deployments unless the operator also chooses the page size explicitly.
fn creation_page_bytes(
    configured: Option<&std::ffi::OsStr>,
    protected_ltp: bool,
    capped: bool,
) -> rusqlite::Result<Option<u32>> {
    match configured {
        None => Ok((protected_ltp && !capped).then_some(1024)),
        Some(raw) => match raw.to_str() {
            Some("1024") => Ok(Some(1024)),
            Some("2048") => Ok(Some(2048)),
            Some("4096") => Ok(Some(4096)),
            _ => Err(rusqlite::Error::InvalidParameterName(
                "RUST_BPNODE_DB_CREATE_PAGE_BYTES".into(),
            )),
        },
    }
}

/// Apply the LTP page hint only to a supported protected packet role.
fn protected_ltp_store(compiled: bool, role: Option<&str>) -> bool {
    compiled && matches!(role, Some("source" | "relay" | "destination"))
}

/// [T639] Compare page creation hints with constant roles, caps and overrides.
#[test]
fn storage_profile_requires_ltp_and_known_role() {
    for role in ["relay", "source", "destination"] {
        let enabled = protected_ltp_store(true, Some(role));
        let absent = protected_ltp_store(false, Some(role));
        assert_eq!(
            creation_page_bytes(None, enabled, false).unwrap(),
            Some(1024)
        );
        assert_eq!(creation_page_bytes(None, absent, false).unwrap(), None);
        assert_eq!(creation_page_bytes(None, enabled, true).unwrap(), None);
        assert_eq!(
            creation_page_bytes(Some("4096".as_ref()), enabled, true).unwrap(),
            Some(4096)
        );
    }
    assert!(!protected_ltp_store(true, None));
    assert!(!protected_ltp_store(true, Some("unknown")));
}

/// Concurrent first opens can both take a read lock before switching to WAL.
/// SQLite can return BUSY immediately on that upgrade, bypassing its busy
/// handler. Restart only the standalone pragma, releasing its statement
/// between attempts. One deadline covers the entire switch on this connection.
fn enable_wal(db: &Connection, budget: Duration) -> rusqlite::Result<()> {
    db.busy_timeout(Duration::ZERO)?;
    let started = std::time::Instant::now();
    let mut delay = Duration::from_millis(1);
    loop {
        match db.execute_batch("PRAGMA journal_mode=WAL;") {
            Ok(()) => return db.busy_timeout(WRITE_TIMEOUT),
            Err(error) => match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::DatabaseBusy) => {
                    let left = budget.saturating_sub(started.elapsed());
                    std::thread::sleep(delay.min(left));
                    budget.checked_sub(started.elapsed()).ok_or(error)?;
                    delay = (delay * 2).min(Duration::from_millis(20));
                }
                _ => return Err(error),
            },
        }
    }
}

impl Store {
    /// Open a queue under the process storage policy. Reject invalid limits.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let (policy, page_bytes) = Self::queue_settings()?;
        Self::open_queue(path, policy, page_bytes)
    }

    /// Check the same policy and creation hints even for an existing outbox.
    fn queue_settings() -> rusqlite::Result<(StoragePolicy, Option<u32>)> {
        let policy = StoragePolicy::from_environment()?;
        let ltp = protected_ltp_store(
            cfg!(feature = "ltp"),
            std::env::var("RUST_BPNODE_LTP_ROLE").ok().as_deref(),
        );
        let page_bytes = creation_page_bytes(
            std::env::var_os("RUST_BPNODE_DB_CREATE_PAGE_BYTES").as_deref(),
            ltp,
            policy.max_pages.is_some(),
        )?;
        Ok((policy, page_bytes))
    }

    /// Explicit policy for embedded consumers and independent mission queues.
    pub fn open_with_policy(path: &Path, policy: StoragePolicy) -> rusqlite::Result<Self> {
        Self::open_queue(path, policy, None)
    }

    // Open the durable queue with the requested storage policy and schema checks.
    fn open_queue(
        path: &Path,
        policy: StoragePolicy,
        page_bytes: Option<u32>,
    ) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(WRITE_TIMEOUT)?;
        // Set before the first schema write and WAL activation. SQLite
        // retains the on-disk page size on reopen. Never VACUUM here.
        if let Some(size) = page_bytes {
            db.pragma_update(None, "page_size", size)?;
        }
        policy.limit_pages(&db)?;
        enable_wal(&db, WRITE_TIMEOUT)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        Self::install_schema(&db)?;
        policy.install(&db)?;
        Ok(Self(db, policy, Default::default()))
    }

    /// Install the entire base schema in one durable commit. A deferred
    /// transaction lets an up-to-date queue open under an unrelated writer.
    /// If a concurrent migration invalidates that snapshot, drop it before
    /// taking a writer turn, using only the original busy budget.
    fn install_schema(db: &Connection) -> rusqlite::Result<()> {
        use rusqlite::{Transaction, TransactionBehavior};
        const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS records (
                sequence INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, digest BLOB NOT NULL, frame BLOB
            );
            CREATE INDEX IF NOT EXISTS pending ON records(sequence)
                WHERE frame IS NOT NULL;
            CREATE TABLE IF NOT EXISTS custody_retry (
                id BLOB PRIMARY KEY, due_ms INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS retry_timer ON custody_retry(due_ms);
            CREATE TRIGGER IF NOT EXISTS clear_custody_retry AFTER UPDATE OF frame ON records
                WHEN NEW.frame IS NULL BEGIN DELETE FROM custody_retry WHERE id=NEW.id; END;
            CREATE TABLE IF NOT EXISTS custody_protected_wire (
                id BLOB PRIMARY KEY, wire BLOB NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS clear_protected_wire AFTER UPDATE OF frame ON records
                WHEN NEW.frame IS NULL BEGIN DELETE FROM custody_protected_wire WHERE id=NEW.id; END;
            CREATE TABLE IF NOT EXISTS custody_offer_peers (
                id BLOB NOT NULL, peer TEXT NOT NULL, PRIMARY KEY(peer,id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS custody_offer_id ON custody_offer_peers(id);
            CREATE TRIGGER IF NOT EXISTS clear_offer_peers AFTER UPDATE OF frame ON records
                WHEN NEW.frame IS NULL BEGIN DELETE FROM custody_offer_peers WHERE id=NEW.id; END;
            CREATE TABLE IF NOT EXISTS receipt_times (
                id BLOB PRIMARY KEY, dtn_ms INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS report_handoff (
                sequence INTEGER PRIMARY KEY, frame BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS custody_reply_windows (
                id BLOB PRIMARY KEY, expires_ms INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS transit_sequence_assignments (
                number INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS transit_retry_age (
                id BLOB PRIMARY KEY, original BLOB NOT NULL, latest BLOB NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS clear_transit_age AFTER DELETE ON records
                BEGIN DELETE FROM transit_retry_age WHERE id=OLD.id; END;
            CREATE TABLE IF NOT EXISTS pending_acceptances (
                id BLOB PRIMARY KEY, handoff INTEGER NOT NULL UNIQUE
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS clear_pending_acceptance AFTER DELETE ON report_handoff
                BEGIN DELETE FROM pending_acceptances WHERE handoff=OLD.sequence; END;
            CREATE TABLE IF NOT EXISTS transit_custody_fingerprints (
                id BLOB PRIMARY KEY, digest BLOB NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS records_receipt_time AFTER INSERT ON records
            BEGIN
                INSERT INTO receipt_times(id, dtn_ms)
                VALUES (NEW.id, CAST(strftime('%s', 'now') AS INTEGER) * 1000
                    + CAST(substr(strftime('%f', 'now'), 4, 3) AS INTEGER) - 946684800000);
            END;";
        let install = |behavior| {
            let tx = Transaction::new_unchecked(db, behavior)?;
            tx.execute_batch(SCHEMA)?;
            tx.commit()
        };
        let start = std::time::Instant::now();
        match install(TransactionBehavior::Deferred) {
            Err(error) => match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::DatabaseBusy) => {
                    let remaining = WRITE_TIMEOUT.checked_sub(start.elapsed()).ok_or(error)?;
                    db.busy_timeout(remaining)?;
                    install(TransactionBehavior::Immediate)?;
                    db.busy_timeout(WRITE_TIMEOUT)
                }
                _ => Err(error),
            },
            Ok(()) => Ok(()),
        }
    }

    /// Reserve the next durable BPNode startup counter. Older queues begin at one.
    pub fn advance_boot_era(&self) -> rusqlite::Result<u32> {
        // Commit the first counter and its table together. A failed commit
        // must never publish a boot era to the cFE command loop.
        let tx = rusqlite::Transaction::new_unchecked(
            &self.0,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS node_boot_era (
                id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL
            );",
        )?;
        let era = tx.query_row(
            "INSERT INTO node_boot_era VALUES (1, 1)
             ON CONFLICT(id) DO UPDATE SET value = MIN(value + 1, 4294967295)
             RETURNING value",
            [],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(era)
    }

    /// Compact an existing queue database without changing logical records.
    /// Missing queues have nothing to compact. Never create a queue here.
    pub fn compact_existing(path: &Path) -> io::Result<()> {
        if !path.try_exists()? {
            return Ok(());
        }
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(io::Error::other)?;
        connection
            .busy_timeout(Duration::from_secs(10))
            .map_err(io::Error::other)?;
        connection.execute_batch("VACUUM").map_err(io::Error::other)
    }

    /// Return SQLite page bytes, retained bundle wire bytes, and retained row count.
    /// Pending handoffs count as stored bundles.
    /// Transport IDs and replay-only rows do not occupy bundle storage.
    pub fn storage_usage(path: &Path) -> io::Result<(u64, u64, u64)> {
        if !path.try_exists()? {
            return Ok((0, 0, 0));
        }
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(io::Error::other)?;
        db.query_row(
            "SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size),
                    COALESCE(SUM(length(frame) - ?1), 0), COUNT(*) FROM
                (SELECT frame FROM records WHERE frame IS NOT NULL
                 UNION ALL SELECT frame FROM report_handoff)",
            [ID_BYTES],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(io::Error::other)
    }

    /// Visit admitted IDs and frame digests in commit order, including released
    /// frames. A single-writer source can validate its session before draining.
    pub fn visit_receipts(
        &self,
        mut visit: impl FnMut([u8; ID_BYTES], [u8; 32]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut stmt = self
            .0
            .prepare("SELECT id,digest FROM records ORDER BY sequence")
            .map_err(io::Error::other)?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(io::Error::other)?;
        for row in rows {
            let (id, digest) = row.map_err(io::Error::other)?;
            visit(id, digest)?;
        }
        Ok(())
    }

    /// Return the first durable receipt time, when available for the stored frame.
    pub fn receipt_time_ms(&self, frame: &[u8]) -> io::Result<Option<u64>> {
        self.0
            .prepare_cached("SELECT dtn_ms FROM receipt_times WHERE id=?")
            .map_err(io::Error::other)?
            .query_row([id(frame)?], |row| row.get(0))
            .optional()
            .map_err(io::Error::other)
    }

    /// Reserve a durable sequence number before creating a locally sourced bundle.
    pub fn reserve_bundle_sequence(&self) -> rusqlite::Result<u64> {
        self.reserve_sequences(1)
    }

    /// Advance once for the complete group inside the caller's transaction.
    fn reserve_sequences(&self, count: usize) -> rusqlite::Result<u64> {
        // Keep schema creation lazy for constrained stores. Re-execute
        // the cached guard because the first allocation can roll back.
        self.0
            .prepare_cached(
                "CREATE TABLE IF NOT EXISTS local_bundle_sequence (
                id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL
            )",
            )?
            .execute([])?;
        self.0
            .prepare_cached(
                "INSERT INTO local_bundle_sequence(id,value) VALUES (1,?1)
                 ON CONFLICT(id) DO UPDATE SET value=value+excluded.value RETURNING value",
            )?
            .query_row([count], |row| row.get(0))
    }

    /// Allocate a sequence and persist its locally generated frame with one
    /// FULL commit. The builder must only encode and validate, never expose
    /// the sequence or perform I/O. On failure neither change is visible.
    pub fn accept_sequenced(
        &self,
        build: impl FnOnce(u64) -> io::Result<Vec<u8>>,
    ) -> io::Result<u64> {
        let mut build = Some(build);
        self.accept_sequenced_group(1, |_, seq| build.take().unwrap()(seq))
    }

    /// Commit a bounded ordered group and its sequence allocation together.
    /// Builders must only encode and validate already available data. No I/O
    /// or exposure of a candidate identity is permitted before this returns.
    /// Return the first assigned sequence. A failure rolls back the whole group.
    pub fn accept_sequenced_group(
        &self,
        count: usize,
        mut build: impl FnMut(usize, u64) -> io::Result<Vec<u8>>,
    ) -> io::Result<u64> {
        if !(1..=64).contains(&count) {
            return Err(invalid("invalid source group size"));
        }
        let _writer = self.writer()?;
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        let last = self.reserve_sequences(count).map_err(io::Error::other)?;
        let first = last
            .checked_sub(count as u64 - 1)
            .filter(|&n| n != 0)
            .ok_or_else(|| invalid("invalid sequence range"))?;
        for i in 0..count {
            self.record_frame(&build(i, first + i as u64)?, true)?;
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(first)
    }

    /// Open the egress connection before starting the ingress loop. Pair the
    /// two local writers so SQLite busy backoff cannot stall a hot link.
    /// SQLite still arbitrates other processes. Never lock across socket I/O.
    #[cfg(feature = "stcp")]
    pub fn plain_forwarder(&self) -> io::Result<Self> {
        let file = self
            .0
            .path()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("expected file-backed queue"))?;
        let mut out = Self::open_with_policy(Path::new(file), self.1).map_err(io::Error::other)?;
        out.2 = self.2.clone();
        Ok(out)
    }

    /// Commit before acknowledging. A retained digest also recognizes a
    /// retransmission after the payload has been handed off and released.
    pub fn accept(&self, frame: &[u8]) -> io::Result<()> {
        let _writer = self.writer()?;
        self.record_frame(frame, true)
    }

    /// Serialize writes by this store and its paired forwarder. Drop the guard
    /// before any blocking network operation. A poisoned guard fails closed.
    fn writer(&self) -> io::Result<std::sync::MutexGuard<'_, ()>> {
        self.2
            .lock()
            .map_err(|_| io::Error::other("writer poisoned"))
    }

    /// Commit a group of already prepared source frames in order. A conflict
    /// rolls back the entire group. Do not wait for input inside a transaction.
    pub fn accept_batch(&self, frames: &[Vec<u8>]) -> io::Result<()> {
        match frames {
            [] => return Ok(()),
            [frame] => return self.accept(frame),
            _ => {}
        }
        // Prepare a bounded prefix outside both writer locks. Preserve the
        // original atomic semantics and constant extra space for larger input.
        let mut prepared = [[0u8; 32]; 8];
        for (slot, frame) in prepared.iter_mut().zip(frames) {
            id(frame)?;
            *slot = bpsec_crypto::sha256(frame);
        }
        let _writer = self.writer()?;
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        for (i, frame) in frames.iter().enumerate() {
            if let Some(digest) = prepared.get(i) {
                self.record_hashed(frame, true, digest)?;
            } else {
                self.record_frame(frame, true)?;
            }
        }
        tx.commit().map_err(io::Error::other)
    }

    /// Bind the full frame digest even when only the handoff queue owns its
    /// payload. A metadata-only insertion is valid exclusively inside atomic
    /// transit admission, which must commit the handoff before acknowledging.
    fn record_frame(&self, frame: &[u8], keep_payload: bool) -> io::Result<()> {
        id(frame)?;
        self.record_hashed(frame, keep_payload, &bpsec_crypto::sha256(frame))
    }

    // Store the record with its digest so later replays can be compared.
    fn record_hashed(&self, frame: &[u8], keep_payload: bool, digest: &[u8; 32]) -> io::Result<()> {
        let key = id(frame)?;
        let inserted = self
            .0
            .prepare_cached(
                "INSERT INTO records(id,digest,frame) VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",
            )
            .map_err(io::Error::other)?
            .execute(params![key, &digest[..], keep_payload.then_some(frame)])
            .map_err(io::Error::other)?;
        if inserted == 0 {
            let stored: Vec<u8> = self
                .0
                .query_row("SELECT digest FROM records WHERE id=?", [key], |row| {
                    row.get(0)
                })
                .map_err(io::Error::other)?;
            if stored != digest[..] {
                return Err(invalid("ID reused for different data"));
            }
        }
        Ok(())
    }

    /// Copy the oldest live frame for delivery or a nominated dispatch ID.
    /// In both cases reserve only after verifying the row is still live.
    pub fn reserved_frame(&self, sequence: Option<i64>) -> rusqlite::Result<Option<QueuedFrame>> {
        self.copy_row(sequence, false)
    }

    /// Reserve an egress row under the concurrent bulk-send allowance.
    pub fn reserved_send(&self, sequence: Option<i64>) -> rusqlite::Result<Option<QueuedFrame>> {
        self.copy_row(sequence, true)
    }

    /// Inspect and copy one row under the same snapshot. Admission never
    /// waits with a SQLite statement open.
    fn copy_row(
        &self,
        sequence: Option<i64>,
        outbound: bool,
    ) -> rusqlite::Result<Option<QueuedFrame>> {
        let sql = if sequence.is_some() {
            "SELECT frame FROM records WHERE frame IS NOT NULL AND sequence=?"
        } else {
            "SELECT frame FROM records WHERE frame IS NOT NULL ORDER BY sequence LIMIT 1"
        };
        self.0
            .prepare_cached(sql)?
            .query_row(rusqlite::params_from_iter(sequence), |row| {
                QueuedFrame::copy(row.get_ref(0)?.as_blob()?, outbound)
            })
            .optional()
    }

    /// Keep the ownership charge across a complete static-route TCPCL offer.
    pub fn reserved_eligible(
        &self,
        now: u64,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> rusqlite::Result<Option<QueuedFrame>> {
        let mut selected = None;
        self.visit_eligible_ref(now, |_, frame| {
            if !matches(frame) {
                return true;
            }
            selected = Some(QueuedFrame::copy(frame, true));
            false
        })?;
        selected.transpose()
    }

    /// Reserve a bounded prefix for sequential protected source sessions.
    /// Reduce the prefix on memory pressure, never bypass the head.
    pub fn ltp_prefix(&self, now: u64, limit: usize) -> rusqlite::Result<Vec<QueuedFrame>> {
        let mut out = Vec::new();
        let mut error = None;
        if limit > 0 {
            self.visit_first(now, limit.min(8) as i64, |_, frame| {
                match QueuedFrame::copy(frame, true) {
                    Ok(owned) => out.push(owned),
                    Err(e) => {
                        error = Some(e);
                        return false;
                    }
                }
                out.len() < limit.min(8)
            })?;
        }
        if out.is_empty() {
            if let Some(e) = error {
                return Err(e);
            }
        }
        Ok(out)
    }

    /// Return only the validated subject ID and immutable digest. A custody
    /// signal can retire even a very large subject without copying its payload.
    pub fn matching_subject(
        &self,
        peer: Option<&str>,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> rusqlite::Result<Option<([u8; 16], [u8; 32])>> {
        let mut out = [([0; 16], [0; 32]); 1];
        let count = self.collect_matches(peer, &mut matches, &mut out)?;
        Ok((count != 0).then_some(out[0]))
    }

    /// Apply a validated TCPCL signal without creating a queue or waiting for a
    /// writer. Missing or pre-association queues cannot contain a recorded offer.
    /// A single deferred transaction keeps the peer lookup and every release in
    /// one snapshot. On contention, roll back even previously processed groups.
    #[cfg(feature = "tcpcl")]
    pub fn release_tcpcl_offers(
        path: &Path,
        peer: &str,
        matches: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<()> {
        let (policy, _) = Self::queue_settings().map_err(io::Error::other)?;
        let db = match path.try_exists()? {
            false => return Ok(()),
            true => Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(io::Error::other)?,
        };
        db.busy_timeout(Duration::ZERO).map_err(io::Error::other)?;
        // Only an empty database or a legacy queue can safely lack the
        // association table. Propagate errors for foreign or damaged stores.
        let schema: (bool, bool, bool) = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='custody_offer_peers'),
                    EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='records'),
                    EXISTS(SELECT 1 FROM sqlite_schema)",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).map_err(io::Error::other)?;
        match schema {
            (false, _, false) | (false, true, _) => return Ok(()),
            (true, true, _) => (),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid outbox schema",
                ))
            }
        }
        policy.limit_pages(&db).map_err(io::Error::other)?;
        db.pragma_update(None, "synchronous", "FULL")
            .map_err(io::Error::other)?;
        policy.install(&db).map_err(io::Error::other)?;
        let store = Self(db, policy, Default::default());
        let tx = store.0.unchecked_transaction().map_err(io::Error::other)?;
        store.release_matching_offers(peer, matches)?;
        tx.commit().map_err(io::Error::other)
    }

    /// Retire validated members of one peer's CCS in bounded groups.
    /// Close the read cursor before writing. The release transaction checks
    /// each ID and digest again and runs the usual custody cleanup triggers.
    pub fn release_matching_offers(
        &self,
        peer: &str,
        matches: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<()> {
        self.release_matching_limited(peer, matches, 32)
    }

    // Retire only matching custody records within the caller's release budget.
    fn release_matching_limited(
        &self,
        peer: &str,
        mut matches: impl FnMut(&[u8]) -> bool,
        limit: usize,
    ) -> io::Result<()> {
        let mut batch = [([0; 16], [0; 32]); 32];
        loop {
            let n = self
                .collect_matches(Some(peer), &mut matches, &mut batch[..limit])
                .map_err(io::Error::other)?;
            self.release_custody_batch(&batch[..n])?;
            if n < limit {
                return Ok(());
            }
        }
    }

    // Collect eligible matches before changing the outstanding custody set.
    fn collect_matches(
        &self,
        peer: Option<&str>,
        matches: &mut impl FnMut(&[u8]) -> bool,
        out: &mut [([u8; 16], [u8; 32])],
    ) -> rusqlite::Result<usize> {
        let mut n = 0;
        let sql = if peer.is_some() {
            // Order only integer rowids, then fetch each BLOB on demand in
            // the same snapshot. The inner join uses the unique records id.
            "SELECT id,digest,frame FROM records WHERE sequence IN
             (SELECT sequence FROM custody_offer_peers JOIN records USING(id) WHERE peer=?)
             AND frame IS NOT NULL ORDER BY sequence"
        } else {
            "SELECT id,digest,frame FROM records WHERE frame IS NOT NULL ORDER BY sequence"
        };
        let mut stmt = self.0.prepare_cached(sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(peer))?;
        while let Some(row) = rows.next()? {
            if matches(row.get_ref(2)?.as_blob()?) {
                out[n] = (row.get(0)?, row.get(1)?);
                n += 1;
                if n == out.len() {
                    break;
                }
            }
        }
        Ok(n)
    }

    /// Reuse the empty-inbox poll statement, taking a fresh snapshot on each call.
    pub fn oldest(&self) -> rusqlite::Result<Option<Vec<u8>>> {
        self.0
            .prepare_cached(
                "SELECT frame FROM records WHERE frame IS NOT NULL ORDER BY sequence LIMIT 1",
            )?
            .query_row([], |row| row.get(0))
            .optional()
    }

    /// Return the oldest pending frame matching the caller's routing predicate.
    pub fn oldest_matching(
        &self,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        let mut statement = self.0.prepare_cached(
            "SELECT frame FROM records WHERE frame IS NOT NULL ORDER BY sequence",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let frame = row.get_ref(0)?.as_blob()?;
            if matches(frame) {
                return Ok(Some(frame.to_vec()));
            }
        }
        Ok(None)
    }

    /// Page only live sequence IDs so expiry can resume its scan without retaining
    /// a read transaction while releasing bundles or creating deletion reports.
    pub fn pending_sequences(&self, after: i64, limit: u32) -> rusqlite::Result<Vec<i64>> {
        self.0.prepare_cached("SELECT sequence FROM records WHERE sequence>? AND frame IS NOT NULL ORDER BY sequence LIMIT ?")?
            .query_map(params![after,limit], |r| r.get(0))?.collect()
    }

    /// Page immutable frame identities for expiry without fetching payload overflow
    /// pages. SQLite can reuse the highest sequence after replay history is pruned.
    /// A malformed digest yields no cache hint. Keep its sequence in the page
    /// so the worker can inspect the frame and advance normally.
    pub fn pending_identities(
        &self,
        after: i64,
        limit: u32,
    ) -> rusqlite::Result<Vec<(i64, Option<[u8; 32]>)>> {
        self.0
            .prepare_cached(
                "SELECT sequence, CASE WHEN typeof(digest)='blob' AND length(digest)=32
                                       THEN digest END
                 FROM records WHERE sequence>? AND frame IS NOT NULL
                 ORDER BY sequence LIMIT ?",
            )?
            .query_map(params![after, limit], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    }

    /// Read a single still-live subject; a concurrent acceptance may have cleared it.
    pub fn pending_frame(&self, sequence: i64) -> rusqlite::Result<Option<Vec<u8>>> {
        self.0
            .prepare_cached("SELECT frame FROM records WHERE sequence=? AND frame IS NOT NULL")?
            .query_row([sequence], |r| r.get(0))
            .optional()
    }

    /// Find the first retry not yet considered by a dispatch pass. Ignore
    /// already due rows: their route may still be closed or busy.
    pub fn next_retry_after(&self, now: u64) -> rusqlite::Result<Option<u64>> {
        self.0
            .prepare_cached("SELECT MIN(due_ms) FROM custody_retry WHERE due_ms>?")?
            .query_row([now], |row| row.get(0))
    }

    /// Arm one durable deadline for the current send attempt. Repeated signals
    /// never change it. The worker can rearm an eligible frame on its next attempt.
    pub fn arm_custody_retry(&self, frame: &[u8], now: u64, due: u64) -> io::Result<()> {
        self.0
            .execute(ARM_RETRY, params![id(frame)?, due, frame, now])
            .map_err(io::Error::other)?;
        Ok(())
    }

    /// Record the actual next hop with the retry deadline before exposing the
    /// wire to that peer. A later route change does not change signal authority.
    pub fn arm_peer_offer(&self, frame: &[u8], peer: &str, now: u64, due: u64) -> io::Result<bool> {
        self.arm_peer_offer_with_wait(frame, peer, now, due, WRITE_TIMEOUT)
    }

    /// Bound acquisition of the WAL writer lock during a short contact.
    /// The normal busy handler is restored on both success and failure. Once
    /// acquired, the write still commits with FULL durability before exposure.
    /// A busy writer leaves the frame eligible without arming a phantom retry.
    pub fn arm_peer_offer_with_wait(
        &self,
        frame: &[u8],
        peer: &str,
        now: u64,
        due: u64,
        wait: Duration,
    ) -> io::Result<bool> {
        self.arm_transmission(frame, Some(peer), now, due, wait, None)
    }

    /// Read a protected source retry under the caller's frame reservation.
    /// Do not allocate for an oversized or corrupt database entry. The caller
    /// must authenticate this candidate against the current key and subject.
    pub fn protected_retry(&self, frame: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.0
            .prepare_cached("SELECT wire FROM custody_protected_wire WHERE id=?")
            .map_err(io::Error::other)?
            .query_row([id(frame)?], |r| {
                let data = r.get_ref(0)?.as_blob()?;
                // The native lab profile adds one bounded BCB and no other
                // extension. Retain the frame's existing workspace ceiling.
                if data.is_empty() || data.len() > frame.len().saturating_add(256) {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        Box::new(invalid("invalid protected retry length")),
                    ));
                }
                Ok(data.to_vec())
            })
            .optional()
            .map_err(io::Error::other)
    }

    /// Atomically arm an offer and pin the original encrypted representation
    /// before any bytes leave this node. An intervening writer cannot replace
    /// the protected bytes or silently switch to an unprotected retry. Peer
    /// authority is recorded only for routing-table deployments.
    pub fn arm_transmission(
        &self,
        frame: &[u8],
        peer: Option<&str>,
        now: u64,
        due: u64,
        wait: Duration,
        protected: Option<&[u8]>,
    ) -> io::Result<bool> {
        self.arm_group(
            &[(frame, protected)],
            peer,
            now,
            due,
            wait,
            ArmMode::Ordinary,
        )
    }

    /// Persist ready, freshly identified protected offers and their retry state in
    /// one FULL commit. The caller owns peer selection and encryption and must not
    /// transmit before success. Existing IDs (including tombstones) are refused.
    /// Use the ordinary retry APIs for an already admitted offer. This is for
    /// direct offers, never for LTP dispatches requiring delayed publication.
    pub fn admit_protected_offers(
        &self,
        peer: &str,
        offers: &[(&[u8], &[u8])],
        now: u64,
        due: u64,
    ) -> io::Result<()> {
        let digests = offer_digests(peer, offers, now, due)?;
        // Compile and hash before acquiring the writer. All four inserts are
        // strict, including under a trigger which silently suppresses a row.
        let prepare = |sql| self.0.prepare_cached(sql).map_err(io::Error::other);
        let mut insert = prepare("INSERT INTO records(id,digest,frame) VALUES(?,?,?)")?;
        let mut retry = prepare("INSERT INTO custody_retry(id,due_ms) VALUES(?,?)")?;
        let mut pin = prepare("INSERT INTO custody_protected_wire(id,wire) VALUES(?,?)")?;
        let mut bind = prepare("INSERT INTO custody_offer_peers(id,peer) VALUES(?,?)")?;
        let _writer = self.writer()?;
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        let mut persist_offers = || {
            for (&(frame, wire), digest) in offers.iter().zip(digests) {
                let key = id(frame)?;
                if insert
                    .execute(params![key, digest, frame])
                    .map_err(io::Error::other)?
                    != 1
                    || retry.execute(params![key, due]).map_err(io::Error::other)? != 1
                    || pin.execute(params![key, wire]).map_err(io::Error::other)? != 1
                    || bind.execute(params![key, peer]).map_err(io::Error::other)? != 1
                {
                    return Err(invalid("direct offer suppressed"));
                }
            }
            Ok::<_, io::Error>(())
        };
        persist_offers()?;
        tx.commit().map_err(io::Error::other)
    }

    /// Retire exact, individually authenticated acceptances without scanning
    /// unrelated offers. The caller must first verify the CCS, its lifetime,
    /// destination and accepted transfer for every member. A stale, duplicate
    /// or wrong-peer member aborts the entire group, including cleanup triggers.
    pub fn release_verified_offers(&self, peer: &str, frames: &[&[u8]]) -> io::Result<()> {
        if peer.is_empty() || !(1..=32).contains(&frames.len()) {
            return Err(invalid("invalid verified group"));
        }
        let mut digests = [[0u8; 32]; 32];
        for (&frame, digest) in frames.iter().zip(&mut digests) {
            id(frame)?;
            *digest = bpsec_crypto::sha256(frame);
        }
        let mut release = self
            .0
            .prepare_cached(
                "UPDATE records SET frame=NULL WHERE id=?1 AND digest=?2 AND frame=?3
             AND EXISTS(SELECT 1 FROM custody_offer_peers WHERE id=?1 AND peer=?4)",
            )
            .map_err(io::Error::other)?;
        let _writer = self.writer()?;
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        for (&frame, digest) in frames.iter().zip(digests) {
            if release
                .execute(params![id(frame)?, digest, frame, peer])
                .map_err(io::Error::other)?
                != 1
            {
                return Err(invalid("offer is stale or not bound to peer"));
            }
        }
        tx.commit().map_err(io::Error::other)
    }

    /// Pin up to eight serial LTP offers under one FULL commit. Staged peer
    /// bindings cannot authorize release until dispatch. Failure to arm any
    /// exact subject rolls back the entire prefix.
    pub fn stage_ltp(
        &self,
        offers: &[(&[u8], &[u8])],
        peer: &str,
        now: u64,
        due: u64,
        wait: Duration,
    ) -> io::Result<bool> {
        if !(1..=8).contains(&offers.len()) || peer.is_empty() || due <= now {
            return Err(invalid("invalid LTP group"));
        }
        let group: Vec<_> = offers.iter().map(|&(f, w)| (f, Some(w))).collect();
        self.arm_group(&group, Some(peer), now, due, wait, ArmMode::Staged)
    }

    /// Combine one relay arm with a verified CCS for the same neighbor.
    /// Match only already offered frames. An obsolete arm, a CCS spanning
    /// more than 32 subjects or a collision with the retry being selected
    /// rolls back both operations. On false or error process the CCS normally.
    pub fn arm_relay_and_release(
        &self,
        frame: &[u8],
        peer: &str,
        now: u64,
        due: u64,
        wait: Duration,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<bool> {
        if peer.is_empty() || due <= now {
            return Err(invalid("invalid relay offer"));
        }
        self.arm_group(
            &[(frame, None)],
            Some(peer),
            now,
            due,
            wait,
            ArmMode::Relay(&mut matches),
        )
    }

    // Begin the writer transaction before recording custody offer metadata.
    fn begin_arm(&self, wait: Duration) -> io::Result<rusqlite::Transaction<'_>> {
        let bounded = wait < WRITE_TIMEOUT;
        if bounded {
            self.0.busy_timeout(wait).map_err(io::Error::other)?;
        }
        let transaction =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate);
        if bounded {
            self.0
                .busy_timeout(WRITE_TIMEOUT)
                .map_err(io::Error::other)?;
        }
        let tx = transaction.map_err(|err| {
            if bounded && err.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) {
                io::Error::new(io::ErrorKind::WouldBlock, err)
            } else {
                io::Error::other(err)
            }
        })?;
        Ok(tx)
    }
    // Register a bounded set of offers under a single writer transaction.
    fn arm_group(
        &self,
        group: &[(&[u8], Option<&[u8]>)],
        peer: Option<&str>,
        now: u64,
        due: u64,
        wait: Duration,
        mode: ArmMode<'_>,
    ) -> io::Result<bool> {
        let staged = matches!(mode, ArmMode::Staged);
        validate_retries(group)?;
        // Compile the hot statements before taking the single WAL writer.
        // Keep the full byte comparison in ARM_RETRY. A stale selection with
        // the right ID must never authorize a different pending frame.
        let prepare = |sql| self.0.prepare_cached(sql).map_err(io::Error::other);
        let mut arm = prepare(if staged {
            // Group only fresh offers. Never overwrite a retry selected by
            // another worker or reactivate an already offered frame.
            "INSERT OR IGNORE INTO custody_retry(id,due_ms)
             SELECT id,?2 FROM records WHERE id=?1 AND frame=?3 AND ?2>?4
             AND NOT EXISTS(SELECT 1 FROM custody_protected_wire WHERE id=?1)
             AND NOT EXISTS(SELECT 1 FROM custody_offer_peers WHERE id=?1)"
        } else {
            ARM_RETRY
        })?;
        let mut pin = group[0]
            .1
            .map(|_| prepare("INSERT OR IGNORE INTO custody_protected_wire(id,wire) VALUES (?,?)"))
            .transpose()?;
        let mut check = prepare(
            "SELECT EXISTS(SELECT 1 FROM custody_protected_wire WHERE id=?1 AND wire IS NOT ?2)",
        )?;
        let mut record = peer
            .map(|_| {
                prepare(if staged {
                    "INSERT OR REPLACE INTO ltp_staged(id,peer) VALUES(?,?)"
                } else {
                    "INSERT OR IGNORE INTO custody_offer_peers(id,peer) VALUES(?,?)"
                })
            })
            .transpose()?;
        let tx = self.begin_arm(wait)?;
        if let ArmMode::Relay(mut matches) = mode {
            // Read the pre-arm authority inside this IMMEDIATE transaction.
            // A newly selected subject must never authorize its own release.
            let mut batch = [([0; 16], [0; 32]); 33];
            let n = self
                .collect_matches(peer, &mut matches, &mut batch)
                .map_err(io::Error::other)?;
            if n == batch.len() {
                return Ok(false);
            }
            self.release_custody_batch(&batch[..n])?;
        }
        let mut arm_frames = || -> io::Result<bool> {
            for &(frame, protected) in group {
                let key = id(frame)?;
                if arm
                    .execute(params![key, due, frame, now])
                    .map_err(io::Error::other)?
                    == 0
                {
                    return Ok(false);
                }
                if let (Some(stmt), Some(wire)) = (&mut pin, protected) {
                    stmt.execute(params![key, wire]).map_err(io::Error::other)?;
                }
                let conflict: bool = check
                    .query_row(params![key, protected], |r| r.get(0))
                    .map_err(io::Error::other)?;
                if conflict {
                    return Err(invalid("conflicting protected custody representation"));
                }
                if let (Some(stmt), Some(peer)) = (&mut record, peer) {
                    stmt.execute(params![key, peer]).map_err(io::Error::other)?;
                }
            }
            Ok(true)
        };
        if !arm_frames()? {
            return Ok(false);
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(true)
    }

    /// Create the staging table only on a burst-enabled LTP source. Interrupted
    /// offers retain their retry and exact image but no new CCS authority.
    pub fn enable_ltp_staging(&self) -> rusqlite::Result<()> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS ltp_staged (
                id BLOB PRIMARY KEY, peer TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS clear_ltp_stage AFTER UPDATE OF frame ON records
                WHEN NEW.frame IS NULL BEGIN DELETE FROM ltp_staged WHERE id=NEW.id; END;",
        )
    }

    /// Publish only the actually dispatched prefix. Compare the immutable
    /// digest and staged peer, and date each retry from its own dispatch.
    pub fn publish_ltp(&self, peer: &str, sent: &[([u8; 16], [u8; 32], u64)]) -> io::Result<()> {
        if sent.len() > 8 {
            return Err(invalid("oversize dispatch list"));
        }
        if sent.is_empty() {
            return Ok(());
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        self.publish_dispatches(peer, sent)?;
        tx.commit().map_err(io::Error::other)
    }

    /// A verified CCS can arrive before the sender publishes its dispatched
    /// prefix. Make those peer bindings and the first bounded release atomic.
    /// Check every subject against the same peer, digest and caller predicate
    /// as ordinary release. Never expose the remaining staged suffix.
    pub fn publish_ltp_and_release(
        &self,
        peer: &str,
        sent: &[([u8; 16], [u8; 32], u64)],
        matches: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<()> {
        self.publish_ltp_and_release_limited(peer, sent, matches, 32)
    }

    // Apply previously checked custody releases within the active transaction.
    fn release_staged(&self, key: [u8; 16], digest: [u8; 32], due: u64) -> io::Result<()> {
        i64::try_from(due).map_err(|_| invalid("retry deadline overflow"))?;
        self.release_custody_batch(&[(key, digest)])?;
        if self.0.changes() != 1 {
            return Err(invalid("custody release suppressed"));
        }
        Ok(())
    }
    // Commit the first ready group without including unconfirmed later records.
    fn release_first_group(
        &self,
        peer: &str,
        sent: &[([u8; 16], [u8; 32], u64)],
        matches: &mut impl FnMut(&[u8]) -> bool,
    ) -> io::Result<bool> {
        let previous: bool = self
            .0
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM custody_offer_peers WHERE peer=?)")
            .map_err(io::Error::other)?
            .query_row([peer], |r| r.get(0))
            .map_err(io::Error::other)?;
        if previous {
            return Ok(false);
        }
        let mut lookup = self
            .0
            .prepare_cached(
                "SELECT frame FROM ltp_staged JOIN records USING(id)
                     WHERE id=?1 AND peer=?2 AND digest=?3 AND frame IS NOT NULL",
            )
            .map_err(io::Error::other)?;
        let mut pending = Vec::with_capacity(sent.len());
        for &(key, digest, due) in sent {
            let accepted = lookup
                .query_row(params![key, peer, digest], |r| {
                    Ok(matches(r.get_ref(0)?.as_blob()?))
                })
                .optional()
                .map_err(io::Error::other)?;
            if accepted == Some(true) {
                self.release_staged(key, digest, due)?;
            } else if accepted == Some(false) {
                pending.push((key, digest, due));
            }
        }
        if !pending.is_empty() {
            self.publish_dispatches(peer, &pending)?;
        }
        Ok(true)
    }
    // Retire the first confirmed record using the single-record path.
    fn release_first_single(
        &self,
        peer: &str,
        sent: &[([u8; 16], [u8; 32], u64)],
        matches: &mut impl FnMut(&[u8]) -> bool,
    ) -> io::Result<bool> {
        if let [(key, digest, due)] = sent {
            let accepted = self
                .0
                .prepare_cached(
                    "SELECT frame FROM ltp_staged JOIN records USING(id)
                     WHERE id=?1 AND peer=?2 AND digest=?3 AND frame IS NOT NULL
                     AND NOT EXISTS(SELECT 1 FROM custody_offer_peers WHERE peer=?2)",
                )
                .map_err(io::Error::other)?
                .query_row(params![key, peer, digest], |row| {
                    Ok(matches(row.get_ref(0)?.as_blob()?))
                })
                .optional()
                .map_err(io::Error::other)?;
            if let Some(confirmed) = accepted {
                if confirmed {
                    self.release_staged(*key, *digest, *due)?;
                } else {
                    self.publish_dispatches(peer, sent)?;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Bound one release transaction to 1..=32 verified matches. A later
    /// chunk failure leaves earlier commits intact. A repeated authenticated
    /// acceptance can retry any still-live offers without double release.
    pub fn publish_ltp_and_release_limited(
        &self,
        peer: &str,
        sent: &[([u8; 16], [u8; 32], u64)],
        mut matches: impl FnMut(&[u8]) -> bool,
        limit: usize,
    ) -> io::Result<()> {
        if !(1..=32).contains(&limit) {
            return Err(invalid("invalid release group size"));
        }
        if sent.len() > 8 {
            return Err(invalid("oversize dispatch list"));
        }
        if sent.is_empty() {
            return self.release_matching_limited(peer, matches, limit);
        }
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        // For a dispatched prefix covered by one authenticated signal, avoid
        // writing offer and timer indexes only to delete them in this commit.
        // Fall back to the ordered scan if an older offer exists or the
        // configured release bound could split the prefix.
        if sent.len() > 1
            && sent.len() <= limit
            && self.release_first_group(peer, sent, &mut matches)?
        {
            return tx.commit().map_err(io::Error::other);
        }
        // Common direct link case: the verified response caught up with
        // exactly one dispatch and this peer has no earlier offer. Check
        // the same publication join under the writer lock. Avoid adding
        // peer and timer index entries only to delete them in this commit.
        if self.release_first_single(peer, sent, &mut matches)? {
            return tx.commit().map_err(io::Error::other);
        }
        let mut publish_and_match = || {
            self.publish_dispatches(peer, sent)?;
            let mut batch = [([0; 16], [0; 32]); 32];
            let n = self
                .collect_matches(Some(peer), &mut matches, &mut batch[..limit])
                .map_err(io::Error::other)?;
            self.release_custody_batch(&batch[..n])?;
            Ok::<_, io::Error>(n)
        };
        let n = publish_and_match()?;
        tx.commit().map_err(io::Error::other)?;
        if n == limit {
            self.release_matching_limited(peer, matches, limit)?;
        }
        Ok(())
    }

    /// Caller owns an IMMEDIATE transaction and has observed dispatch.
    fn publish_dispatches(&self, peer: &str, sent: &[([u8; 16], [u8; 32], u64)]) -> io::Result<()> {
        let mut publish = self
            .0
            .prepare_cached(
                "INSERT OR IGNORE INTO custody_offer_peers(id,peer)
             SELECT id,peer FROM ltp_staged JOIN records USING(id)
             WHERE id=? AND peer=? AND digest=? AND frame IS NOT NULL",
            )
            .map_err(io::Error::other)?;
        // One preparation per prefix. Avoid dirtying the retry index when
        // staging and dispatch used the same millisecond timestamp.
        let mut retry = self
            .0
            .prepare_cached("UPDATE custody_retry SET due_ms=?1 WHERE id=?2 AND due_ms<>?1")
            .map_err(io::Error::other)?;
        let mut unstage = self
            .0
            .prepare_cached("DELETE FROM ltp_staged WHERE id=?")
            .map_err(io::Error::other)?;
        for (key, digest, due) in sent {
            if publish
                .execute(params![key, peer, digest])
                .map_err(io::Error::other)?
                != 0
            {
                retry.execute(params![due, key]).map_err(io::Error::other)?;
                unstage.execute([key]).map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    /// Read only pending subjects previously offered to the signaling peer.
    pub fn oldest_offered_match(
        &self,
        peer: &str,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        let mut stmt = self.0.prepare_cached(
            "SELECT frame FROM records WHERE sequence IN
             (SELECT sequence FROM custody_offer_peers JOIN records USING(id) WHERE peer=?)
             AND frame IS NOT NULL ORDER BY sequence",
        )?;
        let mut rows = stmt.query([peer])?;
        while let Some(r) = rows.next()? {
            let frame = r.get_ref(0)?.as_blob()?;
            if matches(frame) {
                return Ok(Some(frame.to_vec()));
            }
        }
        Ok(None)
    }

    /// Recheck the precise image, scheduled attempt and immutable frame
    /// before each staged handoff. No SQLite state spans a socket operation.
    pub fn staged_ltp_pending(
        &self,
        frame: &[u8],
        peer: &str,
        wire: &[u8],
        due: u64,
    ) -> io::Result<bool> {
        self.0
            .prepare_cached(
                "SELECT EXISTS(
            SELECT 1 FROM records JOIN ltp_staged USING(id)
            JOIN custody_retry USING(id) JOIN custody_protected_wire USING(id)
            WHERE id=? AND frame=? AND peer=? AND wire=? AND due_ms=?)",
            )
            .map_err(io::Error::other)?
            .query_row(params![id(frame)?, frame, peer, wire, due], |row| {
                row.get(0)
            })
            .map_err(io::Error::other)
    }

    /// Recheck a queued selection after taking a contact's in-flight reservation.
    pub fn is_pending(&self, frame: &[u8]) -> io::Result<bool> {
        self.0
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM records WHERE id=? AND frame IS NOT NULL)")
            .map_err(io::Error::other)?
            .query_row([id(frame)?], |r| r.get(0))
            .map_err(io::Error::other)
    }

    /// Return the oldest eligible frame on a route, bypassing retained bundles
    /// waiting for their next attempt. Ordinary traffic has no retry deadline.
    pub fn oldest_eligible(
        &self,
        now: u64,
        mut matches: impl FnMut(&[u8]) -> bool,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        let mut selected = None;
        self.visit_eligible_ref(now, |_, frame| {
            if matches(frame) {
                selected = Some(frame.to_vec());
                false
            } else {
                true
            }
        })?;
        Ok(selected)
    }

    /// Visit eligible payloads in fairness order in one read snapshot. The shared
    /// dispatcher stops when it has filled all ready contacts (false from visitor).
    pub fn visit_eligible(
        &self,
        now: u64,
        mut visit: impl FnMut(i64, Vec<u8>) -> bool,
    ) -> rusqlite::Result<()> {
        self.visit_eligible_ref(now, |seq, frame| visit(seq, frame.to_vec()))
    }

    /// Inspect SQLite's current row without copying each potential payload.
    /// The slice expires on return from the callback. Return false to stop;
    /// retain only sequence IDs and recheck pending state before transmission.
    pub fn visit_eligible_ref(
        &self,
        now: u64,
        visit: impl FnMut(i64, &[u8]) -> bool,
    ) -> rusqlite::Result<()> {
        self.visit_first(now, -1, visit)
    }

    /// An unfiltered packet sender needs only the head. Keep the same order
    /// as the full visitor, but bound the SQLite sort workspace.
    pub fn first_eligible(&self, now: u64) -> rusqlite::Result<Option<QueuedFrame>> {
        let mut selected = None;
        self.visit_first(now, 1, |_, frame| {
            selected = Some(QueuedFrame::copy(frame, true));
            false
        })?;
        selected.transpose()
    }

    /// A negative limit preserves the complete scan for route predicates.
    fn visit_first(
        &self,
        now: u64,
        limit: i64,
        mut visit: impl FnMut(i64, &[u8]) -> bool,
    ) -> rusqlite::Result<()> {
        // Select by time waiting for service. An older retained frame can
        // already be due again after a slow contact, even though a later frame
        // has never been sent. Sequence alone can then starve that frame.
        // Sort only row identifiers so SQLite need not spool large wire images.
        let mut stmt = self.0.prepare_cached(
            "SELECT sequence FROM records LEFT JOIN custody_retry USING(id)
             LEFT JOIN receipt_times USING(id)
             WHERE frame IS NOT NULL AND (due_ms IS NULL OR due_ms<=?1)
             ORDER BY COALESCE(due_ms, dtn_ms, 0), sequence LIMIT ?2",
        )?;
        let mut body = self
            .0
            .prepare_cached("SELECT frame FROM records WHERE sequence=?1")?;
        let mut rows = stmt.query(params![now, limit])?;
        while let Some(row) = rows.next()? {
            let sequence: i64 = row.get(0)?;
            if !body.query_row([sequence], |r| {
                Ok(visit(sequence, r.get_ref(0)?.as_blob()?))
            })? {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "stcp")]
impl Store {
    /// A failed send, invalid ACK, or lost connection leaves the row pending.
    /// Only the matching durable acceptance lets this node discard its bytes.
    pub fn forward_one(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        Ok(self.forward_wire_len(peer, timeout)?.is_some())
    }

    /// Return the acknowledged BP length without reading optional controls.
    /// This ordinary custody path is available in every STCP build.
    pub fn forward_wire_len(
        &self,
        peer: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Option<usize>> {
        self.forward_after_ack(peer, timeout, |_, _| {})
    }

    /// Forward one frame and return an optional post-acceptance pause for this neighbor.
    #[cfg(feature = "pause")]
    pub fn forward_controlled(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
    ) -> io::Result<(bool, Duration)> {
        let (sent, delay) = self.forward_measured(peer, timeout, policy)?;
        Ok((sent.is_some(), delay))
    }

    /// Return the acknowledged bundle wire length, excluding the host transfer ID.
    #[cfg(feature = "pause")]
    pub fn forward_measured(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
    ) -> io::Result<(Option<usize>, Duration)> {
        let mut delay = Duration::ZERO;
        let sent = self.forward_after_ack(peer, timeout, |link, key| {
            if let Some(p) = policy {
                if let Ok(wire) = link.receive_bounded(256) {
                    delay = p.delay(&wire, key).unwrap_or_default();
                }
            }
        })?;
        Ok((sent, delay))
    }

    /// Exchange a single host frame and check the entire ACK identifier.
    /// This plaintext hop assumes a trusted peer. ID equality alone provides
    /// no peer authentication. Return the open connection for optional control.
    fn exchange(peer: SocketAddr, timeout: Duration, frame: &[u8]) -> io::Result<StcpConnection> {
        let key = id(frame)?;
        let tcp = TcpStream::connect_timeout(&peer, timeout)?;
        let mut link = StcpConnection::new(tcp, MAX_FRAME, timeout)?;
        link.send(frame)?;
        let reply = link.receive_bounded(20)?;
        if reply.strip_prefix(ACK) != Some(key) {
            return Err(invalid("incorrect custody ACK"));
        }
        Ok(link)
    }

    /// Forward an ordered prefix on a plain single-peer link. Each frame
    /// still requires its own matching durable ACK. Only local retirement
    /// is grouped. No database transaction or payload lease spans two sends.
    /// A crash before commit can replay the prefix under its original IDs.
    pub fn forward_plain_batch(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        let mut accepted = Vec::with_capacity(16);
        let mut after = 0;
        let result = (|| -> io::Result<()> {
            while accepted.len() < 16 {
                let Some(seq) = self
                    .pending_sequences(after, 1)
                    .map_err(io::Error::other)?
                    .first()
                    .copied()
                else {
                    return Ok(());
                };
                after = seq;
                let Some(frame) = self.reserved_send(Some(seq)).map_err(io::Error::other)? else {
                    continue;
                };
                Self::exchange(peer, timeout, &frame)?;
                accepted.push((
                    frame[..ID_BYTES].try_into().unwrap(),
                    bpsec_crypto::sha256(&frame),
                ));
            }
            Ok(())
        })();
        // Retire the confirmed prefix even on disconnect. The failed row
        // and every subsequent row remain pending for the next contact.
        if !accepted.is_empty() {
            let _writer = self.writer()?;
            self.release_custody_batch(&accepted)?;
        }
        result.map(|()| !accepted.is_empty())
    }

    /// Opt-in final hop for a single ordered lab stream. At most 16 STCP
    /// connections may await an ACK. Keep only links, IDs and digests after
    /// each send. A failed ACK leaves that row and its suffix pending.
    pub fn forward_plain_window(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        self.forward_window(peer, timeout, true)
    }

    /// Drain up to 64 queued IDs without waiting for new work. At most
    /// 16 connections await plain ACK1 replies. For a trusted, single-peer
    /// lab pipeline only. Each validated prefix retires in order.
    pub fn forward_ready_window(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        self.forward_window(peer, timeout, false)
    }

    // Keep a bounded set of transfers in flight and retire only confirmed identities.
    fn forward_window(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        coalesce: bool,
    ) -> io::Result<bool> {
        // Snapshot only sequence numbers. Refill eight slots at a time
        // while draining a backlog, but bound work per visit to four windows.
        let collect_pending = || {
            let limit = if coalesce { 16 } else { 64 };
            let pending = || self.pending_sequences(0, limit).map_err(io::Error::other);
            let mut rows = pending()?;
            if rows.is_empty() {
                return Ok(rows);
            }
            if coalesce && rows.len() < 16 {
                std::thread::sleep(Duration::from_millis(4));
                rows = pending()?;
            }
            Ok::<_, io::Error>(rows)
        };
        let rows = collect_pending()?;
        if rows.is_empty() {
            return Ok(false);
        }
        let mut batches = rows.chunks(if coalesce { 1 } else { 8 }).peekable();
        let mut links = std::collections::VecDeque::with_capacity(16);
        let mut accepted = Vec::with_capacity(16);
        let mut sent = Ok(());
        let mut confirmed = Ok(());
        let mut progressed = false;
        loop {
            // Stop refilling on a send error, but drain prior ACKs.
            while sent.is_ok()
                && batches
                    .peek()
                    .is_some_and(|batch| links.len() + batch.len() <= 16)
            {
                sent = self.send_burst(batches.next().unwrap(), peer, timeout, &mut links);
            }
            let Some(next) = links.pop_front() else {
                break;
            };
            match next.confirm() {
                Ok(pair) => accepted.push(pair),
                Err(e) => {
                    // Never retire any part of an unconfirmed suffix.
                    confirmed = Err(e);
                    break;
                }
            }
            if accepted.len() == 16 {
                let _writer = self.writer()?;
                self.release_custody_batch(&accepted)?;
                accepted.clear();
                progressed = true;
            }
        }
        if !accepted.is_empty() {
            let _writer = self.writer()?;
            self.release_custody_batch(&accepted)?;
            progressed = true;
        }
        confirmed.and(sent).map(|()| progressed)
    }

    /// Queue connections before sending bodies so a ready receiver can
    /// group records without a fill timer. Hold only one frame at a time.
    fn send_burst(
        &self,
        sequences: &[i64],
        peer: SocketAddr,
        timeout: Duration,
        links: &mut std::collections::VecDeque<PendingAck>,
    ) -> io::Result<()> {
        let mut sockets = Vec::new();
        if sequences.len() > 1 {
            sockets.reserve_exact(sequences.len());
            for _ in sequences {
                sockets.push(TcpStream::connect_timeout(&peer, timeout)?);
            }
        }
        let mut sockets = sockets.into_iter();
        for &seq in sequences {
            let Some(frame) = self.reserved_send(Some(seq)).map_err(io::Error::other)? else {
                continue;
            };
            let key = id(&frame)?.try_into().unwrap();
            let tcp = match sockets.next() {
                Some(tcp) => tcp,
                None => TcpStream::connect_timeout(&peer, timeout)?,
            };
            let mut link = StcpConnection::new(tcp, MAX_FRAME, timeout)?;
            link.send(&frame)?;
            links.push_back(PendingAck {
                link,
                key,
                digest: bpsec_crypto::sha256(&frame),
            });
        }
        Ok(())
    }

    /// Share one durable ACK check across builds. The optional observer runs
    /// only after release, so a missing control message cannot undo custody.
    fn forward_after_ack(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        after_ack: impl FnOnce(&mut StcpConnection, &[u8]),
    ) -> io::Result<Option<usize>> {
        let Some(frame) = self.reserved_send(None).map_err(io::Error::other)? else {
            return Ok(None);
        };
        let key = id(&frame)?;
        let mut link = Self::exchange(peer, timeout, &frame)?;
        self.0
            .execute(
                "UPDATE records SET frame=NULL WHERE id=? AND frame=?",
                params![key, frame.as_ref()],
            )
            .map_err(io::Error::other)?;
        after_ack(&mut link, key);
        Ok(Some(frame.len() - ID_BYTES))
    }
}

impl Store {
    /// Check the wire profile and prior durable obligations before emitting
    /// plaintext on an LTP or EPP contact, including after changing transports.
    #[cfg(any(feature = "ltp", feature = "epp"))]
    pub fn check_ltp_send(&self, frame: &[u8]) -> io::Result<()> {
        let key = id(frame)?;
        let (_, custody) = crate::bundle::Bundle::decode_local_with_custody(&frame[ID_BYTES..])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let held: bool = self
            .0
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM custody_retry WHERE id=?1)
              OR EXISTS(SELECT 1 FROM custody_offer_peers WHERE id=?1)
              OR EXISTS(SELECT 1 FROM custody_protected_wire WHERE id=?1)",
                params![key],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if held || custody.is_some() {
            return Err(io::Error::other("packet endpoint cannot assume BP custody"));
        }
        Ok(())
    }

    /// Retire an ordinary LTP or EPP send only if the exact frame still has no
    /// custody obligations. Recheck atomically even when a previous TCPCL
    /// deployment used this database. An LTP report cannot replace a CCS.
    #[cfg(any(feature = "ltp", feature = "epp"))]
    pub fn complete_ltp(&self, frame: &[u8]) -> io::Result<()> {
        self.check_ltp_send(frame)?;
        let changed = self
            .0
            .execute(
                "UPDATE records SET frame=NULL WHERE id=?1 AND frame=?2
             AND NOT EXISTS(SELECT 1 FROM custody_retry WHERE id=?1)
             AND NOT EXISTS(SELECT 1 FROM custody_offer_peers WHERE id=?1)
             AND NOT EXISTS(SELECT 1 FROM custody_protected_wire WHERE id=?1)",
                params![id(frame)?, frame],
            )
            .map_err(io::Error::other)?;
        if changed != 1 {
            return Err(io::Error::other(
                "a packet handoff cannot retire custody or a stale frame",
            ));
        }
        Ok(())
    }

    /// Retire a bounded group only after durable local publication. A stale
    /// frame or duplicate rolls back all changes, including cleanup triggers.
    pub fn release_local_group(&self, frames: &[&[u8]]) -> io::Result<()> {
        if !(1..=8).contains(&frames.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local release count",
            ));
        }
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        {
            let mut statement = tx
                .prepare_cached("UPDATE records SET frame=NULL WHERE id=? AND frame=?")
                .map_err(io::Error::other)?;
            for &frame in frames {
                if statement
                    .execute(params![id(frame)?, frame])
                    .map_err(io::Error::other)?
                    != 1
                {
                    return Err(io::Error::other("local delivery changed"));
                }
            }
        }
        tx.commit().map_err(io::Error::other)
    }

    /// Release a pending frame after local delivery, retaining its replay record.
    pub fn release_local(&self, frame: &[u8]) -> io::Result<()> {
        self.0
            .prepare_cached("UPDATE records SET frame=NULL WHERE id=? AND frame=?")
            .map_err(io::Error::other)?
            .execute(params![id(frame)?, frame])
            .map_err(io::Error::other)?;
        Ok(())
    }

    /// Retire a durably admitted subject after the caller validates its custody
    /// signal. During replay protection, admission binds the store ID to the frame digest.
    pub fn release_custody_digest(&self, id: &[u8; ID_BYTES], digest: &[u8; 32]) -> io::Result<()> {
        self.release_custody_batch(&[(*id, *digest)])
    }

    /// Retire the validated in-session matches of one custody signal together.
    /// Supply only subjects accepted by the authorized downstream peer. The
    /// digest predicate makes stale matches and repeated signals harmless.
    /// Outside a dispatch transaction SQLite commits a singleton implicitly.
    /// For a range, one FULL commit
    /// covers every update and its cleanup triggers, or all changes roll back.
    pub fn release_custody_batch(&self, accepted: &[([u8; ID_BYTES], [u8; 32])]) -> io::Result<()> {
        if accepted.is_empty() {
            return Ok(());
        }
        let mut release = self
            .0
            .prepare_cached(
                "UPDATE records SET frame=NULL WHERE id=? AND digest=? AND frame IS NOT NULL",
            )
            .map_err(io::Error::other)?;
        let tx = (accepted.len() > 1 && self.0.is_autocommit())
            .then(|| self.0.unchecked_transaction())
            .transpose()
            .map_err(io::Error::other)?;
        for (id, digest) in accepted {
            release
                .execute(params![id.as_slice(), digest.as_slice()])
                .map_err(io::Error::other)?;
        }
        if let Some(tx) = tx {
            tx.commit().map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Atomically queue a generated report and release the subject payload.
    pub fn replace_with_report(&self, subject: &[u8], report: &[u8]) -> io::Result<()> {
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        // A returning CCS can win after expiry selected the subject. Queue the
        // deletion report only if this transaction retired the pending frame.
        let retired = tx
            .execute(
                "UPDATE records SET frame=NULL WHERE id=? AND frame=?",
                params![id(subject)?, subject],
            )
            .map_err(io::Error::other)?;
        if retired != 0 {
            self.accept(report)?;
        }
        tx.commit().map_err(io::Error::other)
    }

    /// Stage a custody disposition atomically with local admission on acceptance.
    /// Refusals leave the subject out of the delivery queue.
    /// Allow a fresh reply only after the previous signal's lifetime has elapsed.
    pub fn stage_custody_disposition(
        &self,
        subject: &[u8],
        reply: &[u8],
        custody_id: &[u8; ID_BYTES],
        now_ms: u64,
        accepted: bool,
    ) -> io::Result<()> {
        // Refusal checks prior admission before writing. Reserve the writer
        // now so a simultaneous ingress commit cannot invalidate that snapshot.
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        self.stage_custody_disposition_in_transaction(
            subject, reply, custody_id, now_ms, accepted,
        )?;
        tx.commit().map_err(io::Error::other)
    }

    /// Stage a signal inside the caller's transaction.
    fn stage_custody_disposition_in_transaction(
        &self,
        subject: &[u8],
        reply: &[u8],
        custody_id: &[u8; ID_BYTES],
        now_ms: u64,
        accepted: bool,
    ) -> io::Result<()> {
        if accepted {
            self.accept(subject)?;
        } else if self.receipt_time_ms(subject)?.is_some() {
            // An expired retry must not reverse an earlier acceptance.
            return Ok(());
        }
        self.stage_custody_signal(reply, custody_id, now_ms, accepted)
    }

    /// Coalesce undrained acceptances. Once handed off, a duplicate must generate
    /// a new acceptance (CCSDS 734.6-O-1 §4.3.6). Refusals retain their backoff.
    fn stage_custody_signal(
        &self,
        reply: &[u8],
        custody_id: &[u8; ID_BYTES],
        now_ms: u64,
        accepted: bool,
    ) -> io::Result<()> {
        id(reply)?;
        let expires_ms = now_ms
            .checked_add(crate::custody::ACCEPTANCE_LIFETIME_MS)
            .and_then(|value| i64::try_from(value).ok())
            .ok_or_else(|| invalid("custody reply expiration exceeds database range"))?;
        if accepted {
            let pending: Option<i64> = self
                .0
                .query_row(
                    "SELECT handoff FROM pending_acceptances WHERE id=?",
                    [custody_id.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(io::Error::other)?;
            if let Some(row) = pending {
                self.0
                    .execute(
                        "UPDATE report_handoff SET frame=? WHERE sequence=?",
                        params![reply, row],
                    )
                    .map_err(io::Error::other)?;
            } else {
                let row: i64 = self
                    .0
                    .query_row(
                        "INSERT INTO report_handoff(frame) VALUES (?) RETURNING sequence",
                        [reply],
                        |row| row.get(0),
                    )
                    .map_err(io::Error::other)?;
                self.0
                    .execute(
                        "INSERT INTO pending_acceptances(id,handoff) VALUES (?,?)",
                        params![custody_id.as_slice(), row],
                    )
                    .map_err(io::Error::other)?;
            }
            return Ok(());
        }
        // A refusal is suppressed through the exact expiry boundary.
        if self.1.replay_seconds.is_some() {
            self.0.execute("DELETE FROM custody_reply_windows WHERE id IN
                (SELECT id FROM custody_reply_windows WHERE expires_ms < ? ORDER BY expires_ms LIMIT 64)",
                [now_ms]).map_err(io::Error::other)?;
        }
        let updated = self
            .0
            .execute(
                "INSERT INTO custody_reply_windows(id, expires_ms) VALUES (?, ?)
                 ON CONFLICT(id) DO UPDATE SET expires_ms = excluded.expires_ms
                 WHERE custody_reply_windows.expires_ms < ?",
                params![custody_id.as_slice(), expires_ms, now_ms],
            )
            .map_err(io::Error::other)?;
        if updated != 0 {
            self.0
                .execute("INSERT INTO report_handoff(frame) VALUES (?)", [reply])
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Allocate a stable outgoing custody BSN and admit its bundle in one write
    /// transaction (CCSDS 734.6-O-1 §3.2). The assignment survives release and
    /// restart so a replay cannot advance the counter or reuse an earlier number.
    /// An existing pre-counter admission keeps its original wire assignment.
    pub fn with_transit_sequence<T>(
        &self,
        id: &[u8; ID_BYTES],
        legacy_bsid: u64,
        admit: impl FnOnce(u64, u64) -> io::Result<T>,
    ) -> io::Result<T> {
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        let existing: Option<i64> = tx
            .prepare_cached("SELECT number FROM transit_sequence_assignments WHERE id=?")
            .map_err(io::Error::other)?
            .query_row([id.as_slice()], |row| row.get(0))
            .optional()
            .map_err(io::Error::other)?;
        let (bsid, number) = if let Some(number) = existing {
            (1, number as u64)
        } else if tx
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM records WHERE id=?)")
            .map_err(io::Error::other)?
            .query_row([id.as_slice()], |row| row.get::<_, bool>(0))
            .map_err(io::Error::other)?
        {
            (legacy_bsid, 1)
        } else {
            let last: i64 = tx
                .prepare_cached("SELECT COALESCE(MAX(number),-1) FROM transit_sequence_assignments")
                .map_err(io::Error::other)?
                .query_row([], |row| row.get(0))
                .map_err(io::Error::other)?;
            let next = last
                .checked_add(1)
                .ok_or_else(|| invalid("custody sequence counter exhausted"))?;
            tx.prepare_cached("INSERT INTO transit_sequence_assignments(number,id) VALUES (?,?)")
                .map_err(io::Error::other)?
                .execute(params![next, id.as_slice()])
                .map_err(io::Error::other)?;
            (1, next as u64)
        };
        let result = admit(bsid, number)?;
        tx.commit().map_err(io::Error::other)?;
        Ok(result)
    }

    /// Bind keyless retries to the first age and the greatest valid age seen.
    /// Run inside with_transit_sequence so a later digest or lifetime failure
    /// rolls back the high-water mark along with the attempted admission.
    /// Big-endian blobs preserve the entire unsigned BPv7 age range.
    pub fn restore_transit_age(&self, frame: &mut Vec<u8>) -> io::Result<()> {
        if self.0.is_autocommit() {
            return Err(invalid("transit age requires an admission transaction"));
        }
        let key = id(frame)?;
        let Some(age) = crate::bpsec::transit_age(&frame[ID_BYTES..]).map_err(invalid)? else {
            return Ok(());
        };
        let key = key.try_into().expect("frame ID");
        self.restore_age(frame, key, age)?;
        Ok(())
    }

    /// Admit one already authenticated, clockless local delivery. A C
    /// custodian advances Bundle Age on retries. Bind the receipt to the
    /// nonfragmented BP source and creation tuple, then compare the complete
    /// opened image with only the age restored. A retry after application
    /// consumption must regenerate a CCS without republishing the payload.
    pub fn accept_aged_delivery(&self, wire: &[u8], now_ms: u64) -> io::Result<()> {
        let age = crate::bpsec::delivery_age(wire).map_err(invalid)?;
        let b = crate::bundle::Bundle::decode_legacy_lab(wire).map_err(invalid)?;
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"native-clockless-delivery-v1");
        for n in [b.source.0, b.source.1, b.creation_time_ms, b.sequence] {
            hasher.update(n.to_be_bytes());
        }
        let digest = hasher.finalize();
        let key: [u8; ID_BYTES] = digest[..ID_BYTES].try_into().expect("frame ID");
        let mut frame = [key.as_slice(), wire].concat();
        let _writer = self.writer()?;
        let tx =
            rusqlite::Transaction::new_unchecked(&self.0, rusqlite::TransactionBehavior::Immediate)
                .map_err(io::Error::other)?;
        let original = self.restore_age(&mut frame, key, age)?;
        // The peer's new age and the time since our first receipt overlap.
        // Check each bound independently instead of counting residence twice.
        let receipt = self.receipt_time_ms(&frame)?.unwrap_or(now_ms);
        if original.saturating_add(now_ms.saturating_sub(receipt)) > b.lifetime_ms {
            return Err(invalid("expired clockless custody replay"));
        }
        self.record_frame(&frame, true)?;
        tx.commit().map_err(io::Error::other)
    }

    /// Share the durable age ledger with transit. The surrounding admission
    /// transaction rolls back an age advance on any digest or expiry failure.
    fn restore_age(
        &self,
        frame: &mut Vec<u8>,
        key: [u8; ID_BYTES],
        age: crate::bpsec::TransitAge,
    ) -> io::Result<u64> {
        let value = age.value.to_be_bytes();
        let original: [u8; 8] = self
            .0
            .prepare_cached(
                "INSERT INTO transit_retry_age(id, original, latest) VALUES(?1, ?2, ?2)
             ON CONFLICT(id) DO UPDATE SET latest=excluded.latest
             WHERE excluded.latest >= transit_retry_age.latest RETURNING original",
            )
            .map_err(io::Error::other)?
            .query_row(params![key, value], |row| row.get(0))
            .optional()
            .map_err(io::Error::other)?
            .ok_or_else(|| invalid("transit retry age decreased"))?;
        if original != value {
            age.restore(frame, ID_BYTES, u64::from_be_bytes(original));
        }
        Ok(u64::from_be_bytes(original))
    }

    /// Atomically accept transit custody, stage the upstream signal, and queue forwarding.
    /// The inbound replay row keeps its original receipt time after the handoff.
    pub fn stage_transit_custody(
        &self,
        frame: &[u8],
        reply: Option<&[u8]>,
        custody_id: &[u8; ID_BYTES],
        now_ms: u64,
        authenticated_fingerprint: Option<&[u8; 32]>,
    ) -> io::Result<()> {
        let key = id(frame)?;
        // The native allocator already owns this transaction. Direct callers
        // still receive the same atomic queue and replay updates.
        let own = self
            .0
            .is_autocommit()
            .then(|| self.0.unchecked_transaction())
            .transpose()
            .map_err(io::Error::other)?;
        let tx = &self.0;
        let already_admitted = self.receipt_time_ms(frame)?.is_some();
        let admit_fingerprint = || {
            let stored: Option<Vec<u8>> = tx
                .prepare_cached("SELECT digest FROM transit_custody_fingerprints WHERE id=?")
                .map_err(io::Error::other)?
                .query_row([key], |row| row.get(0))
                .optional()
                .map_err(io::Error::other)?;
            match (stored.as_deref(), authenticated_fingerprint) {
                (Some(digest), Some(fingerprint)) if digest == fingerprint => (),
                (Some(_), Some(_)) => {
                    return Err(invalid("conflicting authenticated custody retry"))
                }
                (_, fingerprint) => {
                    // The release-date trigger classifies the identity on insert.
                    // Install any new fingerprint first, in the same transaction.
                    if let Some(fingerprint) = fingerprint {
                        tx.prepare_cached(
                            "INSERT INTO transit_custody_fingerprints(id,digest) VALUES (?,?)",
                        )
                        .map_err(io::Error::other)?
                        .execute(params![key, fingerprint.as_slice()])
                        .map_err(io::Error::other)?;
                    }
                    self.record_frame(frame, false)?;
                }
            }
            Ok::<_, io::Error>(())
        };
        admit_fingerprint()?;
        if let Some(reply) = reply {
            self.stage_custody_signal(reply, custody_id, now_ms, true)?;
        }
        if !already_admitted {
            // This is the sole durable payload copy in the inbox. A failed
            // insert rolls back the digest, sequence, receipt and reply too.
            tx.prepare_cached("INSERT INTO report_handoff(frame) VALUES (?)")
                .map_err(io::Error::other)?
                .execute([frame])
                .map_err(io::Error::other)?;
        }
        if let Some(tx) = own {
            tx.commit().map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Stage an inbound expiration report and retire the subject atomically.
    pub fn stage_report_handoff(&self, subject: &[u8], report: &[u8]) -> io::Result<()> {
        id(report)?;
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        tx.execute("INSERT INTO report_handoff(frame) VALUES (?)", [report])
            .map_err(io::Error::other)?;
        self.release_local(subject)?;
        tx.commit().map_err(io::Error::other)
    }

    /// Stage a transit frame and retire its inbound copy atomically.
    /// The frame retains its original ID and receipt baseline across the handoff.
    pub fn stage_transit_handoff(&self, frame: &[u8]) -> io::Result<()> {
        self.stage_report_handoff(frame, frame)
    }

    /// Move one staged report to the outbound queue. A retry after an interrupted
    /// handoff reuses the same frame ID and bytes and is idempotent.
    pub fn flush_report_handoff(&self, output: &Store) -> io::Result<()> {
        self.try_flush_report_handoff(output).map(|_| ())
    }

    /// Return true only after moving a staged item. The native owner uses
    /// this result to wake senders and keep draining without an idle timeout.
    pub fn try_flush_report_handoff(&self, output: &Store) -> io::Result<bool> {
        self.flush_coordinated_handoffs(output, false, || Ok(()), || Ok(()))
            .map(|n| n != 0)
    }

    /// Move up to eight already staged subjects without waiting to fill a
    /// batch. The native node has one handoff owner. Return the number copied
    /// (a concurrently refreshed version can still be queued). Keep the
    /// one-item API for consumers that schedule each handoff themselves.
    pub fn flush_ready_handoffs(&self, output: &Store) -> io::Result<usize> {
        self.flush_coordinated_handoffs(output, true, || Ok(()), || Ok(()))
    }

    /// Snapshot a FIFO prefix before acquiring any writer. Extra copies share
    /// at most a third of the data workspace, capped at 64 KiB per batch.
    /// The first row may use its normal single-frame allowance. All copies
    /// hold leases, and pressure after the first row ends collection immediately.
    /// Acquire independent process-local writer turns only around the corresponding
    /// transactions. Never nest the two turns. Failure to acquire the second
    /// leaves the staged item replayable, just like interruption after copying.
    /// Select one item or the same bounded prefix as flush_ready_handoffs.
    pub fn flush_coordinated_handoffs<O, I>(
        &self,
        output: &Store,
        batch_ready: bool,
        outbox: impl FnOnce() -> io::Result<O>,
        inbox: impl FnOnce() -> io::Result<I>,
    ) -> io::Result<usize> {
        self.handoff_pass(output, batch_ready, outbox, inbox)
            .map(|(n, _)| n)
    }

    // Load pending handoff records for ordered replay.
    fn read_handoffs(&self, limit: usize) -> io::Result<(Vec<Handoff>, bool)> {
        let mut limited = false;
        let mut batch = Vec::new();
        {
            let mut query = self
                .0
                .prepare_cached(
                    "SELECT sequence, frame FROM report_handoff ORDER BY sequence LIMIT ?",
                )
                .map_err(io::Error::other)?;
            let mut rows = query.query([limit]).map_err(io::Error::other)?;
            let room = crate::memory::Budget::node()?.wire_limit(u32::MAX) as usize;
            let mut room = (room / 3).min(65536);
            while let Some(row) = rows.next().map_err(io::Error::other)? {
                let wire = handoff_bytes(row)?;
                if !batch.is_empty() && wire.len() > room {
                    limited = true;
                    break;
                }
                let frame = match QueuedFrame::copy(wire, false) {
                    Ok(frame) => frame,
                    Err(_) if !batch.is_empty() => {
                        limited = true;
                        break;
                    }
                    Err(e) => return Err(io::Error::other(e)),
                };
                room = room.saturating_sub(frame.len());
                batch.push(Handoff {
                    sequence: row.get(0).map_err(io::Error::other)?,
                    received: self.receipt_time_ms(&frame)?,
                    frame,
                });
            }
        }
        Ok((batch, limited))
    }
    // Remove handoff records only after the destination queue owns them.
    fn retire_handoffs(&self, batch: &[Handoff]) -> io::Result<()> {
        // Commit the outbox before opening the inbox writer. An interruption
        // here replays the same IDs. Delete only the exact version copied so
        // readmission cannot lose a refreshed custody signal.
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        {
            let mut retire = tx
                .prepare_cached("DELETE FROM report_handoff WHERE sequence=? AND frame=?")
                .map_err(io::Error::other)?;
            for item in batch {
                retire
                    .execute(params![item.sequence, item.frame.as_ref()])
                    .map_err(io::Error::other)?;
            }
        }
        tx.commit().map_err(io::Error::other)?;
        Ok(())
    }
    /// Also tell a paced owner when the prefix hit a work, memory or storage
    /// limit. In that case it can retry promptly instead of coalescing again.
    pub fn handoff_pass<O, I>(
        &self,
        output: &Store,
        batch_ready: bool,
        outbox: impl FnOnce() -> io::Result<O>,
        inbox: impl FnOnce() -> io::Result<I>,
    ) -> io::Result<(usize, bool)> {
        let limit: usize = if batch_ready { 8 } else { 1 };
        let (mut batch, mut limited) = self.read_handoffs(limit)?;
        if batch.is_empty() {
            return Ok((0, false));
        }
        // A later conflicting identity or a full database must not prevent
        // progress on a valid head. Roll back the group and try the head once.
        let turn = outbox()?;
        if let Err(error) = output.accept_handoffs(&batch) {
            let full = error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rusqlite::Error>())
                .is_some_and(|e| e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull));
            if !can_split_handoff(
                batch.len() > 1,
                full,
                error.kind() == io::ErrorKind::InvalidData,
            ) {
                return Err(error);
            }
            limited = true;
            batch.truncate(1);
            output.accept_handoffs(&batch)?;
        }
        drop(turn);
        let _turn = inbox()?;
        self.retire_handoffs(&batch)?;
        Ok((batch.len(), limited || batch.len() == limit))
    }

    /// Commit all selected identities and their original receipt baselines
    /// together. Never call into another database with this writer held.
    fn accept_handoffs(&self, batch: &[Handoff]) -> io::Result<()> {
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        for item in batch {
            self.accept(&item.frame)?;
            if let Some(received) = item.received {
                tx.prepare_cached("UPDATE receipt_times SET dtn_ms=MIN(dtn_ms, ?) WHERE id=?")
                    .map_err(io::Error::other)?
                    .execute(params![received, id(&item.frame)?])
                    .map_err(io::Error::other)?;
            }
        }
        tx.commit().map_err(io::Error::other)
    }
}

/// One leased row and the metadata required for a restart-safe queue copy.
struct Handoff {
    sequence: i64,
    received: Option<u64>,
    frame: QueuedFrame,
}

#[cfg(feature = "stcp")]
impl Store {
    /// One transfer per connection gives interrupted frames a clean retry boundary.
    pub fn receive_one(&self, stream: TcpStream, timeout: Duration) -> io::Result<()> {
        self.receive_measured(stream, timeout).map(|_| ())
    }

    /// Receive and acknowledge a frame, returning its encoded bundle length.
    pub fn receive_measured(&self, stream: TcpStream, timeout: Duration) -> io::Result<usize> {
        let (_, frame) = self.receive_and_acknowledge(stream, timeout, |_, _| {})?;
        Ok(frame.len() - ID_BYTES)
    }

    /// Observe completed host frames at the admission boundary before acknowledgment.
    pub fn receive_observed(
        &self,
        stream: TcpStream,
        timeout: Duration,
        observe: impl FnOnce(usize, bool),
    ) -> io::Result<()> {
        self.receive_and_acknowledge(stream, timeout, observe)
            .map(|_| ())
    }

    /// Drain already queued connections from a blocking, single-reader
    /// lab listener. One FULL commit precedes every ACK in the group.
    /// No socket I/O occurs under the writer lock. On error the sender
    /// retains every unconfirmed ID for replay.
    pub fn receive_plain_window(
        &self,
        listener: &std::net::TcpListener,
        first: TcpStream,
        timeout: Duration,
        committed: impl FnOnce(),
    ) -> io::Result<()> {
        let mut frames = Vec::with_capacity(16);
        let mut links = Vec::with_capacity(16);
        let mut leases = Vec::with_capacity(16);
        let mut bytes = 0;
        let mut stream = first;
        loop {
            let mut link = StcpConnection::new(stream, MAX_FRAME, timeout)?;
            let (frame, lease) = link.receive_reserved()?;
            let key: [u8; ID_BYTES] = id(&frame)?.try_into().unwrap();
            bytes += frame.len();
            links.push((link, key));
            frames.push(frame);
            leases.push(lease);
            // Hand large records on promptly. Stop after the first
            // frame that brings the group to 4 MiB. The final frame
            // can take the group to just under 4 MiB + MAX_FRAME.
            // A node budget still limits us to one reservation.
            if frames.len() == 16
                || bytes >= 4 * 1024 * 1024
                || std::env::var_os("RUST_BPNODE_MEMORY_BYTES").is_some()
            {
                break;
            }
            listener.set_nonblocking(true)?;
            let next = listener.accept();
            listener.set_nonblocking(false)?;
            stream = match next {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
        }
        self.accept_batch(&frames)?;
        drop(frames);
        drop(leases);
        committed();
        for (mut link, key) in links {
            let mut reply = [0; 4 + ID_BYTES];
            reply[..4].copy_from_slice(ACK);
            reply[4..].copy_from_slice(&key);
            link.send(&reply)?;
        }
        Ok(())
    }

    /// Commit a complete host frame before sending its custody ACK.
    fn receive_and_acknowledge(
        &self,
        stream: TcpStream,
        timeout: Duration,
        observe: impl FnOnce(usize, bool),
    ) -> io::Result<(StcpConnection, Vec<u8>)> {
        let mut link = StcpConnection::new(stream, MAX_FRAME, timeout)?;
        let (frame, _lease) = link.receive_reserved()?;
        let key = id(&frame)?;
        let result = self.accept(&frame);
        observe(frame.len() - ID_BYTES, result.is_ok());
        result?;
        link.send(&[ACK, key].concat())?;
        Ok((link, frame))
    }

    /// Commit and ACK first, then evaluate logical pending storage and the ingress meter.
    #[cfg(feature = "pause")]
    pub fn receive_controlled(
        &self,
        stream: TcpStream,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
        ingress: &mut u64,
        sequence: u64,
        limiter: &mut crate::pause::PauseLimiter,
    ) -> io::Result<()> {
        let (mut link, frame) = self.receive_and_acknowledge(stream, timeout, |_, _| {})?;
        let key = id(&frame)?;
        if let Some(p) = policy {
            *ingress = ingress.saturating_add(frame.len() as u64);
            let stored = self
                .0
                .query_row(
                    "SELECT COALESCE(SUM(length(frame)),0) FROM records WHERE frame IS NOT NULL",
                    [],
                    |row| row.get(0),
                )
                .map_err(io::Error::other)?;
            if let Some(signal) = limiter.signal(
                p,
                key,
                stored,
                *ingress,
                sequence,
                std::time::Instant::now(),
            )? {
                link.send(&signal)?;
            }
        }
        Ok(())
    }
}

// Borrow the handoff bytes from the current SQLite row without outliving the row.
fn handoff_bytes<'a>(row: &'a rusqlite::Row<'_>) -> io::Result<&'a [u8]> {
    row.get_ref(1)
        .map_err(io::Error::other)?
        .as_blob()
        .map_err(io::Error::other)
}

// Check whether the pending handoff can be divided without changing ordering.
fn can_split_handoff(multiple: bool, full: bool, invalid: bool) -> bool {
    multiple && (full || invalid)
}

// Validate retry identities and metadata against the durable offer history.
fn validate_retries(group: &[(&[u8], Option<&[u8]>)]) -> io::Result<()> {
    for &(frame, protected) in group {
        id(frame)?;
        if protected.is_some_and(|w| w.is_empty() || w.len() > frame.len().saturating_add(256)) {
            return Err(invalid("invalid protected retry length"));
        }
    }
    Ok(())
}

// Compute the digests used to distinguish a retry from a different offer.
fn offer_digests(
    peer: &str,
    offers: &[(&[u8], &[u8])],
    now: u64,
    due: u64,
) -> io::Result<[[u8; 32]; 8]> {
    if !valid_offer_group(!peer.is_empty(), due > now, (1..=8).contains(&offers.len())) {
        return Err(invalid("invalid direct offer group"));
    }
    let mut digests = [[0u8; 32]; 8];
    for (digest, &(frame, wire)) in digests.iter_mut().zip(offers) {
        id(frame)?;
        if wire.is_empty() || wire.len() > frame.len().saturating_add(256) {
            return Err(invalid("invalid protected retry length"));
        }
        *digest = bpsec_crypto::sha256(frame);
    }
    Ok(digests)
}

// Check group membership and limits before opening the writer transaction.
fn valid_offer_group(identified: bool, future: bool, bounded: bool) -> bool {
    identified && future && bounded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T167 exercises late schema failure, an existing writer and a durable
    /// restart before running the simultaneous first-open admission race.
    fn startup_transactions(root: &Path) {
        let path = root.join("startup.db");
        let owner = Connection::open(&path).unwrap();
        // An existing index collides with a late CREATE TABLE. All earlier
        // objects must roll back without affecting the existing database.
        owner
            .execute_batch(
                "CREATE TABLE unrelated(value INTEGER);
             CREATE INDEX transit_custody_fingerprints ON unrelated(value);",
            )
            .unwrap();
        assert!(Store::open(&path).is_err());
        let count = || -> u32 {
            owner
                .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count(), 2);
        owner.execute_batch("DROP TABLE unrelated").unwrap();
        let db = Store::open(&path).unwrap();
        assert_eq!(db.advance_boot_era().unwrap(), 1);
        drop(db);
        owner.execute_batch("BEGIN IMMEDIATE").unwrap();
        let reader = Store::open(&path).unwrap();
        assert!(reader.0.is_autocommit());
        owner.execute_batch("ROLLBACK").unwrap();
        assert_eq!(reader.advance_boot_era().unwrap(), 2);
        // A rejected update cannot consume an era or leave the writer held.
        owner
            .execute_batch(
                "CREATE TRIGGER reject_era BEFORE UPDATE ON node_boot_era
                 BEGIN SELECT RAISE(ABORT,'boot rejected'); END;",
            )
            .unwrap();
        assert!(reader.advance_boot_era().is_err());
        assert!(reader.0.is_autocommit());
        owner.execute_batch("DROP TRIGGER reject_era").unwrap();
        assert_eq!(reader.advance_boot_era().unwrap(), 3);
        drop(reader);
        drop(owner);
        std::fs::remove_file(path).unwrap();
    }

    /// Independent producers racing on a shared ID must each see all or
    /// none of their group. Only the winning peer can release after reopen.
    #[test]
    fn concurrent_protected_admissions_are_atomic() {
        use std::sync::Barrier;
        let root = std::env::temp_dir().join(format!(
            "offer-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("queue.db");
        startup_transactions(&root);
        // A persistent lock must still fail within the configured budget.
        // Releasing it must allow a clean restart on the same file.
        let locked = root.join("locked.db");
        let owner = Connection::open(&locked).unwrap();
        let waiting = Connection::open(&locked).unwrap();
        owner.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let error = enable_wal(&waiting, Duration::from_millis(3)).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        owner.execute_batch("ROLLBACK").unwrap();
        enable_wal(&waiting, WRITE_TIMEOUT).unwrap();
        let timeout: u64 = waiting
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(u128::from(timeout), WRITE_TIMEOUT.as_millis());
        drop(waiting);
        drop(owner);
        std::fs::remove_file(locked).unwrap();
        // Start the queue owner and a second worker together, as ingress
        // and handoff do on the first boot. Neither may see a partial schema.
        let gate = Barrier::new(2);
        let open = || {
            gate.wait();
            let store = Store::open(&path).unwrap();
            let mode: String = store
                .0
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            let sync: i64 = store
                .0
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!((mode.as_str(), sync), ("wal", 2));
            store
        };
        let stores = std::thread::scope(|s| {
            let worker = s.spawn(open);
            [open(), worker.join().unwrap()]
        });
        let result = std::thread::scope(|s| {
            let jobs: Vec<_> = stores
                .into_iter()
                .enumerate()
                .map(|(i, db)| {
                    let barrier = &gate;
                    s.spawn(move || {
                        let own = [i as u8 + 1; 17];
                        barrier.wait();
                        db.admit_protected_offers(
                            &format!("ipn:{}.0", i + 20),
                            &[(&own, b"one"), (&[3; 17], b"two")],
                            1,
                            1001,
                        )
                        .is_ok()
                    })
                })
                .collect();
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_ne!(result[0], result[1]);
        let winner = usize::from(result[1]);
        let db = Store::open(&path).unwrap();
        assert_eq!(db.pending_sequences(0, 8).unwrap().len(), 2);
        assert!(!db.is_pending(&[2 - winner as u8; 17]).unwrap());
        let frames: &[&[u8]] = &[&[1 + winner as u8; 17], &[3; 17]];
        assert!(db
            .release_verified_offers(&format!("ipn:{}.0", 21 - winner), frames)
            .is_err());
        db.release_verified_offers(&format!("ipn:{}.0", 20 + winner), frames)
            .unwrap();
        assert!(db.pending_sequences(0, 8).unwrap().is_empty());
        drop(db);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    // [T172] Retire only the matching dispatched prefix of a group.
    #[test]
    fn group_dispatch_releases_only_matching_dispatched_prefix() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let peer = "ipn:50.0";
        let frames = [[1u8; 17], [2; 17], [3; 17], [4; 17]];
        let mut sent = Vec::new();
        for f in &frames {
            db.accept(f).unwrap();
            sent.push((f[..16].try_into().unwrap(), bpsec_crypto::sha256(f), 1002));
        }
        let group: Vec<_> = frames
            .iter()
            .map(|f| (f.as_slice(), b"test".as_slice()))
            .collect();
        assert!(db.stage_ltp(&group, peer, 1, 1001, WRITE_TIMEOUT).unwrap());
        db.publish_ltp_and_release("ipn:20.0", &sent, |_| panic!("wrong peer"))
            .unwrap();
        db.0.execute_batch(
            "CREATE TRIGGER deny BEFORE UPDATE OF frame ON records
            WHEN OLD.sequence=2 BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        assert!(db
            .publish_ltp_and_release(peer, &sent[..2], |_| true)
            .is_err());
        assert!(db.is_pending(&frames[0]).unwrap());
        db.0.execute_batch("DROP TRIGGER deny").unwrap();
        sent[2].1[0] ^= 1;
        db.publish_ltp_and_release(peer, &sent[..3], |f| f[0] != 2)
            .unwrap();
        assert!(!db.is_pending(&frames[0]).unwrap());
        db.release_matching_offers(peer, |_| true).unwrap();
        assert!(!db.is_pending(&frames[1]).unwrap());
        for f in &frames[2..] {
            assert!(db.is_pending(f).unwrap());
            assert!(db.protected_retry(f).unwrap().is_some());
        }
    }

    // [T179] Preserve retry images when protected group processing fails.
    #[test]
    fn protected_groups_fail_closed_and_keep_retry_images() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        let peer = "ipn:50.0";
        let a = [1u8; 17];
        let b = [2u8; 17];
        let c = [3u8; 17];
        let pair = [
            (a.as_slice(), b"one".as_slice()),
            (b.as_slice(), b"two".as_slice()),
        ];
        let admit = |items: &[(&[u8], &[u8])]| db.admit_protected_offers(peer, items, 1, 1001);
        assert!(admit(&[]).is_err());
        assert!(admit(&[pair[0]; 9]).is_err());
        assert!(admit(&[pair[0], pair[0]]).is_err());
        assert!(db.pending_sequences(0, 8).unwrap().is_empty());
        db.0.execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON custody_offer_peers
            WHEN NEW.id=x'02020202020202020202020202020202' BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        assert!(admit(&pair).is_err());
        assert!(db.pending_sequences(0, 8).unwrap().is_empty());
        db.0.execute_batch("DROP TRIGGER refuse").unwrap();
        admit(&pair).unwrap();
        db.admit_protected_offers("ipn:20.0", &[(&c, b"three")], 1, 1001)
            .unwrap();
        let mut bad = b;
        bad[16] ^= 1;
        for last in [&a, &bad, &c] {
            assert!(db.release_verified_offers(peer, &[&a, last]).is_err());
            assert!(db.is_pending(&a).unwrap());
            assert_eq!(db.protected_retry(&a).unwrap().unwrap(), b"one");
            assert_eq!(db.next_retry_after(0).unwrap(), Some(1001));
        }
        db.release_verified_offers(peer, &[&a, &b]).unwrap();
        assert!(db.protected_retry(&a).unwrap().is_none());
        assert!(admit(&pair).is_err());
        assert!(db.is_pending(&c).unwrap());
        assert_eq!(db.pending_sequences(0, 8).unwrap().len(), 1);
    }

    /// Match only the previous peer snapshot. If the arm fails, every
    /// earlier offer and retry remains intact for standalone CCS processing.
    #[test]
    fn paired_release_requires_valid_arm_and_prior_authority() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        let peer = "ipn:20.0";
        let other = "ipn:30.0";
        let [a, b, c] = [[1; 17], [2; 17], [3; 17]];
        for frame in [&a, &b, &c] {
            db.accept(frame).unwrap();
        }
        assert!(db.arm_peer_offer(&a, peer, 1, 101).unwrap());
        assert!(db.arm_peer_offer(&c, other, 1, 101).unwrap());
        let arm =
            |frame: &[u8]| db.arm_relay_and_release(frame, peer, 102, 202, WRITE_TIMEOUT, |_| true);
        assert!(!arm(&a).unwrap());
        let mut stale = b;
        stale[16] += 1;
        assert!(!arm(&stale).unwrap());
        assert!(db.is_pending(&a).unwrap());
        db.0.execute_batch(
            "CREATE TRIGGER deny BEFORE INSERT ON custody_offer_peers
            BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .unwrap();
        assert!(arm(&b).is_err());
        assert_eq!(db.next_retry_after(0).unwrap(), Some(101));
        assert!(db.next_retry_after(101).unwrap().is_none());
        assert_eq!(db.oldest_offered_match(peer, |_| true).unwrap().unwrap(), a);
        db.0.execute_batch("DROP TRIGGER deny").unwrap();
        assert!(arm(&b).unwrap());
        assert!(!db.is_pending(&a).unwrap());
        assert_eq!(db.oldest_offered_match(peer, |_| true).unwrap().unwrap(), b);
        assert_eq!(
            db.oldest_offered_match(other, |_| true).unwrap().unwrap(),
            c
        );
        assert_eq!(db.next_retry_after(101).unwrap(), Some(202));
    }

    /// A wide signal must not be partially consumed or authorize the new
    /// offer. The existing bounded standalone path can process the whole set.
    #[test]
    fn paired_release_respects_batch_bound() {
        for n in [32u8, 33] {
            let db = Store::open(":memory:".as_ref()).unwrap();
            let peer = "ipn:20.0";
            for i in 1..=n {
                let frame = [i; 17];
                db.accept(&frame).unwrap();
                assert!(db.arm_peer_offer(&frame, peer, 1, 101).unwrap());
            }
            let b = [42; 17];
            db.accept(&b).unwrap();
            assert_eq!(
                db.arm_relay_and_release(&b, peer, 10, 110, WRITE_TIMEOUT, |_| true)
                    .unwrap(),
                n == 32
            );
            if n == 33 {
                assert_eq!(db.pending_sequences(0, 40).unwrap().len(), 34);
                db.release_matching_offers(peer, |_| true).unwrap();
                assert!(db.oldest_offered_match(peer, |_| true).unwrap().is_none());
            }
            assert_eq!(db.oldest().unwrap().unwrap(), b);
            assert_eq!(db.pending_sequences(0, 40).unwrap().len(), 1);
        }
    }

    // [DB10] Prevent staged data from authorizing release after restart.
    #[test]
    fn staged_ltp_is_atomic_and_not_release_authority_after_restart() {
        let root = std::env::temp_dir().join(format!(
            "ltp-stage-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("db");
        let db = Store::open(&path).unwrap();
        db.enable_ltp_staging().unwrap();
        let a = [1; 17];
        let b = [2; 17];
        let group: [(&[u8], &[u8]); 2] = [(&a, b"cipher1"), (&b, b"cipher2")];
        let peer = "ipn:50.0";
        db.accept(&a).unwrap();
        // One stale selection rolls back every pin and retry.
        assert!(!db.stage_ltp(&group, peer, 10, 1010, WRITE_TIMEOUT).unwrap());
        assert!(db.protected_retry(&a).unwrap().is_none());
        assert!(db.next_retry_after(0).unwrap().is_none());
        db.accept(&b).unwrap();
        assert!(db.stage_ltp(&group, peer, 10, 1010, WRITE_TIMEOUT).unwrap());
        drop(db);
        let db = Store::open(&path).unwrap();
        db.enable_ltp_staging().unwrap();
        assert_eq!(db.ltp_prefix(1009, 8).unwrap().len(), 0);
        assert_eq!(db.ltp_prefix(1010, 8).unwrap().len(), 2);
        assert!(db.staged_ltp_pending(&a, peer, b"cipher1", 1010).unwrap());
        assert!(!db.staged_ltp_pending(&a, peer, b"cipher2", 1010).unwrap());
        assert!(!db.staged_ltp_pending(&a, peer, b"cipher1", 1011).unwrap());
        assert!(!db
            .stage_ltp(&group, peer, 1011, 2011, WRITE_TIMEOUT)
            .unwrap());
        let dispatched = ([1; 16], bpsec_crypto::sha256(&a), 1020);
        db.publish_ltp("ipn:20.0", &[dispatched]).unwrap();
        db.publish_ltp(peer, &[([1; 16], [0; 32], 1020)]).unwrap();
        db.release_matching_offers(peer, |_| true).unwrap();
        assert!(db.is_pending(&a).unwrap() && db.is_pending(&b).unwrap());
        db.publish_ltp(peer, &[dispatched]).unwrap();
        assert_eq!(db.ltp_prefix(1010, 8).unwrap().len(), 1);
        db.release_matching_offers(peer, |_| true).unwrap();
        assert!(!db.is_pending(&a).unwrap() && db.is_pending(&b).unwrap());
        assert_eq!(db.protected_retry(&b).unwrap().unwrap(), b"cipher2");
        assert!(db
            .arm_transmission(&b, Some(peer), 1010, 2010, WRITE_TIMEOUT, Some(b"cipher2"))
            .unwrap());
        db.release_matching_offers(peer, |_| true).unwrap();
        assert!(db.oldest().unwrap().is_none());
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM ltp_staged", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    // [DB09] Require peer and digest and matching custody signal.
    #[test]
    fn single_dispatch_release_checks_peer_digest_and_matching_ccs() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let peer = "ipn:50.0";
        let a = [1; 17];
        let b = [2; 17];
        db.accept(&a).unwrap();
        db.accept(&b).unwrap();
        let offers: [(&[u8], &[u8]); 2] = [(&a, b"one"), (&b, b"two")];
        assert!(db.stage_ltp(&offers, peer, 1, 1001, WRITE_TIMEOUT).unwrap());
        let sent = [([1; 16], bpsec_crypto::sha256(&a), 1003)];
        db.publish_ltp_and_release("ipn:20.0", &sent, |_| panic!())
            .unwrap();
        db.publish_ltp_and_release(peer, &[([1; 16], [0; 32], 1003)], |_| panic!())
            .unwrap();
        assert!(db.staged_ltp_pending(&a, peer, b"one", 1001).unwrap());
        db.0.execute_batch(
            "CREATE TRIGGER no_insert BEFORE INSERT ON custody_offer_peers
             BEGIN SELECT RAISE(ABORT,'unneeded index write'); END;
             CREATE TRIGGER suppress BEFORE UPDATE OF frame ON records
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        assert!(db.publish_ltp_and_release(peer, &sent, |_| true).is_err());
        assert!(db.staged_ltp_pending(&a, peer, b"one", 1001).unwrap());
        db.0.execute_batch("DROP TRIGGER suppress").unwrap();
        db.publish_ltp_and_release(peer, &sent, |frame| frame == a)
            .unwrap();
        assert!(!db.is_pending(&a).unwrap());
        assert!(db.protected_retry(&a).unwrap().is_none());
        assert!(db.staged_ltp_pending(&b, peer, b"two", 1001).unwrap());
        db.0.execute_batch("DROP TRIGGER no_insert").unwrap();
        let mut calls = 0;
        db.publish_ltp_and_release(peer, &[([2; 16], bpsec_crypto::sha256(&b), 1010)], |_| {
            calls += 1;
            false
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(db.next_retry_after(0).unwrap(), Some(1010));
        assert_eq!(db.oldest_offered_match(peer, |_| true).unwrap().unwrap(), b);
    }

    // [T180] Avoid redundant deadline writes and persist later dispatch.
    #[test]
    fn publish_skips_unchanged_deadline_but_updates_later_dispatch() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let peer = "ipn:50.0";
        let a = [1; 17];
        let b = [2; 17];
        db.accept(&a).unwrap();
        db.accept(&b).unwrap();
        db.0.execute_batch(
            "CREATE TRIGGER forbid_noop BEFORE UPDATE ON custody_retry
             WHEN NEW.due_ms=OLD.due_ms BEGIN SELECT RAISE(ABORT,'extra write'); END;",
        )
        .unwrap();
        let group: [(&[u8], &[u8]); 2] = [(&a, b"first"), (&b, b"second")];
        assert!(db.stage_ltp(&group, peer, 10, 1010, WRITE_TIMEOUT).unwrap());
        db.publish_ltp(
            peer,
            &[
                ([1; 16], bpsec_crypto::sha256(&a), 1010),
                ([2; 16], bpsec_crypto::sha256(&b), 1011),
            ],
        )
        .unwrap();
        assert_eq!(db.next_retry_after(0).unwrap(), Some(1010));
        db.release_matching_offers(peer, |frame| frame == a)
            .unwrap();
        assert_eq!(db.next_retry_after(0).unwrap(), Some(1011));
        assert_eq!(db.protected_retry(&b).unwrap().unwrap(), b"second");
        db.release_matching_offers(peer, |_| true).unwrap();
        assert_eq!(db.next_retry_after(0).unwrap(), None);
    }

    // [T175] Enforce LTP publication bounds and rollback on failure.
    #[test]
    fn ltp_group_respects_bounds_and_publication_rollback() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let frames: Vec<_> = (1..=9u8).map(|n| [n; 17]).collect();
        for f in &frames {
            db.accept(f).unwrap();
        }
        assert_eq!(db.ltp_prefix(1, usize::MAX).unwrap().len(), 8);
        let offers: Vec<_> = frames
            .iter()
            .map(|f| (f.as_slice(), b"image".as_slice()))
            .collect();
        let peer = "ipn:50.0";
        assert!(db.stage_ltp(&offers, peer, 1, 1001, WRITE_TIMEOUT).is_err());
        assert!(db
            .stage_ltp(&offers[..2], peer, 1, 1001, WRITE_TIMEOUT)
            .unwrap());
        db.0.execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON custody_offer_peers
            WHEN NEW.id=x'02020202020202020202020202020202' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        let sent: Vec<_> = frames[..2]
            .iter()
            .map(|f| ([f[0]; 16], bpsec_crypto::sha256(f), 1003))
            .collect();
        assert!(db.publish_ltp(peer, &sent).is_err());
        assert!(db.oldest_offered_match(peer, |_| true).unwrap().is_none());
        assert!(db
            .staged_ltp_pending(&frames[0], peer, b"image", 1001)
            .unwrap());
    }

    /// A failed release rolls back publication, including every peer and
    /// retry deadline. Never let a valid signal release an unsent suffix.
    #[test]
    fn dispatch_release_rolls_back_and_excludes_unsent_rows() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let peer = "ipn:20.0";
        let frames = [[1; 17], [2; 17], [3; 17]];
        for frame in &frames {
            db.accept(frame).unwrap();
        }
        let offers: Vec<_> = frames
            .iter()
            .map(|f| (f.as_slice(), b"cipher".as_slice()))
            .collect();
        assert!(db.stage_ltp(&offers, peer, 1, 1001, WRITE_TIMEOUT).unwrap());
        let sent: Vec<_> = frames[..2]
            .iter()
            .map(|f| ([f[0]; 16], bpsec_crypto::sha256(f), 1010))
            .collect();
        db.0.execute_batch("CREATE TRIGGER deny BEFORE UPDATE OF frame ON records WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert!(db.publish_ltp_and_release(peer, &sent, |_| true).is_err());
        for f in &frames {
            assert!(db.staged_ltp_pending(f, peer, b"cipher", 1001).unwrap());
        }
        assert!(db.oldest_offered_match(peer, |_| true).unwrap().is_none());
        db.0.execute_batch("DROP TRIGGER deny").unwrap();
        db.publish_ltp_and_release("ipn:40.0", &sent, |_| true)
            .unwrap();
        assert!(db.is_pending(&frames[0]).unwrap());
        db.publish_ltp_and_release(peer, &sent, |_| true).unwrap();
        assert!(!db.is_pending(&frames[0]).unwrap() && !db.is_pending(&frames[1]).unwrap());
        assert!(db
            .staged_ltp_pending(&frames[2], peer, b"cipher", 1001)
            .unwrap());
    }

    /// The 33rd validated release follows the bounded publication transaction.
    #[test]
    fn dispatch_release_continues_after_full_batch() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        db.enable_ltp_staging().unwrap();
        let peer = "ipn:20.0";
        for n in 1..=32u8 {
            let frame = [n; 17];
            db.accept(&frame).unwrap();
            assert!(db.arm_peer_offer(&frame, peer, 1, 1001).unwrap());
        }
        let frame = [33; 17];
        db.accept(&frame).unwrap();
        assert!(db
            .stage_ltp(&[(&frame, b"cipher")], peer, 1, 1001, WRITE_TIMEOUT)
            .unwrap());
        db.publish_ltp_and_release(
            peer,
            &[([33; 16], bpsec_crypto::sha256(&frame), 1010)],
            |_| true,
        )
        .unwrap();
        assert!(db.oldest().unwrap().is_none());
    }

    // [T168] Preserve existing queues while enforcing creation caps.
    #[test]
    fn creation_sizes_preserve_capped_defaults_and_existing_queues() {
        for (ltp, capped, want) in [
            (true, false, Some(1024)),
            (true, true, None),
            (false, false, None),
        ] {
            assert_eq!(creation_page_bytes(None, ltp, capped).unwrap(), want);
        }
        for size in ["1024", "2048", "4096"] {
            assert_eq!(
                creation_page_bytes(Some(size.as_ref()), true, true).unwrap(),
                Some(size.parse().unwrap())
            );
        }
        for bad in ["", "0", "2048 ", "+2048", "512", "2049"] {
            assert!(creation_page_bytes(Some(bad.as_ref()), true, false).is_err());
        }
        let root = std::env::temp_dir().join(format!(
            "page-size-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        for (old, new) in [(1024, 4096), (2048, 1024), (4096, 1024)] {
            let path = root.join(format!("{old}.db"));
            let frame = [7; 19];
            let db = Store::open_queue(&path, StoragePolicy::default(), Some(old)).unwrap();
            db.accept(&frame).unwrap();
            db.arm_custody_retry(&frame, 1, 1001).unwrap();
            drop(db);
            let db = Store::open_queue(&path, StoragePolicy::default(), Some(new)).unwrap();
            let pragma = |sql| db.0.query_row(sql, [], |r| r.get::<_, u32>(0)).unwrap();
            assert_eq!(pragma("PRAGMA page_size"), old);
            assert_eq!(pragma("PRAGMA synchronous"), 2);
            assert_eq!(db.oldest().unwrap().unwrap(), frame);
            assert_eq!(db.next_retry_after(0).unwrap(), Some(1001));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Exit with an open WAL after one grouped commit and in the middle of
    /// the next. A new process must recover only committed identities.
    #[test]
    fn source_group_wal_recovery() {
        const KEY: &str = "BP_TEST_GROUP_WAL_CHILD";
        if let Some(path) = std::env::var_os(KEY) {
            let db =
                Store::open_queue(Path::new(&path), StoragePolicy::default(), Some(1024)).unwrap();
            let build = |_: usize, n: u64| Ok(vec![n as u8; 4112]);
            assert_eq!(db.accept_sequenced_group(8, build).unwrap(), 1);
            db.accept_sequenced_group(8, |i, n| {
                if i == 6 {
                    std::process::exit(0);
                }
                build(i, n)
            })
            .unwrap();
            panic!("child did not stop");
        }
        let root = std::env::temp_dir().join(format!(
            "group-wal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("group.db");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("source_group_wal_recovery")
            .env(KEY, &path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(root.join("group.db-wal").metadata().unwrap().len() > 0);
        let db = Store::open_queue(&path, StoragePolicy::default(), None).unwrap();
        assert_eq!(db.pending_sequences(0, 20).unwrap().len(), 8);
        for n in 1..=8 {
            let frame = vec![n; 4112];
            assert!(db.is_pending(&frame).unwrap());
        }
        assert_eq!(db.reserve_bundle_sequence().unwrap(), 9);
        assert_eq!(
            db.0.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    // [T182] Limit grouped sequence allocations and undo failed reservations.
    #[test]
    fn sequenced_groups_bound_and_rollback_allocations() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        for bad in [0, 65] {
            assert!(db.accept_sequenced_group(bad, |_, _| panic!()).is_err());
        }
        assert!(db
            .accept_sequenced_group(4, |i, n| {
                if i == 3 {
                    Err(invalid("final item"))
                } else {
                    Ok(vec![n as u8; 17])
                }
            })
            .is_err());
        assert!(db.oldest().unwrap().is_none());
        assert_eq!(
            db.accept_sequenced_group(64, |_, n| Ok(vec![n as u8; 17]))
                .unwrap(),
            1
        );
        assert_eq!(db.pending_sequences(0, 65).unwrap().len(), 64);
        assert!(db
            .accept_sequenced_group(2, |i, n| {
                let mut v = vec![n as u8; 17];
                if i == 1 {
                    v[..16].fill(1);
                }
                Ok(v)
            })
            .is_err());
        assert_eq!(db.reserve_bundle_sequence().unwrap(), 65);
        assert_eq!(db.pending_sequences(0, 65).unwrap().len(), 64);
    }

    // [T174] Commit only verified complete release chunks.
    #[test]
    fn limited_release_commits_only_complete_verified_chunks() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        let peer = "ipn:50.0";
        for n in 1..=5 {
            let frame = [n; 17];
            db.accept(&frame).unwrap();
            assert!(db.arm_peer_offer(&frame, peer, 1, 1001).unwrap());
        }
        for bad in [0, 33] {
            assert!(db
                .publish_ltp_and_release_limited(peer, &[], |_| true, bad)
                .is_err());
        }
        db.0.execute_batch(
            "CREATE TRIGGER fail BEFORE UPDATE OF frame ON records
            WHEN OLD.sequence=4 BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .unwrap();
        assert!(db
            .publish_ltp_and_release_limited(peer, &[], |_| true, 2)
            .is_err());
        for n in 1..=5 {
            assert_eq!(db.is_pending(&[n; 17]).unwrap(), n > 2);
        }
        db.0.execute_batch("DROP TRIGGER fail").unwrap();
        db.publish_ltp_and_release_limited(peer, &[], |_| true, 2)
            .unwrap();
        assert!(db.next_retry_after(0).unwrap().is_none());
    }

    // [T171] Avoid publishing a sequence after a build or insert failure.
    #[test]
    fn failed_local_build_or_insert_does_not_publish_a_sequence() {
        let root = std::env::temp_dir().join(format!(
            "local-queue-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("queue.db");
        let db = Store::open(&path).unwrap();
        assert!(db
            .accept_sequenced(|_| Err(invalid("rejected first build")))
            .is_err());
        let frame = [42; 17];
        assert_eq!(db.accept_sequenced(|_| Ok(frame.to_vec())).unwrap(), 1);
        assert!(db.accept_sequenced(|_| Err(invalid("rejected"))).is_err());
        let mut conflict = frame;
        conflict[16] += 1;
        assert!(db.accept_sequenced(|_| Ok(conflict.to_vec())).is_err());
        drop(db);
        let db = Store::open(&path).unwrap();
        assert_eq!(db.oldest().unwrap().as_deref(), Some(frame.as_slice()));
        assert_eq!(db.reserve_bundle_sequence().unwrap(), 2);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    // [DB08] Retain unrelated or unconfirmed custody records.
    #[test]
    fn grouped_release_keeps_other_peers_and_unconfirmed_frames() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        for n in 1..=68 {
            let frame = [n; 17];
            db.accept(&frame).unwrap();
            if n != 68 {
                let peer = if n == 67 { "ipn:20.0" } else { "ipn:50.0" };
                assert!(db.arm_peer_offer(&frame, peer, 10, 1010).unwrap());
            }
        }
        db.release_matching_offers("ipn:50.0", |f| f[0] != 2)
            .unwrap();
        for n in 1..=68 {
            assert_eq!(db.is_pending(&[n; 17]).unwrap(), matches!(n, 2 | 67 | 68));
        }
        let retries: i64 =
            db.0.query_row("SELECT count(*) FROM custody_retry", [], |r| r.get(0))
                .unwrap();
        assert_eq!(retries, 2);
    }

    // [DB07] Roll back the complete failed release batch.
    #[test]
    fn release_batch_rolls_back_if_a_member_fails() {
        let db = Store::open(":memory:".as_ref()).unwrap();
        for n in 1..=3 {
            db.accept(&[n; 17]).unwrap();
            assert!(db.arm_peer_offer(&[n; 17], "ipn:50.0", 10, 1010).unwrap());
        }
        db.0.execute_batch(
            "CREATE TRIGGER refuse BEFORE UPDATE OF frame ON records
          WHEN OLD.sequence=2 BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .unwrap();
        assert!(db.release_matching_offers("ipn:50.0", |_| true).is_err());
        for n in 1..=3 {
            assert!(db.is_pending(&[n; 17]).unwrap());
        }
    }

    // [T176] Treat invalid saved digests as local cache misses.
    #[test]
    fn malformed_digest_is_a_local_cache_miss() {
        let store = Store::open(":memory:".as_ref()).unwrap();
        for n in 1..=6 {
            store.accept(&[n; 17]).unwrap();
        }
        store
            .0
            .execute_batch(
                "UPDATE records SET digest=zeroblob(0) WHERE sequence=2;
                 UPDATE records SET digest=zeroblob(31) WHERE sequence=3;
                 UPDATE records SET digest=zeroblob(33) WHERE sequence=4;
                 UPDATE records SET digest='12345678901234567890123456789012' WHERE sequence=5;",
            )
            .unwrap();
        assert_eq!(
            store.pending_identities(0, 6).unwrap(),
            [
                (1, Some(bpsec_crypto::sha256(&[1; 17]))),
                (2, None),
                (3, None),
                (4, None),
                (5, None),
                (6, Some(bpsec_crypto::sha256(&[6; 17]))),
            ]
        );
        // Actual database errors must still reach the caller.
        store.0.execute_batch("DROP TABLE records").unwrap();
        assert!(store.pending_identities(0, 6).is_err());
    }
}

// [DB22] Check handoff fallback and protected offer eligibility.
#[test]
fn mcdc_host_custody_policy() {
    crate::decision::observe(
        "can_split_handoff",
        |[multiple, full, invalid]| can_split_handoff(multiple, full, invalid),
        &[5, 6, 7],
    );
    crate::decision::observe(
        "valid_offer_group",
        |[identified, future, bounded]| valid_offer_group(identified, future, bounded),
        &[7],
    );
}

// [T391] Reject invalid peer deadline or wire length before a custody transition.
#[test]
fn invalid_offer_parameters_leave_custody_untouched() {
    let db = Store::open(std::path::Path::new(":memory:")).unwrap();
    let f = &[1u8; 17][..];
    db.accept(f).unwrap();
    assert!(id(&vec![0; MAX_FRAME + 1]).is_err());
    let group = [(f, f)];
    for (peer, due) in [("", 2), ("peer", 1)] {
        assert!(db.stage_ltp(&group, peer, 1, due, Duration::ZERO).is_err());
        assert!(db
            .arm_relay_and_release(f, peer, 1, due, Duration::ZERO, |_| panic!(
                "unauthorized release"
            ))
            .is_err());
    }
    assert!(db.release_verified_offers("", &[f]).is_err());
    assert!(db.release_verified_offers("peer", &[]).is_err());
    assert!(offer_digests("peer", &[(f, &[])], 1, 2).is_err());
    assert!(offer_digests("peer", &[(f, &[0; 274])], 1, 2).is_err());
    assert!(offer_digests("peer", &[(f, &[0; 273])], 1, 2).is_ok());
    assert!(db.is_pending(f).unwrap());
    assert!(db.protected_retry(f).unwrap().is_none());
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod flight_checks {
    use super::*;
    use crate::bundle::{Bundle, Ipn};
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"sample",
        }
    }
    // Open an in-memory store to isolate this fixture from persistent node state.
    fn memory() -> Store {
        Store::open(":memory:".as_ref()).unwrap()
    }
    // [T487] Roll back suppression of any protected offer insert and bound retry length.
    #[test]
    fn protected_group_is_indivisible() {
        let frame = [1; 40];
        let offers = [(&frame[..], b"cipher".as_slice())];
        let peer = "ipn:20.0";
        for table in [
            "records",
            "custody_retry",
            "custody_protected_wire",
            "custody_offer_peers",
        ] {
            let db = memory();
            db.0.execute_batch(&format!(
                "CREATE TRIGGER omit BEFORE INSERT ON {table} BEGIN SELECT RAISE(IGNORE); END;"
            ))
            .unwrap();
            assert!(db.admit_protected_offers(peer, &offers, 1, 2).is_err());
            assert!(db.oldest().unwrap().is_none());
            assert!(db.protected_retry(&frame).unwrap().is_none());
        }
        let db = memory();
        assert!(db.admit_protected_offers(peer, &offers, 1, 1).is_err());
        db.admit_protected_offers(peer, &offers, 1, 2).unwrap();
        assert_eq!(db.protected_retry(&frame).unwrap().unwrap(), b"cipher");
        assert!(db.matching_subject(None, |_| false).unwrap().is_none());
        assert!(db.matching_subject(None, |f| f == frame).unwrap().is_some());
        for n in [0, 297] {
            db.0.execute("UPDATE custody_protected_wire SET wire=?1", [vec![0u8; n]])
                .unwrap();
            assert!(db.protected_retry(&frame).is_err());
        }
    }
    // [T486] Refuse stale handoffs and retirement of held BP custody on packet completion.
    #[test]
    fn handoff_requires_current_non_custodial_frame() {
        let db = memory();
        let frame = [vec![1; 16], sample().encode()].concat();
        let held = [vec![2; 16], sample().encode_with_custody(1, 2, Ipn(10, 0))].concat();
        assert!(db.check_ltp_send(&held).is_err());
        db.accept(&frame).unwrap();
        db.complete_ltp(&frame).unwrap();
        assert!(db.complete_ltp(&frame).is_err());
        let db = memory();
        db.admit_protected_offers("ipn:20.0", &[(&frame, b"cipher")], 1, 2)
            .unwrap();
        assert!(db.complete_ltp(&frame).is_err());
        assert_eq!(db.oldest().unwrap().unwrap(), frame);
    }
    // [T485] Check staged release with an older offer and a split limit and require transactional age restoration.
    #[test]
    fn custody_batch_bounds_and_transaction_ownership() {
        let db = memory();
        let mut frame = vec![1; 40];
        assert!(db.ltp_prefix(1, 0).unwrap().is_empty());
        assert!(db.restore_transit_age(&mut frame).is_err());
        for n in [0, 9] {
            assert!(db.release_local_group(&vec![frame.as_slice(); n]).is_err());
        }
        let sent = [([1; 16], [2; 32], 1); 9];
        assert!(db.publish_ltp("peer", &sent).is_err());
        assert!(db
            .publish_ltp_and_release_limited("peer", &sent, |_| false, 1)
            .is_err());
        assert!(db
            .publish_ltp_and_release_limited("peer", &sent[..2], |_| false, 1)
            .is_err());

        // Hold the earlier offer explicitly. On a live link this branch depends
        // on whether its acknowledgment races publication of the next group.
        for (older, limit) in [(false, 2), (true, 2), (false, 1)] {
            let db = memory();
            db.enable_ltp_staging().unwrap();
            let peer = "ipn:50.0";
            let old = [3; 17];
            if older {
                db.accept(&old).unwrap();
                assert!(db.arm_peer_offer(&old, peer, 1, 1001).unwrap());
            }
            let batch = [[1; 17], [2; 17]];
            let mut sent = Vec::new();
            for f in &batch {
                db.accept(f).unwrap();
                sent.push((f[..16].try_into().unwrap(), bpsec_crypto::sha256(f), 1002));
            }
            let staged = batch.each_ref().map(|f| (f.as_slice(), b"wire".as_slice()));
            assert!(db.stage_ltp(&staged, peer, 1, 1001, WRITE_TIMEOUT).unwrap());
            db.publish_ltp_and_release_limited(peer, &sent, |f| f[0] != 2, limit)
                .unwrap();
            if older {
                assert!(!db.is_pending(&old).unwrap());
            }
            assert!(!db.is_pending(&batch[0]).unwrap());
            assert!(db.is_pending(&batch[1]).unwrap());
        }
    }
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod mission_checks {
    use super::*;
    // Create a temporary path for this test's private files.
    fn temp() -> std::path::PathBuf {
        let mut token = [0; 8];
        bpsec_crypto::random(&mut token).unwrap();
        let dir = std::env::temp_dir().join(format!("bp-evidence-{:x}", u64::from_be_bytes(token)));
        std::fs::create_dir(&dir).unwrap();
        dir
    }
    // [T517] Distinguish writer contention from transaction misuse and recover after rollback.
    #[test]
    fn writer_conflict_rolls_back_and_recovers() {
        let root = temp();
        let db = root.join("relay");
        let owner = Store::open(&db).unwrap();
        let waiting = Store::open(&db).unwrap();
        let locked = owner.begin_arm(Duration::ZERO).unwrap();
        assert!(
            matches!(waiting.begin_arm(Duration::ZERO),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
        );
        locked.rollback().unwrap();
        let tx = waiting.begin_arm(Duration::from_millis(5)).unwrap();
        assert!(waiting.begin_arm(Duration::ZERO).is_err());
        tx.commit().unwrap();
        owner.begin_arm(WRITE_TIMEOUT).unwrap().commit().unwrap();
        drop(owner);
        drop(waiting);
        std::fs::remove_dir_all(root).unwrap();
    }
    // [T516] Retain a short and full window when the downstream socket is unavailable.
    #[test]
    fn window_pressure_preserves_pending_frames() {
        let root = temp();
        let path = root.join("db");
        assert_eq!(Store::storage_usage(&path).unwrap(), (0, 0, 0));
        let db = Store::open(&path).unwrap();
        let peer = "127.0.0.1:0".parse().unwrap();
        let wait = Duration::from_secs(1);
        for n in 1..=16u8 {
            db.accept(&[n; 17]).unwrap();
            if n == 1 || n == 16 {
                assert!(db.forward_plain_window(peer, wait).is_err());
                assert!(db.forward_ready_window(peer, wait).is_err());
                assert_eq!(db.pending_sequences(0, 32).unwrap().len(), usize::from(n));
            }
        }
        drop(db);
        assert_eq!(Store::storage_usage(&path).unwrap().2, 16);
        std::fs::remove_dir_all(root).unwrap();
    }
}

// Supplemental dispatch qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod dispatch_checks {
    use super::*;
    // Open an in-memory store to isolate this fixture from persistent node state.
    fn memory() -> Store {
        Store::open(":memory:".as_ref()).unwrap()
    }

    // [T537] Abort an invalid source sequence allocation before encoding and preserve ownership on nested transactions.
    #[test]
    fn sequence_zero_and_nested_arms_fail_closed() {
        let db = memory();
        assert_eq!(db.reserve_bundle_sequence().unwrap(), 1);
        db.0.execute("UPDATE local_bundle_sequence SET value=-1", [])
            .unwrap();
        assert!(db
            .accept_sequenced_group(2, |_, _| panic!("no frame may be exposed"))
            .is_err());
        assert_eq!(
            db.0.query_row("SELECT value FROM local_bundle_sequence", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            -1
        );
        assert!(db.oldest().unwrap().is_none());
        let outer = db.begin_arm(WRITE_TIMEOUT).unwrap();
        assert!(matches!(db.begin_arm(WRITE_TIMEOUT),Err(e) if e.kind()==io::ErrorKind::Other));
        outer.rollback().unwrap();
        db.begin_arm(Duration::ZERO).unwrap().commit().unwrap();
    }
    // [T538] Recover only the valid queue head on SQLite capacity exhaustion and retry the remaining record once.
    #[test]
    fn full_handoff_preserves_oversized_tail() {
        let input = memory();
        let output = memory();
        let head = [1u8; 32];
        let tail = vec![2u8; 256 * 1024];
        for f in [head.as_slice(), tail.as_slice()] {
            input.accept(f).unwrap();
            input.stage_transit_handoff(f).unwrap();
        }
        let pages: i64 = output
            .0
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        output
            .0
            .pragma_update(None, "max_page_count", pages + 2)
            .unwrap();
        let turn = || input.handoff_pass(&output, true, || Ok(()), || Ok(()));
        assert_eq!(turn().unwrap(), (1, true));
        assert!(turn().is_err());
        assert_eq!(output.oldest().unwrap().unwrap(), head);
        output
            .0
            .pragma_update(None, "max_page_count", pages + 512)
            .unwrap();
        assert_eq!(turn().unwrap().0, 1);
        assert_eq!(turn().unwrap(), (0, false));
        assert_eq!(output.pending_sequences(0, 8).unwrap().len(), 2);
    }
    // [T539] Acknowledge committed records up to the 16 frame limit and defer the next one.
    #[test]
    fn receive_window_commits_only_the_bounded_prefix() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        for (sent, limit) in [(1, 1), (17, 16)] {
            let db = memory();
            let listen = TcpListener::bind("127.0.0.1:0").unwrap();
            let wait = Duration::from_secs(4);
            let mut clients = Vec::new();
            for n in 0..sent {
                let mut c = TcpStream::connect(listen.local_addr().unwrap()).unwrap();
                c.set_read_timeout(Some(wait)).unwrap();
                c.write_all(&17u32.to_be_bytes()).unwrap();
                c.write_all(&[n as u8; 17]).unwrap();
                clients.push(c);
            }
            db.receive_plain_window(&listen, listen.accept().unwrap().0, wait, || {
                assert_eq!(db.pending_sequences(0, 32).unwrap().len(), limit);
            })
            .unwrap();
            for (i, c) in clients.iter_mut().take(limit).enumerate() {
                let mut reply = [0; 24];
                c.read_exact(&mut reply).unwrap();
                assert_eq!(&reply[4..8], ACK);
                assert_eq!(&reply[8..], &[i as u8; 16]);
            }
            if sent > limit {
                db.receive_plain_window(&listen, listen.accept().unwrap().0, wait, || {})
                    .unwrap();
                assert_eq!(db.pending_sequences(0, 32).unwrap().len(), sent);
            }
        }
    }
    // [T540] Commit one frame at a time while the node reservation limit is configured.
    #[test]
    fn exhausted_memory_budget_commits_one_frame() {
        use std::{io::Write, net::TcpListener, process::Command};
        if std::env::var_os("BP_WINDOW_CHILD").is_none() {
            let result = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "host_custody::dispatch_checks::exhausted_memory_budget_commits_one_frame",
                ])
                .env("RUST_BPNODE_MEMORY_BYTES", "1048576")
                .env("BP_WINDOW_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
            return;
        }
        let db = memory();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sockets = Vec::new();
        for i in 1..=2 {
            let mut s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            s.write_all(&17u32.to_be_bytes()).unwrap();
            s.write_all(&[i; 17]).unwrap();
            sockets.push(s);
        }
        for n in 1..=2 {
            db.receive_plain_window(&l, l.accept().unwrap().0, Duration::from_secs(3), || {
                assert_eq!(db.pending_sequences(0, 4).unwrap().len(), n);
            })
            .unwrap();
        }
    }
}

// Supplemental recovery qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod recovery_checks {
    use super::*;
    // [T565] Roll back both pending handoffs on an aborted insert and replay the group after recovery.
    #[test]
    fn sqlite_abort_is_not_a_capacity_retry() {
        let src = Store::open(":memory:".as_ref()).unwrap();
        let dst = Store::open(":memory:".as_ref()).unwrap();
        for id in 1..=2 {
            src.accept(&[id; 20]).unwrap();
            src.stage_transit_handoff(&[id; 20]).unwrap();
        }
        dst.0.execute_batch("CREATE TRIGGER deny BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT,'maintenance'); END").unwrap();
        let flush = || src.handoff_pass(&dst, true, || Ok(()), || Ok(()));
        assert!(flush().is_err());
        assert!(dst.oldest().unwrap().is_none());
        dst.0.execute_batch("DROP TRIGGER deny").unwrap();
        assert_eq!(flush().unwrap().0, 2);
        assert_eq!(dst.pending_sequences(0, 3).unwrap().len(), 2);
    }
    // [T566] Reject an invalid accept operation without acknowledging the staged window.
    #[test]
    fn accept_failure_prevents_window_commit() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        let dst = Store::open(":memory:".as_ref()).unwrap();
        let incoming = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(incoming.local_addr().unwrap()).unwrap();
        peer.write_all(&17u32.to_be_bytes()).unwrap();
        peer.write_all(&[9; 17]).unwrap();
        let invalid = TcpListener::from(
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap(),
        );
        let err = dst
            .receive_plain_window(
                &invalid,
                incoming.accept().unwrap().0,
                Duration::from_secs(1),
                || panic!("invalid listener cannot commit"),
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(dst.oldest().unwrap().is_none());
    }
}
