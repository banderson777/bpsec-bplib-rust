//! Durable hop-by-hop transfer for the Rust host profile.
//! A data frame starts with a globally unique, producer-assigned 16-byte ID.
use crate::connection::StcpConnection;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

pub const MAX_FRAME: usize = 16 * 1024 * 1024;
const ID_BYTES: usize = 16;
const ACK: &[u8] = b"ACK1";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn id(frame: &[u8]) -> io::Result<&[u8]> {
    if frame.len() <= ID_BYTES || frame.len() > MAX_FRAME {
        return Err(invalid(
            "expected a 16-byte ID followed by a bounded payload",
        ));
    }
    Ok(&frame[..ID_BYTES])
}

pub struct Store(Connection);

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS records (
                sequence INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, digest BLOB NOT NULL, frame BLOB
            );
            CREATE INDEX IF NOT EXISTS pending ON records(sequence)
                WHERE frame IS NOT NULL;
            CREATE TABLE IF NOT EXISTS receipt_times (
                id BLOB PRIMARY KEY, dtn_ms INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS report_handoff (
                sequence INTEGER PRIMARY KEY, frame BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS custody_reply_windows (
                id BLOB PRIMARY KEY, expires_ms INTEGER NOT NULL
            ) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS records_receipt_time AFTER INSERT ON records
            BEGIN
                INSERT INTO receipt_times(id, dtn_ms)
                VALUES (NEW.id, CAST(strftime('%s', 'now') AS INTEGER) * 1000
                    + CAST(substr(strftime('%f', 'now'), 4, 3) AS INTEGER) - 946684800000);
            END;",
        )?;
        Ok(Self(db))
    }

    /// Reserve the next durable BPNode startup counter. Older queues begin at one.
    pub fn advance_boot_era(&self) -> rusqlite::Result<u32> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS node_boot_era (
                id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL
            );",
        )?;
        self.0.query_row(
            "INSERT INTO node_boot_era VALUES (1, 1)
             ON CONFLICT(id) DO UPDATE SET value = MIN(value + 1, 4294967295)
             RETURNING value",
            [],
            |row| row.get(0),
        )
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

    /// Return the first durable receipt time, when available for the stored frame.
    pub fn receipt_time_ms(&self, frame: &[u8]) -> io::Result<Option<u64>> {
        self.0
            .query_row(
                "SELECT dtn_ms FROM receipt_times WHERE id=?",
                [id(frame)?],
                |row| row.get(0),
            )
            .optional()
            .map_err(io::Error::other)
    }

    /// Reserve a durable sequence number before creating a locally sourced bundle.
    pub fn reserve_bundle_sequence(&self) -> rusqlite::Result<u64> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_bundle_sequence (
                id INTEGER PRIMARY KEY CHECK (id = 1), value INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO local_bundle_sequence VALUES (1, 0);",
        )?;
        self.0.query_row(
            "UPDATE local_bundle_sequence SET value = value + 1
             WHERE id = 1 AND value < 9223372036854775807 RETURNING value",
            [],
            |row| row.get(0),
        )
    }

    /// Commit before acknowledging. A retained digest also recognizes a
    /// retransmission after the payload has been handed off and released.
    pub fn accept(&self, frame: &[u8]) -> io::Result<()> {
        let key = id(frame)?;
        let digest = Sha256::digest(frame);
        let inserted = self
            .0
            .execute(
                "INSERT INTO records(id,digest,frame) VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",
                params![key, &digest[..], frame],
            )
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

    pub fn oldest(&self) -> rusqlite::Result<Option<Vec<u8>>> {
        self.0
            .query_row(
                "SELECT frame FROM records WHERE frame IS NOT NULL ORDER BY sequence LIMIT 1",
                [],
                |row| row.get(0),
            )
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
            let frame: Vec<u8> = row.get(0)?;
            if matches(&frame) {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    /// A failed send, invalid ACK, or lost connection leaves the row pending.
    /// Only the matching durable acceptance lets this node discard its bytes.
    pub fn forward_one(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        Ok(self.forward_controlled(peer, timeout, None)?.0)
    }

    /// Forward one frame and return an optional post-acceptance pause for this neighbor.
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
    pub fn forward_measured(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
    ) -> io::Result<(Option<usize>, Duration)> {
        let Some(frame) = self.oldest().map_err(io::Error::other)? else {
            return Ok((None, Duration::ZERO));
        };
        let key = id(&frame)?;
        let tcp = TcpStream::connect_timeout(&peer, timeout)?;
        let mut link = StcpConnection::new(tcp, MAX_FRAME, timeout)?;
        link.send(&frame)?;
        let reply = link.receive_bounded(20)?;
        if reply.strip_prefix(ACK) != Some(key) {
            return Err(invalid("incorrect custody ACK"));
        }
        self.0
            .execute("UPDATE records SET frame=NULL WHERE id=?", [key])
            .map_err(io::Error::other)?;
        let delay = if let Some(p) = policy {
            match link.receive_bounded(256) {
                Ok(wire) if wire.len() <= 256 => p.delay(&wire, key).unwrap_or_default(),
                _ => Duration::ZERO,
            }
        } else {
            Duration::ZERO
        };
        Ok((Some(frame.len() - ID_BYTES), delay))
    }

    /// Release a pending frame after local delivery, retaining its replay record.
    pub fn release_local(&self, frame: &[u8]) -> io::Result<()> {
        self.0
            .execute(
                "UPDATE records SET frame=NULL WHERE id=? AND frame=?",
                params![id(frame)?, frame],
            )
            .map_err(io::Error::other)?;
        Ok(())
    }

    /// Atomically queue a generated report and release the subject payload.
    pub fn replace_with_report(&self, subject: &[u8], report: &[u8]) -> io::Result<()> {
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        self.accept(report)?;
        self.release_local(subject)?;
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
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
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
        id(reply)?;
        let expires_ms = now_ms
            .checked_add(crate::custody::ACCEPTANCE_LIFETIME_MS)
            .and_then(|value| i64::try_from(value).ok())
            .ok_or_else(|| invalid("custody reply expiration exceeds database range"))?;
        if accepted {
            self.accept(subject)?;
        } else if self.receipt_time_ms(subject)?.is_some() {
            // An expired retry must not reverse an earlier acceptance.
            return Ok(());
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

    /// Atomically accept transit custody, stage the upstream signal, and queue forwarding.
    /// The inbound replay row keeps its original receipt time after the handoff.
    pub fn stage_transit_custody(
        &self,
        frame: &[u8],
        reply: Option<&[u8]>,
        custody_id: &[u8; ID_BYTES],
        now_ms: u64,
    ) -> io::Result<()> {
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        let already_admitted = self.receipt_time_ms(frame)?.is_some();
        if let Some(reply) = reply {
            self.stage_custody_disposition_in_transaction(frame, reply, custody_id, now_ms, true)?;
        } else {
            self.accept(frame)?;
        }
        if !already_admitted {
            self.0
                .execute("INSERT INTO report_handoff(frame) VALUES (?)", [frame])
                .map_err(io::Error::other)?;
            self.release_local(frame)?;
        }
        tx.commit().map_err(io::Error::other)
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
        let item: Option<(i64, Vec<u8>)> = self
            .0
            .query_row(
                "SELECT sequence, frame FROM report_handoff ORDER BY sequence LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(io::Error::other)?;
        if let Some((sequence, frame)) = item {
            let transaction = output.0.unchecked_transaction().map_err(io::Error::other)?;
            output.accept(&frame)?;
            if let Some(received) = self.receipt_time_ms(&frame)? {
                transaction
                    .execute(
                        "UPDATE receipt_times SET dtn_ms=MIN(dtn_ms, ?) WHERE id=?",
                        params![received, id(&frame)?],
                    )
                    .map_err(io::Error::other)?;
            }
            transaction.commit().map_err(io::Error::other)?;
            self.0
                .execute("DELETE FROM report_handoff WHERE sequence=?", [sequence])
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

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

    /// Commit a complete host frame before sending its custody ACK.
    fn receive_and_acknowledge(
        &self,
        stream: TcpStream,
        timeout: Duration,
        observe: impl FnOnce(usize, bool),
    ) -> io::Result<(StcpConnection, Vec<u8>)> {
        let mut link = StcpConnection::new(stream, MAX_FRAME, timeout)?;
        let frame = link.receive()?;
        let key = id(&frame)?;
        let result = self.accept(&frame);
        observe(frame.len() - ID_BYTES, result.is_ok());
        result?;
        link.send(&[ACK, key].concat())?;
        Ok((link, frame))
    }

    /// Commit and ACK first, then evaluate logical pending storage and the ingress meter.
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
