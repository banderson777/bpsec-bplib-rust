//! Storage budgets and bounded, opt-in reclamation of duplicate history.
use super::Store;
use rusqlite::{Connection, Result};
use std::num::NonZeroU32;

/// Per database. None preserves existing behavior. The replay interval must
/// exceed every supported late retransmission, outage and clock uncertainty.
#[derive(Clone, Copy, Default)]
pub struct StoragePolicy {
    /// Limit the main SQLite image in pages. Budget additional space for the WAL and shared memory.
    pub max_pages: Option<NonZeroU32>,
    /// Seconds to retain released identities for deduplication. None disables pruning.
    pub replay_seconds: Option<NonZeroU32>,
}

impl StoragePolicy {
    /// Parse once per connection. Never turn invalid input into an unlimited store.
    pub(super) fn from_environment() -> Result<Self> {
        /// Treat absence as unconfigured. Reject non-Unicode, zero and overflowing values.
        fn read(name: &str) -> Result<Option<NonZeroU32>> {
            std::env::var_os(name)
                .map(|v| {
                    v.to_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| rusqlite::Error::InvalidParameterName(name.into()))
                })
                .transpose()
        }
        Ok(Self {
            max_pages: read("RUST_BPNODE_DB_MAX_PAGES")?,
            replay_seconds: read("RUST_BPNODE_REPLAY_SECONDS")?,
        })
    }

    /// Enforce the SQLite main-image limit before schema creation or migration.
    /// SQLite clamps requests below the current size; reject that configuration.
    pub(super) fn limit_pages(self, db: &Connection) -> Result<()> {
        if let Some(limit) = self.max_pages {
            let actual: u32 =
                db.query_row(&format!("PRAGMA max_page_count={limit}"), [], |r| r.get(0))?;
            if actual != limit.get() {
                return Err(rusqlite::Error::InvalidParameterName(
                    "unsupported DB page limit or existing database too large".into(),
                ));
            }
        }
        Ok(())
    }

    /// Date releases, not receipts: an outage before delivery cannot consume
    /// duplicate protection. Migrate previously released IDs with a full grace
    /// period in one transaction. Keep recording dates even on a later rollback
    /// to indefinite retention. Only opted-in connections install the reaper.
    pub(super) fn install(self, db: &Connection) -> Result<()> {
        let installed: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='replay_release')",
            [],
            |row|row.get(0),
        )?;
        if !installed && self.replay_seconds.is_some() {
            let tx =
                rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch("
                CREATE TABLE IF NOT EXISTS replay_release(id BLOB PRIMARY KEY, released INTEGER NOT NULL, transit INTEGER NOT NULL) WITHOUT ROWID;
                CREATE INDEX IF NOT EXISTS replay_time ON replay_release(transit,released);
                CREATE INDEX IF NOT EXISTS reply_time ON custody_reply_windows(expires_ms);
                CREATE TRIGGER IF NOT EXISTS date_release AFTER UPDATE OF frame ON records
                WHEN OLD.frame IS NOT NULL AND NEW.frame IS NULL BEGIN
                    INSERT INTO replay_release VALUES(NEW.id,unixepoch(),
                        EXISTS(SELECT 1 FROM transit_sequence_assignments WHERE id=NEW.id)
                        OR EXISTS(SELECT 1 FROM transit_custody_fingerprints WHERE id=NEW.id));
                END;
                CREATE TRIGGER IF NOT EXISTS forget_replay AFTER DELETE ON records
                WHEN OLD.frame IS NULL BEGIN
                    DELETE FROM replay_release WHERE id=OLD.id;
                    DELETE FROM receipt_times WHERE id=OLD.id;
                    DELETE FROM transit_custody_fingerprints WHERE id=OLD.id;
                    DELETE FROM transit_sequence_assignments WHERE id=OLD.id;
                END;
                INSERT OR IGNORE INTO replay_release SELECT id, unixepoch(),
                    EXISTS(SELECT 1 FROM transit_sequence_assignments t WHERE t.id=records.id)
                    OR EXISTS(SELECT 1 FROM transit_custody_fingerprints f WHERE f.id=records.id)
                    FROM records WHERE frame IS NULL;
            ")?;
            tx.commit()?;
        }
        if installed || self.replay_seconds.is_some() {
            // Transit admission stores its only payload in report_handoff.
            // Its inbox record starts released, so date_release (an UPDATE
            // trigger) never fires. Mirror its classification even after a
            // switch to indefinite retention. A connection-local trigger
            // also covers existing queues without changing their schema.
            db.execute_batch(
                "CREATE TEMP TRIGGER date_transit_insert AFTER INSERT ON main.records
                 WHEN NEW.frame IS NULL BEGIN
                    INSERT INTO replay_release VALUES(NEW.id,unixepoch(),
                        EXISTS(SELECT 1 FROM transit_sequence_assignments WHERE id=NEW.id)
                        OR EXISTS(SELECT 1 FROM transit_custody_fingerprints WHERE id=NEW.id));
                 END;",
            )?;
        }
        let Some(seconds) = self.replay_seconds else {
            return Ok(());
        };
        // The admission and reclamation share a writer transaction. Never
        // reclaim a transit identity here: its outbox may still own custody.
        // Reclaim before allocating the new payload, even at the page ceiling.
        // Preserve the top rowid for dispatch and the incoming ID for conflict checks.
        db.execute_batch(&format!(
            "CREATE TEMP TRIGGER reap_replay BEFORE INSERT ON main.records
            WHEN NOT EXISTS(SELECT 1 FROM report_handoff)
            BEGIN
                DELETE FROM records WHERE frame IS NULL
                    AND sequence < (SELECT MAX(sequence) FROM records) AND id IN (
                    SELECT r.id FROM replay_release r
                    WHERE transit=0 AND r.id<>NEW.id AND released < unixepoch()-{seconds}
                    AND NOT EXISTS(SELECT 1 FROM transit_sequence_assignments t WHERE t.id=r.id)
                    AND NOT EXISTS(SELECT 1 FROM transit_custody_fingerprints f WHERE f.id=r.id)
                    AND NOT EXISTS(SELECT 1 FROM pending_acceptances a WHERE a.id=r.id)
                    ORDER BY released LIMIT 64);
            END;"
        ))?;
        Ok(())
    }
}

impl Store {
    /// Called by the single native handoff owner. Forget transit history only
    /// after the companion outbox has forgotten the same ID. Retain the largest
    /// assigned BSN as the durable high-water mark, including on old databases.
    /// Keep the newest queue row too: dispatch slots hold SQLite sequence IDs.
    pub fn prune_transit_history(&self, output: &Store) -> Result<usize> {
        let Some(seconds) = self.1.replay_seconds else {
            return Ok(0);
        };
        let tx = rusqlite::Transaction::new_unchecked(
            &self.0,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let mut removed = 0;
        {
            let mut candidates = tx.prepare_cached("SELECT r.id FROM replay_release r
                JOIN transit_sequence_assignments t ON t.id=r.id
                WHERE r.transit=1 AND r.released < unixepoch()-? AND t.number < (SELECT MAX(number) FROM transit_sequence_assignments)
                AND NOT EXISTS(SELECT 1 FROM report_handoff)
                AND NOT EXISTS(SELECT 1 FROM pending_acceptances a WHERE a.id=r.id)
                ORDER BY r.released LIMIT 64")?;
            let ids = candidates
                .query_map([seconds.get()], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>>>()?;
            for id in ids {
                let held: bool = output
                    .0
                    .prepare_cached("SELECT EXISTS(SELECT 1 FROM records WHERE id=?)")?
                    .query_row([&id], |r| r.get(0))?;
                if held {
                    // Rotate a blocked candidate behind other eligible rows.
                    tx.execute(
                        "UPDATE replay_release SET released=unixepoch() WHERE id=?",
                        [&id],
                    )?;
                } else {
                    removed += tx.execute(
                        "DELETE FROM records WHERE frame IS NULL AND id=?
                        AND sequence < (SELECT MAX(sequence) FROM records)",
                        [&id],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(removed)
    }
}
