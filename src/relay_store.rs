//! Durable forwarding records for the keyless legacy-lab relay.

use crate::custody::{confirms_acceptance_at, CustodySignal, CustodyTransfer};
use crate::{
    bpsec::{matches_custody_retry, replace_custody},
    bundle::Bundle,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const HEADER: usize = 68;
use crate::bundle::CCSDS_BUNDLE_LIMIT as LIMIT;
type ExpiredRecord = (CustodyTransfer, CustodyTransfer, Option<Vec<u8>>);

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A durably stored forwarding decision and its protected bundle.
#[derive(Debug, PartialEq, Eq)]
pub struct RelayRecord {
    /// Original offer to acknowledge when durable acceptance succeeds.
    pub upstream: CustodyTransfer,
    /// Replacement custody identity used to match the next custodian’s signal.
    pub downstream: CustodyTransfer,
    /// Serialized outbound bundle with its replacement custody block.
    pub wire: Vec<u8>,
}

/// A private per-run directory of immutable pending custody records.
/// Callers serialize operation and keep records until downstream acceptance.
pub struct RelayStore {
    directory: PathBuf,
    max_records: Option<std::num::NonZeroUsize>,
}

/// Open a directory for metadata flushes. Windows requires a directory
/// handle with write access for FlushFileBuffers.
fn open_directory(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.write(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    options.open(path)
}

/// Flush a directory after publishing a custody record or source artifact.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    open_directory(path)?.sync_all()
}

/// Publish a flushed temporary file in the same directory without overwriting
/// an existing record. On success the temporary name is gone.
#[cfg(not(windows))]
pub fn publish_new(temporary: &Path, path: &Path) -> io::Result<()> {
    fs::hard_link(temporary, path)?;
    fs::remove_file(temporary)
}

// Make a new stored bundle visible under its final identity.
#[cfg(windows)]
pub fn publish_new(temporary: &Path, path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
    // Prepare a fixture with a multi-byte field.
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        name.push(0);
        Ok(name)
    }
    let from = wide(temporary)?;
    let to = wide(path)?;
    // SAFETY: Both NUL-terminated paths remain alive for the synchronous call.
    // No REPLACE_EXISTING or COPY_ALLOWED flags. Hard links can be unavailable.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl RelayStore {
    /// Opens or creates a queue and syncs its parent directory.
    pub fn open(directory: &Path) -> io::Result<Self> {
        let limit = std::env::var_os("RUST_BPSEC_RELAY_MAX_RECORDS")
            .map(|value| {
                value
                    .to_str()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| invalid_data("invalid RUST_BPSEC_RELAY_MAX_RECORDS"))
            })
            .transpose()?;
        Self::open_with_limit(directory, limit)
    }

    /// Bound a serialized lab relay by distinct forwarding decisions. Terminal
    /// states still count: their ordinals and replay data cannot be discarded.
    pub fn open_with_limit(
        directory: &Path,
        max_records: Option<std::num::NonZeroUsize>,
    ) -> io::Result<Self> {
        let parent = directory
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match fs::create_dir(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && directory.is_dir() => (),
            Err(error) => return Err(error),
        }
        sync_directory(parent)?;
        Ok(Self {
            directory: directory.to_owned(),
            max_records,
        })
    }

    // Enforce the store limit before accepting more bytes.
    fn check_capacity(&self) -> io::Result<()> {
        // Exact retries bypass admission. Count crash-interrupted pairs
        // conservatively until the normal recovery pass reconciles them.
        if let Some(limit) = self.max_records {
            let mut used = 0;
            for entry in fs::read_dir(&self.directory)? {
                if matches!(
                    entry?.path().extension().and_then(|e| e.to_str()),
                    Some("pending" | "accepted" | "expired")
                ) {
                    used += 1;
                    if used >= limit.get() {
                        return Err(io::Error::other("relay record limit reached"));
                    }
                }
            }
        }
        Ok(())
    }
    /// Rewrites and persists a protected bundle before returning custody metadata.
    /// Exact retries return the existing record. Conflicts leave it intact.
    pub fn accept(&self, wire: &[u8], downstream: CustodyTransfer) -> io::Result<RelayRecord> {
        let (upstream, wire) = replace_custody(wire, downstream).map_err(invalid_data)?;
        let record = RelayRecord {
            upstream,
            downstream,
            wire,
        };
        let path = self.directory.join(record_name(upstream));
        let bytes = encode_record(&record);
        if self.matches_expiration(&path.with_extension("expired"), &record)? {
            return Err(invalid_data("relay custody record has expired"));
        }
        if read_matching(&path.with_extension("accepted"), &bytes)? {
            sync_directory(&self.directory)?;
            return Ok(record);
        }
        match fs::read(&path) {
            Ok(existing) if existing == bytes => (),
            Ok(_) => return Err(invalid_data("conflicting relay custody record")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.check_capacity()?;
                self.publish(&path, &bytes, false)?;
            }
            Err(error) => return Err(error),
        }
        sync_directory(&self.directory)?;
        Ok(record)
    }

    /// Locate a compatible retransmission by its upstream custody identity.
    /// Return the original assignment and whether downstream already accepted it.
    /// A conflicting wire bundle is rejected before it can consume another ordinal.
    pub fn find_retry(
        &self,
        wire: &[u8],
        candidate: CustodyTransfer,
    ) -> io::Result<Option<(RelayRecord, bool)>> {
        let (upstream, _) = replace_custody(wire, candidate).map_err(invalid_data)?;
        let path = self.directory.join(record_name(upstream));
        for (path, accepted) in [(path.with_extension("accepted"), true), (path, false)] {
            let bytes = match fs::read(path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let record = decode_record(&bytes)?;
            let (original, rewritten) =
                replace_custody(wire, record.downstream).map_err(invalid_data)?;
            if original != record.upstream
                || !matches_custody_retry(&record.wire, &rewritten, accepted)
                    .map_err(invalid_data)?
            {
                return Err(invalid_data("conflicting relay custody retransmission"));
            }
            return Ok(Some((record, accepted)));
        }
        Ok(None)
    }

    /// Durably records matched downstream acceptance.
    ///
    /// The caller must validate the CCS envelope and trust the contact first.
    /// Returns false for refusal, conflicting dispositions, or an unrelated sequence.
    /// Accepted records retain the wire bytes for duplicate detection.
    pub fn acknowledge(&self, record: &RelayRecord, signals: &[CustodySignal]) -> io::Result<bool> {
        let destination = if record.downstream.sequence_id == 0 {
            crate::bpsec::protected_custody_metadata(&record.wire)
                .ok()
                .map(|b| b.destination)
        } else {
            None
        };
        if !confirms_acceptance_at(signals, record.downstream, destination) {
            return Ok(false);
        }
        let pending = self.directory.join(record_name(record.upstream));
        let accepted = pending.with_extension("accepted");
        let expected = encode_record(record);
        if self.matches_expiration(&pending.with_extension("expired"), record)? {
            return Err(invalid_data("relay custody record has expired"));
        }
        if !read_matching(&accepted, &expected)? {
            self.require_pending(&pending, &expected)?;
            #[cfg(not(windows))]
            fs::hard_link(&pending, &accepted)?;
            #[cfg(windows)]
            self.publish(&accepted, &expected, false)?;
        }
        self.remove_pending(&pending)?;
        Ok(true)
    }

    /// Persists expiration metadata before releasing the stored bundle bytes.
    pub fn expire(&self, record: &RelayRecord) -> io::Result<()> {
        self.expire_with_report(record, None)
    }

    /// Commits a generated deletion report in the same record as expiration.
    /// A retry preserves the first committed report and its timestamp.
    pub fn expire_with_report(
        &self,
        record: &RelayRecord,
        report: Option<&[u8]>,
    ) -> io::Result<()> {
        let pending = self.directory.join(record_name(record.upstream));
        let expired = pending.with_extension("expired");
        let expected = encode_record(record);
        if read_matching(&pending.with_extension("accepted"), &expected)? {
            return Err(invalid_data("relay custody record was already accepted"));
        }
        if !self.matches_expiration(&expired, record)? {
            self.require_pending(&pending, &expected)?;
            let mut bytes = expiration_metadata(&expected).to_vec();
            if let Some(report) = report {
                validate_report(report)?;
                bytes.extend_from_slice(report);
            }
            self.publish(&expired, &bytes, false)?;
        }
        self.remove_pending(&pending)
    }

    /// Writes and syncs a complete record before publishing its final name.
    /// Replacement is reserved for migration of existing expiration records.
    fn publish(&self, path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = self
            .directory
            .join(format!(".{}-{sequence}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            if replace {
                fs::rename(&temporary, path)
            } else {
                publish_new(&temporary, path)
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Requires the matching pending record before publishing a new terminal state.
    fn require_pending(&self, pending: &Path, expected: &[u8]) -> io::Result<()> {
        if !read_matching(pending, expected)? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "relay custody record is missing",
            ));
        }
        Ok(())
    }

    /// Syncs the terminal name before unlinking pending, then syncs the removal.
    fn remove_pending(&self, pending: &Path) -> io::Result<()> {
        let directory = open_directory(&self.directory)?;
        directory.sync_all()?;
        match fs::remove_file(pending) {
            Ok(()) => directory.sync_all(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Checks the terminal record and upgrades the old full-wire format.
    fn matches_expiration(&self, path: &Path, record: &RelayRecord) -> io::Result<bool> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let expected = encode_record(record);
        if bytes == expected {
            self.publish(path, &expiration_metadata(&bytes), true)?;
        } else if !bytes.starts_with(&expiration_metadata(&expected)) {
            return Err(invalid_data("conflicting relay custody record"));
        }
        if bytes.starts_with(b"RLYE") {
            decode_expiration(&bytes)?;
        }
        Ok(true)
    }

    /// Retrieves an expiration report, if one was persisted for this custody ID.
    pub fn expiration_report(&self, upstream: CustodyTransfer) -> io::Result<Option<Vec<u8>>> {
        let path = self
            .directory
            .join(record_name(upstream))
            .with_extension("expired");
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if bytes.starts_with(b"RLY1") && decode_record(&bytes)?.upstream == upstream {
            return Ok(None);
        }
        let (stored, _) = decode_expiration(&bytes)?;
        if stored != upstream {
            return Err(invalid_data("relay record filename mismatch"));
        }
        Ok((bytes.len() > HEADER).then(|| bytes[HEADER..].to_vec()))
    }

    /// Returns the staged file's modification time for a pending bundle.
    /// The lab relay uses it as its persisted residence-time reference.
    pub fn staged_at(&self, record: &RelayRecord) -> io::Result<std::time::SystemTime> {
        fs::metadata(self.directory.join(record_name(record.upstream)))?.modified()
    }

    /// Loads pending records after restart. In-progress temporary files are ignored.
    /// A corrupt committed record stops recovery rather than being silently skipped.
    pub fn pending(&self) -> io::Result<Vec<RelayRecord>> {
        self.load("pending", |record| record)
    }

    /// Sum pending wire bytes for Pause decisions without retaining the
    /// backlog or sorting it. Apply the same validation and interrupted
    /// terminal-state cleanup as restart recovery, even during an outage.
    #[cfg(feature = "pause")]
    pub fn pending_wire_bytes(&self) -> io::Result<u64> {
        let mut total = 0u64;
        self.visit_records("pending", |record| {
            total = total
                .checked_add(record.wire.len() as u64)
                .ok_or_else(|| invalid_data("pending byte count overflow"))?;
            Ok(())
        })?;
        Ok(total)
    }

    /// Loads durably accepted records for sequence recovery and deduplication.
    pub fn accepted(&self) -> io::Result<Vec<RelayRecord>> {
        self.load("accepted", |record| record)
    }

    /// Validate accepted records one at a time and retain only their sequence numbers.
    pub fn accepted_sequences(&self) -> io::Result<Vec<u64>> {
        self.load("accepted", |record| record.downstream.sequence_number)
    }

    /// Recovers assigned downstream sequences and compacts legacy expired records.
    pub fn expired(&self) -> io::Result<Vec<CustodyTransfer>> {
        Ok(self
            .load_expired()?
            .into_iter()
            .map(|(_, downstream, _)| downstream)
            .collect())
    }

    /// Recovers queued reports in assigned sequence order.
    pub fn pending_expiration_reports(&self) -> io::Result<Vec<(CustodyTransfer, Vec<u8>)>> {
        Ok(self
            .load_expired()?
            .into_iter()
            .filter_map(|(upstream, _, report)| report.map(|wire| (upstream, wire)))
            .collect())
    }

    /// Removes the exact report after its transfer is acknowledged or it expires.
    /// The terminal custody metadata survives and continues to suppress retries.
    pub fn retire_expiration_report(
        &self,
        upstream: CustodyTransfer,
        report: &[u8],
    ) -> io::Result<()> {
        let path = self
            .directory
            .join(record_name(upstream))
            .with_extension("expired");
        let bytes = fs::read(&path)?;
        let (stored, _) = decode_expiration(&bytes)?;
        if stored != upstream || &bytes[HEADER..] != report {
            return Err(invalid_data("expiration report changed before retirement"));
        }
        self.publish(&path, &bytes[..HEADER], true)?;
        sync_directory(&self.directory)
    }

    /// Loads validated terminal records and migrates legacy full-wire records.
    fn load_expired(&self) -> io::Result<Vec<ExpiredRecord>> {
        let mut transfers = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            if path.extension().is_none_or(|ext| ext != "expired") {
                continue;
            }
            let bytes = fs::read(&path)?;
            let (upstream, downstream) = if bytes.starts_with(b"RLY1") {
                let record = decode_record(&bytes)?;
                (record.upstream, record.downstream)
            } else {
                decode_expiration(&bytes)?
            };
            let expected = PathBuf::from(record_name(upstream)).with_extension("expired");
            if path.file_name() != expected.file_name() {
                return Err(invalid_data("relay record filename mismatch"));
            }
            if bytes.starts_with(b"RLY1") {
                self.publish(&path, &expiration_metadata(&bytes), true)?;
            }
            let report = (bytes.starts_with(b"RLYE") && bytes.len() > HEADER)
                .then(|| bytes[HEADER..].to_vec());
            transfers.push((upstream, downstream, report));
        }
        sync_directory(&self.directory)?;
        transfers.sort_by_key(|(_, transfer, _)| transfer.sequence_number);
        Ok(transfers)
    }

    /// Collect projected recovery data in downstream sequence order.
    fn load<T>(&self, extension: &str, project: impl Fn(RelayRecord) -> T) -> io::Result<Vec<T>> {
        let mut records = Vec::new();
        self.visit_records(extension, |record| {
            records.push((record.downstream.sequence_number, project(record)));
            Ok(())
        })?;
        records.sort_by_key(|(sequence, _)| *sequence);
        Ok(records.into_iter().map(|(_, value)| value).collect())
    }

    /// Validate a single state one record at a time, resolving interrupted
    /// cleanup before visiting each record. Directory order is unspecified.
    fn visit_records(
        &self,
        extension: &str,
        mut visit: impl FnMut(RelayRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if entry.path().extension().is_none_or(|ext| ext != extension) {
                continue;
            }
            let path = entry.path();
            let bytes = fs::read(&path)?;
            let record = decode_record(&bytes)?;
            let expected = PathBuf::from(record_name(record.upstream)).with_extension(extension);
            if path.file_name() != expected.file_name() {
                return Err(invalid_data("relay record filename mismatch"));
            }
            if extension == "pending" {
                if self.matches_expiration(&path.with_extension("expired"), &record)? {
                    self.remove_pending(&path)?;
                    continue;
                }
                if read_matching(&path.with_extension("accepted"), &bytes)? {
                    continue;
                }
            }
            visit(record)?;
        }
        Ok(())
    }
}

/// Tests for an exact immutable record, rejecting a conflicting copy.
fn read_matching(path: &Path, expected: &[u8]) -> io::Result<bool> {
    match fs::read(path) {
        Ok(bytes) if bytes == expected => Ok(true),
        Ok(_) => Err(invalid_data("conflicting relay custody record")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Names a pending record from the upstream custodian and contact sequence.
fn record_name(upstream: CustodyTransfer) -> String {
    format!(
        "{}-{}-{}-{}.pending",
        upstream.admin.0, upstream.admin.1, upstream.sequence_id, upstream.sequence_number
    )
}

/// Stores a version tag, both custody tuples, and the forwarded wire bytes.
fn encode_record(record: &RelayRecord) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER + record.wire.len());
    bytes.extend(b"RLY1");
    for transfer in [record.upstream, record.downstream] {
        for value in [
            transfer.sequence_id,
            transfer.sequence_number,
            transfer.admin.0,
            transfer.admin.1,
        ] {
            bytes.extend(value.to_be_bytes());
        }
    }
    bytes.extend(&record.wire);
    bytes
}

/// Recovers a record and checks that its wire bundle matches the downstream tuple.
fn decode_record(bytes: &[u8]) -> io::Result<RelayRecord> {
    if !(HEADER + 1..=HEADER + LIMIT).contains(&bytes.len()) || &bytes[..4] != b"RLY1" {
        return Err(invalid_data("invalid relay record header or length"));
    }
    let (upstream, downstream) = decode_transfers(bytes);
    let wire = &bytes[HEADER..];
    if replace_custody(wire, downstream).map_err(invalid_data)?.0 != downstream {
        return Err(invalid_data("relay record custody metadata mismatch"));
    }
    Ok(RelayRecord {
        upstream,
        downstream,
        wire: wire.to_vec(),
    })
}

/// Encodes only the custody tuples from a validated full relay record.
fn expiration_metadata(bytes: &[u8]) -> [u8; HEADER] {
    let mut metadata = [0; HEADER];
    metadata[..4].copy_from_slice(b"RLYE");
    metadata[4..].copy_from_slice(&bytes[4..HEADER]);
    metadata
}

/// Validates compact expiration metadata and its optional administrative bundle.
fn decode_expiration(bytes: &[u8]) -> io::Result<(CustodyTransfer, CustodyTransfer)> {
    if bytes.len() < HEADER || !bytes.starts_with(b"RLYE") {
        return Err(invalid_data("invalid expiration record header or length"));
    }
    validate_report(&bytes[HEADER..])?;
    Ok(decode_transfers(bytes))
}

/// Validates the optional report's bundle envelope and administrative record type.
fn validate_report(report: &[u8]) -> io::Result<()> {
    if report.is_empty() {
        return Ok(());
    }
    if report.len() > LIMIT {
        return Err(invalid_data("expiration report exceeds lab limit"));
    }
    let bundle = Bundle::decode_legacy_admin(report).map_err(invalid_data)?;
    if !bundle.payload.starts_with(&[0x82, 1]) {
        return Err(invalid_data("expiration report requires a status record"));
    }
    Ok(())
}

/// Reads both custody tuples after the caller has validated the header length.
fn decode_transfers(bytes: &[u8]) -> (CustodyTransfer, CustodyTransfer) {
    use crate::bundle::Ipn;
    let transfer = |offset| {
        let value = |index| u64::from_be_bytes(bytes[index..index + 8].try_into().unwrap());
        CustodyTransfer {
            sequence_id: value(offset),
            sequence_number: value(offset + 8),
            admin: Ipn(value(offset + 16), value(offset + 24)),
        }
    };
    (transfer(4), transfer(36))
}

/// Converts a wire or record validation error to an I/O error.
fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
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
    use crate::bundle::Ipn;
    // Own the temporary directory used for store tests.
    struct Dir(PathBuf);
    impl Drop for Dir {
        // Release owned resources when the value leaves scope.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    // Prepare the isolated store and initial test state.
    fn setup() -> (Dir, RelayStore, Vec<u8>, CustodyTransfer) {
        let path = std::env::temp_dir().join(format!(
            "relay-state-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let store = RelayStore::open_with_limit(&path, std::num::NonZeroUsize::new(2)).unwrap();
        let source =
            Bundle::decode_legacy_lab(include_bytes!("../tests/fixtures/legacy-bpnode-data.cbor"))
                .unwrap();
        let wire = crate::bpsec::protect(
            &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
            &source.encode_with_custody(7, 3, Ipn(20, 0)),
        )
        .unwrap();
        (
            Dir(path),
            store,
            wire,
            CustodyTransfer {
                sequence_id: 99,
                sequence_number: 4,
                admin: Ipn(30, 0),
            },
        )
    }
    // Construct a custody acceptance for the specified offer.
    fn acceptance(id: u64) -> CustodySignal {
        CustodySignal {
            sequence_id: id,
            destination: if id == 0 { Some(Ipn(50, 1)) } else { None },
            accepted: true,
            ranges: std::iter::once(4..=4).collect(),
        }
    }
    // [T491] Preserve terminal relay outcomes after restart.
    #[test]
    fn terminal_states_survive_restart() {
        for accepted in [true, false] {
            let (dir, store, wire, ct) = setup();
            let rec = store.accept(&wire, ct).unwrap();
            let sig = [acceptance(99)];
            if accepted {
                assert!(store.acknowledge(&rec, &sig).unwrap());
            } else {
                store.expire(&rec).unwrap();
            }
            drop(store);
            let next = RelayStore::open(&dir.0).unwrap();
            assert!(next.pending().unwrap().is_empty());
            if accepted {
                assert!(next.expire(&rec).is_err());
                assert_eq!(next.accepted().unwrap(), [rec]);
            } else {
                assert!(next.acknowledge(&rec, &sig).is_err());
                assert_eq!(next.expired().unwrap(), [ct]);
            }
        }
    }
    // [T490] Preserve expiration and identity through legacy compaction.
    #[test]
    fn legacy_expiration_compaction_and_identity() {
        let (dir, store, wire, ct) = setup();
        let rec = store.accept(&wire, ct).unwrap();
        let up = rec.upstream;
        let pending = dir.0.join(record_name(up));
        let expired = pending.with_extension("expired");
        assert!(store.expiration_report(up).unwrap().is_none());
        fs::rename(&pending, &expired).unwrap();
        assert!(store.expiration_report(up).unwrap().is_none());
        assert_eq!(store.expired().unwrap(), [ct]);
        let meta = fs::read(&expired).unwrap();
        assert_eq!(meta.len(), HEADER);
        assert_eq!(&meta[..4], b"RLYE");
        assert!(store.retire_expiration_report(up, b"other").is_err());
        let other = CustodyTransfer {
            sequence_number: up.sequence_number + 1,
            ..up
        };
        let wrong = dir.0.join(record_name(other)).with_extension("expired");
        fs::write(&wrong, &meta).unwrap();
        assert!(store.expiration_report(other).is_err());
        assert!(store.retire_expiration_report(other, &[]).is_err());
        assert!(store.expired().is_err());
        fs::write(&wrong, encode_record(&rec)).unwrap();
        assert!(store.expiration_report(other).is_err());
        fs::write(&expired, b"stale").unwrap();
        assert!(store.matches_expiration(&expired, &rec).is_err());
        assert!(store
            .require_pending(&pending, &encode_record(&rec))
            .is_err());
    }
    // [T489] Enforce journal identity and file bounds.
    #[test]
    fn journal_identity_and_file_boundaries() {
        let (dir, store, wire, ct) = setup();
        let stray = dir.0.join("other.tmp");
        fs::write(&stray, b"other").unwrap();
        assert!(RelayStore::open(&stray).is_err());
        assert!(RelayStore::open(&stray.join("child")).is_err());
        let rec = store.accept(&wire, ct).unwrap();
        store.check_capacity().unwrap();
        let pending = dir.0.join(record_name(rec.upstream));
        let bytes = encode_record(&rec);
        let mut damaged = bytes.clone();
        damaged[0] = 0;
        assert!(decode_record(&damaged).is_err());
        assert!(decode_expiration(&damaged).is_err());
        assert!(decode_expiration(b"RLYE").is_err());
        damaged = bytes.clone();
        damaged[43] ^= 1;
        assert!(decode_record(&damaged).is_err());
        damaged = bytes.clone();
        damaged[11] ^= 1;
        fs::write(&pending, &damaged).unwrap();
        assert!(store.pending().is_err());
        assert!(store.find_retry(&wire, ct).is_err());
        assert!(read_matching(&pending, &bytes).is_err());
        fs::remove_file(&pending).unwrap();
        fs::create_dir(&pending).unwrap();
        assert!(store.accept(&wire, ct).is_err());
        assert!(store.find_retry(&wire, ct).is_err());
        assert!(read_matching(&pending, &bytes).is_err());
        assert!(store.remove_pending(&pending).is_err());
        assert!(store.publish(&pending, &bytes, false).is_err());
        assert!(validate_report(&vec![1; LIMIT + 1]).is_err());
        let report = Bundle {
            source: Ipn(10, 0),
            destination: Ipn(50, 0),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 1000,
            payload: &[0x82, 13],
        }
        .encode_admin();
        assert!(validate_report(&report).is_err());
    }
    // [T492] Gate sequence zero on destination acceptance.
    #[test]
    fn zero_sequence_requires_destination_acceptance() {
        let (_dir, store, wire, mut ct) = setup();
        ct.sequence_id = 0;
        let rec = store.accept(&wire, ct).unwrap();
        let mut wrong = acceptance(0);
        wrong.destination = Some(Ipn(51, 1));
        assert!(!store.acknowledge(&rec, &[wrong]).unwrap());
        assert!(store.acknowledge(&rec, &[acceptance(0)]).unwrap());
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
    // [T543] Distinguish absence of expiration evidence from a failed store read.
    #[test]
    fn missing_report_is_distinct_from_failed_read() {
        let mut token = [0u8; 8];
        bpsec_crypto::random(&mut token).unwrap();
        let root =
            std::env::temp_dir().join(format!("relay-expired-{}", u64::from_be_bytes(token)));
        let store = RelayStore::open(&root).unwrap();
        let upstream = CustodyTransfer {
            sequence_id: 1,
            sequence_number: 2,
            admin: crate::bundle::Ipn(20, 0),
        };
        assert!(store.expiration_report(upstream).unwrap().is_none());
        fs::create_dir(root.join(record_name(upstream)).with_extension("expired")).unwrap();
        assert!(store.expiration_report(upstream).is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
