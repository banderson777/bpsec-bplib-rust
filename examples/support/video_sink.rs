//! Bounded reassembly of authenticated native video application records.

use bpsec_bplib_rust::relay_store::sync_directory;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
};

const MAX_SEGMENTS: u32 = 4096;
const MAX_PARTS: u32 = 4096;
const MAX_RECORDS: usize = 16384;
const MAX_BYTES: usize = 64 * 1024 * 1024;

// Track the pieces required to complete one video segment.
#[derive(Default)]
struct Segment {
    count: u32,
    parts: BTreeMap<u32, Vec<u8>>,
}

/// Collects one lab session until its end marker and every declared part arrive.
pub struct VideoSink {
    session: [u8; 16],
    journal: rusqlite::Connection,
    directory: PathBuf,
    output: PathBuf,
    segments: BTreeMap<u32, Segment>,
    total: Option<u32>,
    end_received: bool,
    bytes: usize,
    records: usize,
}

impl VideoSink {
    /// Open the session-specific journal beside the output and replay committed records.
    /// An exclusive SQLite lock serializes recovery, admission and file publication.
    pub fn open(session: [u8; 16], output: &Path) -> io::Result<Self> {
        let mut name = output.as_os_str().to_owned();
        let session_id: String = session.iter().map(|byte| format!("{byte:02x}")).collect();
        name.push(format!(".{session_id}.session"));
        let directory = PathBuf::from(name);
        let builder = &mut std::fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
        sync_parent(&directory)?;
        let journal =
            rusqlite::Connection::open(directory.join("records.db")).map_err(io::Error::other)?;
        journal.execute_batch("PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL;
            BEGIN EXCLUSIVE; CREATE TABLE IF NOT EXISTS records (wire BLOB NOT NULL UNIQUE); COMMIT;")
            .map_err(io::Error::other)?;
        sync_directory(&directory)?;
        let mut sink = Self {
            session,
            journal,
            directory,
            output: output.to_path_buf(),
            segments: BTreeMap::new(),
            total: None,
            end_received: false,
            bytes: 0,
            records: 0,
        };
        // Read one record at a time so replay requires only one extra wire buffer.
        let mut cursor = 0i64;
        loop {
            use rusqlite::OptionalExtension;
            let next = sink
                .journal
                .query_row(
                    "SELECT rowid,wire FROM records WHERE rowid>? ORDER BY rowid LIMIT 1",
                    [cursor],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()
                .map_err(io::Error::other)?;
            let Some((id, wire)) = next else { break };
            sink.admit(&wire)?;
            cursor = id;
        }
        Ok(sink)
    }

    /// Commit each newly admitted record before the caller acknowledges its transfer.
    /// A journal or publication failure ends the contact. Reopening restores committed state.
    pub fn accept(&mut self, record: &[u8]) -> io::Result<bool> {
        let before = (self.records, self.total, self.end_received);
        let complete = self.admit(record)?;
        if before != (self.records, self.total, self.end_received) {
            self.journal
                .execute("INSERT INTO records(wire) VALUES (?)", [record])
                .map_err(io::Error::other)?;
        }
        if complete {
            self.publish()?;
        }
        Ok(complete)
    }

    // Account for one received piece of a segment.
    fn record_part(
        &mut self,
        segment: u32,
        part: u32,
        count: u32,
        total: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let invalid = |why| io::Error::new(io::ErrorKind::InvalidData, why);
        if self
            .total
            .or((total != 0).then_some(total))
            .is_some_and(|limit| segment >= limit)
        {
            return Err(invalid("video segment outside declared range"));
        }
        let entry = self.segments.entry(segment).or_insert_with(|| Segment {
            count,
            ..Segment::default()
        });
        if entry.count != count {
            return Err(invalid("inconsistent video part count"));
        }
        if let Some(previous) = entry.parts.get(&part) {
            if previous != data {
                return Err(invalid("conflicting video retransmission"));
            }
        } else {
            if self.records == MAX_RECORDS || self.bytes + data.len() > MAX_BYTES {
                return Err(invalid("video exceeds in-memory limit"));
            }
            self.bytes += data.len();
            self.records += 1;
            entry.parts.insert(part, data.to_vec());
        }
        Ok(())
    }
    // Check whether the segment can be finalized.
    fn complete(&self) -> bool {
        self.end_received
            && self.total == Some(self.segments.len() as u32)
            && self
                .segments
                .values()
                .all(|segment| segment.parts.len() == segment.count as usize)
    }
    /// Validate and merge one authenticated or replayed application record.
    fn admit(&mut self, record: &[u8]) -> io::Result<bool> {
        let invalid = |why| io::Error::new(io::ErrorKind::InvalidData, why);
        if record.len() < 40 || record[4..20] != self.session {
            return Err(invalid("invalid video record or session"));
        }
        let mut fields = record[20..40]
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_be_bytes);
        let [segment, part, count, total, size] = std::array::from_fn(|_| fields.next().unwrap());
        let data = &record[40..];
        if size as usize != data.len()
            || total > MAX_SEGMENTS
            || (total != 0 && self.total.is_some_and(|known| total != known))
        {
            return Err(invalid("inconsistent video record length or segment total"));
        }
        match &record[..4] {
            b"BPD1" if valid_part(segment, part, count, data) => {
                self.record_part(segment, part, count, total, data)?;
            }
            b"BPE1" if valid_end(total, segment, part, count, data) => {
                self.end_received = true;
            }
            _ => return Err(invalid("unsupported video record")),
        }
        if total != 0 {
            if self
                .segments
                .keys()
                .next_back()
                .is_some_and(|max| *max >= total)
            {
                return Err(invalid("video segment outside declared range"));
            }
            self.total = Some(total);
        }
        Ok(self.complete())
    }

    /// Sync a complete private file and publish it without replacing an existing video.
    /// Matching file identities identify a completed publication retried after a lost ACK.
    fn publish(&self) -> io::Result<()> {
        let staged = self.directory.join("assembled");
        if self.output.try_exists()? {
            if same_file(&staged, &self.output)? {
                return sync_parent(&self.output);
            }
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&staged)?;
        for segment in self.segments.values() {
            for part in segment.parts.values() {
                file.write_all(part)?;
            }
        }
        file.sync_all()?;
        sync_directory(&self.directory)?;
        std::fs::hard_link(&staged, &self.output)?;
        sync_parent(&self.output)
    }
}

// Compare file identity before reusing existing output.
#[cfg(unix)]
fn same_file(staged: &Path, output: &Path) -> io::Result<bool> {
    let a = staged.metadata()?;
    let b = output.metadata()?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

// A replay must refer to the original hard link, even for byte-identical videos.
#[cfg(windows)]
fn same_file(staged: &Path, output: &Path) -> io::Result<bool> {
    use std::{fs::File, mem, os::windows::io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO,
    };

    // Obtain the identity used to correlate incoming data.
    fn identity(file: &File) -> io::Result<(u64, [u8; 16])> {
        let mut info = mem::MaybeUninit::<FILE_ID_INFO>::uninit();
        // SAFETY: The live file owns the handle and FileIdInfo writes one FILE_ID_INFO
        // into the aligned buffer on success.
        let info = unsafe {
            if GetFileInformationByHandleEx(
                file.as_raw_handle() as _,
                FileIdInfo,
                info.as_mut_ptr().cast(),
                mem::size_of::<FILE_ID_INFO>() as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            info.assume_init()
        };
        Ok((info.VolumeSerialNumber, info.FileId.Identifier))
    }

    let a = File::open(staged)?;
    let b = File::open(output)?;
    Ok(identity(&a)? == identity(&b)?)
}

/// Persist a newly created directory entry, including for relative output paths.
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    sync_directory(parent)
}

// Check the end marker against the expected extent.
fn valid_end(total: u32, segment: u32, part: u32, count: u32, data: &[u8]) -> bool {
    total != 0 && segment == total && part == 0 && count == 0 && data.is_empty()
}

// Check the piece bounds against the segment metadata.
fn valid_part(segment: u32, part: u32, count: u32, data: &[u8]) -> bool {
    segment < MAX_SEGMENTS && count != 0 && count <= MAX_PARTS && part < count && !data.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construct a record for the fixed test session.
    fn record(tag: &[u8; 4], fields: [u32; 4], data: &[u8]) -> Vec<u8> {
        let mut wire = tag.to_vec();
        wire.extend([9; 16]);
        for field in fields.into_iter().chain([data.len() as u32]) {
            wire.extend(field.to_be_bytes());
        }
        wire.extend(data);
        wire
    }

    /// Require all parts after an early end marker and preserve ordering.
    #[test]
    fn completes_only_after_missing_parts_arrive() {
        let mut nonce = [0; 8];
        bpsec_crypto::random(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("bp-video-{:x}", u64::from_be_bytes(nonce)));
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        let last = record(b"BPD1", [0, 1, 2, 1], b"DEF");
        let end = record(b"BPE1", [1, 0, 0, 1], b"");
        assert!(!sink.accept(&last).unwrap());
        assert!(!sink.accept(&last).unwrap());
        assert!(!sink.accept(&end).unwrap());
        assert!(!path.exists());
        drop(sink);
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        std::fs::write(sink.directory.join("assembled"), b"partial").unwrap();
        assert!(sink.accept(&record(b"BPD1", [0, 1, 2, 1], b"BAD")).is_err());
        assert!(sink.accept(&record(b"BPD1", [0, 0, 2, 1], b"ABC")).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"ABCDEF");
        drop(sink);
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        assert!(sink.accept(&end).unwrap());
        // A copy has identical bytes but is not the link published by this session.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"ABCDEF").unwrap();
        assert_eq!(
            sink.accept(&end).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let directory = sink.directory.clone();
        drop(sink);
        std::fs::remove_dir_all(directory).unwrap();
        std::fs::remove_file(path).unwrap();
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
    // Update the recorded state for this observation.
    fn record(end: bool, fields: [u32; 4], data: &[u8]) -> Vec<u8> {
        let mut wire = if end { b"BPE1" } else { b"BPD1" }.to_vec();
        wire.extend([9; 16]);
        for field in fields.into_iter().chain([data.len() as u32]) {
            wire.extend(field.to_be_bytes());
        }
        wire.extend(data);
        wire
    }
    // [T534] Enforce video session length part and end constraints.
    #[test]
    fn check_part_and_terminator_fields() {
        let dir = temp();
        let path = dir.join("out");
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        let valid = record(false, [0, 0, 1, 1], b"a");
        for mut bad in [valid[..39].to_vec(), valid.clone()] {
            if bad.len() >= 40 {
                bad[4] = 7;
            }
            assert!(sink.accept(&bad).is_err());
        }
        let mut short = valid.clone();
        short.pop();
        assert!(sink.accept(&short).is_err());
        for f in [
            [MAX_SEGMENTS, 0, 1, 0],
            [0, 0, 0, 1],
            [0, 0, MAX_PARTS + 1, 1],
            [0, 1, 1, 1],
            [0, 0, 1, MAX_SEGMENTS + 1],
            [1, 0, 1, 1],
        ] {
            assert!(sink.accept(&record(false, f, b"a")).is_err());
        }
        assert!(sink.accept(&record(false, [0, 0, 1, 1], b"")).is_err());
        for f in [[0, 0, 0, 0], [0, 0, 0, 1], [1, 1, 0, 1], [1, 0, 1, 1]] {
            assert!(sink.accept(&record(true, f, b"")).is_err());
        }
        assert!(sink.accept(&record(true, [1, 0, 0, 1], b"x")).is_err());
        assert!(!sink.accept(&valid).unwrap());
        assert!(!path.exists());
        assert!(sink.accept(&record(false, [0, 0, 2, 1], b"a")).is_err());
        assert!(sink.accept(&record(true, [2, 0, 0, 2], b"")).is_err());
        assert!(sink.accept(&record(true, [1, 0, 0, 1], b"")).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"a");
        drop(sink);
        std::fs::remove_dir_all(dir).unwrap();
    }
    // [T536] Preserve the committed prefix when a late end marker contradicts a prior segment.
    #[test]
    fn unknown_total_is_rechecked_on_restart() {
        let dir = temp();
        let path = dir.join("out");
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        assert!(!sink.accept(&record(false, [1, 0, 1, 0], b"B")).unwrap());
        assert!(sink.accept(&record(true, [1, 0, 0, 1], b"")).is_err());
        drop(sink);
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        assert!(!sink.accept(&record(true, [2, 0, 0, 2], b"")).unwrap());
        assert!(sink.accept(&record(false, [0, 0, 1, 0], b"A")).unwrap());
        assert_eq!(std::fs::read(path).unwrap(), b"AB");
        drop(sink);
        std::fs::remove_dir_all(dir).unwrap();
    }
    // [T535] Enforce record and byte ceilings independently.
    #[test]
    fn independent_video_admission_budgets() {
        let dir = temp();
        let path = dir.join("out");
        let mut sink = VideoSink::open([9; 16], &path).unwrap();
        // Seed counters directly so coverage does not require a 64 MiB fixture.
        for (records, bytes) in [(MAX_RECORDS, 0), (0, MAX_BYTES)] {
            sink.records = records;
            sink.bytes = bytes;
            assert!(sink.record_part(0, 0, 1, 0, b"x").is_err());
            assert_eq!((sink.records, sink.bytes), (records, bytes));
        }
        sink.records = MAX_RECORDS - 1;
        sink.bytes = MAX_BYTES - 1;
        sink.record_part(0, 0, 1, 0, b"x").unwrap();
        assert_eq!((sink.records, sink.bytes), (MAX_RECORDS, MAX_BYTES));
        drop(sink);
        std::fs::remove_dir_all(dir).unwrap();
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
    // [T557] Reject inaccessible session storage and compare publication device and inode identity.
    #[test]
    fn file_identity_and_missing_session_parent() {
        let root = std::env::temp_dir().join(format!("video-identity-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("video");
        let other = root.join("other");
        assert!(
            matches!(VideoSink::open([0;16],&root.join("missing/out")),Err(e) if e.kind()==io::ErrorKind::NotFound)
        );
        std::fs::write(&path, b"camera").unwrap();
        std::fs::write(&other, b"camera").unwrap();
        assert!(!same_file(&path, &other).unwrap());
        assert!(same_file(&path, &path).unwrap());
        if root.metadata().unwrap().dev()
            != Path::new("/proc/self/status").metadata().unwrap().dev()
        {
            assert!(!same_file(&path, Path::new("/proc/self/status")).unwrap());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
