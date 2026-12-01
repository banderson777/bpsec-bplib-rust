//! Bounded reassembly of authenticated native video application records.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAX_SEGMENTS: u32 = 4096;
const MAX_PARTS: u32 = 4096;
const MAX_RECORDS: usize = 16384;
const MAX_BYTES: usize = 64 * 1024 * 1024;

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
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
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
        std::fs::File::open(&directory)?.sync_all()?;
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

    /// Validate and merge one authenticated or replayed application record.
    fn admit(&mut self, record: &[u8]) -> io::Result<bool> {
        let invalid = |why| io::Error::new(io::ErrorKind::InvalidData, why);
        if record.len() < 40 || record[4..20] != self.session {
            return Err(invalid("invalid video record or session"));
        }
        let mut fields = record[20..40]
            .chunks_exact(4)
            .map(|field| u32::from_be_bytes(field.try_into().expect("four-byte field")));
        let [segment, part, count, total, size] = std::array::from_fn(|_| fields.next().unwrap());
        let data = &record[40..];
        if size as usize != data.len()
            || total > MAX_SEGMENTS
            || (total != 0 && self.total.is_some_and(|known| total != known))
        {
            return Err(invalid("inconsistent video record length or segment total"));
        }
        match &record[..4] {
            b"BPD1"
                if segment < MAX_SEGMENTS
                    && count != 0
                    && count <= MAX_PARTS
                    && part < count
                    && !data.is_empty() =>
            {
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
            }
            b"BPE1"
                if total != 0 && segment == total && part == 0 && count == 0 && data.is_empty() =>
            {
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
        if !self.end_received
            || self.total != Some(self.segments.len() as u32)
            || self
                .segments
                .values()
                .any(|segment| segment.parts.len() != segment.count as usize)
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Sync a complete private file and publish it without replacing an existing video.
    /// Matching inodes identify a completed publication retried after a lost ACK.
    fn publish(&self) -> io::Result<()> {
        let staged = self.directory.join("assembled");
        if let Ok(output) = self.output.metadata() {
            let existing = staged.metadata()?;
            if existing.dev() == output.dev() && existing.ino() == output.ino() {
                return sync_parent(&self.output);
            }
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staged)?;
        for segment in self.segments.values() {
            for part in segment.parts.values() {
                file.write_all(part)?;
            }
        }
        file.sync_all()?;
        std::fs::File::open(&self.directory)?.sync_all()?;
        std::fs::hard_link(&staged, &self.output)?;
        sync_parent(&self.output)
    }
}

/// Persist a newly created directory entry, including for relative output paths.
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)?.sync_all()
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
        openssl::rand::rand_bytes(&mut nonce).unwrap();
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
        let directory = sink.directory.clone();
        drop(sink);
        std::fs::remove_dir_all(directory).unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
