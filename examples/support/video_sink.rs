//! Bounded reassembly of authenticated native video application records.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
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
    segments: BTreeMap<u32, Segment>,
    total: Option<u32>,
    end_received: bool,
    bytes: usize,
    records: usize,
}

impl VideoSink {
    /// Start an empty assembly for the expected application session.
    pub fn new(session: [u8; 16]) -> Self {
        Self {
            session,
            segments: BTreeMap::new(),
            total: None,
            end_received: false,
            bytes: 0,
            records: 0,
        }
    }

    /// Accept a verified record and write the ordered video after complete coverage.
    /// Returns true after writing and syncing the new output file.
    pub fn accept(&mut self, record: &[u8], output: &Path) -> io::Result<bool> {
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
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        let result = (|| {
            for segment in self.segments.values() {
                for part in segment.parts.values() {
                    file.write_all(part)?;
                }
            }
            file.sync_all()
        })();
        if result.is_err() {
            drop(file);
            let _ = std::fs::remove_file(output);
        }
        result.map(|()| true)
    }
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
        let mut sink = VideoSink::new([9; 16]);
        let last = record(b"BPD1", [0, 1, 2, 1], b"DEF");
        let end = record(b"BPE1", [1, 0, 0, 1], b"");
        assert!(!sink.accept(&last, &path).unwrap());
        assert!(!sink.accept(&last, &path).unwrap());
        assert!(!sink.accept(&end, &path).unwrap());
        assert!(!path.exists());
        assert!(sink
            .accept(&record(b"BPD1", [0, 1, 2, 1], b"BAD"), &path)
            .is_err());
        assert!(sink
            .accept(&record(b"BPD1", [0, 0, 2, 1], b"ABC"), &path)
            .unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"ABCDEF");
        std::fs::remove_file(path).unwrap();
    }
}
