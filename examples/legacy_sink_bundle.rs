//! Generate a fresh Rust BPv7 bundle for the legacy BPNode sink fixture.

use bpsec_bplib_rust::bundle::{Bundle, Ipn};
use std::{
    fs, io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Wraps a small file as one lab ADU and encodes it for the legacy sink.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    let (paths, report_to) = match paths.split_last() {
        Some((flag, rest)) if flag == "--null-report-to" => (rest, None),
        _ => (paths.as_slice(), Some(Ipn(10, 0))),
    };
    let [session_path, payload_path, output, options @ ..] = paths else {
        return Err("usage: legacy_sink_bundle SESSION PAYLOAD OUTPUT [--null-report-to]".into());
    };
    let parse_segment = || {
        let segment: u32 = match options {
            [] => 0,
            [segment] => segment.to_str().ok_or("segment must be UTF-8")?.parse()?,
            _ => return Err("expected at most one segment index".into()),
        };
        let segment_count = segment.checked_add(1).ok_or("segment index too large")?;
        Ok::<_, Box<dyn std::error::Error>>((segment, segment_count))
    };
    let (segment, segment_count) = parse_segment()?;
    let session: [u8; 16] = fs::read(session_path)?.try_into().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "expected a 16-byte lab session")
    })?;
    let data = fs::read(payload_path)?;
    if data.len() > 4096 {
        return Err("fixture payload exceeds 4096 bytes".into());
    }
    let mut adu = b"BPD1".to_vec();
    adu.extend(session);
    // Segment index, part zero, one part, segment count, then payload length.
    for value in [segment, 0, 1, segment_count, data.len() as u32] {
        adu.extend(value.to_be_bytes());
    }
    adu.extend(data);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?;
    let bundle = Bundle {
        destination: Ipn(50, 1),
        source: Ipn(10, 1),
        report_to,
        creation_time_ms: timestamp.as_millis().try_into()?,
        sequence: u64::from(segment_count),
        lifetime_ms: 60_000,
        payload: &adu,
    };
    // Bind a nonzero payload processing flag into the Rust BCB and verify
    // that the native C recipient authenticates the same canonical header.
    fs::write(output, bundle.encode_with_payload_flags(4))?;
    Ok(())
}
