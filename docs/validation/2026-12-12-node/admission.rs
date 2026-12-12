//! Isolate durable transit admission without contacts or an outbound consumer.
//! Use only the dedicated test executable built by replay.sh on Linux.
use bpsec_bplib_rust::host_custody::{StoragePolicy, Store};
use std::{fs, path::Path, time::Instant};

/// Read the bytes passed to write-like calls by this process. This includes
/// WAL and checkpoint traffic and does not measure physical flash writes.
fn written_bytes() -> u64 {
    fs::read_to_string("/proc/self/io")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("wchar: "))
        .unwrap()
        .parse()
        .unwrap()
}

/// Time the entire commit (BSN, fingerprint, replay and handoff) for each
/// already authenticated frame. Validate every staged byte after the timer.
#[test]
fn admission() {
    const COUNT: usize = 192;
    let root = std::env::var_os("ADMISSION_ROOT").unwrap();
    let size: usize = std::env::var("FRAME_BYTES").unwrap().parse().unwrap();
    let path = Path::new(&root).join("in.db");
    let input = Store::open_with_policy(
        &path,
        StoragePolicy {
            max_pages: std::num::NonZeroU32::new(32768),
            replay_seconds: std::num::NonZeroU32::new(604800),
        },
    )
    .unwrap();
    let mut frame = vec![42; size];
    let mut times = Vec::with_capacity(COUNT);
    let start_bytes = written_bytes();
    let start = Instant::now();
    for n in 0..COUNT {
        let id = (n as u128).to_be_bytes();
        frame[..16].copy_from_slice(&id);
        let one = Instant::now();
        input
            .with_transit_sequence(&id, 10, |_, seq| {
                assert_eq!(seq, n as u64);
                input.stage_transit_custody(&frame, None, &id, 0, Some(&[n as u8; 32]))
            })
            .unwrap();
        times.push(one.elapsed().as_micros());
    }
    let elapsed = start.elapsed().as_micros();
    let writes = written_bytes() - start_bytes;
    times.sort_unstable();
    drop(input);
    let db = rusqlite::Connection::open(&path).unwrap();
    let mut query = db
        .prepare("SELECT frame FROM report_handoff ORDER BY sequence")
        .unwrap();
    let mut rows = query.query([]).unwrap();
    for n in 0..COUNT {
        frame[..16].copy_from_slice(&(n as u128).to_be_bytes());
        assert_eq!(
            rows.next()
                .unwrap()
                .unwrap()
                .get_ref(0)
                .unwrap()
                .as_blob()
                .unwrap(),
            frame
        );
    }
    assert!(rows.next().unwrap().is_none());
    let verified: usize = db.query_row(
        "SELECT count(*) FROM records JOIN receipt_times USING(id) JOIN replay_release USING(id)
         WHERE frame IS NULL AND transit=1", [], |r| r.get(0)
    ).unwrap();
    assert_eq!(verified, COUNT);
    println!(
        "ADMISSION {size},{COUNT},{elapsed},{},{writes}",
        times[(95 * COUNT).div_ceil(100) - 1]
    );
}
