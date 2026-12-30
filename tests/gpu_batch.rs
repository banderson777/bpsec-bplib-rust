//! Exercise real lunar queue admission with both CUDA and CPU fallback.
#![cfg(all(feature = "gpu", feature = "stcp"))]

use bpsec_bplib_rust::bundle::{Bundle, Ipn};
use rusqlite::Connection;
use std::{fs, path::PathBuf, process::Command, time::SystemTime};

// Keep temporary working storage local to this operation.
struct Scratch(PathBuf);
impl Drop for Scratch {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Verify atomic batch handling and preservation of frame identifiers and payloads.
#[test]
fn lunar_batch_preserves_frame_ids_payloads_and_atomicity() {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("lunar-x25-{}-{nonce}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let dir = Scratch(path);
    let a = vec![0x51; 256 * 1024];
    let b = b"short final record";
    fs::write(dir.0.join("first"), &a).unwrap();
    fs::write(dir.0.join("last"), b).unwrap();
    let inject = |seq: &str| {
        Command::new(env!("CARGO_BIN_EXE_lunar_node"))
            .current_dir(&dir.0)
            .args(["inject-x25-batch", ".", "17", seq, "9", "first", "last"])
            .output()
            .unwrap()
    };
    let result = inject("40");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let db = Connection::open(dir.0.join("store.db")).unwrap();
    let frames = || {
        db.prepare("SELECT frame FROM records ORDER BY sequence")
            .unwrap()
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let original = frames();
    assert_eq!(original.len(), 2);
    for (i, frame) in original.iter().enumerate() {
        let seq = 40 + i as u64;
        assert_eq!(&frame[..8], &17_u64.to_be_bytes());
        assert_eq!(&frame[8..16], &seq.to_be_bytes());
        let bundle = Bundle::decode(&frame[16..]).unwrap();
        assert_eq!(bundle.source, Ipn(17, 9));
        assert_eq!(bundle.destination, Ipn(10, 9));
        assert_eq!(bundle.sequence, seq);
        assert_eq!(
            bundle.payload,
            if i == 0 { a.as_slice() } else { b.as_slice() }
        );
        assert_eq!(bundle.encode_with_block_crcs(), &frame[16..]);
    }
    // The second insert conflicts with sequence 40. Roll back 39 as well.
    assert!(!inject("39").status.success());
    assert!(!inject(&u64::MAX.to_string()).status.success());
    assert_eq!(frames(), original);
}
