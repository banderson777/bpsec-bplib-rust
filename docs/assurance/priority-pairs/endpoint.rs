// SPDX-License-Identifier: Apache-2.0
/// Build a single-part segment or an EOF marker with the same session identity.
fn uc_record(i: usize, count: usize) -> Vec<u8> {
    let end = i + 1 == count;
    let mut data = vec![0; if end { 40 } else { 44 }];
    data[..4].copy_from_slice(if end { b"BPE1" } else { b"BPD1" });
    data[23] = i as u8;
    data[31] = u8::from(!end);
    data[35] = (count - 1) as u8;
    data[39] = if end { 0 } else { 4 };
    assert!(valid_record(&data, i, count, 4));
    data
}

/// Check a full batch, a partial tail, persisted receipts and the session boundary.
#[test]
fn uc75_records() {
    let mut ep = Endpoint {
        address: "127.0.0.1:invalid".into(),
        count: 18,
        use_pq: false,
        window: false,
        pipeline: false,
        cuda: false,
        batched: false,
        segment_bytes: 4,
        batch_size: 16,
        session: [0; 16],
        db: Store::open(Path::new(":memory:")).unwrap(),
        timeout: Duration::from_secs(2),
        sec: Ipn(10, 0),
    };
    fs::create_dir("input").unwrap();
    for i in 0..ep.count {
        fs::write(format!("input/{i:08}.adu"), uc_record(i, ep.count)).unwrap();
    }
    // A pre-existing next pathname stays visible even on the terminal iteration.
    fs::write("input/00000018.adu", b"untouched").unwrap();
    let (bib, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
    let keys = (key, bib);
    let forwarder = thread::spawn(|| {});
    ep.dispatch(0, &keys, &forwarder).unwrap();
    forwarder.join().unwrap();
    assert_eq!(ep.db.pending_sequences(0, 30).unwrap().len(), 18);
    assert_eq!(fs::read("input/00000018.adu").unwrap(), b"untouched");
    ep.session[15] = 1;
    assert!(ep.input_frame(0).is_ok());
    ep.use_pq = true;
    assert!(ep.input_frame(0).is_err());
    fs::create_dir("receipts").unwrap();
    fs::create_dir("output").unwrap();
    let data = uc_record(1, 2);
    fs::write("output/ground-000000.ts", [0; 4]).unwrap();
    for change in [None, Some(0), Some(19), Some(40)] {
        let mut receipt = uc_record(0, 2);
        if let Some(i) = change {
            receipt[i] ^= 1;
        }
        fs::write("receipts/000000-00000.adu", receipt).unwrap();
        assert_eq!(verify_receipts(1, &data, 2, 4).is_ok(), change.is_none());
    }
}

/// A malformed saved package must stop a PQ receiver before the listener is bound.
#[test]
fn uc75_package() {
    let pq = std::env::var("UC_CASE").unwrap() == "pq";
    let ep = Endpoint {
        address: "127.0.0.1:invalid".into(),
        count: 2,
        use_pq: pq,
        window: false,
        pipeline: false,
        cuda: false,
        batched: false,
        segment_bytes: 4,
        batch_size: 16,
        session: [0; 16],
        db: Store::open(Path::new(":memory:")).unwrap(),
        timeout: Duration::from_secs(2),
        sec: Ipn(10, 0),
    };
    fs::write("pq.package", b"invalid").unwrap();
    assert!(ep.sink(None).is_err());
    assert_eq!(Path::new("output").exists(), !pq);
    assert!(!Path::new("ready").exists());
}

/// Cross the large-file threshold by one byte with the same eight submissions.
#[test]
fn uc75_sync_group() {
    for len in [256 * 1024 + 40, 256 * 1024 + 41] {
        let content = vec![42; len];
        let files: Vec<_> = (0..8)
            .map(|i| {
                (
                    PathBuf::from(format!("a{len}-{i}")),
                    PathBuf::from(format!("b{len}-{i}")),
                    content.as_slice(),
                )
            })
            .collect();
        let mut pool = SyncPool::default();
        pool.stage(&files).unwrap();
        for (a, b, _) in files {
            let path = if a.exists() { a } else { b };
            assert_eq!(fs::read(path).unwrap(), content);
        }
    }
}
