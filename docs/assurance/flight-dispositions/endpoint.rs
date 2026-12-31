// SPDX-License-Identifier: Apache-2.0
// True only after the single release token was sent to the one-slot channel.
static UC_QUEUED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A storage identity fault must prevent restart even when the original digest still matches.
#[test]
fn uc76_restart() {
    let path = Path::new("restart.db");
    let state = pq::Source {
        packet: b"cached packet".to_vec(),
        timestamp: 12345,
        keys: bpsec_crypto::SoftwareCryptoProvider::relay_vectors(),
    };
    let session = [3; 16];
    let control = package_frame(&session, &state);
    {
        let db = Store::open(path).unwrap();
        db.accept(&control).unwrap();
        db.release_local(&control).unwrap();
    }
    let damaged = std::env::var("UC_CASE").unwrap() == "index";
    if damaged {
        let mut id = control[..16].to_vec();
        id[0] ^= 1;
        let sql = rusqlite::Connection::open(path).unwrap();
        assert_eq!(
            sql.execute("UPDATE records SET id=? WHERE frame IS NULL", [id])
                .unwrap(),
            1
        );
    }
    let db = Store::open(path).unwrap();
    let mut rows = 0;
    db.visit_receipts(|id, hash| {
        rows += 1;
        assert_eq!(id != control[..16], damaged);
        assert_eq!(hash, bpsec_crypto::sha256(&control));
        Ok(())
    })
    .unwrap();
    assert_eq!(rows, 1);
    let r = resume_index(&db, &session, Some(&state), 1);
    if damaged {
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    } else {
        assert_eq!(r.unwrap(), 0);
    }
}

/// Supply one real EOF group to the staging worker with a premature release.
/// Assert worker exit by waiting for the input channel to disconnect.
#[test]
fn uc76_stager() {
    let mode = std::env::var("UC_CASE").unwrap();
    let mut data = [0; 40];
    data[..4].copy_from_slice(b"BPE1");
    let wire = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Some(Ipn(10, 0)),
        sequence: 0,
        creation_time_ms: 12345,
        lifetime_ms: 60000,
        payload: &data,
    }
    .encode_with_primary_crc();
    let group = Opened {
        links: vec![],
        frames: vec![vec![0; 17]],
        plaintext: vec![wire],
    };
    let (sender, committed) = mpsc::sync_channel(0);
    let Stager { rx, linked } = Stager::start(committed, 1, 4).unwrap();
    // There is no worker input before this line, so no receive can have run.
    linked.try_send(()).unwrap();
    UC_QUEUED.store(true, std::sync::atomic::Ordering::Release);
    let mut live = Some(rx);
    if mode == "gone" {
        drop(live.take());
    }
    let item = if mode == "error" {
        Err(std::io::Error::other("admission stopped"))
    } else {
        Ok(group)
    };
    assert!(sender.send(item).is_ok());
    if let Some(rx) = live.as_ref() {
        let result = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(result.is_err(), mode == "error");
        if let Ok((_, files)) = result {
            assert!(files.0.is_empty());
        }
    }
    // Closing the input ends a successful turn. Both failure paths must
    // disconnect without a second release. The runner bounds process time.
    if live.is_none() {
        assert!(sender.send(Err(std::io::Error::other("sentinel"))).is_err());
    }
    drop(sender);
    if let Some(rx) = live {
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}

/// Set up a record publisher with no durable files shared with other processes.
fn uc_publisher(pipeline: bool) -> Endpoint {
    Endpoint {
        address: "127.0.0.1:0".into(),
        count: 2,
        use_pq: false,
        window: false,
        pipeline,
        cuda: false,
        batched: false,
        segment_bytes: 4,
        batch_size: 16,
        session: [0; 16],
        db: Store::open(Path::new(":memory:")).unwrap(),
        timeout: Duration::from_secs(2),
        sec: Ipn(10, 0),
    }
}

/// Independently try admission in a private database containing the same first frame.
fn uc_conflict(ep: &Endpoint, frame: &[u8]) -> Option<bool> {
    let existing = ep.db.oldest().unwrap().unwrap();
    assert_eq!(ep.db.pending_sequences(0, 2).unwrap().len(), 1);
    let copy = uc_publisher(ep.pipeline);
    copy.db.accept(&existing).unwrap();
    let ok = copy.accept_record(frame).unwrap();
    assert_eq!(copy.db.oldest().unwrap().unwrap(), existing);
    Some(ok)
}

/// Inject an inconsistent handoff at the publisher boundary. The missing first
/// receipt stops EOF publication even if admission belongs to an earlier stage.
#[test]
fn uc76_publication() {
    use std::io::Read;
    let pipeline = std::env::var("UC_CASE").unwrap() == "pipeline";
    let ep = uc_publisher(pipeline);
    let original = vec![2; 32];
    ep.db.accept(&original).unwrap();
    let mut frame = original.clone();
    frame[17] ^= 1;
    assert_eq!(uc_conflict(&ep, &frame), Some(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let link =
        StcpConnection::new(listener.accept().unwrap().0, 4096, Duration::from_secs(1)).unwrap();
    let mut progress = Publication {
        first_seen: false,
        wait_for_reset: false,
    };
    let mut eof = [0; 40];
    eof[..4].copy_from_slice(b"BPE1");
    eof[23] = 1;
    eof[35] = 1;
    assert!(valid_record(&eof, 1, 2, 4));
    let r = ep.publish_records(
        vec![link],
        vec![frame],
        vec![(1, &eof)],
        &mut progress,
        None,
        None,
    );
    assert_eq!(r.is_err(), pipeline);
    if let Err(e) = r {
        assert_eq!(
            e.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    assert!(!Path::new("output/complete").exists());
    assert_eq!(ep.db.oldest().unwrap().unwrap(), original);
}

/// Check absence, equality and conflict on an isolated copy of the file expression.
/// No key-package verification is skipped in the endpoint itself.
#[test]
fn uc76_file_states() -> std::io::Result<()> {
    let b = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: None,
        creation_time_ms: 1,
        sequence: 1,
        lifetime_ms: 1000,
        payload: b"one",
    };
    let conflict = || -> std::io::Result<bool> { Ok(UC_FILE) };
    assert!(!conflict()?);
    assert_eq!(
        fs::read("pq.package").unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    fs::write("pq.package", b.payload)?;
    assert!(!conflict()?);
    fs::write("pq.package", b"two")?;
    assert!(conflict()?);
    Ok(())
}

/// Exercise the parser on zero, the lower bound and both sides of the upper bound.
#[test]
fn uc76_count() {
    let n = std::env::var("UC_COUNT").unwrap().parse::<usize>().unwrap();
    assert_eq!(arguments().is_ok(), (1..=4294967296usize).contains(&n));
}
