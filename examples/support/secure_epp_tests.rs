// SPDX-License-Identifier: Apache-2.0
//! Exercise actual native entry points in separate processes so each node
//! owns its environment, contact gates, UDP endpoints and SQLite files.
use super::*;
use std::{
    fs,
    net::UdpSocket,
    path::PathBuf,
    process::{Child, Command},
};

// Only the current test thread can install or consume this one-shot gate.
// It runs after selection, before the production writer budget starts.
type ArmBarrier = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
thread_local! {
    static ARM_BARRIER: std::cell::Cell<Option<ArmBarrier>> = const { std::cell::Cell::new(None) };
}

/// Let the competing owner finish committing its change between selection
/// and arming. A missing peer fails the test instead of hanging the suite.
pub(super) fn before_arm() {
    if let Some((selected, resume)) = ARM_BARRIER.take() {
        selected.send(()).unwrap();
        resume.recv_timeout(Duration::from_secs(10)).unwrap();
    }
}

/// Publish exactly once. The marker survives the receiver restart.
extern "C" fn publish(data: *const u8, n: usize) -> i32 {
    // The delivery callback grants read access until this function returns.
    let b = unsafe { std::slice::from_raw_parts(data, n) };
    if b.is_empty() || b != payload(b[0]) || fs::write(format!("received-{}", b[0]), b).is_err() {
        return -1;
    }
    if fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(format!("once-{}", b[0]))
        .is_err()
    {
        let _ = fs::write("duplicate", []);
        return -1;
    }
    n as i32
}

/// Vary the encoded header size and include a near-limit payload.
fn payload(index: u8) -> Vec<u8> {
    vec![
        index;
        match index {
            1 => 29,
            2 => 512,
            _ => 16_500,
        }
    ]
}

/// A private test invocation hosts one node. Use the normal cFE admission
/// API, including its durable sequence allocator and encrypted size check.
fn node() {
    node_records(3);
}
// Read the records saved for the specified test node.
fn node_records(records: u8) {
    let p = Plan::read().unwrap();
    assert!(RustBpNode_PacketRoute(p.local.0, p.dest.0));
    assert!(!RustBpNode_PacketRoute(999, p.dest.0));
    if p.role != Role::Destination {
        assert!(!RustBpNode_PacketRoute(p.local.0, 999));
    }
    assert!(RustBpNode_StartEgress());
    assert!(RustBpNode_StartIngress());
    fs::write("ready", []).unwrap();
    if p.role == Role::Source && !Path::new("fed").exists() {
        let send = |data: &[u8]| unsafe { RustBpNode_Admit(data.as_ptr(), data.len(), 10, 50) };
        assert!(!send(&vec![1; MAX_BUNDLE]));
        if records == 8 {
            RustBpNode_SetContacts(0);
        }
        for i in 1..=records {
            assert!(send(&payload(i)))
        }
        if records == 8 {
            RustBpNode_SetContacts(u32::MAX);
        }
        fs::write("fed", []).unwrap();
    }
    let start = Instant::now();
    while !Path::new("stop").exists() {
        if p.role == Role::Destination {
            assert!(RustBpNode_Deliver(50, publish) >= 0);
        }
        assert!(start.elapsed() < Duration::from_secs(45));
        thread::sleep(Duration::from_millis(3));
    }
    RustBpNode_StopEgress();
    RustBpNode_StopIngress();
    let budget = Budget::node().unwrap().usage();
    assert_eq!((budget.current, budget.outbound, budget.waiting), (0, 0, 0));
}

/// Return retained payloads, retry deadlines, peer grants, ciphertext
/// and staged work. A missing database never counts as drained.
fn state(path: &Path) -> Option<[i64; 5]> {
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    db.query_row(
        "SELECT count(frame),(SELECT count(*) FROM custody_retry),
        (SELECT count(*) FROM custody_offer_peers),(SELECT count(*) FROM custody_protected_wire),
        (SELECT count(*) FROM report_handoff) FROM records",
        [],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?]),
    )
    .ok()
}

/// Kill any remaining test processes if an assertion or deadline fires.
struct Nodes(Vec<(PathBuf, Child)>);
impl Drop for Nodes {
    /// Terminate only the children spawned by this test.
    fn drop(&mut self) {
        for (_, c) in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Nodes {
    /// Request the ordinary worker shutdown and bound the join.
    fn stop(&mut self) {
        for (dir, _) in &self.0 {
            fs::write(dir.join("stop"), []).unwrap();
        }
        let start = Instant::now();
        for (dir, c) in &mut self.0 {
            loop {
                if let Some(status) = c.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(10));
                thread::sleep(Duration::from_millis(10));
            }
            let log = fs::read_to_string(dir.join("worker.log")).unwrap();
            assert!(
                log.contains("test result: ok. 1 passed; 0 failed;"),
                "{log}"
            );
            fs::remove_file(dir.join("stop")).unwrap();
            fs::remove_file(dir.join("ready")).unwrap();
        }
        self.0.clear();
    }
}

/// Two packet shims observe both directions. Withhold all authentic
/// acceptances until restart and inject altered signals instead. Confirm
/// end-to-end confidentiality, exact retries, replay suppression and drain.
#[test]
fn protected_chain() {
    if env::var_os("TEST_EPP_NODE").is_some() {
        node();
        return;
    }
    let root = env::temp_dir().join(format!(
        "bp-epp-{}-{}",
        std::process::id(),
        dtn_now_ms().unwrap()
    ));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let mut sockets: Vec<_> = (0..6)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let addr: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
    let shims = sockets.split_off(4);
    for sock in &shims {
        sock.set_nonblocking(true).unwrap();
    }
    drop(sockets);
    let roles = ["source", "relay", "destination"];
    for role in roles {
        fs::create_dir(root.join(role)).unwrap();
    }
    for (name, key) in [
        ("payload", vec![17; 32]),
        ("first", vec![21; 64]),
        ("second", vec![22; 64]),
    ] {
        fs::write(root.join(name), key).unwrap();
    }
    use bpsec_crypto::{SoftwareCryptoProvider as Software, Usage};
    let payload_key = Software::load(root.join("payload"), Usage::Confidentiality).unwrap();
    let macs =
        ["first", "second"].map(|name| Software::load(root.join(name), Usage::Integrity).unwrap());
    let mut original = std::collections::BTreeMap::new();
    let mut replayed = std::collections::BTreeSet::new();
    let mut rejected = [0; 2];
    for restart in [false, true] {
        let mut nodes = Nodes(Vec::new());
        for (i, role) in roles.into_iter().enumerate().rev() {
            let mut cmd = Command::new(env::current_exe().unwrap());
            let dir = root.join(role);
            cmd.arg("--exact")
                .arg("secure_epp::tests::protected_chain")
                // Concurrent libtest writers can interleave even individual result lines.
                .stdout(fs::File::create(dir.join("worker.log")).unwrap())
                .arg("--nocapture")
                .current_dir(&dir)
                .env("TEST_EPP_NODE", "1")
                .env("RUST_BPNODE_EPP", "1")
                .env("RUST_BPNODE_EPP_ROLE", role)
                .env("RUST_BPNODE_EPP_RELAY_NODE", "20")
                .env("RUST_BPNODE_CUSTODY_RETRY_MS", "150")
                .env("RUST_BPNODE_LISTEN", addr[[0, 2, 3][i]].to_string())
                .env("RUST_BPNODE_PEER", addr[[4, 5, 5][i]].to_string());
            if i != 1 {
                cmd.env("RUST_BPNODE_EPP_BCB_KEY_FILE", root.join("payload"));
            }
            if i != 0 {
                cmd.env(
                    "RUST_BPNODE_EPP_UPSTREAM_BIB_KEY_FILE",
                    root.join(if i == 1 { "first" } else { "second" }),
                );
            }
            if i != 2 {
                cmd.env(
                    "RUST_BPNODE_EPP_DOWNSTREAM_BIB_KEY_FILE",
                    root.join(if i == 1 { "second" } else { "first" }),
                );
            }
            if i == 1 {
                cmd.env("RUST_BPNODE_EPP_UPSTREAM_LISTEN", addr[1].to_string())
                    .env("RUST_BPNODE_EPP_UPSTREAM_PEER", addr[4].to_string());
            }
            nodes.0.push((dir, cmd.spawn().unwrap()));
        }
        let start = Instant::now();
        // Forward only after every UDP port is bound. Winsock reports an ICMP
        // port-unreachable from early sends on the shim's next receive.
        for (dir, child) in &mut nodes.0 {
            while !dir.join("ready").exists() {
                assert!(child.try_wait().unwrap().is_none(), "worker exited");
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "{dir:?} not ready"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
        loop {
            for (_, c) in &mut nodes.0 {
                assert!(c.try_wait().unwrap().is_none(), "worker exited");
            }
            for (i, s) in shims.iter().enumerate() {
                let mut buf = [0u8; MAX_BUNDLE + 9];
                let (n, from) = match s.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("{e}"),
                };
                let data = &mut buf[..n];
                let wire = bpsec_bplib_rust::epp::decapsulate(
                    data,
                    bpsec_bplib_rust::epp::Protocol::Bundle,
                )
                .unwrap()
                .unwrap();
                if from == addr[2 * i] {
                    let ct = bpsec::custody_transfer(wire).unwrap().unwrap();
                    assert_eq!(ct.admin, Ipn([10, 20][i], 0));
                    let opened = bpsec::unprotect_for_pair_delivery(
                        &payload_key,
                        wire,
                        endpoint_pair().unwrap(),
                    )
                    .unwrap();
                    let b = decode_local_data(&opened).unwrap();
                    assert_eq!(b.payload, payload(b.payload[0]));
                    assert!(!wire
                        .windows(b.payload.len())
                        .any(|slice| slice == b.payload));
                    let k = (i, b.sequence);
                    if restart {
                        assert_eq!(original.get(&k).unwrap(), data);
                        replayed.insert(k);
                    } else if let Some(prior) = original.insert(k, data.to_vec()) {
                        assert_eq!(prior, data);
                    }
                    s.send_to(data, addr[2 * i + 1]).unwrap();
                } else {
                    assert_eq!(from, addr[2 * i + 1]);
                    let mac = &macs[i];
                    verify_payload_bib_with_scope(
                        wire,
                        mac,
                        Ipn([20, 50][i], 0),
                        IntegrityScope::FULL,
                    )
                    .unwrap();
                    if !restart {
                        // Drop the real packet and corrupt its authenticated content.
                        data[n - 2] ^= 1;
                        rejected[i] += 1;
                    }
                    s.send_to(data, addr[2 * i]).unwrap();
                }
            }
            if (1..=3).all(|i| root.join(format!("destination/once-{i}")).exists()) {
                let pending = |role: &str| state(&root.join(role).join("rust-bpnode.db"));
                if !restart
                    && rejected.iter().all(|n| *n >= 4)
                    && pending("source") == Some([3, 3, 3, 3, 0])
                    && pending("relay") == Some([3, 3, 3, 0, 0])
                {
                    break;
                }
                if restart
                    && replayed.len() == 6
                    && roles.iter().all(|r| {
                        pending(r) == Some([0; 5])
                            && state(&root.join(r).join(INBOX)) == Some([0; 5])
                    })
                {
                    break;
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(18),
                "restart={restart} packets={} replays={} signals={rejected:?} root={root:?}",
                original.len(),
                replayed.len()
            );
            thread::sleep(Duration::from_millis(2));
        }
        nodes.stop();
        // Do not forward packets from the old socket generation after restart.
        for s in &shims {
            // A short receive buffer returns WSAEMSGSIZE instead of truncating.
            let mut buf = [0; MAX_BUNDLE + 9];
            loop {
                match s.recv_from(&mut buf) {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
        }
    }
    assert!(!root.join("destination/duplicate").exists());
    for i in 1..=3 {
        assert_eq!(
            fs::read(root.join(format!("destination/received-{i}"))).unwrap(),
            payload(i)
        );
    }
    fs::remove_dir_all(root).unwrap();
}

/// Make a pending CRC-protected source frame with a known transfer number.
fn subject() -> (Vec<u8>, CustodyTransfer) {
    let transfer = CustodyTransfer {
        admin: Ipn(10, 0),
        sequence_id: 1,
        sequence_number: 23,
    };
    let wire = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Some(Ipn(0, 0)),
        creation_time_ms: 1000,
        lifetime_ms: 300_000,
        sequence: 23,
        payload: b"authenticated sensor data",
    }
    .encode_with_custody_crc32c(transfer);
    (incoming_frame(&wire), transfer)
}

/// Check direct operation without a relay. An unsigned or mismatched CCS
/// cannot retire a retained item, even when its sequence number is valid.
#[test]
fn only_a_fresh_signed_acceptance_for_an_actual_offer_releases() {
    let (frame, transfer) = subject();
    let db = Store::open(Path::new(":memory:")).unwrap();
    db.accept(&frame).unwrap();
    let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
    let local = Ipn(10, 0);
    let peer = Ipn(50, 0);
    let p = Plan {
        role: Role::Source,
        source: Ipn(10, 1),
        dest: Ipn(50, 1),
        local,
        upstream: None,
        downstream: Some(peer),
    };
    let issue = |from, ct, accepted| custody_reply(from, ct, p.dest, 1100, 7, accepted).unwrap();
    let sign =
        |wire: &[u8]| add_payload_bib_with_scope(wire, &mac, peer, IntegrityScope::FULL).unwrap();
    let ok = issue(peer, transfer, true);
    let signed = sign(&ok);
    signal(&db, &p, &mac, &signed, 1200).unwrap();
    assert!(db.is_pending(&frame).unwrap());
    assert!(db.arm_peer_offer(&frame, "ipn:50.0", 1200, 2200).unwrap());
    assert!(signal(&db, &p, &mac, &ok, 1201).is_err());
    assert!(signal(
        &db,
        &p,
        &bpsec_crypto::SoftwareCryptoProvider::ion_vector(),
        &signed,
        1201
    )
    .is_err());
    assert!(signal(&db, &p, &mac, &signed, u64::MAX).is_err());
    assert!(signal(
        &db,
        &p,
        &mac,
        &sign(&issue(Ipn(51, 0), transfer, true)),
        1201
    )
    .is_err());
    let weak = bpsec_bplib_rust::bib::add_payload_bib(&ok, &mac, peer).unwrap();
    assert!(signal(&db, &p, &mac, &weak, 1201).is_err());
    for other in [
        issue(peer, transfer, false),
        issue(
            peer,
            CustodyTransfer {
                sequence_number: 24,
                ..transfer
            },
            true,
        ),
    ] {
        signal(&db, &p, &mac, &sign(&other), 1201).unwrap();
        assert!(db.is_pending(&frame).unwrap());
    }
    signal(&db, &p, &mac, &signed, 1201).unwrap();
    assert!(!db.is_pending(&frame).unwrap());
    signal(&db, &p, &mac, &signed, 1201).unwrap();
}

/// Prove that an invalid payload tag or wrong predecessor never results
/// in an acceptance. A failed relay-size check must leave no staged work
/// and a subsequent valid offer must still be admissible.
#[test]
fn admission_failures_are_atomic() {
    let (frame, ct) = subject();
    let db = Store::open(Path::new(":memory:")).unwrap();
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let wire = bpsec::protect(&key, &frame[16..]).unwrap();
    let mut p = Plan {
        role: Role::Destination,
        source: Ipn(10, 1),
        dest: Ipn(50, 1),
        local: Ipn(50, 0),
        upstream: Some(ct.admin),
        downstream: None,
    };
    // The C primary names the administrative EID of the data source.
    // No other Report-to endpoint is allowed, even on authenticated input.
    let mut metadata = bpsec::protected_custody_metadata(&wire).unwrap();
    metadata.report_to = Some(Ipn(10, 0));
    assert!(p.check(&metadata).is_ok());
    metadata.report_to = Some(Ipn(11, 0));
    assert!(p.check(&metadata).is_err());
    metadata.report_to = Some(Ipn(10, 0));
    metadata.creation_time_ms = 0;
    metadata.payload = b"clockless";
    let clockless = metadata.encode_with_custody_crc32c(ct);
    // A missing age must be rejected even with an authentic BCB.
    let sealed = bpsec::protect(&key, &clockless).unwrap();
    assert!(accept(&db, &p, Some(&key), &sealed, 1200).is_err());
    p.role = Role::Source;
    assert!(p.check(&metadata).is_err());
    p.role = Role::Destination;
    assert!(accept(&db, &p, Some(&key), &frame[16..], 1200).is_err());
    assert!(accept(
        &db,
        &p,
        Some(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1),
        &wire,
        1200
    )
    .is_err());
    assert!(accept(&db, &p, Some(&key), &wire, 301001).is_err());
    let mut bad = wire.clone();
    let index = bad.len() - 2;
    bad[index] ^= 1;
    assert!(accept(&db, &p, Some(&key), &bad, 1200).is_err());
    p.upstream = Some(Ipn(11, 0));
    assert!(accept(&db, &p, Some(&key), &wire, 1200).is_err());
    assert!(db.oldest().unwrap().is_none());
    p.upstream = Some(ct.admin);
    let ccs = accept(&db, &p, Some(&key), &wire, 1200).unwrap();
    assert!(current_custody_signals(&ccs, p.local, ct.admin, 1201).is_ok());
    let queued = db.oldest().unwrap().unwrap();
    assert_eq!(
        decode_local_data(&queued[16..]).unwrap().payload,
        b"authenticated sensor data"
    );
    let relay = Store::open(Path::new(":memory:")).unwrap();
    let output = Store::open(Path::new(":memory:")).unwrap();
    assert!(stage_bounded_transit(
        &relay,
        &wire,
        Ipn(20, 0),
        ct.admin,
        1200,
        true,
        None,
        wire.len() - 1
    )
    .is_err());
    assert!(!relay.try_flush_report_handoff(&output).unwrap());
    assert!(stage_bounded_transit(
        &relay,
        &wire,
        Ipn(20, 0),
        ct.admin,
        1201,
        true,
        None,
        MAX_BUNDLE
    )
    .unwrap()
    .is_some());
    assert!(relay.try_flush_report_handoff(&output).unwrap());
    assert!(output.oldest().unwrap().is_some());
}

/// Decode only the lab application's BPD1/BPE1 record header.
fn file_record(bytes: &[u8]) -> io::Result<(u64, &[u8])> {
    if bytes.len() < 40 || !matches!(&bytes[..4], b"BPD1" | b"BPE1") {
        return Err(invalid());
    }
    Ok((
        u32::from_be_bytes(bytes[20..24].try_into().unwrap()) as u64,
        bytes,
    ))
}

/// The native delivery ABI retries only on zero. Keep the record on I/O errors.
extern "C" fn file_delivery(data: *const u8, len: usize) -> i32 {
    // SAFETY: the caller lends a validated readable ADU for this call.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    if file_record(bytes)
        .and_then(|r| bpsec_bplib_rust::host_custody::delivery::publish(Path::new("."), &[r]))
        .is_err()
    {
        let _ = fs::write("file-delivery-error", []);
        return 0;
    }
    len as i32
}

// Check the delivery path against the expected node identities.
fn verify_delivery_route(frame: &[u8], node: u64) -> io::Result<()> {
    if frame.len() <= 16 || configured_transit(&frame[16..])?.is_some_and(|d| d != node) {
        return Err(invalid());
    }
    Ok(())
}

// Prepare one delivery record for the test path.
fn delivery_record(frame: &[u8], node: u64) -> io::Result<(u64, &[u8])> {
    let bundle = decode_local_data(&frame[16..])?;
    if bundle.destination != Ipn(node, 1) {
        return Err(invalid());
    }
    file_record(bundle.payload)
}

/// Dedicated single-consumer file fixture. No SQLite cursor or writer permit
/// spans file I/O. Never mix this path with transit or report handling.
fn deliver_files(store: &Store, node: u64, limit: u32) -> io::Result<bool> {
    let ids = store
        .pending_sequences(0, limit)
        .map_err(io::Error::other)?;
    if ids.is_empty() {
        return Ok(false);
    }
    let mut frames = Vec::new();
    for id in ids {
        let frame = store
            .reserved_frame(Some(id))
            .map_err(io::Error::other)?
            .ok_or_else(invalid)?;
        verify_delivery_route(&frame, node)?;
        if discard_expired(store, &frame, dtn_now_ms().ok_or_else(invalid)?, None, None)? {
            continue;
        }
        frames.push(frame);
    }
    if frames.is_empty() {
        return Ok(true);
    }
    let mut records = Vec::new();
    let mut exact = Vec::new();
    for frame in &frames {
        records.push(delivery_record(frame, node)?);
        exact.push(&frame[..]);
    }
    bpsec_bplib_rust::host_custody::delivery::publish(Path::new("."), &records)?;
    destination_write(|| store.release_local_group(&exact))?;
    Ok(true)
}

/// Read a complete group before opening a transaction. A deliberate
/// contact gap follows the first committed record, even in grouped runs.
fn admit_files(role: Role, count: usize) {
    let (src, dst) = endpoint_pair().unwrap().endpoints();
    assert!((1..=4096).contains(&count));
    let (limit, release) = source_limits(role).unwrap();
    eprintln!("BPNode SQL admit={limit} release={release}");
    let mut i = 0;
    while i < count {
        if i == 1 && env::var_os("TEST_FIVE_GAP").is_some() {
            while !Path::new("input/continue").exists() {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let end = if i == 0 && env::var_os("TEST_FIVE_GAP").is_some() {
            1
        } else {
            (i + limit).min(count)
        };
        let records: Vec<_> = (i..end)
            .map(|n| fs::read(format!("input/{n:08}.adu")).unwrap())
            .collect();
        if limit == 1 {
            let bytes = &records[0];
            assert!(unsafe { RustBpNode_Admit(bytes.as_ptr(), bytes.len(), src.0, dst.0) });
        } else {
            let group: Vec<_> = records
                .iter()
                .map(|v| SourceAdu {
                    data: v.as_ptr(),
                    len: v.len(),
                })
                .collect();
            // SAFETY: both the vectors and their descriptors outlive admission.
            assert!(unsafe { RustBpNode_AdmitGroup(group.as_ptr(), group.len(), src.0, dst.0) });
        }
        i = end;
    }
}

/// Start a real Rust BPNode transport and queue pair with a file application
/// in place of the cFE subscriber. The mixed driver verifies each input
/// record independently and stops this process only after network drain.
#[test]
#[ignore = "run with examples/check_mixed_epp.py"]
fn mixed_file_node() {
    let p = Plan::read().unwrap();
    let files = env::var_os("RUST_BPNODE_FILE_GROUP").map(|v| {
        assert!(
            p.role == Role::Destination
                && env::var_os("RUST_BPNODE_IN_EXPIRATION_SOURCE_NODE").is_none()
        );
        let limit = v.to_str().unwrap().parse::<u32>().unwrap();
        assert!((1..=8).contains(&limit));
        (Store::open(Path::new(INBOX)).unwrap(), limit)
    });
    assert!(RustBpNode_StartEgress() && RustBpNode_StartIngress());
    // A deliberate crash after the supervisor verified durable admission
    // must replay the existing outbox without assigning new BP identities.
    if p.role == Role::Source && env::var_os("TEST_MIXED_RESUME").is_none() {
        admit_files(p.role, 4);
    }
    fs::write("endpoint-ready", []).unwrap();
    let started = Instant::now();
    while !Path::new("endpoint-stop").exists() {
        assert!(started.elapsed() < Duration::from_secs(120));
        if let Some((store, limit)) = &files {
            if deliver_files(store, p.dest.0, *limit).unwrap() {
                continue;
            }
        } else if p.role == Role::Destination {
            assert!(RustBpNode_Deliver(p.dest.0, file_delivery) >= 0);
        }
        thread::sleep(Duration::from_millis(5));
    }
    RustBpNode_StopIngress();
    RustBpNode_StopEgress();
    assert!(!Path::new("file-delivery-error").exists());
}

/// A busy arm may time out without delaying the next two local writers.
#[test]
fn source_writes_stay_ordered_after_timeout() {
    let gate = WriteQueue::new();
    let first = gate.enter(Duration::ZERO).unwrap();
    assert!(gate.enter(Duration::ZERO).is_err());
    thread::scope(|scope| {
        scope.spawn(|| {
            assert!(matches!(gate.enter(Duration::ZERO), Err(e) if e.kind()==io::ErrorKind::WouldBlock));
        }).join().unwrap();
        let (tx, rx) = mpsc::channel();
        for n in 1..=2 {
            let tx = tx.clone();
            let queue = &gate;
            scope.spawn(move || {
                let _turn = queue.enter(Duration::from_secs(5)).unwrap();
                tx.send(n).unwrap();
            });
            let until = Instant::now() + Duration::from_secs(3);
            while gate.depth() != n + 1 {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
        }
        drop(first);
        drop(tx);
        assert_eq!(rx.iter().collect::<Vec<_>>(), [1, 2]);
    });
    assert_eq!(gate.depth(), 0);
}

/// A fresh in-memory connection starts at one. Reuse preserves the sequence,
/// a failed write drops the connection, and a new generation owns a new slot.
#[test]
fn source_connection_is_reused_only_after_success() {
    let slot = Mutex::new(None);
    let path = Path::new(":memory:");
    let reserve = |store: &Store| {
        assert!(OUTBOX_WRITES
            .enter(Duration::ZERO)
            .is_err_and(|e| e.to_string() == "recursive queue write"));
        store.reserve_bundle_sequence().map_err(io::Error::other)
    };
    assert_eq!(with_admission(&slot, path, reserve).unwrap(), 1);
    assert_eq!(with_admission(&slot, path, reserve).unwrap(), 2);
    assert!(with_admission(&slot, path, |_| Err(invalid())).is_err());
    assert!(slot.lock().unwrap().is_none());
    assert_eq!(with_admission(&slot, path, reserve).unwrap(), 1);
    assert_eq!(with_admission(&Mutex::new(None), path, reserve).unwrap(), 1);
}

// [T032] Limit elapsed work credit to the default source burst.
#[test]
fn only_default_source_bursts_credit_elapsed_work() {
    let ms = Duration::from_millis(1);
    assert_eq!(after_success(ms, 1, None), Duration::ZERO);
    assert_eq!(after_success(ms, 0, None), ms);
    assert_eq!(after_success(ms, 0, Some(ms / 2)), ms / 2);
    assert_eq!(after_success(ms, 0, Some(ms * 8)), Duration::ZERO);
}

/// Simulate a shutdown before the second session sends. A fresh signed
/// acceptance for the unsent tail must not release its pinned frame.
#[test]
fn interrupted_burst_only_authorizes_started_sessions() {
    check_interrupted_burst(false, None);
}

// [T028] Limit authority after a failed window to started sessions.
#[test]
fn failed_window_only_authorizes_started_sessions() {
    check_interrupted_burst(true, None);
}

// [T033] Keep deferred tail records outside pacing authorization.
#[test]
fn pacing_cannot_authorize_a_deferred_tail() {
    // At one bit per second the next launch would exceed the retry
    // deadline. The unsent staged tail must remain in durable custody.
    check_interrupted_burst(false, Some(1));
}

// [T034] Respect pipeline pacing and stop promptly on shutdown.
#[test]
fn pipeline_pacing_limits_and_shutdown() {
    assert_eq!(tx_rate(None, 1).unwrap(), None);
    assert!(tx_rate(Some("64000".as_ref()), 1).is_err());
    for bad in ["", "0", "-1", "+1", " 2", "1x", "18446744073709551616"] {
        assert!(tx_rate(Some(bad.as_ref()), 3).is_err());
    }
    let rate = tx_rate(Some("64000".as_ref()), 3).unwrap().unwrap();
    assert_eq!(serialization_time(4096, rate), Duration::from_millis(512));
    assert_eq!(
        serialization_time(1, 3),
        Duration::from_nanos(2_666_666_667)
    );
    let (tx, stop) = mpsc::channel();
    let mut pacer = LaunchPacer {
        rate,
        stop: &stop,
        stopped: false,
    };
    assert!(pacer.wait(Duration::ZERO, Duration::from_secs(1)));
    assert!(!pacer.wait(Duration::from_secs(2), Duration::from_secs(1)));
    assert!(!pacer.stopped);
    tx.send(()).unwrap();
    assert!(!pacer.wait(Duration::from_secs(1), Duration::from_secs(2)));
    assert!(pacer.stopped);
}

// [T036] Bound outstanding sessions per contact.
#[test]
fn session_window_is_bounded() {
    assert_eq!(tx_width(None).unwrap(), 1);
    for n in 1..=8 {
        assert_eq!(tx_width(Some(n.to_string().as_ref())).unwrap(), n);
    }
    for bad in ["", "+1", "0", "-1", " 3", "9", "1x", "18446744073709551616"] {
        assert!(tx_width(Some(bad.as_ref())).is_err());
    }
}

/// Fail the second job before it starts, with the first still pending in
/// the deferred case. Only the first dispatch can authorize a signed CCS.
fn check_interrupted_burst(deferred: bool, rate: Option<u64>) {
    let store = Store::open(":memory:".as_ref()).unwrap();
    store.enable_ltp_staging().unwrap();
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
    let now = dtn_now_ms().unwrap();
    let local = Ipn(10, 0);
    let peer = Ipn(50, 0);
    let p = Plan {
        role: Role::Source,
        source: Ipn(10, 1),
        dest: Ipn(50, 1),
        local,
        upstream: None,
        downstream: Some(peer),
    };
    let mut inputs = Vec::new();
    for sequence in 1..=3 {
        let ct = CustodyTransfer {
            admin: local,
            sequence_id: 1,
            sequence_number: sequence,
        };
        let b = Bundle {
            destination: p.dest,
            source: p.source,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence,
            lifetime_ms: 300_000,
            payload: b"mission data",
        };
        let frame = incoming_frame(&b.encode_with_custody_crc32c(ct));
        store.accept(&frame).unwrap();
        inputs.push((frame, ct));
    }
    let dispatched = Dispatches::default();
    let burst = SourceBurst {
        store: &store,
        plan: &p,
        secret: &key,
        dispatched: &dispatched,
        retry: 1000,
    };
    let mut calls = 0;
    let mut first = None;
    let (_tx, stop) = mpsc::channel();
    let mut pacer = rate.map(|rate| LaunchPacer {
        rate,
        stop: &stop,
        stopped: false,
    });
    let result = burst.send(now, 8, pacer.as_mut(), |wire, entry| {
        calls += 1;
        assert_eq!(store.protected_retry(&inputs[calls - 1].0)?.unwrap(), wire);
        if calls == 2 {
            if let Some((tx, started)) = first.take() {
                dispatched.0.lock().unwrap().push(started);
                mpsc::Sender::send(&tx, Err(io::ErrorKind::Interrupted.into())).unwrap();
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            return Err(io::ErrorKind::Interrupted.into());
        }
        if deferred {
            let (tx, rx) = mpsc::channel();
            first = Some((tx, entry));
            return Ok(Some(rx));
        }
        dispatched.0.lock().unwrap().push(entry);
        Ok(None)
    });
    if rate.is_some() {
        assert_eq!(result.unwrap(), 1);
        assert_eq!(calls, 1);
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(calls, 2);
    }
    for (i, (frame, ct)) in inputs.iter().enumerate() {
        let ack = custody_reply(peer, *ct, p.dest, now, 7, true).unwrap();
        let signed = add_payload_bib_with_scope(&ack, &mac, peer, IntegrityScope::FULL).unwrap();
        signal(&store, &p, &mac, &signed, now).unwrap();
        assert_eq!(store.is_pending(frame).unwrap(), i != 0);
        assert_eq!(store.protected_retry(frame).unwrap().is_some(), i != 0);
    }
}

#[cfg(all(feature = "tcpcl", feature = "spp", feature = "ltp"))]
mod assurance {
    use super::*;
    use crate::assurance::cases;

    // [T380] Enforce rover identities and the order of adjacent custodians.
    #[test]
    fn profile_roles_and_neighbors() {
        cases(
            "secure_epp::tests::assurance::profile_roles_and_neighbors",
            &[
                ("bad", "EPP_ROLE=source EPP_RELAY_NODE=10"),
                ("bad", "EPP_ROLE=source EPP_RELAY_NODE=50"),
                (
                    "bad",
                    "EPP_ROLE=relay EPP_RELAY_NODE=20 EPP_UPSTREAM_NODE=20",
                ),
                (
                    "bad",
                    "LTP_ROLE=relay LTP_RELAY_NODE=20 LTP_UPSTREAM_NODE=50",
                ),
                (
                    "bad",
                    "EPP_ROLE=relay EPP_RELAY_NODE=20 LTP_DOWNSTREAM_NODE=30",
                ),
                (
                    "bad",
                    "LTP_ROLE=relay LTP_RELAY_NODE=20 LTP_DOWNSTREAM_NODE=10",
                ),
                (
                    "bad",
                    "LTP_ROLE=relay LTP_RELAY_NODE=20 LTP_DOWNSTREAM_NODE=20",
                ),
                (
                    "bad",
                    "LTP_ROLE=relay LTP_RELAY_NODE=20 LTP_UPSTREAM_NODE=30 LTP_DOWNSTREAM_NODE=30",
                ),
                ("bad", "LTP_ROLE=source LTP_DOWNSTREAM_NODE=30"),
                ("bad", "LTP_ROLE=source LTP_UPSTREAM_NODE=30"),
                ("bad", "LTP_ROLE=source ROVER_FLOW=suit LUNAR_PAIR=1"),
                ("bad", "EPP_ROLE=source ROVER_FLOW=science"),
                ("bad", "LTP_ROLE=source ROVER_FLOW=suit"),
                (
                    "bad",
                    "LTP_ROLE=relay ROVER_FLOW=suit LTP_RELAY_NODE=20 LTP_UPSTREAM_NODE=30",
                ),
                (
                    "bad",
                    "LTP_ROLE=relay ROVER_FLOW=suit LTP_RELAY_NODE=20 LTP_DOWNSTREAM_NODE=30",
                ),
                ("suit", "LTP_ROLE=relay ROVER_FLOW=suit LTP_RELAY_NODE=20"),
                ("science", "LTP_ROLE=source ROVER_FLOW=science"),
                ("command", "LTP_ROLE=destination ROVER_FLOW=command"),
            ],
            |case| {
                if case == "bad" {
                    assert!(Plan::read().is_err());
                    return;
                }
                let p = Plan::read().unwrap();
                let (source, dest) = match case {
                    "suit" => (10, 40),
                    "science" => (20, 50),
                    "command" => (50, 20),
                    _ => unreachable!(),
                };
                assert_eq!(
                    (p.source, p.dest, p.local),
                    (Ipn(source, 1), Ipn(dest, 1), Ipn(20, 0))
                );
            },
        );
    }
    // [T381] Require distinct static packet endpoints and separate engine identities.
    #[test]
    fn packet_channel_configuration() {
        let mut rows = vec![];
        let ltp="PEER=127.0.0.1:2 LTP_ENGINE_ID=1 LTP_PEER_ID=2 LTP_PEER_IP=127.0.0.1 LTP_UPSTREAM_PEER_ID=3";
        for value in [
            "LTP_UPSTREAM_PEER_ID=1",
            "LTP_UPSTREAM_PEER_ID=2",
            "LTP_PEER_IP=127.0.0.2",
            "LTP_PEER_ID=1",
        ] {
            rows.push(("engine", format!("{ltp} {value}")));
        }
        for value in [
            "0.0.0.0:7",
            "127.0.0.1:0",
            "224.0.0.1:1",
            "255.255.255.255:1",
        ] {
            rows.push(("address", format!("LISTEN={value}")));
        }
        let base="EPP=1 EPP_ROLE=relay EPP_RELAY_NODE=20 LISTEN=127.0.0.1:1 PEER=127.0.0.1:2 EPP_UPSTREAM_LISTEN=127.0.0.1:3 EPP_UPSTREAM_PEER=127.0.0.1:4 EPP_UPSTREAM_BIB_KEY_FILE=first EPP_DOWNSTREAM_BIB_KEY_FILE=second";
        rows.push(("valid", base.to_owned()));
        for value in [
            "EPP=0",
            "LTP_ENGINE_ID=1",
            "LISTEN=127.0.0.1:2",
            "CCS_FORMAT=legacy LEGACY_CCS_PEER=ipn:10.0",
            "EXPIRATION_REPORT_NODE=1",
            "ACCEPT_LOCAL_CUSTODY=1",
            "EPP_UPSTREAM_PEER=127.0.0.1:3",
            "EPP_UPSTREAM_PEER=127.0.0.1:1",
            "EPP_UPSTREAM_LISTEN=127.0.0.1:2",
        ] {
            rows.push(("invalid", format!("{base} {value}")));
        }
        let refs: Vec<_> = rows.iter().map(|(k, s)| (*k, s.as_str())).collect();
        cases(
            "secure_epp::tests::assurance::packet_channel_configuration",
            &refs,
            |case| match case {
                "engine" => assert!(engines(true).is_err()),
                "address" => assert!(address("RUST_BPNODE_LISTEN").is_err()),
                "invalid" => assert!(validate().is_err()),
                "valid" => validate().unwrap(),
                _ => unreachable!(),
            },
        );
    }
    // [T383] Reject an invalid group without committing an earlier descriptor.
    #[test]
    fn protected_group_admission_is_atomic() {
        cases(
            "secure_epp::tests::assurance::protected_group_admission_is_atomic",
            &[
                (
                    "ok",
                    "LTP_ROLE=source SQL_ADMIT_GROUP=2 ADU_LIFETIME_MS=2000",
                ),
                ("limit", "LTP_ROLE=source SQL_ADMIT_GROUP=1"),
                ("fail", "LTP_ROLE=source SQL_ADMIT_GROUP=two"),
                ("fail", "LTP_ROLE=destination SQL_ADMIT_GROUP=2"),
                (
                    "fail",
                    "LTP_ROLE=source SQL_ADMIT_GROUP=2 EXPIRATION_REPORT_NODE=40",
                ),
                (
                    "fail",
                    "LTP_ROLE=source SQL_ADMIT_GROUP=2 ADU_LIFETIME_MS=0",
                ),
                ("fail", "EPP_ROLE=source SQL_ADMIT_GROUP=2"),
            ],
            |case| {
                let row = |b: &[u8]| SourceAdu {
                    data: b.as_ptr(),
                    len: b.len(),
                };
                let group = [row(b"a"), row(b"b")];
                // SAFETY: each descriptor references live constant bytes through the call.
                let admit =
                    |s: &[SourceAdu]| unsafe { RustBpNode_AdmitGroup(s.as_ptr(), s.len(), 10, 50) };
                assert!(!admit(&[]));
                assert!(!admit(&[row(b"a"), row(b"")]));
                assert!(!Path::new("rust-bpnode.db").exists());
                assert_eq!(admit(&group), case == "ok");
                if case == "ok" {
                    assert_eq!(state(Path::new("rust-bpnode.db")).unwrap()[0], 2);
                    assert!(admit_group(&mut []).is_err());
                    let mut b = Bundle {
                        source: Ipn(10, 1),
                        destination: Ipn(50, 1),
                        report_to: Some(Ipn(0, 0)),
                        creation_time_ms: 1,
                        sequence: 1,
                        lifetime_ms: 10,
                        payload: &[],
                    };
                    assert!(admit(&[row(b"c")]));
                    assert!(super::super::admit(&mut b).is_err());
                    let large = vec![0; MAX_BUNDLE + 1];
                    b.payload = &large;
                    assert!(super::super::admit(&mut b).is_err());
                    assert_eq!(state(Path::new("rust-bpnode.db")).unwrap()[0], 3);
                } else {
                    assert!(!Path::new("rust-bpnode.db").exists());
                }
            },
        );
    }
    // [T644] Keep optional pairing disabled when unsupported. Exercise every
    // combination of automatic pacing and configured handoff batching.
    #[test]
    fn protected_handoff_and_release() {
        assert!(!batch_handoffs(false, false));
        assert!(batch_handoffs(true, false));
        assert!(batch_handoffs(false, true));
        assert!(batch_handoffs(true, true));
        crate::assurance::cases(
            "secure_epp::tests::assurance::protected_handoff_and_release",
            &[("default", ""), ("explicit", "LTP_RELEASE_WAIT_US=500")],
            |label| {
                assert_eq!(
                    release_wait_for(true, true).unwrap(),
                    Duration::from_micros(500)
                );
                if label == "explicit" {
                    assert!(release_wait_for(true, false).is_err());
                } else {
                    assert_eq!(release_wait_for(true, false).unwrap(), Duration::ZERO);
                }
            },
        );
    }

    // [T382] Check payload identities and report addresses against the selected role.
    #[test]
    fn application_pair_and_reporting_rules() {
        let mut p = Plan {
            source: Ipn(10, 1),
            dest: Ipn(50, 1),
            local: Ipn(10, 0),
            upstream: None,
            downstream: Some(Ipn(50, 0)),
            role: Role::Source,
        };
        let mut b = Bundle {
            source: p.source,
            destination: p.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 10,
            payload: b"science",
        };
        for role in [Role::Source, Role::Relay, Role::Destination] {
            p.role = role;
            for field in 0..7 {
                b.source = if field == 1 { Ipn(2, 1) } else { p.source };
                b.destination = if field == 2 { Ipn(51, 1) } else { p.dest };
                b.creation_time_ms = u64::from(field != 3);
                b.lifetime_ms = u64::from(field != 4);
                b.report_to = Some(match field {
                    5 => Ipn(10, 0),
                    6 => Ipn(30, 0),
                    _ => Ipn(0, 0),
                });
                assert_eq!(
                    p.check(&b).is_ok(),
                    field == 0 || (role != Role::Source && matches!(field, 3 | 5))
                );
            }
        }
    }
    // [T384] Deliver one copy and drain durable custody across protected raw and encapsulated LTP.
    #[test]
    fn signed_ltp_chain() {
        chain("secure_epp::tests::assurance::signed_ltp_chain", true, 3);
    }
    // Set up the ordered peers for a multi-hop exchange.
    pub(super) fn chain(name: &str, window: bool, records: u8) {
        if env::var_os("QUAL_LTP_NODE").is_some() {
            node_records(records);
            return;
        }
        for encapsulated in [false, true] {
            let root = env::temp_dir().join(format!(
                "ltp-qual-{records}-{}-{encapsulated}-{window}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            for (file, key) in [
                ("payload", vec![17; 32]),
                ("first", vec![21; 64]),
                ("second", vec![22; 64]),
            ] {
                fs::write(root.join(file), key).unwrap();
            }
            let mut sockets: Vec<_> = (0..4)
                .map(|_| Some(UdpSocket::bind("127.0.0.1:0").unwrap()))
                .collect();
            let addr: Vec<_> = sockets
                .iter()
                .map(|s| s.as_ref().unwrap().local_addr().unwrap().to_string())
                .collect();
            let roles = ["source", "relay", "destination"];
            let mut nodes = Nodes(vec![]);
            for i in (0..3).rev() {
                let dir = root.join(roles[i]);
                fs::create_dir(&dir).unwrap();
                let mut cmd = Command::new(env::current_exe().unwrap());
                for (key, _) in env::vars_os() {
                    if key.to_string_lossy().starts_with("RUST_BPNODE_")
                        || key.to_string_lossy().starts_with("BPNODE_")
                    {
                        cmd.env_remove(key);
                    }
                }
                cmd.arg("--exact")
                    .arg(name)
                    .arg("--nocapture")
                    .current_dir(&dir)
                    .stdout(fs::File::create(dir.join("worker.log")).unwrap())
                    .env("QUAL_LTP_NODE", "1")
                    .env("RUST_BPNODE_LTP_ROLE", roles[i])
                    .env("RUST_BPNODE_LTP_RELAY_NODE", "20")
                    .env("RUST_BPNODE_LTP_ENGINE_ID", ["100", "101", "102"][i])
                    .env("RUST_BPNODE_LTP_PEER_ID", ["101", "102", "101"][i])
                    .env("RUST_BPNODE_LTP_PEER_IP", "127.0.0.1")
                    .env("RUST_BPNODE_LISTEN", &addr[[0, 2, 3][i]])
                    .env("RUST_BPNODE_PEER", &addr[[1, 3, 2][i]])
                    .env("RUST_BPNODE_LTP_CHECKPOINT_TIMEOUT_MS", "1000")
                    .env("RUST_BPNODE_LTP_REPORT_TIMEOUT_MS", "1000")
                    .env("RUST_BPNODE_CUSTODY_RETRY_MS", "1000");
                if encapsulated {
                    cmd.env("RUST_BPNODE_EPP", "1");
                }
                if i == 1 {
                    cmd.env("RUST_BPNODE_LTP_UPSTREAM_PEER_ID", "100")
                        .env("RUST_BPNODE_LTP_UPSTREAM_LISTEN", &addr[1])
                        .env("RUST_BPNODE_LTP_UPSTREAM_PEER", &addr[0]);
                    drop(sockets[1].take());
                } else {
                    cmd.env("RUST_BPNODE_LTP_BCB_KEY_FILE", root.join("payload"));
                }
                if window && i == 0 {
                    cmd.env(
                        "RUST_BPNODE_LTP_TX_WINDOW",
                        if records == 8 { "7" } else { "2" },
                    );
                }
                if i != 0 {
                    cmd.env(
                        "RUST_BPNODE_LTP_UPSTREAM_BIB_KEY_FILE",
                        root.join(if i == 1 { "first" } else { "second" }),
                    );
                    if window {
                        cmd.env("RUST_BPNODE_LTP_REPLY_BATCH", "2")
                            .env("RUST_BPNODE_LTP_REPLY_WAIT_MS", "4");
                    }
                }
                if i != 2 {
                    cmd.env(
                        "RUST_BPNODE_LTP_DOWNSTREAM_BIB_KEY_FILE",
                        root.join(if i == 0 { "first" } else { "second" }),
                    );
                }
                drop(sockets[[0, 2, 3][i]].take());
                nodes.0.push((dir.clone(), cmd.spawn().unwrap()));
                let start = Instant::now();
                while !dir.join("ready").exists() {
                    assert!(
                        nodes.0.last_mut().unwrap().1.try_wait().unwrap().is_none()
                            && start.elapsed() < Duration::from_secs(10),
                        "startup {:?}",
                        dir
                    );
                    thread::sleep(Duration::from_millis(10));
                }
            }
            let start = Instant::now();
            loop {
                assert!(nodes
                    .0
                    .iter_mut()
                    .all(|(_, c)| c.try_wait().unwrap().is_none()));
                assert!(!root.join("destination/duplicate").exists());
                if (1..=records).all(|i| {
                    fs::read(root.join(format!("destination/received-{i}"))).ok()
                        == Some(payload(i))
                }) && roles.iter().all(|role| {
                    ["rust-bpnode.db", INBOX]
                        .iter()
                        .all(|db| state(&root.join(role).join(db)) == Some([0; 5]))
                }) {
                    break;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(25),
                    "chain failed to drain {root:?}"
                );
                thread::sleep(Duration::from_millis(15));
            }
            nodes.stop();
            assert!(!root.join("destination/duplicate").exists());
            fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(all(feature = "tcpcl", feature = "spp", feature = "ltp"))]
mod recovery {
    use super::*;
    use crate::assurance::cases;
    // Prepare a test contact plan for the selected role.
    fn plan() -> Plan {
        Plan {
            role: Role::Source,
            source: Ipn(10, 1),
            dest: Ipn(50, 1),
            local: Ipn(10, 0),
            upstream: None,
            downstream: Some(Ipn(50, 0)),
        }
    }
    // Construct a framed test message for the peer.
    fn frame(seq: u64, admin: Ipn, dest: Ipn, time: u64) -> Vec<u8> {
        let ct = CustodyTransfer {
            admin,
            sequence_id: 1,
            sequence_number: seq,
        };
        let b = Bundle {
            destination: dest,
            source: Ipn(10, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: time,
            sequence: seq,
            lifetime_ms: 60000,
            payload: b"sample",
        };
        incoming_frame(&b.encode_with_custody_crc32c(ct))
    }
    // [T407] Preserve occupied signed release slot across mismatched owner and destination.
    #[test]
    fn release_slot_cannot_change_owner_or_destination() {
        let p = plan();
        let slot = RelayRelease::default();
        for (local, dest) in [(Ipn(11, 0), p.dest), (p.local, Ipn(51, 1))] {
            *slot.state.lock().unwrap() = ReleaseState::Pending {
                ccs: vec![1],
                local,
                peer: p.downstream.unwrap(),
                dest,
            };
            assert_eq!(slot.submit(vec![2], &p).unwrap(), Some(vec![2]));
            assert_eq!(slot.try_pair(&p, 1, |_| panic!()).unwrap(), None);
            assert!(
                matches!(&*slot.state.lock().unwrap(),ReleaseState::Pending{ccs,..} if ccs==&[1])
            );
        }
    }
    // [T408] Stop invalid expired and closed-contact prefixes before sending or arming the suffix.
    #[test]
    fn failed_prefix_leaves_no_dispatch_authority() {
        cases(
            "secure_epp::tests::recovery::failed_prefix_leaves_no_dispatch_authority",
            &[("profile", "LTP_ROLE=source")],
            |_| {
                let p = plan();
                let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                let now = dtn_now_ms().unwrap();
                for case in ["admin", "dest", "expired", "aged", "closed"] {
                    let db = Store::open(":memory:".as_ref()).unwrap();
                    db.enable_ltp_staging().unwrap();
                    let first = frame(
                        1,
                        if case == "admin" { Ipn(11, 0) } else { p.local },
                        if case == "dest" { Ipn(51, 1) } else { p.dest },
                        if matches!(case, "expired" | "aged") {
                            now - 90000
                        } else {
                            now
                        },
                    );
                    let second = frame(2, p.local, p.dest, now);
                    db.accept(&first).unwrap();
                    db.accept(&second).unwrap();
                    let dispatched = Dispatches::default();
                    let burst = SourceBurst {
                        store: &db,
                        plan: &p,
                        secret: &key,
                        dispatched: &dispatched,
                        retry: 1000,
                    };
                    if case == "closed" {
                        RustBpNode_SetContacts(0);
                    }
                    if case != "aged" {
                        assert_eq!(burst.send(now, 2, None, |_, _| panic!()).unwrap(), 0);
                    }
                    let result = offer(
                        &db,
                        |_| panic!(),
                        &p,
                        Some(&key),
                        if case == "aged" { now - 90000 } else { now },
                        1000,
                        None,
                    );
                    if matches!(case, "admin" | "dest") {
                        assert!(result.is_err());
                    } else {
                        assert!(!result.unwrap());
                    }
                    assert_eq!(
                        db.is_pending(&first).unwrap(),
                        !matches!(case, "expired" | "aged")
                    );
                    assert!(db.is_pending(&second).unwrap());
                    assert!(db.protected_retry(&second).unwrap().is_none());
                    RustBpNode_SetContacts(PRIMARY_CONTACT);
                }
            },
        );
    }
    // [T409] Recover durable ciphertext after contact loss and require actual dispatch before signed release.
    #[test]
    fn closed_contact_recovers_pinned_tail() {
        cases(
            "secure_epp::tests::recovery::closed_contact_recovers_pinned_tail",
            &[("restart", "LTP_ROLE=source")],
            |_| {
                let p = plan();
                let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                let now = dtn_now_ms().unwrap();
                let path = Path::new("restart.db");
                let a = frame(1, p.local, p.dest, now);
                let b = frame(2, p.local, p.dest, now);
                let dispatched = Dispatches::default();
                let pinned = {
                    let store = Store::open(path).unwrap();
                    store.enable_ltp_staging().unwrap();
                    store.accept(&a).unwrap();
                    store.accept(&b).unwrap();
                    let burst = SourceBurst {
                        store: &store,
                        plan: &p,
                        secret: &key,
                        dispatched: &dispatched,
                        retry: 1000,
                    };
                    let n = burst
                        .send(now, 2, None, |_, entry| {
                            dispatched.0.lock().unwrap().push(entry);
                            RustBpNode_SetContacts(0);
                            Ok(None)
                        })
                        .unwrap();
                    assert_eq!(n, 1);
                    store.protected_retry(&b).unwrap().unwrap()
                };
                RustBpNode_SetContacts(PRIMARY_CONTACT);
                let db = Store::open(path).unwrap();
                db.enable_ltp_staging().unwrap();
                assert!(db.is_pending(&a).unwrap() && db.is_pending(&b).unwrap());
                let later = now + 5000;
                let burst = SourceBurst {
                    store: &db,
                    plan: &p,
                    secret: &key,
                    dispatched: &dispatched,
                    retry: 1000,
                };
                assert_eq!(burst.send(later, 2, None, |_, _| panic!()).unwrap(), 0);
                assert_eq!(
                    protected_source_image(&db, &b, &b[16..], &key, true).unwrap(),
                    pinned
                );
                // Only the published prefix may be released before its retry.
                let peer = p.downstream.unwrap();
                let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
                let accept = |sequence_number| {
                    let ct = CustodyTransfer {
                        admin: p.local,
                        sequence_id: 1,
                        sequence_number,
                    };
                    let ack = custody_reply(peer, ct, p.dest, now, sequence_number, true).unwrap();
                    let signed =
                        add_payload_bib_with_scope(&ack, &mac, peer, IntegrityScope::FULL).unwrap();
                    signal(&db, &p, &mac, &signed, now).unwrap();
                };
                accept(1);
                accept(2);
                assert!(!db.is_pending(&a).unwrap() && db.is_pending(&b).unwrap());
                // The pinned suffix still has a durable one-second retry deadline.
                let start = Instant::now();
                while db.first_eligible(dtn_now_ms().unwrap()).unwrap().is_none() {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    thread::sleep(Duration::from_millis(5));
                }
                assert!(offer(
                    &db,
                    |wire| {
                        assert_eq!(wire, pinned);
                        Ok(())
                    },
                    &p,
                    Some(&key),
                    dtn_now_ms().unwrap(),
                    1000,
                    None
                )
                .unwrap());
                assert!(db.is_pending(&b).unwrap());
                accept(2);
                assert!(!db.is_pending(&b).unwrap());
            },
        );
    }
    // [T410] Reject role mismatches and out of range admission and response settings before dispatch.
    #[test]
    fn role_and_aggregation_limits_before_launch() {
        cases(
            "secure_epp::tests::recovery::role_and_aggregation_limits_before_launch",
            &[
                ("dest", "LTP_ROLE=destination"),
                ("wait", "LTP_ROLE=source LTP_REPLY_WAIT_MS=0"),
                ("relay", "LTP_ROLE=relay LTP_RELAY_NODE=20 LTP_TX_WINDOW=2"),
                ("direct", "EPP_ROLE=source LTP_TX_WINDOW=2"),
                ("direct", "EPP_ROLE=source"),
                (
                    "handoff",
                    "LTP_ROLE=relay LTP_HANDOFF_MS=0 LTP_RELEASE_WAIT_US=1",
                ),
                ("single", "LTP_ROLE=source SQL_ADMIT_GROUP=1"),
            ],
            |case| {
                let mut workers = Workers::default();
                let db = || Store::open(":memory:".as_ref()).unwrap();
                match case {
                    "dest" => {
                        assert!(admit_group(&mut []).is_err());
                        assert_eq!(relay_handoff(&db(), &db(), false).unwrap(), (false, false));
                    }
                    "wait" => assert!(ReplyPolicy::read(Role::Source).is_err()),
                    "handoff" => assert!(release_wait(true).is_err()),
                    "single" => {
                        let mut b = Bundle {
                            source: Ipn(10, 1),
                            destination: Ipn(50, 1),
                            report_to: Some(Ipn(0, 0)),
                            creation_time_ms: 0,
                            sequence: 0,
                            lifetime_ms: 10,
                            payload: b"a",
                        };
                        assert!(Plan::read().unwrap().check(&b).is_err());
                        b.creation_time_ms = 1;
                        let mut pair = [Bundle { ..b }, b];
                        assert!(admit_group(&mut pair).is_err());
                    }
                    _ => assert!(sender(&mut workers, db(), Duration::ZERO).is_err()),
                }
                assert!(workers.threads.is_empty());
            },
        );
    }
    // [T411] Verify signed custody and delivery through three nodes using serial LTP and encapsulated LTP with individual responses.
    #[test]
    fn single_session_chain() {
        super::assurance::chain(
            "secure_epp::tests::recovery::single_session_chain",
            false,
            3,
        );
    }
}

#[cfg(all(unix, feature = "tcpcl", feature = "spp", feature = "ltp"))]
mod qualification {
    use super::*;
    use crate::assurance::cases;
    // Build the test input with the identities and sequence supplied by the caller.
    fn fixture(role: &str) -> String {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        format!("LTP_ROLE={role} LTP_ENGINE_ID=100 LTP_PEER_ID=101 LTP_PEER_IP=127.0.0.1 PEER={} LISTEN={}",receiver.local_addr().unwrap(),listener.local_addr().unwrap())
    }
    // Build the peer settings used for the local protocol exchange.
    fn peer() -> UdpSocket {
        let socket = UdpSocket::bind(address("RUST_BPNODE_PEER").unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
    }
    // [T429] Interrupt session slots before and after data start while recording only real dispatches.
    #[test]
    fn session_stop_before_and_after_send() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::session_stop_before_and_after_send",
            &[("pool", &fields)],
            |_| {
                let socket = peer();
                let mut workers = Workers::default();
                let records = std::sync::Arc::new(Dispatches::default());
                workers.dispatches = Some(records.clone());
                let slots = session_pool(&mut workers, &Plan::read().unwrap(), 2).unwrap();
                for (i, slot) in slots.iter().enumerate() {
                    let stop = &workers.threads[i].0;
                    let (done, rx) = mpsc::channel();
                    if i == 0 {
                        stop.send(()).unwrap();
                    }
                    slot.send(Session {
                        image: vec![1, 2, 3],
                        dispatch: ([i as u8; 16], [2; 32], 1),
                        done,
                    })
                    .unwrap();
                    if i == 1 {
                        let mut buf = [0; 256];
                        // The stopped slot emits a cancel but never a data segment.
                        let cancel = socket.recv(&mut buf).unwrap();
                        assert!(cancel >= 4 && buf[0] == 12);
                        let n = socket.recv(&mut buf).unwrap();
                        assert!(buf[..n].ends_with(&[1, 2, 3]));
                        stop.send(()).unwrap();
                    }
                    assert_eq!(
                        rx.recv_timeout(Duration::from_secs(3))
                            .unwrap()
                            .unwrap_err()
                            .kind(),
                        io::ErrorKind::Interrupted
                    );
                }
                drop(slots);
                drop(workers);
                let sent = records.0.lock().unwrap();
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0, [1; 16]);
            },
        );
    }
    // [T430] Stop the signed response worker with an outstanding checkpoint and recover its reservations.
    #[test]
    fn response_stop_during_checkpoint_wait() {
        let fields = fixture("destination");
        cases(
            "secure_epp::tests::qualification::response_stop_during_checkpoint_wait",
            &[("reply", &fields)],
            |_| {
                let socket = peer();
                let p = Plan::read().unwrap();
                let mut workers = Workers::default();
                let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
                let (induct, reply) = data_induct(&p, &mut workers, mac).unwrap();
                let ct = CustodyTransfer {
                    admin: Ipn(10, 0),
                    sequence_id: 1,
                    sequence_number: 3,
                };
                let wire =
                    custody_reply(p.local, ct, p.dest, dtn_now_ms().unwrap(), 3, true).unwrap();
                reply.send(wire.clone()).unwrap();
                let mut buf = [0; 2048];
                assert!(socket.recv(&mut buf).unwrap() > 0);
                drop(workers);
                assert!(reply.send(wire).is_err());
                drop(reply);
                drop(induct);
                assert_eq!(Budget::node().unwrap().usage().current, 0);
            },
        );
    }
    // [T431] Recheck staged custody and expiry before launching each later record.
    #[test]
    fn invalidated_tail_never_leaves_the_outduct() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::invalidated_tail_never_leaves_the_outduct",
            &[("retired", &fields), ("expired", &fields)],
            |case| {
                let p = Plan::read().unwrap();
                let now = dtn_now_ms().unwrap();
                let store = Store::open(Path::new(":memory:")).unwrap();
                store.enable_ltp_staging().unwrap();
                let mut frames = Vec::new();
                for i in 1..=2 {
                    let ct = CustodyTransfer {
                        admin: p.local,
                        sequence_id: 1,
                        sequence_number: i,
                    };
                    let b = Bundle {
                        source: p.source,
                        destination: p.dest,
                        report_to: Some(Ipn(0, 0)),
                        creation_time_ms: now - 1000,
                        lifetime_ms: if case == "expired" && i == 2 {
                            500
                        } else {
                            60000
                        },
                        sequence: i,
                        payload: b"flight",
                    };
                    let f = incoming_frame(&b.encode_with_custody_crc32c(ct));
                    store.accept(&f).unwrap();
                    frames.push(f);
                }
                let dispatched = Dispatches::default();
                let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                let burst = SourceBurst {
                    plan: &p,
                    store: &store,
                    dispatched: &dispatched,
                    secret: &key,
                    retry: 1000,
                };
                let count = burst
                    .send(now - 1000, 2, None, |_, entry| {
                        assert_eq!(entry.0, frames[0][..16]);
                        dispatched.0.lock().unwrap().push(entry);
                        if case == "retired" {
                            store.release_local(&frames[1])?;
                        }
                        Ok(None)
                    })
                    .unwrap();
                assert_eq!(count, 1);
                assert!(store.is_pending(&frames[0]).unwrap());
                assert!(!store.is_pending(&frames[1]).unwrap());
            },
        );
    }
    // [T432] Respect zero release wait and reject an incompatible source window before worker startup.
    #[test]
    fn relay_coalescing_and_source_worker_limits() {
        let base = fixture("source");
        let relay = format!(
            "{} LTP_UPSTREAM_PEER_ID=99 LTP_RELAY_NODE=20 LTP_RELEASE_WAIT_US=0",
            fixture("relay")
        );
        let narrow =
            format!("{base} LTP_BCB_KEY_FILE=payload CUSTODY_RETRY_MS=500 LTP_TX_WINDOW=2");
        cases(
            "secure_epp::tests::qualification::relay_coalescing_and_source_worker_limits",
            &[("relay", &relay), ("narrow", &narrow)],
            |case| {
                let mut workers = Workers::default();
                fs::write("payload", [4u8; 32]).unwrap();
                let result = sender(
                    &mut workers,
                    Store::open(Path::new(":memory:")).unwrap(),
                    Duration::ZERO,
                );
                assert_eq!(result.is_ok(), case == "relay");
                assert!(workers.relay_release.is_none());
                assert_eq!(workers.threads.len(), usize::from(case == "relay"));
                drop(workers);
            },
        );
    }
    // [T433] Reject release group tuning on ineligible roles and direct transport.
    #[test]
    fn source_group_limits_require_reliable_transport() {
        cases(
            "secure_epp::tests::qualification::source_group_limits_require_reliable_transport",
            &[
                ("direct", "EPP_ROLE=source SQL_RELEASE_GROUP=2"),
                ("ltp", "LTP_ROLE=source SQL_RELEASE_GROUP=2"),
            ],
            |case| {
                let limits = source_limits(Role::Source);
                assert_eq!(limits.is_ok(), case == "ltp");
                assert!(source_limits(Role::Relay).is_err());
                assert!(!Path::new("rust-bpnode.db").exists());
            },
        );
    }

    // [T450] Observe stop on the live signed reply queue and release both worker generations.
    #[test]
    fn idle_response_worker_stops_with_queue_connected() {
        let fields = fixture("destination") + " MEMORY_BYTES=8388608";
        cases(
            "secure_epp::tests::qualification::idle_response_worker_stops_with_queue_connected",
            &[("idle", &fields)],
            |_| {
                let _peer = peer();
                let p = Plan::read().unwrap();
                for _ in 0..2 {
                    let mut workers = Workers::default();
                    let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
                    let (induct, reply) = data_induct(&p, &mut workers, mac).unwrap();
                    let usage = || Budget::node().unwrap().usage().current;
                    let baseline = usage();
                    assert!(baseline > 0);
                    // An invalid internal record releases its queue lease without submitting a session.
                    // Wait for that release before stopping. Keep the sender alive across the join.
                    reply.send(vec![0; 128]).unwrap();
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while usage() != baseline {
                        assert!(Instant::now() < deadline);
                        thread::yield_now();
                    }
                    let (stop, join) = workers.threads.pop().unwrap();
                    stop.send(()).unwrap();
                    while !join.is_finished() {
                        assert!(Instant::now() < deadline);
                        thread::yield_now();
                    }
                    join.join().unwrap();
                    assert!(reply.send(vec![0; 128]).is_err());
                    drop(induct);
                    assert_eq!(usage(), 0);
                }
            },
        );
    }
    // [T451] Reject absent descriptors and payloads before any group commit.
    #[test]
    fn null_group_and_payload_leave_no_admission() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::null_group_and_payload_leave_no_admission",
            &[("null", &fields)],
            |_| {
                let data = [1u8];
                let group = [
                    SourceAdu {
                        data: data.as_ptr(),
                        len: 1,
                    },
                    SourceAdu {
                        data: std::ptr::null(),
                        len: 0,
                    },
                ];
                // SAFETY: the explicit null guards reject absent inputs before any slice is made.
                // The non-null descriptor and payload remain live for the entire call.
                unsafe {
                    assert!(!RustBpNode_AdmitGroup(std::ptr::null(), 0, 10, 50));
                    assert!(!RustBpNode_AdmitGroup(group.as_ptr(), group.len(), 10, 50));
                }
                assert!(!Path::new("rust-bpnode.db").exists());
            },
        );
    }
    // Prepare a data transfer frame for the receiver fixture.
    fn data_frame(p: &Plan, now: u64, number: u64, bytes: &[u8]) -> Vec<u8> {
        let b = Bundle {
            source: p.source,
            destination: p.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            lifetime_ms: 60000,
            sequence: number,
            payload: bytes,
        };
        incoming_frame(&b.encode_with_custody_crc32c(CustodyTransfer {
            admin: p.local,
            sequence_id: 1,
            sequence_number: number,
        }))
    }
    // [T452] Retain expired launch slots and oversized offers without dispatching the suffix.
    #[test]
    fn burst_deadline_and_closed_contact_keep_custody() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::burst_deadline_and_closed_contact_keep_custody",
            &[("closed", &fields), ("due", &fields), ("large", &fields)],
            |case| {
                let p = Plan::read().unwrap();
                let now = dtn_now_ms().unwrap();
                let store = Store::open(Path::new(":memory:")).unwrap();
                store.enable_ltp_staging().unwrap();
                let payload = vec![
                    1u8;
                    if case == "large" {
                        MAX_BUNDLE - 100
                    } else {
                        10
                    }
                ];
                let a = data_frame(&p, now, 1, &payload);
                let b = data_frame(&p, now, 2, &payload);
                store.accept(&a).unwrap();
                store.accept(&b).unwrap();
                let dispatched = Dispatches::default();
                let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                let burst = SourceBurst {
                    plan: &p,
                    store: &store,
                    dispatched: &dispatched,
                    secret: &key,
                    retry: if case == "due" { 50 } else { 1000 },
                };
                if case == "closed" {
                    RustBpNode_SetContacts(0);
                }
                let count = burst
                    .send(now, 2, None, |_, entry| {
                        assert_eq!(case, "due");
                        assert_eq!(entry.0, a[..16]);
                        dispatched.0.lock().unwrap().push(entry);
                        let start = Instant::now();
                        while dtn_now_ms().unwrap() < entry.2 {
                            assert!(start.elapsed() < Duration::from_secs(3));
                            thread::sleep(Duration::from_millis(1));
                        }
                        Ok(None)
                    })
                    .unwrap();
                assert!(count <= usize::from(case == "due"));
                if case == "large" {
                    assert!(offer(&store, |_| panic!(), &p, Some(&key), now, 1000, None).is_err());
                }
                assert!(store.is_pending(&a).unwrap() && store.is_pending(&b).unwrap());
                assert!(dispatched.0.lock().unwrap().is_empty());
            },
        );
    }
    // [T453] Ignore release state from the wrong role and keep unoffered frames pending.
    #[test]
    fn signed_signal_never_uses_another_roles_slot() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::signed_signal_never_uses_another_roles_slot",
            &[("roles", &fields)],
            |_| {
                let mut p = Plan::read().unwrap();
                let store = Store::open(Path::new(":memory:")).unwrap();
                let now = dtn_now_ms().unwrap();
                let frame = data_frame(&p, now, 1, b"flight");
                store.accept(&frame).unwrap();
                let peer = p.downstream.unwrap();
                let mac = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0;
                let ack = custody_reply(
                    peer,
                    CustodyTransfer {
                        admin: p.local,
                        sequence_id: 1,
                        sequence_number: 1,
                    },
                    p.dest,
                    now,
                    1,
                    true,
                )
                .unwrap();
                let signed =
                    add_payload_bib_with_scope(&ack, &mac, peer, IntegrityScope::FULL).unwrap();
                for role in [Role::Source, Role::Relay] {
                    p.role = role;
                    let mut w = Workers::default();
                    if role == Role::Relay {
                        w.dispatches = Some(Default::default());
                    } else {
                        w.relay_release = Some(Default::default());
                    }
                    *EGRESS.lock().unwrap() = Some(w);
                    signal(&store, &p, &mac, &signed, now).unwrap();
                    assert!(store.is_pending(&frame).unwrap());
                    drop(EGRESS.lock().unwrap().take());
                }
            },
        );
    }
    // [T454] Check SPP gates and routed replies across receiver restart and bound the LTP relay worker count.
    #[test]
    fn managed_induct_contacts_and_restart() {
        let sockets: Vec<_> = (0..4)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let addr: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
        let base=format!("LISTEN={} PEER={} EPP_ROLE=relay EPP_RELAY_NODE=20 EPP_UPSTREAM_LISTEN={} EPP_UPSTREAM_PEER={} EPP_UPSTREAM_BIB_KEY_FILE=up EPP_DOWNSTREAM_BIB_KEY_FILE=down",addr[0],addr[1],addr[2],addr[3]);
        drop(sockets);
        let relay = format!("{base} SPP_CONTACTS=table");
        let destination=format!("LISTEN={} PEER={} EPP_ROLE=destination EPP_UPSTREAM_BIB_KEY_FILE=up EPP_BCB_KEY_FILE=secret SPP_CONTACTS=table",addr[0],addr[1]);
        let ltp=base.replace("EPP_","LTP_")+" LTP_ENGINE_ID=100 LTP_PEER_ID=101 LTP_UPSTREAM_PEER_ID=99 LTP_PEER_IP=127.0.0.1 LTP_HANDOFF_MS=0";
        cases(
            "secure_epp::tests::qualification::managed_induct_contacts_and_restart",
            &[
                ("missing", &base),
                ("relay", &relay),
                ("destination", &destination),
                ("ltp", &ltp),
            ],
            |case| {
                if case == "missing" {
                    assert!(validate().is_err());
                    return;
                }
                fs::write("up", [1; 64]).unwrap();
                fs::write("down", [2; 64]).unwrap();
                fs::write("secret", [3; 32]).unwrap();
                let local = address("RUST_BPNODE_LISTEN").unwrap();
                let peer = address("RUST_BPNODE_PEER").unwrap();
                if case == "ltp" {
                    let state = receiver(Duration::from_millis(1)).unwrap();
                    assert_eq!(state._workers.threads.len(), 2);
                    return;
                }
                let relay = case == "relay";
                let table = if relay {
                    format!(
                        "0 {local} {peer} 100 0\n1 {} {} 101 0 ion",
                        address("RUST_BPNODE_EPP_UPSTREAM_LISTEN").unwrap(),
                        address("RUST_BPNODE_EPP_UPSTREAM_PEER").unwrap()
                    )
                } else {
                    format!("0 {local} {peer} 100 0 ion")
                };
                fs::write("table", table).unwrap();
                assert_eq!(RustBpNode_LoadRoutes(), if relay { 3 } else { 1 });
                assert!(packet_mode().unwrap());
                let p = Plan::read().unwrap();
                let ct = CustodyTransfer {
                    admin: p.upstream.unwrap(),
                    sequence_id: 1,
                    sequence_number: 3,
                };
                let ack =
                    custody_reply(p.local, ct, p.dest, dtn_now_ms().unwrap(), 3, true).unwrap();
                assert_eq!(
                    Bundle::decode_legacy_admin(&ack).unwrap().destination,
                    ct.admin
                );
                let link = bpsec_bplib_rust::epp::Channel::open_spp(
                    peer,
                    local,
                    bpsec_bplib_rust::spp::Channel::new(100, 0).unwrap(),
                )
                .unwrap();
                for mask in [0, 1, 3] {
                    RustBpNode_SetContacts(mask);
                    assert!(RustBpNode_StartIngress());
                    link.send(b"bad").unwrap();
                    if mask == 0 {
                        thread::sleep(Duration::from_millis(40));
                        assert_eq!(RustBpNode_TakeRejectedIngressTotals().count, 0);
                        RustBpNode_SetContacts(3);
                    }
                    let end = Instant::now() + Duration::from_secs(3);
                    while RustBpNode_TakeRejectedIngressTotals().count == 0 {
                        assert!(Instant::now() < end);
                        thread::yield_now();
                    }
                    RustBpNode_StopIngress();
                    assert!(INGRESS.lock().unwrap().is_none());
                }
            },
        );
    }
    // [T455] Recheck contact and record ownership after a competing SQLite writer releases its turn.
    #[test]
    fn writer_queue_revalidates_before_arm() {
        let fields = fixture("source");
        cases(
            "secure_epp::tests::qualification::writer_queue_revalidates_before_arm",
            &[
                ("timeout", &fields),
                ("closed", &fields),
                ("retired", &fields),
                ("staged", &fields),
                ("staged-closed", &fields),
            ],
            |case| {
                let path = Path::new("pending.db");
                let store = Store::open(path).unwrap();
                store.enable_ltp_staging().unwrap();
                let reader = Store::open(path).unwrap();
                reader.enable_ltp_staging().unwrap();
                let plan = Plan::read().unwrap();
                let now = dtn_now_ms().unwrap();
                let a = data_frame(&plan, now, 1, b"first");
                let b = data_frame(&plan, now, 2, b"second");
                store.accept(&a).unwrap();
                store.accept(&b).unwrap();
                let turn = OUTBOX_WRITES.enter(Duration::from_secs(1)).unwrap();
                if case == "timeout" {
                    // Stall the actual queue through the offer deadline. No
                    // wire, retry or peer may be published. The waiter must
                    // leave no hole, and the same frame must remain eligible.
                    let error = thread::scope(|scope| {
                        scope
                            .spawn(move || {
                                let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                                offer(&reader, |_| panic!(), &plan, Some(&key), now, 1000, None)
                                    .unwrap_err()
                            })
                            .join()
                            .unwrap()
                    });
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    assert_eq!(OUTBOX_WRITES.depth(), 1);
                    drop(turn);
                    assert_eq!(OUTBOX_WRITES.depth(), 0);
                    let check = Store::open(path).unwrap();
                    assert!(check.protected_retry(&a).unwrap().is_none());
                    let sql = rusqlite::Connection::open(path).unwrap();
                    for table in ["custody_retry", "custody_offer_peers"] {
                        let count: usize = sql
                            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                                row.get(0)
                            })
                            .unwrap();
                        assert_eq!(count, 0);
                    }
                    assert_eq!(
                        check.first_eligible(now).unwrap().unwrap().as_ref(),
                        a.as_slice()
                    );
                    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                    assert!(offer(&check, |_| Ok(()), &plan, Some(&key), now, 1000, None).unwrap());
                    assert!(check.protected_retry(&a).unwrap().is_some());
                    return;
                }
                let (selected, ready) = std::sync::mpsc::sync_channel(0);
                let (resume, next) = std::sync::mpsc::sync_channel(0);
                thread::scope(|scope| {
                    let handle = scope.spawn(move || {
                        ARM_BARRIER.set(Some((selected, next)));
                        let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
                        if case.starts_with("staged") {
                            let dispatch = Dispatches::default();
                            let burst = SourceBurst {
                                plan: &plan,
                                store: &reader,
                                dispatched: &dispatch,
                                secret: &key,
                                retry: 1000,
                            };
                            assert_eq!(burst.send(now, 2, None, |_, _| panic!()).unwrap(), 0);
                        } else {
                            assert!(!offer(
                                &reader,
                                |_| panic!(),
                                &plan,
                                Some(&key),
                                now,
                                1000,
                                None
                            )
                            .unwrap());
                        }
                    });
                    ready.recv_timeout(Duration::from_secs(10)).unwrap();
                    if case.ends_with("closed") {
                        RustBpNode_SetContacts(0);
                    } else {
                        store.release_local(&a).unwrap();
                    }
                    drop(turn);
                    resume.send(()).unwrap();
                    handle.join().unwrap();
                });
                assert_eq!(store.is_pending(&a).unwrap(), case.ends_with("closed"));
                assert!(store.is_pending(&b).unwrap());
                assert!(store.protected_retry(&b).unwrap().is_none());
            },
        );
    }
    /// Install a protected clockless relay frame with a deterministic receipt time.
    fn insert_receipt(path: &str, frame: &[u8], at: u64) -> Store {
        let store = Store::open(Path::new(path)).unwrap();
        store.accept(frame).unwrap();
        let sql = rusqlite::Connection::open(path).unwrap();
        assert_eq!(
            sql.execute("UPDATE receipt_times SET dtn_ms=?", [at])
                .unwrap(),
            1
        );
        assert_eq!(store.receipt_time_ms(frame).unwrap(), Some(at));
        store
    }

    /// Create an authenticated payload with a hop-mutable Bundle Age of 13 ms.
    fn clockless_frame(plan: &Plan) -> Vec<u8> {
        let bundle = Bundle {
            source: plan.source,
            destination: plan.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 0,
            sequence: 2,
            lifetime_ms: 1000,
            payload: b"clockless",
        };
        let mut wire = bundle.encode_with_custody_crc32c(CustodyTransfer {
            admin: plan.local,
            sequence_id: 1,
            sequence_number: 1,
        });
        let pos = wire.windows(3).position(|w| w == [0x86, 13, 2]).unwrap();
        wire.splice(pos..pos, [0x85, 7, 3, 0, 0, 0x41, 13]);
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        incoming_frame(&bpsec::protect(&key, &wire).unwrap())
    }

    /// [T647] Interleave a selected offer and a handoff. No sleeps or wall-clock rounding
    /// decide whether an earlier durable baseline makes the frame expire.
    #[test]
    fn recheck_age_at_writer_turn() {
        let relay = "LTP_ROLE=relay LTP_RELAY_NODE=20";
        let direct = "EPP_ROLE=relay EPP_RELAY_NODE=20 EPP=1";
        cases(
            "secure_epp::tests::qualification::recheck_age_at_writer_turn",
            &[
                ("same", relay),
                ("later", relay),
                ("stable", relay),
                ("limit", relay),
                ("over", relay),
                ("younger", relay),
                ("no-clock", relay),
                ("direct", direct),
                ("direct-limit", direct),
            ],
            |case| {
                let plan = Plan::read().unwrap();
                let frame = clockless_frame(&plan);
                let out = insert_receipt("out.db", &frame, 70000);
                let baseline = match case {
                    "stable" | "no-clock" => 70000,
                    "limit" | "direct-limit" => 69013,
                    "over" => 69012,
                    "younger" => 69500,
                    _ => 68000,
                };
                let at = if case == "later" { 70001 } else { 70000 };
                let inbox = insert_receipt("in.db", &frame, baseline);
                inbox.stage_transit_handoff(&frame).unwrap();
                let reader = Store::open(Path::new("out.db")).unwrap();
                let turn = OUTBOX_WRITES.enter(Duration::from_secs(1)).unwrap();
                // Freeze the exact selection while the other connection owns
                // the writer. Complete the real FULL handoff before starting
                // the timed arm, so disk latency cannot choose the test outcome.
                let selected = eligible_offer(&reader, 70000).unwrap().unwrap();
                let image = prepare_offer(&reader, &selected, &plan, None).unwrap();
                assert!(image.is_none());
                assert!(inbox.try_flush_report_handoff(&out).unwrap());
                drop(turn);
                let mut images = Vec::new();
                let result = offer_with_clock(
                    &reader,
                    |wire| {
                        assert_eq!(OUTBOX_WRITES.depth(), 0);
                        images.push(wire.to_vec());
                        Ok(())
                    },
                    &plan,
                    (selected, image),
                    1000,
                    None,
                    || (case != "no-clock").then_some(at),
                );
                assert_eq!(out.receipt_time_ms(&frame).unwrap(), Some(baseline));
                let age = 13 + at - baseline;
                let expected = matches!(case, "stable" | "limit" | "direct-limit" | "younger");
                if case == "no-clock" {
                    assert!(result.is_err());
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
                assert_eq!(images.len(), usize::from(expected));
                if let Some(image) = images.first() {
                    assert_eq!(bpsec::bundle_age_ms(image).unwrap(), Some(age));
                    let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                    let opened = bpsec::unprotect(&key, image).unwrap();
                    assert_eq!(
                        Bundle::decode_legacy_lab(&opened).unwrap().payload,
                        b"clockless"
                    );
                }
                drop(out);
                let reopened = Store::open(Path::new("out.db")).unwrap();
                assert_eq!(
                    reopened.is_pending(&frame).unwrap(),
                    expected || case == "no-clock"
                );
                let sql = rusqlite::Connection::open("out.db").unwrap();
                for table in ["custody_retry", "custody_offer_peers"] {
                    let count = sql
                        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                            r.get::<_, usize>(0)
                        })
                        .unwrap();
                    assert_eq!(count, usize::from(expected));
                }
                if expected {
                    assert!(reopened.first_eligible(at + 999).unwrap().is_none());
                    assert!(reopened.first_eligible(at + 1000).unwrap().is_some());
                }
            },
        );
    }

    // [T456] Stop serial and grouped and paced source workers after data dispatch without losing custody.
    #[test]
    fn sender_shutdown_during_dispatch() {
        let base = fixture("source") + " LTP_BCB_KEY_FILE=payload";
        let serial = base.clone() + " CUSTODY_RETRY_MS=500";
        let paced = base.clone() + " LTP_TX_WINDOW=2 LTP_TX_BPS=4000";
        cases(
            "secure_epp::tests::qualification::sender_shutdown_during_dispatch",
            &[("serial", &serial), ("group", &base), ("paced", &paced)],
            |case| {
                let remote = peer();
                fs::write("payload", [4u8; 32]).unwrap();
                let p = Plan::read().unwrap();
                let path = Path::new("offers.db");
                let store = Store::open(path).unwrap();
                let now = dtn_now_ms().unwrap();
                let a = data_frame(&p, now, 1, b"first");
                let b = data_frame(&p, now, 2, b"second");
                store.accept(&a).unwrap();
                if case != "serial" {
                    store.accept(&b).unwrap();
                }
                let mut workers = Workers::default();
                sender(&mut workers, store, Duration::ZERO).unwrap();
                events::SEND.notify();
                let mut data = [0; 2048];
                let n = remote.recv(&mut data).unwrap();
                assert!(n > 16);
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    drop(workers);
                    tx.send(()).unwrap();
                });
                rx.recv_timeout(Duration::from_secs(4)).unwrap();
                let store = Store::open(path).unwrap();
                assert!(store.is_pending(&a).unwrap());
                if case != "serial" {
                    assert!(store.is_pending(&b).unwrap());
                }
            },
        );
    }

    // [T466] Join an idle induct and honor explicit sender pacing without grouping.
    #[test]
    fn idle_induct_and_explicit_sender_pacing() {
        let fields = fixture("source") + " LTP_BCB_KEY_FILE=payload";
        cases(
            "secure_epp::tests::qualification::idle_induct_and_explicit_sender_pacing",
            &[("idle", &fields), ("paced", &fields)],
            |case| {
                if case == "idle" {
                    let mut workers = Workers::default();
                    start_induct(
                        &mut workers,
                        Plan::read().unwrap(),
                        Duration::from_millis(1),
                        None,
                        None,
                    )
                    .unwrap();
                    drop(workers);
                    return;
                }
                if env::var_os("BPNODE_WORKER_SLEEP_MS").is_none() {
                    let result=Command::new(env::current_exe().unwrap()).args(["--exact","secure_epp::tests::qualification::idle_induct_and_explicit_sender_pacing"]).env("BPNODE_WORKER_SLEEP_MS","1").output().unwrap();
                    assert!(
                        result.status.success()
                            && String::from_utf8_lossy(&result.stdout)
                                .contains("1 passed; 0 failed"),
                        "{result:?}"
                    );
                    return;
                }
                fs::write("payload", [4; 32]).unwrap();
                let mut workers = Workers::default();
                let store = Store::open(Path::new("paced.db")).unwrap();
                sender(&mut workers, store, Duration::from_millis(1)).unwrap();
                assert!(workers.admission.is_some() && workers.dispatches.is_none());
            },
        );
    }
    // [T467] Drain eight signed custody transfers through the last burst slot over raw and encapsulated LTP.
    #[test]
    fn eight_record_signed_chain() {
        super::assurance::chain(
            "secure_epp::tests::qualification::eight_record_signed_chain",
            true,
            8,
        );
    }
}
