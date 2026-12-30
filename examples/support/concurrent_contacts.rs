//! Gate slow peers on real TCPCL sockets. The default child uses the native
//! BPNode worker entry points. Set both native paths to run the same assertions
//! against the loadable application inside a Linux cFE host.

use super::{
    dtn_now_ms, RustBpNode_StartEgress, RustBpNode_StartIngress, RustBpNode_StopEgress,
    RustBpNode_StopIngress,
};
use bpsec_bplib_rust::{
    bpsec::{custody_transfer, protect_for_pair, unprotect_for_pair, EndpointPair},
    bundle::{Bundle, Ipn},
    custody::{confirms_acceptance_at, decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    io::{self, Read},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(4);

/// Own the child and its private databases even if a socket assertion fails.
struct Relay {
    child: Child,
    directory: PathBuf,
}
impl Drop for Relay {
    /// Reap the test relay and expose routing diagnostics if a checkpoint panicked.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Routing tests use stderr for route activation checks. Keep the evidence in
        // the test output if startup or a later checkpoint fails.
        if thread::panicking() {
            if let Ok(log) = fs::read_to_string(self.directory.join("routing.log")) {
                eprintln!("Relay {:?}: {log}", self.directory);
            }
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Allocate independent loopback contacts, letting the OS choose unused ports.
fn listener() -> TcpListener {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}

/// Bound operations well below the relay's 30-second contact timeout so a
/// serialized implementation cannot pass by silently expiring the stalled peer.
fn bounded(stream: TcpStream) -> TcpStream {
    stream.set_nonblocking(false).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream.set_write_timeout(Some(WAIT)).unwrap();
    stream
}

/// Advertise the test peer identity and bounded segment and transfer sizes.
fn session(node: u64) -> SessionInit {
    SessionInit {
        node_id: format!("ipn:{node}.0"),
        keepalive_seconds: 0,
        segment_mru: 1024,
        transfer_mru: 65536,
    }
}

/// Wait for native startup, then positively negotiate the named upstream peer.
fn upstream(addr: SocketAddr, node: u64) -> (TcpStream, SessionInit) {
    connect_nodes(addr, node, 40)
}

/// Wait for a configured TCPCL listener and verify its negotiated identity.
fn connect_nodes(addr: SocketAddr, node: u64, expected: u64) -> (TcpStream, SessionInit) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        if let Ok(s) = TcpStream::connect(addr) {
            break bounded(s);
        }
        assert!(Instant::now() < deadline, "relay listener did not start");
        thread::sleep(Duration::from_millis(10));
    };
    let remote = handshake(&mut stream, true, &session(node)).unwrap();
    assert_eq!(remote.node_id, format!("ipn:{expected}.0"));
    (stream, remote)
}

/// Produce protected test traffic using the destination's matched lunar pair.
fn subject(source: u64, dest: u64, n: u64) -> (Vec<u8>, CustodyTransfer) {
    let ct = CustodyTransfer {
        admin: Ipn(source, 0),
        sequence_id: 1,
        sequence_number: n,
    };
    let data = [source as u8, dest as u8, n as u8, 0xff];
    let bundle = Bundle {
        source: Ipn(dest - 40, 1),
        destination: Ipn(dest, 1),
        creation_time_ms: dtn_now_ms().unwrap(),
        lifetime_ms: 120_000,
        sequence: n,
        report_to: Some(Ipn(0, 0)),
        payload: &data,
    };
    let wire = protect_for_pair(
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
        &bundle.encode_with_custody_crc32c(ct),
        EndpointPair::new((dest - 49) as u8).unwrap(),
    )
    .unwrap();
    (wire, ct)
}

/// Offer the exact wire bytes and validate the upstream acceptance.
fn offer(
    stream: &mut TcpStream,
    remote: &SessionInit,
    source: u64,
    dest: u64,
    wire: &[u8],
    ct: CustodyTransfer,
) {
    send_bundle(stream, remote, 1, 64, wire).unwrap();
    let (_, wire) = receive_bundle(stream, &session(source), 65536).unwrap();
    let signals = decode_ccs_bundle(&wire, Ipn(40, 0), Ipn(source, 0)).unwrap();
    assert!(confirms_acceptance_at(&signals, ct, Some(Ipn(dest, 1))));
}

/// Send a newly generated application subject to the native relay.
fn submit(stream: &mut TcpStream, remote: &SessionInit, source: u64, dest: u64, n: u64) {
    let (wire, ct) = subject(source, dest, n);
    offer(stream, remote, source, dest, &wire, ct);
}

/// Read and transport-ACK an exact bundle, leaving the custody decision gated.
fn delivery(
    listener: &TcpListener,
    source: u64,
    dest: u64,
    n: u64,
) -> (TcpStream, SessionInit, CustodyTransfer) {
    delivery_via(listener, dest, source, dest, n)
}

/// Validate both TCPCL neighbor identity and the independent final BP destination.
fn delivery_via(
    listener: &TcpListener,
    hop: u64,
    source: u64,
    dest: u64,
    n: u64,
) -> (TcpStream, SessionInit, CustodyTransfer) {
    receive_from(listener, hop, 40, source, dest, n)
}

/// Verify a final delivery and the actual custodian that forwarded it to the MOC.
fn receive_from(
    listener: &TcpListener,
    hop: u64,
    previous: u64,
    source: u64,
    dest: u64,
    n: u64,
) -> (TcpStream, SessionInit, CustodyTransfer) {
    let deadline = Instant::now() + WAIT;
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break bounded(s),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => {
                panic!("route to {dest} did not deliver while the other peer was stalled: {e}")
            }
        }
    };
    let local = session(hop);
    let peer = handshake(&mut stream, false, &local).unwrap();
    assert_eq!(peer.node_id, format!("ipn:{previous}.0"));
    let (_, wire) = receive_bundle(&mut stream, &local, 65536).unwrap();
    let opened = unprotect_for_pair(
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
        &wire,
        EndpointPair::new((dest - 49) as u8).unwrap(),
    )
    .unwrap();
    let b = Bundle::decode_legacy_lab(&opened).unwrap();
    assert_eq!(
        (b.source, b.destination, b.sequence),
        (Ipn(dest - 40, 1), Ipn(dest, 1), n)
    );
    assert_eq!(b.payload, [source as u8, dest as u8, n as u8, 0xff]);
    let ct = custody_transfer(&wire).unwrap().unwrap();
    assert_eq!(ct.admin, Ipn(previous, 0));
    (stream, peer, ct)
}

/// Acknowledge only this downstream subject, on its negotiated contact.
fn release((mut stream, peer, ct): (TcpStream, SessionInit, CustodyTransfer), dest: u64) {
    let signal =
        encode_acceptance(Ipn(dest, 0), ct, dtn_now_ms().unwrap(), ct.sequence_number).unwrap();
    send_bundle(&mut stream, &peer, 2, 64, &signal).unwrap();
}

/// Require exact replay inventories as well as pending frames, retries and handoffs.
fn checkpoint(dir: &Path, total: i64, pending: i64) {
    checkpoint_with_retries(dir, total, pending, pending)
}

/// A bundle waiting for its first feasible path is durable with no retry armed.
fn checkpoint_with_retries(dir: &Path, total: i64, pending: i64, retries: i64) {
    let deadline = Instant::now() + WAIT;
    loop {
        let snapshot = |name| {
            let db = Connection::open_with_flags(dir.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
            db.query_row("SELECT count(*),count(frame),(SELECT count(*) FROM custody_retry),(SELECT count(*) FROM report_handoff) FROM records",[],
                |r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?))).unwrap()
        };
        let inbox = snapshot("rust-bpnode-in.db");
        let out = snapshot("rust-bpnode.db");
        if inbox == (total, 0, 0, 0) && out == (total, pending, retries, 0) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "inbox {inbox:?}, outbox {out:?}, expected {total} subjects and {pending} outstanding"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Run both directions with an explicitly gated ingress peer and gated egress CCS.
#[test]
fn slow_peers_do_not_block_other_contacts() {
    if std::env::var_os("BPNODE_WORKER_CHILD").is_some() {
        assert!(RustBpNode_StartEgress(), "relay egress startup");
        assert!(RustBpNode_StartIngress(), "relay ingress startup");
        let _ = io::stdin().read(&mut [0u8]);
        RustBpNode_StopIngress();
        RustBpNode_StopEgress();
        return;
    }
    let primary = listener();
    let alternate = listener();
    let core = std::env::var_os("BPNODE_TEST_NATIVE_CORE");
    let (ingress, mut relay) = start_relay(&primary, &alternate, None);
    for (round, (slow, fast, slow_link, fast_link)) in [
        (50, 51, &primary, &alternate),
        (51, 50, &alternate, &primary),
    ]
    .into_iter()
    .enumerate()
    {
        let base = 3 * round as u64;
        let (mut idle, peer) = upstream(ingress, 10); // Handshake finishes before any other inbound session.
        let (mut active, remote) = upstream(ingress, 11);
        submit(&mut active, &remote, 11, slow, base);
        let held = delivery(slow_link, 11, slow, base); // Deliberately withhold the downstream CCS.
        let (mut active, remote) = upstream(ingress, 11);
        submit(&mut active, &remote, 11, fast, base + 1);
        let mut fast_delivery = delivery(fast_link, 11, fast, base + 1);
        // A valid signal from the other contact covers the slow BSN but
        // has no authority over that destination. The following checkpoint
        // requires the slow frame and its retry to survive.
        let wrong_route =
            encode_acceptance(Ipn(fast, 0), held.2, dtn_now_ms().unwrap(), 100 + base).unwrap();
        send_bundle(&mut fast_delivery.0, &fast_delivery.1, 1, 64, &wrong_route).unwrap();
        release(fast_delivery, fast);
        checkpoint(&relay.directory, base as i64 + 2, 1);
        submit(&mut idle, &peer, 10, fast, base + 2);
        release(delivery(fast_link, 10, fast, base + 2), fast);
        checkpoint(&relay.directory, base as i64 + 3, 1);
        release(held, slow);
        checkpoint(&relay.directory, base as i64 + 3, 0);
    }
    // Simultaneous retries from one authenticated identity must consume one
    // durable sequence assignment and produce exactly one downstream delivery.
    let (wire, ct) = subject(10, 50, 6);
    let sessions = [upstream(ingress, 10), upstream(ingress, 10)];
    let barrier = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        for (mut socket, peer) in sessions {
            let (barrier, wire) = (&barrier, &wire);
            scope.spawn(move || {
                barrier.wait();
                offer(&mut socket, &peer, 10, 50, wire, ct);
            });
        }
    });
    release(delivery(&primary, 10, 50, 6), 50);
    checkpoint(&relay.directory, 7, 0);
    // Completing SESS_INIT alone does not grant admission to a third identity.
    let (mut unknown, peer) = upstream(ingress, 12);
    let (denied, _) = subject(12, 50, 7);
    assert!(send_bundle(&mut unknown, &peer, 1, 64, &denied).is_err());
    checkpoint(&relay.directory, 7, 0);
    if core.is_none() {
        drop(relay.child.stdin.take());
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = relay.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "worker shutdown failed to join");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Launch the same native worker child or cFE module for both contact fixtures.
fn start_relay(
    primary: &TcpListener,
    alternate: &TcpListener,
    plan: Option<&str>,
) -> (SocketAddr, Relay) {
    start_node(
        40,
        10,
        primary.local_addr().unwrap(),
        alternate.local_addr().unwrap(),
        plan,
    )
}

/// Start one isolated relay with its own identity, listener, stores and contact plan.
fn start_node(
    local: u64,
    upstream: u64,
    primary: SocketAddr,
    alternate: SocketAddr,
    plan: Option<&str>,
) -> (SocketAddr, Relay) {
    let mut nonce = [0u8; 16];
    bpsec_crypto::random(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "bpnode-contacts-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    fs::create_dir(&dir).unwrap();
    let core = std::env::var_os("BPNODE_TEST_NATIVE_CORE");
    let module = std::env::var_os("BPNODE_TEST_NATIVE_MODULE");
    assert_eq!(core.is_some(), module.is_some(), "supply both native paths");
    let mut command = if let (Some(core), Some(module)) = (core.as_ref(), module) {
        fs::create_dir(dir.join("cf")).unwrap();
        fs::copy(module, dir.join("cf/rust_bpnode_app.so")).unwrap();
        fs::write(
            dir.join("cf/cfe_es_startup.scr"),
            include_bytes!("../cfs_bpnode_app.scr"),
        )
        .unwrap();
        // The Linux PSP derives persistent System V keys from reusable inode
        // numbers. A private IPC namespace isolates both concurrent and later runs.
        let mut host = Command::new("unshare");
        host.args(["--user", "--map-current-user", "--ipc", "--"])
            .arg(fs::canonicalize(core).unwrap());
        host
    } else {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--nocapture",
            "--exact",
            "concurrent_contacts::slow_peers_do_not_block_other_contacts",
        ])
        .env("BPNODE_WORKER_CHILD", "1");
        cmd
    };
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("RUST_BPNODE_") {
            command.env_remove(key);
        }
    }
    command
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .env("RUST_BPNODE_LISTEN", "127.0.0.1:0")
        .env("RUST_BPNODE_PEER", primary.to_string())
        .env("RUST_BPNODE_ALT_PEER", alternate.to_string())
        .env("RUST_BPNODE_TCPCL_LOCAL_EID", format!("ipn:{local}.0"))
        .env("RUST_BPNODE_TCPCL_PEER_EID", "ipn:50.0")
        .env("RUST_BPNODE_TCPCL_IN_PEER_EID", format!("ipn:{upstream}.0"))
        .env("RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS", "ipn:11.0")
        .env("RUST_BPNODE_TCPCL_ALT_PEER_EID", "ipn:51.0")
        .env("RUST_BPNODE_ALT_NEXT_DESTINATION", "51")
        .env("RUST_BPNODE_RELAY_NODE", "50")
        .env("RUST_BPNODE_ALT_RELAY_NODE", "51")
        .env("RUST_BPNODE_TRANSIT_DUPLEX_CCS", "1")
        .env("RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY", "1")
        .env("RUST_BPNODE_CUSTODY_RETRY_MS", "60000")
        .env("RUST_BPNODE_TCPCL_TIMEOUT_MS", "30000")
        .env("RUST_BPNODE_TCPCL_SESSION_BUNDLES", "1")
        .env("RUST_BPNODE_INGRESS_WORKERS", "2")
        .env("BPNODE_WORKER_SLEEP_MS", "1")
        .env("CFE_RAM_MOUNT", "/ram4");
    if let Some(plan) = plan {
        fs::write(dir.join("routes.conf"), plan).unwrap();
        for var in [
            "RUST_BPNODE_PEER",
            "RUST_BPNODE_TCPCL_PEER_EID",
            "RUST_BPNODE_RELAY_NODE",
            "RUST_BPNODE_ALT_NEXT_DESTINATION",
            "RUST_BPNODE_ALT_PEER",
            "RUST_BPNODE_ALT_RELAY_NODE",
            "RUST_BPNODE_TCPCL_ALT_PEER_EID",
        ] {
            command.env_remove(var);
        }
        command.env("RUST_BPNODE_ROUTING_TABLE", "routes.conf");
    }
    // Reading the child's post-bind announcement eliminates the window
    // in which another parallel relay could claim a released probe port.
    let log = dir.join("routing.log");
    command.stderr(Stdio::from(fs::File::create(&log).unwrap()));
    let mut relay = Relay {
        child: command.spawn().unwrap(),
        directory: dir,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(
            relay.child.try_wait().unwrap().is_none(),
            "relay exited before announcing ingress"
        );
        let text = fs::read_to_string(&log).unwrap();
        // Ignore a partially written final line, including a truncated port.
        if let Some(address) = text
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .find_map(|line| line.trim_end().strip_prefix("BPNode bound ingress "))
        {
            let addr: SocketAddr = address.parse().unwrap();
            assert!(addr.ip().is_loopback() && addr.port() != 0);
            return (addr, relay);
        }
        assert!(Instant::now() < deadline, "no bound address from relay");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Four rounds stall each neighbor in turn, then exercise a scheduled
/// handover, a contact gap and a delayed CCS on a fresh TCPCL session.
#[test]
fn four_mocs_and_timed_handover() {
    let links = [listener(), listener(), listener(), listener()];
    let row = |slot: usize, d: u64| {
        format!(
            "ipn:{}.0 {} transit {d}",
            70 + slot,
            links[slot].local_addr().unwrap()
        )
    };
    let rows = (0..4).map(|i| row(i, 50 + i as u64)).collect::<Vec<_>>();
    let (ingress, relay) = start_relay(&links[0], &links[1], Some(&rows.join("\n")));
    let send = |dest, seq| {
        let (mut sock, peer) = upstream(ingress, 10);
        submit(&mut sock, &peer, 10, dest, seq);
    };
    for slow in 0..4 {
        let base = (slow * 4) as u64;
        let dest = 50 + slow as u64;
        send(dest, base);
        let held = delivery_via(&links[slow], 70 + slow as u64, 10, dest, base);
        // Offer all three before reading from any downstream socket.
        let fast: Vec<_> = (0..4).filter(|i| *i != slow).collect();
        for (n, &i) in fast.iter().enumerate() {
            send(50 + i as u64, base + 1 + n as u64);
        }
        // All four transfers must arrive before any receiver grants custody.
        let ready: Vec<_> = fast
            .iter()
            .enumerate()
            .map(|(n, &i)| {
                let peer = 70 + i as u64;
                let received =
                    delivery_via(&links[i], peer, 10, 50 + i as u64, base + 1 + n as u64);
                (received, peer)
            })
            .collect();
        checkpoint(&relay.directory, base as i64 + 4, 4);
        for (received, peer) in ready {
            release(received, peer);
        }
        checkpoint(&relay.directory, base as i64 + 4, 1);
        release(held, 70 + slow as u64);
        checkpoint(&relay.directory, base as i64 + 4, 0);
    }
    // An invalid replacement must leave all senders on the last valid plan.
    replace_plan(&relay, "bad route", "retaining active routing plan:");
    send(50, 16);
    let (old_session, _, old_ct) = delivery_via(&links[0], 70, 10, 50, 16);
    drop(old_session); // Accepted by transport; CCS will return after the handover.

    // Allow two of the relay's one-second plan scans before each timed change.
    const PLAN_LEAD_MS: u64 = 2200;
    // Close the old route first. TCPCL and storage latency must not consume
    // the interval in which we check the queued subject for early forwarding.
    let close = dtn_now_ms().unwrap() + PLAN_LEAD_MS;
    let gap = format!(
        "{} 0 {close}\n{}\n{}\n{}\n",
        rows[0], rows[1], rows[2], rows[3]
    );
    install_plan(&relay, &gap);
    let until = Instant::now() + WAIT;
    while dtn_now_ms().unwrap() < close + 100 {
        assert!(Instant::now() < until, "old window did not close");
        thread::sleep(Duration::from_millis(5));
    }
    send(50, 17);
    // Only the earlier offer (16) may have armed a retry. Subject 17 must
    // already be in the outbox without an offer to either neighbor.
    checkpoint_with_retries(&relay.directory, 18, 2, 1);

    let assert_idle = |slot: usize| {
        assert!(
            matches!(links[slot].accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "unexpected contact with neighbor {} during the gap",
            70 + slot
        );
    };
    assert_idle(0);
    assert_idle(1);

    // Keep the contact catalog fixed. The relay must install the replacement
    // while both routes are closed and then dispatch on the DTN clock.
    let reopen = dtn_now_ms().unwrap() + PLAN_LEAD_MS;
    install_plan(
        &relay,
        &format!("{gap}{} {reopen} {}\n", row(1, 50), u64::MAX),
    );
    assert!(dtn_now_ms().unwrap() + 100 < reopen, "missed contact gap");
    let deadline = Instant::now() + WAIT;
    while dtn_now_ms().unwrap() < reopen {
        assert_idle(0);
        // Only sample the new socket while comfortably inside the closed interval.
        if dtn_now_ms().unwrap() + 30 < reopen {
            assert_idle(1);
        }
        assert!(Instant::now() < deadline, "new window did not open");
        thread::sleep(Duration::from_millis(5));
    }
    assert_idle(0);
    let mut new_delivery = delivery_via(&links[1], 71, 10, 50, 17);
    // The new route owner cannot release the subject previously offered to 70.
    let wrong = encode_acceptance(Ipn(71, 0), old_ct, dtn_now_ms().unwrap(), 900).unwrap();
    send_bundle(&mut new_delivery.0, &new_delivery.1, 1, 64, &wrong).unwrap();
    release(new_delivery, 71);
    checkpoint(&relay.directory, 18, 1);
    let (mut back, peer) = upstream(ingress, 70);
    let late = encode_acceptance(Ipn(70, 0), old_ct, dtn_now_ms().unwrap(), 901).unwrap();
    send_bundle(&mut back, &peer, 1, 64, &late).unwrap();
    checkpoint(&relay.directory, 18, 0);
    let db = Connection::open(relay.directory.join("rust-bpnode.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM custody_offer_peers", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

/// Atomically publish a routing plan and wait for this exact revision to reach dispatch.
fn install_plan(surface: &Relay, text: &str) {
    use sha2::{Digest, Sha256};
    let installed = format!(
        "installed routing plan {:x}",
        Sha256::digest(text.as_bytes())
    );
    replace_plan(surface, text, &installed);
}

/// Require the relay's response before testing the plan or replacing it again.
fn replace_plan(surface: &Relay, text: &str, response: &str) {
    fs::write(surface.directory.join("next.conf"), text).unwrap();
    fs::rename(
        surface.directory.join("next.conf"),
        surface.directory.join("routes.conf"),
    )
    .unwrap();
    let until = Instant::now() + WAIT;
    while !fs::read_to_string(surface.directory.join("routing.log"))
        .unwrap()
        .contains(response)
    {
        assert!(Instant::now() < until, "relay did not report {response}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// Withdraw just the better orbiter's downstream contact. The lunar uplinks
/// stay operational and the surviving orbiter must carry all subsequent traffic.
#[test]
fn lost_orbiter_downlink_recomputes_path_and_drains_custody() {
    let moc_a = listener();
    let moc_b = listener();
    let mut orbiters = Vec::new();
    for (node, sink) in [(70, &moc_a), (71, &moc_b)] {
        let target = sink.local_addr().unwrap();
        let plan = format!("ipn:50.0 {target} transit 50");
        let (addr, host) = start_node(node, 40, target, target, Some(&plan));
        drop(connect_nodes(addr, 40, node));
        orbiters.push((addr, host));
    }
    let a = orbiters[0].0;
    let b = orbiters[1].0;
    let surviving = format!(
        "cgr 40\nipn:70.0 {a} transit 50\nipn:71.0 {b} transit 50\n\
        link 40 70 0 {end} 1000000 5\nlink 40 71 0 {end} 1000000 5\nlink 71 50 0 {end} 1000000 200",
        end = u64::MAX
    );
    let original = format!("{surviving}\nlink 70 50 0 {} 1000000 10", u64::MAX);
    let (surface_addr, surface) = start_node(40, 10, a, b, Some(&original));
    let transmit = |n| {
        let (mut stream, peer) = upstream(surface_addr, 10);
        submit(&mut stream, &peer, 10, 50, n);
    };
    transmit(0);
    let held = receive_from(&moc_a, 50, 70, 10, 50, 0);
    checkpoint(&surface.directory, 1, 0);
    checkpoint(&orbiters[0].1.directory, 1, 1);
    // Refuse new A-to-MOC connections; retain its prior in-flight custody receipt.
    drop(moc_a);
    install_plan(&surface, &surviving);
    // The withdrawn downlink has no effect on A's physical lunar TCPCL listener.
    drop(connect_nodes(a, 40, 70));
    for n in 1..=6 {
        transmit(n);
        release(receive_from(&moc_b, 50, 71, 10, 50, n), 50);
    }
    checkpoint(&surface.directory, 7, 0);
    checkpoint(&orbiters[1].1.directory, 6, 0);
    checkpoint(&orbiters[0].1.directory, 1, 1);
    release(held, 50);
    checkpoint(&orbiters[0].1.directory, 1, 0);
    // With both downlinks withdrawn, an admitted subject must remain in custody
    // without a speculative uplink offer. Restore B and drain that same subject.
    let disconnected = surviving
        .lines()
        .filter(|line| !line.trim_start().starts_with("link 71 50 "))
        .collect::<Vec<_>>()
        .join("\n");
    install_plan(&surface, &disconnected);
    transmit(7);
    checkpoint_with_retries(&surface.directory, 8, 1, 0);
    install_plan(&surface, &surviving);
    release(receive_from(&moc_b, 50, 71, 10, 50, 7), 50);
    checkpoint(&surface.directory, 8, 0);
    checkpoint(&orbiters[0].1.directory, 1, 0);
    checkpoint(&orbiters[1].1.directory, 7, 0);
    for node in [&surface, &orbiters[0].1, &orbiters[1].1] {
        for path in ["rust-bpnode-in.db", "rust-bpnode.db"] {
            let db = Connection::open_with_flags(
                node.directory.join(path),
                OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            assert_eq!(
                db.query_row("SELECT count(*) FROM custody_offer_peers", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }
}
