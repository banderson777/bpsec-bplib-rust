//! Gate slow peers on real TCPCL sockets. The default child uses the native
//! BPNode worker entry points. Set both native paths to run the same assertions
//! against the loadable application inside a Linux cFE host.

use super::{
    dtn_now_ms, RustBpNode_StartEgress, RustBpNode_StartIngress, RustBpNode_StopEgress,
    RustBpNode_StopIngress,
};
use bpsec_bplib_rust::{
    bpsec::{custody_transfer, protect_for_pair, unprotect_for_pair, LunarPair},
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
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        if let Ok(s) = TcpStream::connect(addr) {
            break bounded(s);
        }
        assert!(Instant::now() < deadline, "relay listener did not start");
        thread::sleep(Duration::from_millis(10));
    };
    let remote = handshake(&mut stream, true, &session(node)).unwrap();
    assert_eq!(remote.node_id, "ipn:40.0");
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
        report_to: Ipn(0, 0),
        payload: &data,
    };
    let wire = protect_for_pair(
        &[42; 32],
        &bundle.encode_with_custody_crc32c(ct),
        LunarPair::new((dest - 49) as u8).unwrap(),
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
    let local = session(dest);
    let peer = handshake(&mut stream, false, &local).unwrap();
    assert_eq!(peer.node_id, "ipn:40.0");
    let (_, wire) = receive_bundle(&mut stream, &local, 65536).unwrap();
    let opened =
        unprotect_for_pair(&[42; 32], &wire, LunarPair::new((dest - 49) as u8).unwrap()).unwrap();
    let b = Bundle::decode_legacy_lab(&opened).unwrap();
    assert_eq!(
        (b.source, b.destination, b.sequence),
        (Ipn(dest - 40, 1), Ipn(dest, 1), n)
    );
    assert_eq!(b.payload, [source as u8, dest as u8, n as u8, 0xff]);
    let ct = custody_transfer(&wire).unwrap().unwrap();
    assert_eq!(ct.admin, Ipn(40, 0));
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
        if inbox == (total, 0, 0, 0) && out == (total, pending, pending, 0) {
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
        assert!(RustBpNode_StartEgress() && RustBpNode_StartIngress());
        let _ = io::stdin().read(&mut [0u8]);
        RustBpNode_StopIngress();
        RustBpNode_StopEgress();
        return;
    }
    let primary = listener();
    let alternate = listener();
    let ingress = listener().local_addr().unwrap();
    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce).unwrap();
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
        Command::new(fs::canonicalize(core).unwrap())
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
    let child = command
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .env("RUST_BPNODE_LISTEN", ingress.to_string())
        .env(
            "RUST_BPNODE_PEER",
            primary.local_addr().unwrap().to_string(),
        )
        .env(
            "RUST_BPNODE_ALT_PEER",
            alternate.local_addr().unwrap().to_string(),
        )
        .env("RUST_BPNODE_TCPCL_LOCAL_EID", "ipn:40.0")
        .env("RUST_BPNODE_TCPCL_PEER_EID", "ipn:50.0")
        .env("RUST_BPNODE_TCPCL_IN_PEER_EID", "ipn:10.0")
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
        .env("CFE_RAM_MOUNT", "/ram4")
        .spawn()
        .unwrap();
    let mut relay = Relay {
        child,
        directory: dir,
    };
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
