//! TCPCL peers for the opt-in live HDTN → native Rust BPNode custody regression.
use bpsec_bplib_rust::{
    bpsec::custody_transfer,
    bundle::{Bundle, Ipn},
    custody::{confirms_acceptance, decode_ccs_bundle, encode_ccsds_signal},
    experimental_combined,
    tcpcl::{handshake, receive_bundle, receive_bundle_with_commit, send_bundle, SessionInit},
};
use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Apply bounded I/O to each side of the live relay's one-transfer sessions.
fn bounded(socket: TcpStream) -> TcpStream {
    // Each small TCPCL segment waits for its ACK; eliminate Nagle/delayed-ACK
    // coupling so the test measures custody retry scheduling.
    socket.set_nodelay(true).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
}

/// Configure an administrative TCPCL identity with a small negotiated segment size.
fn session(node: u64) -> SessionInit {
    SessionInit {
        node_id: format!("ipn:{node}.0"),
        segment_mru: 128,
        transfer_mru: 17_000,
        keepalive_seconds: 0,
    }
}

/// Offer two actual HDTN outputs upstream, refuse A twice, accept B during A's
/// delay, then accept A before its transport ACK. Inspect the relay's durable drain.
#[test]
#[ignore = "run through examples/check_hdtn_custody.py with native cFS and HDTN"]
fn hdtn_through_native_custody() {
    let work = PathBuf::from(std::env::var_os("HDTN_CUSTODY_RUN").unwrap());
    let ingress = std::env::var("HDTN_CUSTODY_INGRESS").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    fs::write(
        work.join("downstream"),
        listener.local_addr().unwrap().to_string(),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let upstream = session(10);
    for i in 1..=2 {
        let wire = fs::read(work.join(format!("{i}.cbor"))).unwrap();
        let original = custody_transfer(&wire).unwrap().unwrap();
        let mut socket = loop {
            if let Ok(s) = TcpStream::connect(&ingress) {
                break bounded(s);
            }
            assert!(Instant::now() < deadline, "relay failed to listen");
            std::thread::sleep(Duration::from_millis(20));
        };
        let relay = handshake(&mut socket, true, &upstream).unwrap();
        assert_eq!(relay.node_id, "ipn:20.0");
        send_bundle(&mut socket, &relay, 1, 128, &wire).unwrap();
        let (_, ccs) = receive_bundle(&mut socket, &upstream, 17_000).unwrap();
        assert!(confirms_acceptance(
            &decode_ccs_bundle(&ccs, Ipn(20, 0), Ipn(10, 0)).unwrap(),
            original
        ));
    }
    let mac = bpsec_crypto::SoftwareCryptoProvider::load(
        work.join("mac"),
        bpsec_crypto::Usage::Integrity,
    )
    .unwrap();
    let aes = bpsec_crypto::SoftwareCryptoProvider::load(
        work.join("aes"),
        bpsec_crypto::Usage::Confidentiality,
    )
    .unwrap();
    let dest = session(50);
    listener.set_nonblocking(true).unwrap();
    for (expected, refused) in [(1, true), (2, false), (1, false)] {
        let mut socket = loop {
            match listener.accept() {
                Ok((s, _)) => break bounded(s),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("missing egress for bundle {expected}: {e}"),
            }
        };
        let relay = handshake(&mut socket, false, &dest).unwrap();
        assert_eq!(relay.node_id, "ipn:20.0");
        let mut reverse = socket.try_clone().unwrap();
        // Send CCS on the same TCP connection before the original transfer ACK.
        receive_bundle_with_commit(&mut socket, &dest, 17_000, |wire| {
            let plain = experimental_combined::open(wire, &mac, &aes, Ipn(10, 0)).unwrap();
            let delivered = Bundle::decode(&plain).unwrap();
            assert_eq!(delivered.sequence, expected);
            assert_eq!(delivered.payload, [expected as u8; 240]);
            let assigned = custody_transfer(wire).unwrap().unwrap();
            assert_eq!(assigned.admin, Ipn(20, 0));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                - 946684800000;
            if refused {
                let ccs =
                    encode_ccsds_signal(Ipn(50, 0), assigned, Ipn(50, 1), now, 1, false).unwrap();
                for id in 1..=2 {
                    send_bundle(&mut reverse, &relay, id, 32, &ccs)?;
                }
            } else {
                let ccs =
                    encode_ccsds_signal(Ipn(50, 0), assigned, Ipn(50, 1), now, expected, true)
                        .unwrap();
                send_bundle(&mut reverse, &relay, 1, 32, &ccs)?;
            }
            Ok(())
        })
        .unwrap();
    }
    let db = rusqlite::Connection::open_with_flags(
        work.join("relay/rust-bpnode.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let counts: (i64, i64, i64) = db
        .query_row(
            "SELECT count(*),count(frame),(SELECT count(*) FROM custody_retry) FROM records",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(counts, (2, 0, 0));
}
