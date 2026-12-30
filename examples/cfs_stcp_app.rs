//! Rust work step called by the native cFE application shim.

use bpsec_bplib_rust::bundle::{Bundle, Ipn};
use bpsec_bplib_rust::connection::StcpConnection;
#[cfg(feature = "tcpcl")]
use bpsec_bplib_rust::report_archive::{receive_reports, ReportArchive};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

#[path = "support/bib_exchange.rs"]
mod bib_exchange;

#[path = "support/five_node.rs"]
#[cfg(feature = "tcpcl")]
mod five_node;

#[path = "support/live_relay.rs"]
#[cfg(feature = "tcpcl")]
mod live_relay;

#[path = "support/video_sink.rs"]
#[cfg(feature = "tcpcl")]
mod video_sink;

#[path = "support/relay.rs"]
#[cfg(feature = "tcpcl")]
mod relay;

/// Verifies an STCP exchange on the cFE task and returns zero on success.
/// Catches Rust panics before control returns to Executive Services.
#[no_mangle]
pub extern "C" fn RustStcp_AppStep() -> i32 {
    match std::panic::catch_unwind(check_task) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            let _ = writeln!(io::stderr(), "Rust cFE smoke application: {error}");
            -1
        }
        Err(_) => -1,
    }
}

/// Selects the configured native cFE test path.
fn check_task() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "tcpcl"))]
    if [
        "RUST_BPSEC_COMBINED_SINK_OUTPUT",
        "RUST_BPSEC_PLAIN_SINK_OUTPUT",
        "RUST_BPSEC_REPORT_PORT",
        "RUST_BPSEC_RELAY_STORE",
        "RUST_BPSEC_SOURCE_DIR",
        "RUST_TCPCL_RELAY_PORT_BASE",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        return Err("requested lab task requires the tcpcl feature".into());
    }
    #[cfg(feature = "tcpcl")]
    if let Some(output) = std::env::var_os("RUST_BPSEC_COMBINED_SINK_OUTPUT") {
        return combined_sink(output);
    }
    #[cfg(feature = "tcpcl")]
    if let Some(output) = std::env::var_os("RUST_BPSEC_PLAIN_SINK_OUTPUT") {
        let port = std::env::var("RUST_BPSEC_PLAIN_SINK_PORT")?.parse()?;
        return receive_delivery(port, std::path::Path::new(&output), None, None);
    }
    #[cfg(feature = "tcpcl")]
    if let Some(port) = std::env::var_os("RUST_BPSEC_REPORT_PORT") {
        return report_sink(port);
    }
    if let Ok(role) = std::env::var("RUST_BPSEC_BIB_ROLE") {
        return bib_exchange::run(&role);
    }
    check_relay_task()
}

/// Deliver one verified record or a complete combined-protected video for ipn:50.1.
/// Accept one TCPCL contact from the lab's node 40. Acknowledge each
/// validated record after admission, and sync completed output before its ACK.
#[cfg(feature = "tcpcl")]
fn receive_delivery(
    port: u16,
    output: &std::path::Path,
    keys: Option<(&bpsec_crypto::KeyHandle, &bpsec_crypto::KeyHandle)>,
    session: Option<[u8; 16]>,
) -> Result<(), Box<dyn std::error::Error>> {
    use bpsec_bplib_rust::{
        connection::DeadlineStream,
        tcpcl::{handshake, receive_bundle_with_commit, SessionInit},
    };
    use std::time::SystemTime;
    let allocator = if keys.is_some() {
        match std::env::var("RUST_BPSEC_PROTECTED_DEST_ALLOCATOR") {
            Ok(value) => value.parse::<u32>()?,
            Err(std::env::VarError::NotPresent) => 0,
            Err(error) => return Err(error.into()),
        }
    } else {
        0
    };
    let destination = Ipn::from_parts(allocator, 50, 1);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let (mut socket, _) = listener.accept()?;
    // A video contact can pause while an intermediate node reopens its
    // upstream contact and retries custody signaling.
    let wait = Duration::from_secs(if session.is_some() { 60 } else { 15 });
    let local = SessionInit {
        node_id: "ipn:50.0".into(),
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
    };
    if handshake(&mut DeadlineStream::new(&mut socket, wait)?, false, &local)?.node_id != "ipn:40.0"
    {
        return Err("unexpected application sink peer".into());
    }
    let mut video = session
        .map(|id| video_sink::VideoSink::open(id, output))
        .transpose()?;
    loop {
        let mut complete = false;
        receive_bundle_with_commit(
            &mut DeadlineStream::new(&mut socket, wait)?,
            &local,
            17000,
            |wire| {
                let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
                let opened;
                let mut age = None;
                let wire = if let Some((integrity, encryption)) = keys {
                    (opened, age) = bpsec_bplib_rust::experimental_combined::open_for_delivery(
                        wire,
                        integrity,
                        encryption,
                        Ipn(10, 0),
                    )
                    .map_err(invalid)?;
                    opened.as_slice()
                } else {
                    wire
                };
                let bundle = Bundle::decode(wire).map_err(invalid)?;
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .and_then(|time| time.checked_sub(Duration::from_secs(946_684_800)))
                    .ok_or_else(|| invalid("invalid DTN clock"))?;
                let elapsed = if bundle.creation_time_ms == 0 {
                    age.ok_or_else(|| invalid("zero creation time requires Bundle Age"))?
                        .into()
                } else {
                    now.as_millis()
                        .saturating_sub(bundle.creation_time_ms.into())
                };
                check_delivery_profile(wire[1], &bundle, destination, elapsed).map_err(invalid)?;
                if let Some(video) = &mut video {
                    complete = video.accept(bundle.payload)?;
                    return Ok(());
                }
                complete = true;
                publish_plain(output, bundle.payload)?;
                Ok(())
            },
        )?;
        if complete {
            return Ok(());
        }
    }
}

/// Check the primary array marker, endpoints and age of an already decoded
/// record before the sink commits data or issues a transfer acknowledgment.
#[cfg(feature = "tcpcl")]
fn check_delivery_profile(
    marker: u8,
    bundle: &Bundle<'_>,
    destination: Ipn,
    elapsed: u128,
) -> Result<(), &'static str> {
    if marker != 0x89
        || bundle.destination != destination
        || bundle.source.0 == 0
        || elapsed > bundle.lifetime_ms.into()
    {
        return Err("bundle outside the lab application delivery profile");
    }
    Ok(())
}

/// Commit one plain payload without replacing a conflicting delivery. The final name
/// appears only after the staged bytes are durable. A repeated delivery may safely
/// acknowledge an existing byte-identical file after syncing its directory.
#[cfg(feature = "tcpcl")]
fn publish_plain(output: &std::path::Path, payload: &[u8]) -> io::Result<()> {
    use std::fs::{self, File, OpenOptions};
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut nonce = [0u8; 16];
    bpsec_crypto::random(&mut nonce).map_err(io::Error::other)?;
    let stage = parent.join(format!(".plain-{:032x}.tmp", u128::from_be_bytes(nonce)));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&stage)?;
    let result = (|| {
        file.write_all(payload)?;
        file.sync_all()?;
        match fs::hard_link(&stage, output) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let mut existing = Vec::new();
                File::open(output)?
                    .take(payload.len() as u64 + 1)
                    .read_to_end(&mut existing)?;
                if existing != payload {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
        bpsec_bplib_rust::relay_store::sync_directory(parent)
    })();
    fs::remove_file(stage)?;
    result
}

/// Exercise interrupted staging, lost acknowledgment, and conflicting replay.
#[test]
#[cfg(feature = "tcpcl")]
fn plain_delivery_replays_without_replacing_output() {
    let mut nonce = [0u8; 16];
    bpsec_crypto::random(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("plain-test-{:032x}", u128::from_be_bytes(nonce)));
    std::fs::create_dir(&dir).unwrap();
    let output = dir.join("payload");
    std::fs::write(dir.join(".plain-interrupted.tmp"), b"part").unwrap();
    publish_plain(&output, b"complete").unwrap();
    publish_plain(&output, b"complete").unwrap();
    assert_eq!(
        publish_plain(&output, b"conflict").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(output).unwrap(), b"complete");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Exchanges one frame in each direction with a raw TCP peer on loopback.
/// The raw peer verifies the legacy wire bytes independently of the codec.
fn check_connection() -> io::Result<()> {
    let timeout = Duration::from_secs(2);
    if let Some(address) = std::env::var_os("RUST_STCP_PEER") {
        let address: SocketAddr = address
            .to_str()
            .and_then(|value| value.parse().ok())
            .filter(SocketAddr::is_ipv4)
            .filter(|addr| addr.ip().is_loopback())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected a loopback IPv4 peer address",
                )
            })?;
        return exchange(TcpStream::connect_timeout(&address, timeout)?, timeout);
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let socket = TcpStream::connect_timeout(&listener.local_addr()?, timeout)?;
    let (mut peer, _) = listener.accept()?;
    peer.set_read_timeout(Some(timeout))?;
    peer.set_write_timeout(Some(timeout))?;
    let mut session = StcpConnection::new(socket, 3, timeout)?;
    session.send(b"DTN")?;
    let mut wire = [0; 7];
    peer.read_exact(&mut wire)?;
    check_request(wire)?;
    peer.write_all(b"\0\0\0\x03ACK")?;
    verify_response(&mut session)
}

/// Check the independent peer's exact wire image before it issues an acknowledgment.
fn check_request(wire: [u8; 7]) -> io::Result<()> {
    if &wire != b"\0\0\0\x03DTN" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected STCP wire bytes",
        ));
    }
    Ok(())
}

/// Sends the smoke request and verifies the peer response before returning.
fn exchange(socket: TcpStream, timeout: Duration) -> io::Result<()> {
    let fixture = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
    let expected = Bundle::decode(fixture).map_err(io::Error::other)?;
    let mut session = StcpConnection::new(socket, 1024, timeout)?;
    session.send(&expected.encode_with_block_crcs())?;
    let response = session.receive()?;
    let received = Bundle::decode(&response).map_err(io::Error::other)?;
    if received.destination != Ipn(2, 1)
        || received.source != Ipn(1, 2)
        || received.report_to != Some(received.source)
        || received.sequence != 41
        || received.creation_time_ms != expected.creation_time_ms
        || received.lifetime_ms != expected.lifetime_ms
        || received.payload != expected.payload
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected BPv7 bundle",
        ));
    }
    Ok(())
}

/// Checks the exact payload returned by either test peer.
fn verify_response(session: &mut StcpConnection) -> io::Result<()> {
    if session.receive()? != b"ACK" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected STCP response",
        ));
    }
    Ok(())
}

// Receive data protected by the combined security profile.
#[cfg(feature = "tcpcl")]
fn combined_sink(output: std::ffi::OsString) -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::var("RUST_BPSEC_COMBINED_SINK_PORT")?.parse()?;
    let integrity = bpsec_crypto::SoftwareCryptoProvider::load(
        std::env::var_os("RUST_BPSEC_BIB_KEY_FILE").ok_or("missing BIB key file")?,
        bpsec_crypto::Usage::Integrity,
    )?;
    let encryption = bpsec_crypto::SoftwareCryptoProvider::load(
        std::env::var_os("RUST_BPSEC_BCB_KEY_FILE").ok_or("missing BCB key file")?,
        bpsec_crypto::Usage::Confidentiality,
    )?;
    let session = std::env::var_os("RUST_BPSEC_COMBINED_VIDEO_SESSION")
        .map(|path| -> std::io::Result<[u8; 16]> {
            std::fs::read(path)?
                .try_into()
                .map_err(|_| std::io::Error::other("invalid session length"))
        })
        .transpose()?;
    receive_delivery(
        port,
        std::path::Path::new(&output),
        Some((&integrity, &encryption)),
        session,
    )
}
// Receive reports on the configured destination path.
#[cfg(feature = "tcpcl")]
fn report_sink(port: std::ffi::OsString) -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = port.to_str().ok_or("invalid report port")?.parse()?;
    let endpoint = Ipn(50, 0);
    let archive = ReportArchive::from_environment(endpoint)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let (mut socket, _) = listener.accept()?;
    receive_reports(&mut socket, endpoint, archive.as_ref())?;
    Ok(())
}
// Inspect relay completion and propagate a worker failure.
fn check_relay_task() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "tcpcl")]
    if let Some(directory) = std::env::var_os("RUST_BPSEC_RELAY_STORE") {
        let base = std::env::var("RUST_BPSEC_PORT_BASE")?.parse()?;
        let count = std::env::var("RUST_BPSEC_RELAY_COUNT")?.parse()?;
        return live_relay::run(std::path::Path::new(&directory), base, count);
    }
    #[cfg(feature = "tcpcl")]
    if let Some(run) = std::env::var_os("RUST_BPSEC_SOURCE_DIR") {
        let run = std::path::PathBuf::from(run);
        let port = std::env::var("RUST_BPSEC_RELAY_PORT")?.parse()?;
        return five_node::send_run(&run.join("input"), &run.join("video.key"), port);
    }
    #[cfg(feature = "tcpcl")]
    if let Some(base) = std::env::var_os("RUST_TCPCL_RELAY_PORT_BASE") {
        return relay::verify(base.to_str().ok_or("invalid relay port base")?.parse()?);
    }
    check_connection()?;
    Ok(())
}

// [T367] Verify each returned bundle field on a real loopback STCP exchange.
#[test]
fn native_exchange_validates_each_reply_field() {
    let reply = include_bytes!("../tests/fixtures/bpv7-reply-crc16.cbor");
    for case in 0..=7 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let timeout = Duration::from_secs(5);
        let worker = std::thread::spawn(move || exchange(client, timeout));
        let mut server = StcpConnection::new(peer, 1024, timeout).unwrap();
        assert_eq!(
            server.receive().unwrap(),
            include_bytes!("../tests/fixtures/bpv7-block-crc16.cbor")
        );
        let mut b = Bundle::decode(reply).unwrap();
        match case {
            0 => (),
            1 => b.destination = Ipn(3, 1),
            2 => b.source = Ipn(3, 2),
            3 => b.report_to = Some(Ipn(3, 3)),
            4 => b.sequence += 1,
            5 => b.creation_time_ms += 1,
            6 => b.lifetime_ms += 1,
            _ => b.payload = b"different",
        }
        server.send(&b.encode_with_block_crcs()).unwrap();
        let result = worker.join().unwrap();
        if case == 0 {
            result.unwrap()
        } else {
            assert_eq!(result.unwrap_err().to_string(), "unexpected BPv7 bundle")
        }
    }
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod mission_checks {
    use super::*;
    // Create a temporary path for this test's private files.
    fn temp() -> std::path::PathBuf {
        let mut token = [0; 8];
        bpsec_crypto::random(&mut token).unwrap();
        let dir = std::env::temp_dir().join(format!("bp-evidence-{:x}", u64::from_be_bytes(token)));
        std::fs::create_dir(&dir).unwrap();
        dir
    }
    use bpsec_bplib_rust::{
        connection::DeadlineStream,
        experimental_combined,
        tcpcl::{handshake, send_bundle, SessionInit},
    };
    use std::{
        fs, thread,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };
    /// [T636] Enforce the checked primary marker even with valid decoded fields.
    /// Confirm an unprotected primary cannot pass the outer decoder either.
    #[test]
    fn delivery_requires_checked_primary() {
        let frame = include_bytes!("../tests/fixtures/bpv7-primary-crc16.cbor");
        let bundle = Bundle::decode(frame).unwrap();
        let check = |marker| check_delivery_profile(marker, &bundle, bundle.destination, 0);
        check(0x89).unwrap();
        assert_eq!(
            check(0x88),
            Err("bundle outside the lab application delivery profile")
        );
        let mut invalid = frame.to_vec();
        invalid[1] = 0x88;
        assert!(Bundle::decode(&invalid).is_err());
    }

    // [T533] Require permitted sender and valid lifetime before final acknowledgment and publish protected video after the end marker.
    #[test]
    fn destination_commit_and_contact_policy() {
        for mode in [
            "wrong-peer",
            "destination",
            "expired",
            "unknown-age",
            "source",
            "plain",
            "video",
        ] {
            let dir = temp();
            let path = dir.join("result");
            let addr = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let worker = thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    match TcpStream::connect(addr) {
                        Ok(s) => break s,
                        Err(e)
                            if e.kind() == io::ErrorKind::ConnectionRefused
                                && Instant::now() < until =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("{e}"),
                    }
                };
                let mut io = DeadlineStream::new(&mut socket, Duration::from_secs(10)).unwrap();
                let local = SessionInit {
                    node_id: if mode == "wrong-peer" {
                        "ipn:41.0"
                    } else {
                        "ipn:40.0"
                    }
                    .into(),
                    keepalive_seconds: 0,
                    transfer_mru: 17000,
                    segment_mru: 4096,
                };
                let peer = handshake(&mut io, true, &local).unwrap();
                if mode == "wrong-peer" {
                    return;
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64
                    - 946684800000;
                for i in 0..if mode == "video" { 2 } else { 1 } {
                    let mut data = b"moon".to_vec();
                    if mode == "video" {
                        let (tag, fields, body) = if i == 0 {
                            (b"BPD1", [0u32, 0, 1, 1, 4], b"moon".as_slice())
                        } else {
                            (b"BPE1", [1, 0, 0, 1, 0], b"".as_slice())
                        };
                        data = tag.to_vec();
                        data.extend([8; 16]);
                        for n in fields {
                            data.extend(n.to_be_bytes());
                        }
                        data.extend(body);
                    }
                    let bundle = Bundle {
                        source: Ipn(if mode == "source" { 0 } else { 10 }, 1),
                        destination: Ipn(if mode == "destination" { 51 } else { 50 }, 1),
                        report_to: Some(Ipn(10, 0)),
                        creation_time_ms: match mode {
                            "expired" => 1,
                            "unknown-age" => 0,
                            _ => now,
                        },
                        sequence: i,
                        lifetime_ms: 60000,
                        payload: &data,
                    };
                    let mut wire = bundle.encode_with_crc32c();
                    if mode == "video" {
                        let mac = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
                        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                        wire = experimental_combined::seal(&wire, &mac, &key, Ipn(10, 0)).unwrap();
                    }
                    assert_eq!(
                        send_bundle(&mut io, &peer, i + 1, 4096, &wire).is_ok(),
                        matches!(mode, "plain" | "video"),
                        "{mode}"
                    );
                }
            });
            let mac = bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1();
            let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
            let result = receive_delivery(
                addr.port(),
                &path,
                (mode == "video").then_some((&mac, &key)),
                (mode == "video").then_some([8; 16]),
            );
            worker.join().unwrap();
            if matches!(mode, "plain" | "video") {
                result.unwrap();
                assert_eq!(fs::read(&path).unwrap(), b"moon");
            } else {
                assert!(result.is_err());
                assert!(!path.exists());
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }
}

// Supplemental dispatch qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod dispatch_checks {
    use super::*;
    // [T548] Require the exact STCP acknowledgment and reject a negative response.
    #[test]
    fn require_expected_ack_after_frame() {
        // A framing or payload mismatch must stop the peer before it sends an ACK.
        for request in [*b"\0\0\0\x02DTN", *b"\0\0\0\x03DNT"] {
            assert_eq!(
                check_request(request).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        check_request(*b"\0\0\0\x03DTN").unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut peer = l.accept().unwrap().0;
        let mut s = StcpConnection::new(client, 3, Duration::from_secs(2)).unwrap();
        peer.write_all(b"\0\0\0\x03NAK\0\0\0\x03ACK").unwrap();
        assert!(verify_response(&mut s).is_err());
        verify_response(&mut s).unwrap();
    }
}

// Supplemental recovery qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod recovery_checks {
    use super::*;
    // [T579] Remove unpublished data after a hard link failure and permit a subsequent valid delivery.
    #[test]
    fn failed_link_leaves_no_staging_file() {
        let dir = std::env::temp_dir().join(format!("sink-limits-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let out = dir.join("x".repeat(256));
        let err = publish_plain(&out, b"science").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENAMETOOLONG));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let good = dir.join("ok");
        publish_plain(&good, b"science").unwrap();
        assert_eq!(std::fs::read(good).unwrap(), b"science");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
