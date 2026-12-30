//! Durable BPv7 administrative report collection for the IPN lab profile.

use crate::bundle::{decode_uint, Bundle, Ipn};
use crate::relay_store::sync_directory;
#[cfg(feature = "tcpcl")]
use crate::{
    connection::DeadlineStream,
    tcpcl::{handshake, receive_bundle_with_commit, SessionInit},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
#[cfg(feature = "tcpcl")]
use std::{
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// The maximum wire bundle supported by the lab collector.
pub const REPORT_LIMIT: usize = 17_000;

/// Locally addressed report storage. Published names identify the exact received wire bytes.
pub struct ReportArchive {
    directory: PathBuf,
    endpoint: Ipn,
}

/// Create missing directories from the nearest existing ancestor, syncing each
/// parent before accepting reports so the archive name survives a restart.
fn create_archive_directory(directory: &Path) -> io::Result<()> {
    let absolute = std::path::absolute(directory)?;
    let mut missing = Vec::new();
    let mut ancestor = absolute.as_path();
    while !ancestor.try_exists()? {
        missing.push(ancestor);
        ancestor = ancestor
            .parent()
            .ok_or_else(|| io::Error::other("missing filesystem root"))?;
    }
    let builder = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    for path in missing.into_iter().rev() {
        if let Err(error) = builder.create(path) {
            if error.kind() != io::ErrorKind::AlreadyExists || !path.is_dir() {
                return Err(error);
            }
        }
        sync_directory(path.parent().expect("missing directory has a parent"))?;
    }
    if !absolute.is_dir() {
        return Err(io::Error::other("archive path must be a directory"));
    }
    if let Some(parent) = absolute.canonicalize()?.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

impl ReportArchive {
    /// Creates the archive directory and opens it for the selected administrative EID.
    pub fn open(directory: &Path, endpoint: Ipn) -> io::Result<Self> {
        create_archive_directory(directory)?;
        Ok(Self {
            directory: directory.to_owned(),
            endpoint,
        })
    }

    /// Configures a cFE destination archive through the deployment environment.
    pub fn from_environment(endpoint: Ipn) -> io::Result<Option<Self>> {
        match std::env::var("RUST_BPSEC_SAVE_REPORTS").as_deref() {
            Ok("0") => Ok(None),
            Ok("1") | Err(std::env::VarError::NotPresent) => {
                let directory = std::env::var_os("RUST_BPSEC_REPORT_DIR")
                    .unwrap_or_else(|| "bundle-reports".into());
                Self::open(Path::new(&directory), endpoint).map(Some)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RUST_BPSEC_SAVE_REPORTS must be 0 or 1",
            )),
        }
    }

    /// Stores checked wire bytes before acknowledging the final TCPCL segment.
    /// Accepts standard BSR, CCSDS CRS type 14, and legacy lab CRS type 3.
    pub fn save(&self, wire: &[u8]) -> io::Result<PathBuf> {
        let suffix = verify_report(wire, self.endpoint)?;
        let mut random = [0; 16];
        bpsec_crypto::random(&mut random).map_err(io::Error::other)?;
        let id = u128::from_be_bytes(random);
        let temporary = self.directory.join(format!(".report-{id:032x}"));
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(wire);
        let published = self.directory.join(format!("report-{digest:x}.{suffix}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary)?;
        let result = (|| {
            if suffix.ends_with(".gz") {
                compress_report(&file, wire)?;
            } else {
                file.write_all(wire)?;
            }
            file.sync_all()?;
            // Concurrent receptions can publish the same complete report.
            // Confirm that the published bytes are intact before acknowledging a retry.
            if let Err(error) = fs::hard_link(&temporary, &published) {
                if error.kind() != io::ErrorKind::AlreadyExists
                    || !fs::symlink_metadata(&published)?.is_file()
                {
                    return Err(error);
                }
                let expected = fs::read(&temporary)?;
                let mut existing = Vec::new();
                File::open(&published)?
                    .take(expected.len() as u64 + 1)
                    .read_to_end(&mut existing)?;
                if existing != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "published report differs from the received report",
                    ));
                }
            }
            Ok(())
        })();
        let cleanup = fs::remove_file(&temporary);
        result?;
        cleanup?;
        sync_directory(&self.directory)?;
        Ok(published)
    }
}

/// Identify an administrative bundle by its verified primary block.
pub fn is_administrative(wire: &[u8]) -> bool {
    crate::bib::split_signable_primary(wire).is_ok_and(|(primary, _, _)| primary[3] & 2 != 0)
}

/// Validate the local administrative EID and full report body and return its archive suffix.
/// With a configured keyring, verify a full-scope BIB from the primary source first.
/// Return an error for missing keys, invalid signatures or unsupported wire profiles.
pub fn verify_report(wire: &[u8], endpoint: Ipn) -> io::Result<&'static str> {
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
    if wire.len() > REPORT_LIMIT {
        return Err(invalid("report exceeds lab size limit"));
    }
    let plain;
    let wire = if let Some(directory) = std::env::var_os("RUST_BPSEC_REPORT_KEYS") {
        if directory.is_empty() {
            return Err(invalid("report key directory must not be empty"));
        }
        let (primary, _, _) = crate::bib::split_signable_primary(wire).map_err(invalid)?;
        if primary[3] & 2 == 0 {
            return Err(invalid("expected administrative report"));
        }
        let mut fields = &primary[5..];
        crate::bundle::decode_ipn(&mut fields).map_err(invalid)?;
        let reporter = crate::bundle::decode_ipn(&mut fields).map_err(invalid)?;
        let path = Path::new(&directory).join(format!("{}-{}.key", reporter.0, reporter.1));
        let key = load_report_key(&path)?;
        plain = crate::bib::verify_payload_bib_with_scope(
            wire,
            &key,
            reporter,
            crate::bib::IntegrityScope::FULL,
        )
        .map_err(invalid)?;
        plain.as_slice()
    } else {
        wire
    };
    let bundle = Bundle::decode_legacy_admin(wire).map_err(invalid)?;
    if bundle.destination != endpoint {
        return Err(invalid("report has a foreign destination"));
    }
    let mut body = bundle.payload;
    if decode_uint(&mut body, 0x80).map_err(invalid)? != 2 {
        return Err(invalid("expected a two-element administrative record"));
    }
    let kind = decode_uint(&mut body, 0).map_err(invalid)?;
    crate::report_body::validate(kind, body).map_err(invalid)
}

/// Handles report transfers on one bounded TCPCL session until the peer closes.
#[cfg(feature = "tcpcl")]
pub fn receive_reports(
    socket: &mut TcpStream,
    endpoint: Ipn,
    archive: Option<&ReportArchive>,
) -> io::Result<()> {
    const IDLE: Duration = Duration::from_secs(30);
    let end = Instant::now() + Duration::from_secs(300);
    let mut stream = DeadlineStream::new(socket, IDLE)?;
    let local = SessionInit {
        node_id: format!("ipn:{}.0", endpoint.0),
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: REPORT_LIMIT as u64,
    };
    handshake(&mut stream, false, &local)?;
    loop {
        let budget = || {
            end.checked_duration_since(Instant::now())
                .filter(|t| !t.is_zero())
                .map(|t| t.min(IDLE))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "report session budget exhausted")
                })
        };
        socket.set_read_timeout(Some(budget()?))?;
        if socket.peek(&mut [0u8; 1])? == 0 {
            return Ok(());
        }
        let mut stream = DeadlineStream::new(socket, budget()?)?;
        receive_bundle_with_commit(&mut stream, &local, REPORT_LIMIT, |wire| {
            if let Some(archive) = archive {
                archive.save(wire)?;
            } else {
                verify_report(wire, endpoint)?;
            }
            Ok(())
        })?;
    }
}

/// Runs the destination collector on a loopback TCPCL contact. Session errors are
/// logged and the listener remains available for sender retries.
#[cfg(feature = "tcpcl")]
pub fn serve(
    listener: TcpListener,
    endpoint: Ipn,
    archive: Option<&ReportArchive>,
) -> io::Result<()> {
    serve_connections(listener.incoming(), endpoint, archive)
}

/// Four reusable workers bound active sessions. The rendezvous channel
/// backpressures accept when all workers are busy and drains on listener exit.
#[cfg(feature = "tcpcl")]
fn serve_connections(
    connections: impl Iterator<Item = io::Result<TcpStream>>,
    endpoint: Ipn,
    archive: Option<&ReportArchive>,
) -> io::Result<()> {
    std::thread::scope(|scope| {
        let (send, recv) = std::sync::mpsc::sync_channel::<TcpStream>(0);
        let recv = std::sync::Arc::new(std::sync::Mutex::new(recv));
        for _ in 0..4 {
            let recv = recv.clone();
            std::thread::Builder::new()
                .name("report-session".into())
                .spawn_scoped(scope, move || loop {
                    let socket = recv.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(mut socket) = socket else { break };
                    if let Err(error) = receive_reports(&mut socket, endpoint, archive) {
                        eprintln!("report collector: {error}");
                    }
                })?;
        }
        for socket in connections {
            send.send(socket?).map_err(io::Error::other)?;
        }
        Ok(())
    })
}

// Load the key used to authenticate archived reports.
fn load_report_key(path: &Path) -> io::Result<bpsec_crypto::KeyHandle> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
    #[cfg(feature = "software")]
    {
        bpsec_crypto::SoftwareCryptoProvider::load(path, bpsec_crypto::Usage::Integrity)
            .map_err(invalid)
    }
    #[cfg(not(feature = "software"))]
    {
        let _ = path;
        Err(invalid("report key files require software provider"))
    }
}

// Encode the report in its compressed archive form.
fn compress_report(file: &File, wire: &[u8]) -> io::Result<()> {
    let mut child = Command::new("gzip")
        .arg("-n")
        .stdin(Stdio::piped())
        .stdout(file.try_clone()?)
        .spawn()?;
    let input = child
        .stdin
        .take()
        .expect("gzip was started with piped stdin")
        .write_all(wire);
    let status = child.wait()?;
    input?;
    if !status.success() {
        return Err(io::Error::other("gzip compression failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EOF at a transfer boundary is normal. EOF inside a segment signals data loss.
    #[test]
    #[cfg(feature = "tcpcl")]
    fn distinguishes_clean_close_from_partial_transfer() {
        for partial in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                receive_reports(&mut peer, Ipn(50, 0), None)
            });
            let mut peer = TcpStream::connect(address).unwrap();
            let hello = SessionInit {
                node_id: "ipn:40.0".into(),
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: REPORT_LIMIT as u64,
            };
            handshake(&mut peer, true, &hello).unwrap();
            if partial {
                peer.write_all(&[1, 3]).unwrap();
            }
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let result = server.join().unwrap();
            if partial {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            } else {
                result.unwrap();
            }
        }
    }

    /// One negotiated but idle contact must not delay another peer's committed report.
    #[test]
    #[cfg(feature = "tcpcl")]
    fn idle_report_sender_does_not_block_another() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Ipn(50, 0);
        let dir = std::env::temp_dir().join(format!(
            "collector-concurrent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let archive = ReportArchive::open(&dir, node).unwrap();
        let server = std::thread::spawn(move || {
            serve_connections(listener.incoming().take(2), node, Some(&archive))
        });
        let local = SessionInit {
            node_id: "ipn:40.0".into(),
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: REPORT_LIMIT as u64,
        };
        let connect = || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let peer = handshake(&mut s, true, &local).unwrap();
            (s, peer)
        };
        let (idle, _) = connect();
        let (mut active, peer) = connect();
        let wire = Bundle {
            source: Ipn(40, 0),
            destination: node,
            report_to: Some(Ipn(40, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 600_000,
            payload: &[0x82, 3, 0x80],
        }
        .encode_admin();
        crate::tcpcl::send_bundle(&mut active, &peer, 1, 4096, &wire).unwrap();
        let entries = fs::read_dir(&dir)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(fs::read(entries[0].path()).unwrap(), wire);
        drop(active);
        drop(idle);
        server.join().unwrap().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
    /// Rejects corrupted, foreign, and nonreport bundles at the archive boundary.
    #[test]
    fn classifies_checked_local_report_bundles() {
        let destination = Ipn(50, 0);
        for (payload, suffix) in [
            (
                &[
                    0x82, 1, 0x84, 0x84, 0x81, 0xf4, 0x81, 0xf4, 0x81, 0xf4, 0x81, 0xf5, 1, 0x82,
                    2, 0x82, 10, 1, 0x82, 1, 0,
                ][..],
                "bsr.cbor.gz",
            ),
            (
                &[0x82, 14, 0xa1, 1, 0x81, 0x83, 7, 24, 100, 2][..],
                "crs.cbor",
            ),
            (&[0x82, 3, 0x80][..], "crs.cbor"),
        ] {
            let mut wire = Bundle {
                destination,
                source: Ipn(40, 0),
                report_to: Some(Ipn(40, 0)),
                creation_time_ms: 1,
                sequence: 2,
                lifetime_ms: 600_000,
                payload,
            }
            .encode_admin();
            assert_eq!(verify_report(&wire, destination).unwrap(), suffix);
            assert!(verify_report(&wire, Ipn(30, 0)).is_err());
            wire[10] ^= 1;
            assert!(verify_report(&wire, destination).is_err());
        }
        let custody = Bundle {
            destination,
            source: Ipn(40, 0),
            report_to: Some(Ipn(40, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 600_000,
            payload: &[0x82, 13, 0xa0],
        }
        .encode_admin();
        assert!(verify_report(&custody, destination).is_err());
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
mod flight_checks {
    use super::*;
    use crate::bundle::Bundle;
    // Prepare a report for the archive test.
    fn report(payload: &[u8]) -> Bundle<'_> {
        Bundle {
            source: Ipn(40, 0),
            report_to: Some(Ipn(40, 0)),
            destination: Ipn(50, 0),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 600_000,
            payload,
        }
    }
    // [T494] Require a bounded administrative bundle with the report envelope.
    #[test]
    fn report_envelope_and_type_are_mandatory() {
        let endpoint = Ipn(50, 0);
        let r = report(&[0x82, 3, 0x80]);
        assert!(is_administrative(&r.encode_admin()));
        assert!(!is_administrative(&r.encode()));
        for wire in [
            r.encode(),
            report(&[0x81, 3]).encode_admin(),
            vec![0; REPORT_LIMIT + 1],
        ] {
            assert!(verify_report(&wire, endpoint).is_err());
        }
    }
    // [T493] Accept repeated report publication only on a regular file.
    #[test]
    fn duplicate_publication_requires_regular_file() {
        let root = std::env::temp_dir().join(format!("rust-report-check-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("reports");
        let endpoint = Ipn(50, 0);
        let archive = ReportArchive::open(&path, endpoint).unwrap();
        let wire = report(&[0x82, 3, 0x80]).encode_admin();
        let published = archive.save(&wire).unwrap();
        assert_eq!(archive.save(&wire).unwrap(), published);
        fs::remove_file(&published).unwrap();
        fs::create_dir(&published).unwrap();
        assert!(archive.save(&wire).is_err());
        fs::remove_dir(&published).unwrap();
        fs::write(&published, b"file").unwrap();
        assert!(ReportArchive::open(&published, endpoint).is_err());
        fs::remove_dir_all(&root).unwrap();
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
    // [T544] Reject empty key directory and non-administrative envelope and unavailable report credentials.
    #[test]
    fn keyed_report_requires_an_administrative_source() {
        use std::process::Command;
        if let Ok(dir) = std::env::var("ARCHIVE_CHECK_CHILD") {
            let b = Bundle {
                source: Ipn(10, 0),
                destination: Ipn(50, 0),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1,
                sequence: 2,
                lifetime_ms: 1000,
                payload: b"report",
            };
            let error = verify_report(&b.encode_with_block_crcs(), b.destination).unwrap_err();
            assert_eq!(
                error.to_string(),
                if dir.is_empty() {
                    "report key directory must not be empty"
                } else {
                    "expected administrative report"
                }
            );
            if !dir.is_empty() {
                assert_eq!(
                    verify_report(&b.encode_admin(), b.destination)
                        .unwrap_err()
                        .kind(),
                    io::ErrorKind::InvalidData
                );
            }
            return;
        }
        for dir in ["", "missing-report-keyring"] {
            let run=Command::new(std::env::current_exe().unwrap()).args(["--exact","report_archive::dispatch_checks::keyed_report_requires_an_administrative_source"]).env("ARCHIVE_CHECK_CHILD",dir).env("RUST_BPSEC_REPORT_KEYS",dir).output().unwrap();
            assert!(
                run.status.success() && String::from_utf8_lossy(&run.stdout).contains("1 passed"),
                "{run:?}"
            );
        }
    }
    // [T545] Propagate compressor failure on a full device.
    #[test]
    fn failed_compression_is_not_a_published_report() {
        let path = std::env::temp_dir().join(format!("zip-write-{}", std::process::id()));
        let file = File::create_new(&path).unwrap();
        compress_report(&file, b"record").unwrap();
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        assert_eq!(
            compress_report(&full, b"record").unwrap_err().to_string(),
            "gzip compression failed"
        );
        std::fs::remove_file(path).unwrap();
    }
}

// Supplemental resilience qualification.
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
mod resilience_checks {
    use super::*;
    // [T590] Converge on the same private archive and clean up staged reports on publication failure.
    #[test]
    fn racing_archive_creation_and_publication_failure() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("archive-resilience-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let dangling = root.join("broken");
        symlink("missing", &dangling).unwrap();
        assert_eq!(
            create_archive_directory(&dangling).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let blocked = root.join("readonly");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o500)).unwrap();
        let res = create_archive_directory(&blocked.join("reports"));
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        // A privileged runner can override discretionary access controls.
        if let Err(e) = res {
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        }
        let mut path = root.canonicalize().unwrap();
        for _ in 0..24 {
            path.push("level");
        }
        let barrier = std::sync::Barrier::new(6);
        std::thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| {
                    barrier.wait();
                    create_archive_directory(&path).unwrap();
                });
            }
        });
        assert!(path.is_dir());
        // Linux allows the staging name but rejects the longer content-addressed name.
        while path.as_os_str().len() < 4032 {
            let n = (4032 - path.as_os_str().len() - 1).min(200);
            if n == 0 {
                break;
            }
            path.push("r".repeat(n));
        }
        let archive = ReportArchive::open(&path, Ipn(50, 0)).unwrap();
        let wire = crate::bundle::Bundle {
            source: Ipn(40, 0),
            report_to: Some(Ipn(40, 0)),
            destination: Ipn(50, 0),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 600000,
            payload: &[0x82, 3, 0x80],
        }
        .encode_admin();
        assert_eq!(
            archive.save(&wire).unwrap_err().raw_os_error(),
            Some(libc::ENAMETOOLONG)
        );
        assert!(fs::read_dir(&path).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }
}
