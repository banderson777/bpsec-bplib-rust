//! Durable BPv7 administrative report collection for the IPN lab profile.

use crate::{
    bundle::{decode_uint, Bundle, Ipn},
    connection::DeadlineStream,
    tcpcl::{handshake, receive_bundle_with_commit, SessionInit},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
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
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    for path in missing.into_iter().rev() {
        if let Err(error) = builder.create(path) {
            if error.kind() != io::ErrorKind::AlreadyExists || !path.is_dir() {
                return Err(error);
            }
        }
        File::open(path.parent().expect("missing directory has a parent"))?.sync_all()?;
    }
    if !absolute.is_dir() {
        return Err(io::Error::other("archive path must be a directory"));
    }
    if let Some(parent) = absolute.canonicalize()?.parent() {
        File::open(parent)?.sync_all()?;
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
        openssl::rand::rand_bytes(&mut random).map_err(io::Error::other)?;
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
        File::open(&self.directory)?.sync_all()?;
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
        let key: [u8; 64] = fs::read(path)?
            .try_into()
            .map_err(|_| invalid("invalid reporter key length"))?;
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
pub fn receive_reports(
    socket: &mut TcpStream,
    endpoint: Ipn,
    archive: Option<&ReportArchive>,
) -> io::Result<()> {
    let mut stream = DeadlineStream::new(socket, Duration::from_secs(30))?;
    let local = SessionInit {
        node_id: format!("ipn:{}.0", endpoint.0),
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: REPORT_LIMIT as u64,
    };
    handshake(&mut stream, false, &local)?;
    loop {
        socket.set_read_timeout(Some(Duration::from_secs(30)))?;
        if socket.peek(&mut [0u8; 1])? == 0 {
            return Ok(());
        }
        let mut stream = DeadlineStream::new(socket, Duration::from_secs(30))?;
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
pub fn serve(
    listener: TcpListener,
    endpoint: Ipn,
    archive: Option<&ReportArchive>,
) -> io::Result<()> {
    for socket in listener.incoming() {
        if let Err(error) = receive_reports(&mut socket?, endpoint, archive) {
            eprintln!("report collector: {error}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EOF at a transfer boundary is normal. EOF inside a segment signals data loss.
    #[test]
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
                report_to: Ipn(40, 0),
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
            report_to: Ipn(40, 0),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 600_000,
            payload: &[0x82, 13, 0xa0],
        }
        .encode_admin();
        assert!(verify_report(&custody, destination).is_err());
    }
}
