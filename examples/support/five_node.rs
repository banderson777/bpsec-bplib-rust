//! Rust source for a finite legacy five-node lab run.

use bpsec_bplib_rust::{
    bpsec::{protect_rfc9173, unprotect_rfc9173},
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::decode_ccs_bundle,
    experimental_combined,
    relay_store::{publish_new, sync_directory},
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use bpsec_crypto::KeyHandle;
use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, TcpStream},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Keep the normal deadline outside the isolated silent-peer regression.
#[cfg(test)]
fn test_custody_deadline(default: Duration) -> Duration {
    if std::env::var("BP_SOURCE_CHECK").as_deref() == Ok("silent") {
        Duration::from_millis(150)
    } else {
        default
    }
}

/// Sends each staged ADU in order to legacy node 2 using the run's endpoint key.
pub fn send_run(
    input: &Path,
    key_path: &Path,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let load_keys = || {
        let key = bpsec_crypto::SoftwareCryptoProvider::load(
            key_path,
            bpsec_crypto::Usage::Confidentiality,
        )?;
        let integrity = std::env::var_os("RUST_BPSEC_BIB_KEY_FILE")
            .map(|p| bpsec_crypto::SoftwareCryptoProvider::load(p, bpsec_crypto::Usage::Integrity))
            .transpose()?;
        // Do not infer the experimental combined profile from a
        // second key file. Both choices must agree before loading staged ADUs.
        let experimental = std::env::var_os("RUST_BPSEC_EXPERIMENTAL_COMBINED");
        if experimental.is_some() != integrity.is_some() || experimental.is_some_and(|v| v != "1") {
            return Err("combined lab mode requires explicit opt-in and a BIB key".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((key, integrity))
    };
    let (key, integrity) = load_keys()?;
    let read_entries = || {
        let mut entries = fs::read_dir(input)?.collect::<Result<Vec<_>, _>>()?;
        entries.retain(|entry| entry.path().extension().is_some_and(|ext| ext == "adu"));
        entries.sort_by_key(|entry| entry.file_name());
        if entries.is_empty() {
            return Err("no staged source ADUs".into());
        }
        Ok::<_, Box<dyn std::error::Error>>(entries)
    };
    let entries = read_entries()?;

    let timeout = Duration::from_secs(4);
    let mut contact = None;
    let open_outbox = || {
        let outbox = input.with_file_name("protected-outbox");
        match fs::create_dir(&outbox) {
            Ok(()) => sync_directory(input.parent().ok_or("missing run directory")?)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error.into()),
        }
        let timestamp_path = outbox.join("creation-ms");
        let creation_time_ms = if timestamp_path.try_exists()? {
            fs::read_to_string(&timestamp_path)?.trim().parse()?
        } else {
            let timestamp: u64 = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .checked_sub(Duration::from_secs(946_684_800))
                .ok_or("host time precedes DTN epoch")?
                .as_millis()
                .try_into()?;
            publish(&timestamp_path, timestamp.to_string().as_bytes())?;
            timestamp
        };
        Ok::<_, Box<dyn std::error::Error>>((outbox, creation_time_ms))
    };
    let (outbox, creation_time_ms) = open_outbox()?;
    let custody_mode = || {
        let reclaim_custody = std::env::var_os("RUST_BPSEC_RECLAIM_CUSTODY").is_some();
        let observe_custody =
            reclaim_custody || std::env::var_os("RUST_BPSEC_OBSERVE_CUSTODY").is_some();
        if integrity.is_some() && observe_custody {
            return Err("combined source requires the two-block noncustodial profile".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((reclaim_custody, observe_custody))
    };
    let (reclaim_custody, observe_custody) = custody_mode()?;
    let gate = std::env::var_os("RUST_BPSEC_SOURCE_GATE");
    let mut sent = 0;
    for (sequence, entry) in entries.iter().enumerate() {
        let build_payload = || {
            let data = fs::read(entry.path())?;
            let bundle = Bundle {
                destination: Ipn(50, 1),
                source: Ipn(10, 1),
                report_to: Some(Ipn(10, 0)),
                creation_time_ms,
                sequence: sequence as u64,
                lifetime_ms: 3_600_000,
                payload: &data,
            };
            let plain = if observe_custody {
                bundle.encode_with_custody(creation_time_ms, sequence as u64, Ipn(10, 0))
            } else {
                bundle.encode_with_block_crcs()
            };
            Ok::<_, Box<dyn std::error::Error>>(plain)
        };
        let plain = build_payload()?;
        let artifact = outbox.join(format!("{sequence:08}.cbor"));
        let marker = outbox.join(format!("{sequence:08}.accepted"));
        let identity = format!("ipn:20.0 ipn:10.0 {creation_time_ms} {sequence}\n");
        let mut evidence = format!("CCS2 {identity}").into_bytes();
        evidence.extend(bpsec_crypto::sha256(&plain));
        let restored = || -> Result<bool, Box<dyn std::error::Error>> {
            if observe_custody {
                if let Some(can_reclaim) =
                    check_acceptance(&marker, &artifact, &evidence, &identity, &key, &plain)?
                {
                    if reclaim_custody && can_reclaim {
                        reclaim(&artifact)?;
                    }
                    println!("Restored custody acceptance for sequence {sequence}");
                    return Ok(true);
                }
            }
            Ok(false)
        };
        if restored()? {
            continue;
        }
        let mut deliver = || -> Result<_, Box<dyn std::error::Error>> {
            let protected = staged_bundle(&artifact, &key, integrity.as_ref(), &plain)?;
            if contact.is_none() {
                contact = Some(connect_relay(port, timeout)?);
            }
            let (socket, _local, peer) = contact.as_mut().ok_or("missing relay contact")?;
            send_bundle(
                &mut DeadlineStream::new(socket, timeout)?,
                peer,
                sequence as u64 + 1,
                4096,
                &protected,
            )?;
            Ok(protected)
        };
        let protected = deliver()?;
        let (socket, local, _) = contact.as_mut().ok_or("missing relay contact")?;
        sent += 1;
        let mut commit_acceptance = || {
            if observe_custody {
                let wait = Duration::from_secs(12);
                // Only the isolated silent-peer test uses the shorter deadline.
                #[cfg(test)]
                let wait = test_custody_deadline(wait);
                let (_, signal) = receive_bundle(
                    &mut DeadlineStream::new(socket, wait)?,
                    local,
                    17000,
                )
                .map_err(|error| {
                    if error.kind() == io::ErrorKind::TimedOut {
                        io::Error::new(io::ErrorKind::TimedOut, "custody signal deadline expired")
                    } else {
                        error
                    }
                })?;
                let signals = decode_ccs_bundle(&signal, Ipn(20, 0), Ipn(10, 0))?;
                if !signals.iter().any(|signal| {
                    signal.accepted
                        && signal.sequence_id == creation_time_ms
                        && signal
                            .ranges
                            .iter()
                            .any(|range| range.contains(&(sequence as u64)))
                }) {
                    return Err("legacy CCS did not accept the expected custody sequence".into());
                }
                evidence.extend(bpsec_crypto::sha256(&protected));
                publish(&marker, &evidence)?;
                if reclaim_custody {
                    reclaim(&artifact)?;
                    println!("Reclaimed custody-accepted sequence {sequence}");
                }
                println!("Legacy relay accepted custody sequence {sequence}");
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        commit_acceptance()?;
        let wait_for_gate = || {
            if sequence == 0 {
                if let Some(path) = &gate {
                    wait_for_release(Path::new(path))?;
                }
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        wait_for_gate()?;
    }
    println!("Rust cFE source sent {sent} protected ADUs");
    Ok(())
}

/// Opens an active TCPCL session to the expected legacy loopback relay.
fn connect_relay(
    port: u16,
    timeout: Duration,
) -> io::Result<(TcpStream, SessionInit, SessionInit)> {
    let startup = Instant::now() + Duration::from_secs(12);
    let address = (Ipv4Addr::LOCALHOST, port).into();
    let mut socket = loop {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(socket) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused && Instant::now() < startup =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    };
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
        node_id: "ipn:10.0".into(),
    };
    let peer = handshake(
        &mut DeadlineStream::new(&mut socket, timeout)?,
        true,
        &local,
    )?;
    if peer.node_id != "ipn:20.0" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected first relay identity",
        ));
    }

    Ok((socket, local, peer))
}

/// Restores acceptance only if the marker matches this staged bundle.
/// Legacy markers require the artifact and are retained without reclamation.
fn check_acceptance(
    marker: &Path,
    artifact: &Path,
    evidence: &[u8],
    identity: &str,
    key: &KeyHandle,
    plain: &[u8],
) -> Result<Option<bool>, Box<dyn std::error::Error>> {
    let saved = match fs::read(marker) {
        Ok(saved) => saved,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let modern = saved
        .strip_prefix(evidence)
        .filter(|digest| digest.len() == 32);
    if let Some(digest) = modern {
        match fs::read(artifact) {
            Ok(wire) if bpsec_crypto::sha256(&wire) == digest => (),
            Ok(_) => return Err("protected artifact does not match custody marker".into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    } else {
        let wire = fs::read(artifact)?;
        let mut legacy = format!("CCS1 {identity}").into_bytes();
        legacy.extend(bpsec_crypto::sha256(&wire));
        if saved != legacy || unprotect_rfc9173(key, &wire)? != plain {
            return Err("custody acceptance evidence mismatch".into());
        }
    }
    sync_parent(marker)?;
    Ok(Some(modern.is_some()))
}

/// Removes a protected file after acceptance is durable. Retry is idempotent.
fn reclaim(artifact: &Path) -> io::Result<()> {
    match fs::remove_file(artifact) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    sync_parent(artifact)
}

/// Flushes the directory entry containing the given outbox path.
fn sync_parent(path: &Path) -> io::Result<()> {
    sync_directory(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
}

/// Reuses a protected artifact or durably publishes it before transport starts.
fn staged_bundle(
    path: &Path,
    key: &KeyHandle,
    integrity: Option<&KeyHandle>,
    expected_plain: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    match fs::read(path) {
        Ok(wire) => {
            let matches = if let Some(integrity) = integrity {
                let plain = experimental_combined::open(&wire, integrity, key, Ipn(10, 0))?;
                Bundle::decode(&plain)? == Bundle::decode(expected_plain)?
            } else {
                unprotect_rfc9173(key, &wire)? == expected_plain
            };
            if !matches {
                return Err("protected outbox entry does not match staged ADU".into());
            }
            sync_parent(path)?;
            Ok(wire)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let wire = if let Some(integrity) = integrity {
                experimental_combined::seal(expected_plain, integrity, key, Ipn(10, 0))?
            } else {
                protect_rfc9173(key, expected_plain)?
            };
            publish(path, &wire)?;
            Ok(wire)
        }
        Err(error) => Err(error.into()),
    }
}

/// Syncs bytes and atomically links an immutable file into the outbox.
fn publish(path: &Path, wire: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let result = (|| -> io::Result<()> {
        file.write_all(wire)?;
        file.sync_all()?;
        drop(file);
        publish_new(&temporary, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result?;
    Ok(())
}

/// Waits for the isolated mission harness to release the remaining ADUs.
fn wait_for_release(path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !path.try_exists()? {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "source gate timed out",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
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
        bpsec::custody_transfer,
        custody::{encode_acceptance, CustodyTransfer},
    };
    use std::{net::TcpListener, process::Command, thread};
    // [T528] Verify legacy and current custody evidence before reclaiming a protected ADU.
    #[test]
    fn replay_markers_require_matching_subject() {
        let root = temp();
        let marker = root.join("marker");
        let file = root.join("artifact");
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let plain = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 0,
            lifetime_ms: 60000,
            payload: b"science",
        }
        .encode_with_block_crcs();
        let wire = staged_bundle(&file, &key, None, &plain).unwrap();
        assert_eq!(staged_bundle(&file, &key, None, &plain).unwrap(), wire);
        assert!(staged_bundle(&file, &key, None, b"other").is_err());
        let verify = |data: &[u8]| check_acceptance(&marker, &file, b"CCS2 id", "id", &key, data);
        assert_eq!(verify(&plain).unwrap(), None);
        fs::write(&marker, b"CCS2 id").unwrap();
        assert!(verify(&plain).is_err());
        let digest = bpsec_crypto::sha256(&wire);
        fs::write(&marker, [b"CCS1 id".as_slice(), &digest].concat()).unwrap();
        assert_eq!(verify(&plain).unwrap(), Some(false));
        assert!(verify(b"other").is_err());
        fs::write(&marker, [b"CCS2 id".as_slice(), &digest].concat()).unwrap();
        assert_eq!(verify(&plain).unwrap(), Some(true));
        fs::write(&file, b"other").unwrap();
        assert!(verify(&plain).is_err());
        reclaim(&file).unwrap();
        reclaim(&file).unwrap();
        assert_eq!(verify(&plain).unwrap(), Some(true));
        fs::create_dir(&file).unwrap();
        assert!(reclaim(&file).is_err());
        assert!(verify(&plain).is_err());
        assert!(staged_bundle(&file, &key, None, &plain).is_err());
        assert!(publish(&file, b"x").is_err());
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(verify(&plain).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    // [T529] Require peer and sequence agreement and replay accepted data without a second send.
    #[test]
    fn source_restarts_preserve_custody() {
        let Ok(mode) = std::env::var("BP_SOURCE_CHECK") else {
            for mode in [
                "plain",
                "observe",
                "reclaim",
                "identity",
                "sequence",
                "scope",
                "optin",
                "disabled",
                "conflict",
                "refuse",
                "disconnect",
                "silent",
                "combined",
            ] {
                let root = temp();
                let mut command = Command::new(std::env::current_exe().unwrap());
                command
                    .current_dir(&root)
                    .args([
                        "--exact",
                        "five_node::mission_checks::source_restarts_preserve_custody",
                        "--nocapture",
                    ])
                    .env("BP_SOURCE_CHECK", mode);
                for name in [
                    "RECLAIM_CUSTODY",
                    "OBSERVE_CUSTODY",
                    "BIB_KEY_FILE",
                    "EXPERIMENTAL_COMBINED",
                    "SOURCE_GATE",
                ] {
                    command.env_remove(format!("RUST_BPSEC_{name}"));
                }
                match mode {
                    "reclaim" => {
                        command.env("RUST_BPSEC_RECLAIM_CUSTODY", "1");
                    }
                    "observe" | "sequence" | "scope" | "refuse" | "disconnect" | "silent" => {
                        command.env("RUST_BPSEC_OBSERVE_CUSTODY", "1");
                    }
                    "combined" => {
                        command
                            .env("RUST_BPSEC_BIB_KEY_FILE", "mac")
                            .env("RUST_BPSEC_EXPERIMENTAL_COMBINED", "1");
                    }
                    "optin" => {
                        command.env("RUST_BPSEC_EXPERIMENTAL_COMBINED", "1");
                    }
                    "disabled" | "conflict" => {
                        command
                            .env("RUST_BPSEC_BIB_KEY_FILE", "mac")
                            .env(
                                "RUST_BPSEC_EXPERIMENTAL_COMBINED",
                                if mode == "disabled" { "0" } else { "1" },
                            )
                            .env("RUST_BPSEC_OBSERVE_CUSTODY", "1");
                    }
                    _ => {}
                }
                let output = command.output().unwrap();
                fs::remove_dir_all(root).unwrap();
                assert!(
                    output.status.success(),
                    "{mode}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };
        let input = Path::new("./input");
        let key = Path::new("video.key");
        fs::create_dir(input).unwrap();
        fs::write(key, [7; 32]).unwrap();
        fs::write("mac", [8; 64]).unwrap();
        fs::write("input/skip.txt", b"metadata").unwrap();
        assert!(send_run(input, key, 0).is_err());
        fs::write("input/a.adu", b"first").unwrap();
        fs::write("input/b.adu", b"second").unwrap();
        if matches!(mode.as_str(), "optin" | "disabled" | "conflict") {
            assert!(send_run(input, key, 0).is_err());
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let purpose = mode.clone();
        let other = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let local = SessionInit {
                node_id: if purpose == "identity" {
                    "ipn:21.0"
                } else {
                    "ipn:20.0"
                }
                .into(),
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 17000,
            };
            let mut io = DeadlineStream::new(&mut socket, Duration::from_secs(12)).unwrap();
            let peer = handshake(&mut io, false, &local).unwrap();
            if purpose == "identity" {
                return;
            }
            for i in 0..2 {
                let (_, wire) = receive_bundle(&mut io, &local, 17000).unwrap();
                if purpose == "combined" {
                    continue;
                }
                let ct = custody_transfer(&wire).unwrap();
                if purpose == "plain" {
                    assert!(ct.is_none());
                    continue;
                }
                let mut ct: CustodyTransfer = ct.unwrap();
                assert_eq!(ct.sequence_number, i);
                if purpose == "sequence" {
                    ct.sequence_number += 1;
                }
                if purpose == "scope" {
                    ct.sequence_id += 1;
                }
                // Confirm transfer-layer acceptance alone never releases custody.
                if purpose == "silent" {
                    use std::io::Read;
                    assert_eq!(io.read(&mut [0]).unwrap(), 0);
                    return;
                }
                if purpose == "disconnect" {
                    return;
                }
                let signal = if purpose == "refuse" {
                    bpsec_bplib_rust::custody::encode_refusal(Ipn(20, 0), ct, 1, i)
                } else {
                    encode_acceptance(Ipn(20, 0), ct, 1, i)
                }
                .unwrap();
                send_bundle(&mut io, &peer, i + 1, 4096, &signal).unwrap();
                if matches!(purpose.as_str(), "scope" | "sequence" | "refuse") {
                    break;
                }
            }
        });
        let result = send_run(input, key, port);
        if mode == "silent" {
            let error = result.unwrap_err().downcast::<io::Error>().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "custody signal deadline expired");
            assert!(Path::new("protected-outbox/00000000.cbor").is_file());
            assert!(!Path::new("protected-outbox/00000000.accepted").exists());
        } else if matches!(
            mode.as_str(),
            "identity" | "sequence" | "scope" | "refuse" | "disconnect"
        ) {
            assert!(result.is_err());
            assert!(!Path::new("protected-outbox/00000000.accepted").exists());
        } else {
            result.unwrap();
            if mode != "plain" && mode != "combined" {
                send_run(input, key, 0).unwrap();
                assert_eq!(
                    Path::new("protected-outbox/00000000.cbor").exists(),
                    mode == "observe"
                );
            }
        }
        other.join().unwrap();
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
    // [T558] Require agreement with the original subject before reusing a staged protected file.
    #[test]
    fn staged_combined_replay_checks_original_adu() {
        let root = std::env::temp_dir().join(format!("staged-adu-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let gate = root.join("gate");
        let (integrity, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 2,
            lifetime_ms: 10000,
            payload: b"observation",
        };
        let path = root.join("stage");
        let wire = b.encode_with_block_crcs();
        let staged = staged_bundle(&path, &key, Some(&integrity), &wire).unwrap();
        assert_eq!(
            staged_bundle(&path, &key, Some(&integrity), &wire).unwrap(),
            staged
        );
        let changed = Bundle { sequence: 3, ..b };
        assert!(staged_bundle(
            &path,
            &key,
            Some(&integrity),
            &changed.encode_with_block_crcs()
        )
        .is_err());
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(60));
                fs::write(&gate, []).unwrap();
            });
            wait_for_release(&gate).unwrap();
        });
        fs::remove_dir_all(root).unwrap();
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
    // [T580] Retain ciphertext on legacy acceptance even with reclamation enabled.
    #[test]
    fn legacy_acceptance_cannot_reclaim_staged_ciphertext() {
        use std::os::unix::fs::DirBuilderExt;
        if std::env::var_os("SOURCE_CCS1_CHILD").is_none() {
            let dir = std::env::temp_dir().join(format!("source-legacy-{}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("legacy_acceptance_cannot_reclaim_staged_ciphertext")
                .env("SOURCE_CCS1_CHILD", "1")
                .env("RUST_BPSEC_RECLAIM_CUSTODY", "1")
                .env_remove("RUST_BPSEC_BIB_KEY_FILE")
                .env_remove("RUST_BPSEC_EXPERIMENTAL_COMBINED")
                .current_dir(&dir)
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{out:?}"
            );
            return;
        }
        let key = Path::new("key");
        fs::write(key, [7; 32]).unwrap();
        let handle =
            bpsec_crypto::SoftwareCryptoProvider::load(key, bpsec_crypto::Usage::Confidentiality)
                .unwrap();
        let input = Path::new("./input");
        fs::create_dir(input).unwrap();
        fs::write("input/0.adu", b"science").unwrap();
        fs::create_dir("protected-outbox").unwrap();
        fs::write("protected-outbox/creation-ms", "100").unwrap();
        let plain = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 100,
            sequence: 0,
            lifetime_ms: 3_600_000,
            payload: b"science",
        }
        .encode_with_custody(100, 0, Ipn(10, 0));
        let file = Path::new("protected-outbox/00000000.cbor");
        let wire = staged_bundle(file, &handle, None, &plain).unwrap();
        let mut marker = b"CCS1 ipn:20.0 ipn:10.0 100 0\n".to_vec();
        marker.extend(bpsec_crypto::sha256(&wire));
        fs::write("protected-outbox/00000000.accepted", marker).unwrap();
        send_run(input, key, 0).unwrap();
        assert_eq!(fs::read(file).unwrap(), wire);
        assert_eq!(
            connect_relay(0, Duration::ZERO).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    // [T581] End a refused first contact and an absent source gate at their respective deadlines.
    #[test]
    fn missing_release_and_refused_startup_obey_independent_deadlines() {
        let guard =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        guard
            .bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let port = guard.local_addr().unwrap().as_socket().unwrap().port();
        let start = Instant::now();
        let gate = std::env::temp_dir().join(format!("absent-gate-{}", std::process::id()));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert_eq!(
                    connect_relay(port, Duration::from_secs(2))
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::ConnectionRefused
                );
                assert!(start.elapsed() >= Duration::from_secs(12));
            });
            assert_eq!(
                wait_for_release(&gate).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            assert!(start.elapsed() >= Duration::from_secs(15));
        });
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
    // [T598] Stop on an unusable staging path with the original ADU intact.
    #[test]
    fn source_stops_when_protected_outbox_cannot_be_created() {
        let root = std::env::temp_dir().join(format!("outbox-failure-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let key = root.join("source.key");
        fs::write(&key, [7; 32]).unwrap();
        // The short ADU and key remain readable. Only protected-outbox crosses PATH_MAX.
        let mut dir = root.canonicalize().unwrap();
        while dir.as_os_str().len() < 4082 {
            let n = (4082 - dir.as_os_str().len() - 1).min(200);
            if n == 0 {
                break;
            }
            dir.push("d".repeat(n));
        }
        let input = dir.join("i");
        fs::create_dir_all(&input).unwrap();
        fs::write(input.join("a.adu"), b"payload").unwrap();
        let err = send_run(&input, &key, 0).unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENAMETOOLONG)
        );
        assert_eq!(fs::read(input.join("a.adu")).unwrap(), b"payload");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}
