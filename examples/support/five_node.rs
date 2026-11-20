//! Rust source for a finite legacy five-node lab run.

use bpsec_bplib_rust::{
    bpsec::{protect, unprotect},
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::decode_ccs_bundle,
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, TcpStream},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Sends each staged ADU in order to legacy node 2 using the run's endpoint key.
pub fn send_run(
    input: &Path,
    key_path: &Path,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let key: [u8; 32] = fs::read(key_path)?
        .try_into()
        .map_err(|_| "expected a 32-byte key")?;
    let mut entries = fs::read_dir(input)?.collect::<Result<Vec<_>, _>>()?;
    entries.retain(|entry| entry.path().extension().is_some_and(|ext| ext == "adu"));
    entries.sort_by_key(|entry| entry.file_name());
    if entries.is_empty() {
        return Err("no staged source ADUs".into());
    }

    let timeout = Duration::from_secs(4);
    let mut contact = None;
    let outbox = input.with_file_name("protected-outbox");
    match fs::create_dir(&outbox) {
        Ok(()) => fs::File::open(input.parent().ok_or("missing run directory")?)?.sync_all()?,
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
    let observe_custody = std::env::var_os("RUST_BPSEC_OBSERVE_CUSTODY").is_some();
    let gate = std::env::var_os("RUST_BPSEC_SOURCE_GATE");
    let mut sent = 0;
    for (sequence, entry) in entries.iter().enumerate() {
        let data = fs::read(entry.path())?;
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Ipn(10, 0),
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
        let protected = staged_bundle(&outbox, &key, &bundle, &plain)?;
        let marker = outbox.join(format!("{sequence:08}.accepted"));
        let evidence = custody_evidence(creation_time_ms, sequence, &protected);
        if observe_custody && check_acceptance(&marker, &evidence)? {
            println!("Restored custody acceptance for sequence {sequence}");
            continue;
        }
        if contact.is_none() {
            contact = Some(connect_relay(port, timeout)?);
        }
        let (socket, local, peer) = contact.as_mut().ok_or("missing relay contact")?;
        send_bundle(
            &mut DeadlineStream::new(socket, timeout)?,
            peer,
            sequence as u64 + 1,
            4096,
            &protected,
        )?;
        sent += 1;
        if observe_custody {
            let (_, signal) = receive_bundle(
                &mut DeadlineStream::new(socket, Duration::from_secs(12))?,
                local,
                17000,
            )?;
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
            publish(&marker, &evidence)?;
            println!("Legacy relay accepted custody sequence {sequence}");
        }
        if sequence == 0 {
            if let Some(path) = &gate {
                wait_for_release(Path::new(path))?;
            }
        }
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

/// Binds durable acceptance to the lab peer and the exact protected artifact.
fn custody_evidence(sequence_id: u64, sequence: usize, protected: &[u8]) -> Vec<u8> {
    let mut evidence = format!("CCS1 ipn:20.0 ipn:10.0 {sequence_id} {sequence}\n").into_bytes();
    evidence.extend(openssl::sha::sha256(protected));
    evidence
}

/// A missing marker requires sending. An inconsistent marker fails closed.
fn check_acceptance(path: &Path, evidence: &[u8]) -> io::Result<bool> {
    match fs::read(path) {
        Ok(value) if value == evidence => {
            fs::File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?;
            Ok(true)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "custody acceptance evidence mismatch",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Reuses a protected artifact or durably publishes it before transport starts.
fn staged_bundle(
    outbox: &Path,
    key: &[u8; 32],
    bundle: &Bundle<'_>,
    expected_plain: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = outbox.join(format!("{:08}.cbor", bundle.sequence));
    match fs::read(&path) {
        Ok(wire) => {
            let plain = unprotect(key, &wire)?;
            if plain != expected_plain {
                return Err("protected outbox entry does not match staged ADU".into());
            }
            fs::File::open(outbox)?.sync_all()?;
            Ok(wire)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let wire = protect(key, expected_plain)?;
            publish(&path, &wire)?;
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
        fs::hard_link(&temporary, path)?;
        fs::remove_file(&temporary)?;
        fs::File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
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
