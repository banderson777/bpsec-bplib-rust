//! Rust source for a finite legacy five-node lab run.

use bpsec_bplib_rust::{
    bpsec::protect,
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    tcpcl::{handshake, send_bundle, SessionInit},
};
use std::{
    fs, io,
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
            Err(error) => return Err(error.into()),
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
        return Err("unexpected first relay identity".into());
    }

    let creation_time_ms = if let Some(path) = std::env::var_os("RUST_BPSEC_CREATION_FILE") {
        fs::read_to_string(path)?.trim().parse()?
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .checked_sub(Duration::from_secs(946_684_800))
            .ok_or("host time precedes DTN epoch")?
            .as_millis()
            .try_into()?
    };
    let gate = std::env::var_os("RUST_BPSEC_SOURCE_GATE");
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
        let protected = protect(&key, &bundle.encode_with_block_crcs())?;
        send_bundle(
            &mut DeadlineStream::new(&mut socket, timeout)?,
            &peer,
            sequence as u64 + 1,
            4096,
            &protected,
        )?;
        if sequence == 0 {
            if let Some(path) = &gate {
                wait_for_release(Path::new(path))?;
            }
        }
    }
    println!("Rust cFE source sent {} protected ADUs", entries.len());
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
