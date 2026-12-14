//! Single-writer STCP lab endpoint for a fixed transfer of 4 KiB segments
//! and a final BPE1 record. Use private working directories, immutable input,
//! fresh per-run keys and a trusted hop. ACK1 correlates IDs without a MAC.
//! The supervisor terminates the source after all acknowledgments have drained.
#[cfg(feature = "pq")]
#[path = "support/pq.rs"]
mod pq;
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    connection::StcpConnection,
    experimental_combined,
    host_custody::{Store, MAX_FRAME},
};
use std::{
    fs,
    net::TcpListener,
    path::Path,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
/// Check the authenticated record layout before indexing or persisting it.
/// This fixture uses one part per segment. Count includes the EOF record.
fn valid_record(data: &[u8], index: usize, count: usize) -> bool {
    if index >= count || count - 1 > u32::MAX as usize {
        return false;
    }
    let last = (count - 1) as u32;
    let (kind, parts, size) = if index + 1 == count {
        (b"BPE1", 0u32, 0u32)
    } else {
        (b"BPD1", 1u32, 4096u32)
    };
    data.len() == 40 + size as usize
        && data.starts_with(kind)
        && data[20..24] == (index as u32).to_be_bytes()
        && data[24..28] == 0u32.to_be_bytes()
        && data[28..32] == parts.to_be_bytes()
        && data[32..36] == last.to_be_bytes()
        && data[36..40] == size.to_be_bytes()
}

/// Run a source or sink. Reject malformed transfers without acknowledging
/// them. Local persistence failures must surface to the supervisor.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 || !matches!(args[1].as_str(), "source" | "sink") {
        return Err("usage: full_endpoint source|sink ADDRESS RECORD_COUNT".into());
    }
    let count: usize = args[3].parse()?;
    if count == 0 || count - 1 > u32::MAX as usize {
        return Err("invalid record count including EOF".into());
    }
    let use_pq = std::env::var_os("BPNODE_DEMO_PQ").is_some();
    if use_pq && !cfg!(feature = "pq") {
        return Err("build with --features pq".into());
    }
    let mut key = [0u8; 32];
    let mut bib = Vec::new();
    if !use_pq {
        key = fs::read("video.key")?
            .try_into()
            .map_err(|_| "invalid key")?;
        bib = fs::read("../../integrity.key")?;
    }
    #[cfg(feature = "pq")]
    let session: [u8; 16] = if use_pq {
        fs::read("session")?
            .try_into()
            .map_err(|_| "invalid session")?
    } else {
        [0; 16]
    };
    let db = Store::open(Path::new("store.db"))?;
    let timeout = Duration::from_secs(10);
    let sec = Ipn(10, 0);
    if args[1] == "source" {
        #[cfg(feature = "pq")]
        let saved = if use_pq && Path::new("pq.source").try_exists()? {
            let bytes = fs::read("pq.source")?;
            pq::check_source(&session, &bytes)?;
            Some(bytes)
        } else {
            None
        };
        let peer = args[2].parse()?;
        let out = db.plain_forwarder()?;
        let forwarder = thread::spawn(move || loop {
            match out.forward_plain_batch(peer, timeout) {
                Ok(true) => continue,
                Ok(false) => thread::park_timeout(Duration::from_millis(100)),
                Err(e) => {
                    eprintln!("{e}");
                    thread::sleep(Duration::from_secs(1));
                }
            }
        });
        fs::write("ready", [])?;
        while !Path::new("input/release").exists() {
            thread::sleep(Duration::from_millis(5));
        }
        #[cfg(feature = "pq")]
        if use_pq {
            let state = if let Some(bytes) = saved {
                bytes
            } else {
                let (packet, keys) = pq::create(&session)?;
                let created =
                    SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64 - 946684800000;
                let state = [packet, keys, created.to_be_bytes().to_vec()].concat();
                publish(".", "pq.source", &state)?;
                state
            };
            if state.len() != pq::SIZE + 104 || state[8..24] != session {
                return Err("wrong source state".into());
            }
            let (packet, tail) = state.split_at(pq::SIZE);
            let (keys, timestamp) = tail.split_at(96);
            key.copy_from_slice(&keys[..32]);
            bib = keys[32..].to_vec();
            let control = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: sec,
                creation_time_ms: u64::from_be_bytes(timestamp.try_into()?),
                sequence: u64::MAX,
                lifetime_ms: 3600000,
                payload: packet,
            };
            let mut frame = session[..8].to_vec();
            frame.extend(u64::MAX.to_be_bytes());
            frame.extend(control.encode_with_block_crcs());
            db.accept(&frame)?;
            forwarder.thread().unpark();
        }
        let mut ready = Vec::with_capacity(16);
        for i in 0..count {
            let path = format!("input/{i:08}.adu");
            while !Path::new(&path).exists() {
                thread::sleep(Duration::from_millis(5));
            }
            let data = fs::read(path)?;
            if !valid_record(&data, i, count) {
                return Err("invalid input record".into());
            }
            #[cfg(feature = "pq")]
            if use_pq && data.get(4..20) != Some(&session[..]) {
                return Err("wrong input session".into());
            }
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: sec,
                creation_time_ms: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64
                    - 946684800000,
                sequence: i as u64,
                lifetime_ms: 3600000,
                payload: &data,
            };
            let mut frame = data[4..12].to_vec();
            frame.extend_from_slice(&(i as u64).to_be_bytes());
            frame.extend(experimental_combined::seal(
                &bundle.encode_with_primary_crc(),
                &bib,
                &key,
                sec,
            )?);
            ready.push(frame);
            // Never wait for a held segment with unsent input in memory.
            if ready.len() == 16
                || i + 1 == count
                || !Path::new(&format!("input/{:08}.adu", i + 1)).try_exists()?
            {
                db.accept_batch(&ready)?;
                ready.clear();
                forwarder.thread().unpark();
            }
        }
        loop {
            thread::park();
        }
    }
    fs::create_dir_all("receipts")?;
    #[cfg(feature = "pq")]
    if use_pq && Path::new("pq.package").try_exists()? {
        let keys = pq::open(&session, &fs::read("pq.package")?)?;
        key.copy_from_slice(&keys[..32]);
        bib = keys[32..].to_vec();
    }
    let listener = TcpListener::bind(&args[2])?;
    fs::write("ready", [])?;
    for stream in listener.incoming() {
        let Ok(mut link) = StcpConnection::new(stream?, MAX_FRAME, timeout) else {
            continue;
        };
        let Ok(frame) = link.receive() else {
            continue;
        };
        if frame.len() < 16 {
            continue;
        }
        #[cfg(feature = "pq")]
        if use_pq {
            if frame[..8] != session[..8] {
                continue;
            }
            if frame[8..16] == u64::MAX.to_be_bytes() {
                let Ok(b) = Bundle::decode(&frame[16..]) else {
                    continue;
                };
                if b.source != Ipn(10, 1) || b.destination != Ipn(50, 1) || b.sequence != u64::MAX {
                    continue;
                }
                let Ok(keys) = pq::open(&session, b.payload) else {
                    continue;
                };
                if Path::new("pq.package").try_exists()? && fs::read("pq.package")? != b.payload {
                    continue;
                }
                db.accept(&frame)?;
                publish(".", "pq.package", b.payload)?;
                key.copy_from_slice(&keys[..32]);
                bib = keys[32..].to_vec();
                eprintln!("BPK1 installed ML-KEM-768 ML-DSA-65");
                if let Err(e) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
                    eprintln!("Package ACK lost: {e}");
                }
                continue;
            }
            if bib.is_empty() {
                continue;
            }
        }
        let Ok(plain) = experimental_combined::open(&frame[16..], &bib, &key, sec) else {
            continue;
        };
        let Ok(bundle) = Bundle::decode(&plain) else {
            continue;
        };
        let Ok(i) = usize::try_from(bundle.sequence) else {
            continue;
        };
        let data = bundle.payload;
        // The outer host ID is not covered by the bundle authentication.
        // Bind it to the verified session and sequence before database admission.
        if bundle.source != Ipn(10, 1)
            || bundle.destination != Ipn(50, 1)
            || !valid_record(data, i, count)
            || frame[..8] != data[4..12]
            || frame[8..16] != bundle.sequence.to_be_bytes()
        {
            continue;
        }
        #[cfg(feature = "pq")]
        if use_pq && data[4..20] != session {
            continue;
        }
        if let Err(e) = db.accept(&frame) {
            if e.kind() == std::io::ErrorKind::InvalidData {
                continue;
            }
            return Err(e.into());
        }
        if i + 1 < count {
            publish("receipts", &format!("{i:06}-00000.adu"), data)?;
            publish("output", &format!("ground-{i:06}.ts"), &data[40..])?;
        } else {
            for j in 0..i {
                let receipt = fs::read(format!("receipts/{j:06}-00000.adu"))?;
                if !valid_record(&receipt, j, count)
                    || receipt[4..20] != data[4..20]
                    || fs::read(format!("output/ground-{j:06}.ts"))? != receipt[40..]
                {
                    return Err("receipt or published output mismatch".into());
                }
            }
            publish("output", "complete", data)?;
        }
        // The peer can disappear after publication but before receiving the ACK.
        // Leave the durable record intact. On replay, accept checks its digest
        // and publish verifies the existing bytes before we acknowledge again.
        if let Err(error) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
            use std::io::ErrorKind::*;
            match error.kind() {
                BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected | TimedOut
                | WouldBlock => {
                    eprintln!("Custody ACK lost for sequence {i}: {error}");
                    continue;
                }
                _ => return Err(error.into()),
            }
        }
    }
    Ok(())
}

/// Publish only complete, synced files. The supervisor provides a private
/// directory per node and a single writer. Identical replays preserve inodes.
fn publish(dir: &str, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = Path::new(dir).join(name);
    if path.exists() {
        if fs::read(&path)? != bytes {
            return Err(std::io::Error::other("conflicting published file"));
        }
    } else {
        let tmp = Path::new(dir).join("partial");
        if name == "pq.source" {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut secret = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            secret.write_all(bytes)?;
        } else {
            fs::write(&tmp, bytes)?;
        }
        fs::File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, path)?;
    }
    fs::File::open(dir)?.sync_all()
}
