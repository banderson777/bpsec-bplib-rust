//! Single-writer STCP lab endpoint for a fixed transfer of equal-sized segments
//! and a final BPE1 record. Use private working directories, immutable input,
//! fresh per-run keys and a trusted hop. ACK1 correlates IDs without a MAC.
//! The supervisor terminates the source after all acknowledgments have drained.
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    connection::StcpConnection,
    experimental_combined,
    host_custody::{Store, MAX_FRAME},
};
#[cfg(feature = "pq")]
use bpsec_crypto::bpk1 as pq;
use std::{
    fs,
    io::Write,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{mpsc, Arc},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
/// Check the authenticated record layout before indexing or persisting it.
/// This fixture uses one part per segment. Count includes the EOF record.
fn valid_record(data: &[u8], index: usize, count: usize, segment_bytes: u32) -> bool {
    if index >= count || count - 1 > u32::MAX as usize {
        return false;
    }
    let last = (count - 1) as u32;
    let (kind, parts, size) = if index + 1 == count {
        (b"BPE1", 0u32, 0u32)
    } else {
        (b"BPD1", 1u32, segment_bytes)
    };
    data.len() == 40 + size as usize
        && data.starts_with(kind)
        && data[20..24] == (index as u32).to_be_bytes()
        && data[24..28] == 0u32.to_be_bytes()
        && data[28..32] == parts.to_be_bytes()
        && data[32..36] == last.to_be_bytes()
        && data[36..40] == size.to_be_bytes()
}

#[cfg(feature = "pq")]
fn package_frame(session: &[u8; 16], state: &pq::Source) -> Vec<u8> {
    let control = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Some(Ipn(10, 0)),
        creation_time_ms: state.timestamp,
        sequence: u64::MAX,
        lifetime_ms: 3600000,
        payload: &state.packet,
    };
    let mut frame = session[..8].to_vec();
    frame.extend(u64::MAX.to_be_bytes());
    frame.extend(control.encode_with_block_crcs());
    frame
}

/// The immutable source commits the control frame first, then consecutive
/// records. Never reseal committed IDs with a new IV on restart.
#[cfg(feature = "pq")]
fn resume_index(
    db: &Store,
    session: &[u8; 16],
    saved: Option<&pq::Source>,
    count: usize,
) -> std::io::Result<usize> {
    use std::io::{Error, ErrorKind};
    let mut control = true;
    let mut next = 0;
    db.visit_receipts(|id, digest| {
        if control {
            let state = saved
                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing BPK1 source cache"))?;
            let frame = package_frame(session, state);
            if id != frame[..16] || digest != bpsec_crypto::sha256(&frame) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "BPK1 queue package mismatch",
                ));
            }
            control = false;
        } else {
            if next >= count || id[..8] != session[..8] || id[8..] != (next as u64).to_be_bytes() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid BPK1 queue sequence",
                ));
            }
            next += 1;
        }
        Ok(())
    })?;
    Ok(next)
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
    use bpsec_crypto::{SoftwareCryptoProvider as Software, Usage};
    let cuda = std::env::var_os("BPNODE_CUDA_GCM").is_some();
    if cuda
        && (std::env::var("BPNODE_CUDA_GCM").as_deref() != Ok("1")
            || !cfg!(feature = "gpu-gcm")
            || use_pq)
    {
        return Err("BPNODE_CUDA_GCM=1 requires gpu-gcm and pre-provisioned keys".into());
    }
    let window = match std::env::var_os("BPNODE_STCP_WINDOW") {
        None => false,
        Some(v) if v == "16" && !use_pq => true,
        _ => return Err("BPNODE_STCP_WINDOW=16 requires provisioned keys".into()),
    };
    let pipeline = match std::env::var_os("BPNODE_STCP_PIPELINE") {
        None => false,
        Some(v) if v == "1" && window => true,
        _ => return Err("pipeline requires BPNODE_STCP_WINDOW=16".into()),
    };
    if pipeline {
        eprintln!("STCP_PIPELINE=16");
    }
    let batched = match std::env::var_os("BPNODE_GCM_BATCH") {
        None => false,
        Some(v) if v == "1" && cuda => true,
        _ => return Err("BPNODE_GCM_BATCH=1 requires BPNODE_CUDA_GCM=1".into()),
    };
    let streams = match std::env::var_os("BPNODE_GCM_STREAMS") {
        None => 1,
        Some(v) if v == "2" && batched => 2,
        _ => return Err("BPNODE_GCM_STREAMS=2 requires BPNODE_GCM_BATCH=1".into()),
    };
    if streams == 2 {
        eprintln!("CUDA_STREAMS=2");
    }
    let segment_bytes = match std::env::var_os("BPNODE_SEGMENT_BYTES") {
        None => 4096u32,
        Some(value) if !use_pq => match value.to_str().and_then(|v| v.parse::<u32>().ok()) {
            Some(n @ (4096 | 16384 | 65536 | 262144 | 1048576)) => n,
            _ => return Err("invalid BPNODE_SEGMENT_BYTES".into()),
        },
        _ => return Err("segment override requires pre-provisioned keys".into()),
    };
    let frame_limit = segment_bytes as usize + 4096;
    let batch_size = match std::env::var_os("BPNODE_GCM_BATCH_SIZE") {
        None => 16usize,
        Some(value) if batched => match value.to_str().and_then(|v| v.parse::<usize>().ok()) {
            Some(n @ (1 | 2 | 4 | 8 | 16)) => n,
            _ => return Err("invalid BPNODE_GCM_BATCH_SIZE".into()),
        },
        _ => return Err("batch limit requires BPNODE_GCM_BATCH=1".into()),
    };
    eprintln!(
        "MISSION segment_bytes={segment_bytes} batch_size={}",
        if batched { batch_size } else { 0 }
    );
    #[allow(unused_mut)]
    let mut handles = if use_pq {
        None
    } else {
        let key = Software::load("video.key", Usage::Confidentiality)?;
        #[cfg(feature = "gpu-gcm")]
        let key = if cuda {
            Software::enable_cuda_gcm_streams(key, 0, streams)?
        } else {
            key
        };
        Some((
            key,
            Software::load("../../integrity.key", Usage::Integrity)?,
        ))
    };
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
        let saved = if use_pq { pq::restore(&session)? } else { None };
        #[cfg(feature = "pq")]
        let first = if use_pq {
            resume_index(&db, &session, saved.as_ref(), count)?
        } else {
            0
        };
        #[cfg(not(feature = "pq"))]
        let first = 0;
        let peer = args[2].parse()?;
        let out = db.plain_forwarder()?;
        let forward = if pipeline {
            Store::forward_ready_window
        } else {
            Store::forward_plain_batch
        };
        let forwarder = thread::spawn(move || loop {
            match forward(&out, peer, timeout) {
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
            let state = match saved {
                Some(state) => state,
                None => pq::start(
                    &session,
                    SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64 - 946684800000,
                )?,
            };
            let frame = package_frame(&session, &state);
            handles = Some(state.keys);
            db.accept(&frame)?;
            forwarder.thread().unpark();
        }
        let (key, bib) = handles.ok_or("missing session keys")?;
        let mut ready = Vec::with_capacity(16);
        #[cfg(feature = "gpu-gcm")]
        let mut unsealed = Vec::with_capacity(16);
        for i in first..count {
            let path = format!("input/{i:08}.adu");
            while !Path::new(&path).exists() {
                thread::sleep(Duration::from_millis(5));
            }
            let data = fs::read(path)?;
            if !valid_record(&data, i, count, segment_bytes) {
                return Err("invalid input record".into());
            }
            #[cfg(feature = "pq")]
            if use_pq && data.get(4..20) != Some(&session[..]) {
                return Err("wrong input session".into());
            }
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(sec),
                creation_time_ms: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64
                    - 946684800000,
                sequence: i as u64,
                lifetime_ms: 3600000,
                payload: &data,
            };
            let mut frame = Vec::with_capacity(16);
            frame.extend_from_slice(&data[4..12]);
            frame.extend_from_slice(&(i as u64).to_be_bytes());
            let wire = bundle.encode_with_primary_crc();
            if batched {
                // Keep the original buffer until sealing. Only the protected
                // wire needs to be copied behind the 16-byte custody ID.
                #[cfg(feature = "gpu-gcm")]
                unsealed.push(wire);
                #[cfg(not(feature = "gpu-gcm"))]
                return Err("GPU batching requires gpu-gcm".into());
            } else {
                frame.extend(experimental_combined::seal(&wire, &bib, &key, sec)?);
            }
            ready.push(frame);
            // Never wait for a held segment with unsent input in memory.
            if ready.len() == 16
                || i + 1 == count
                || !Path::new(&format!("input/{:08}.adu", i + 1)).try_exists()?
            {
                #[cfg(feature = "gpu-gcm")]
                if batched {
                    // Keep durable transaction grouping independent of the GPU limit.
                    if unsealed.len() != ready.len() {
                        return Err("missing input bundle".into());
                    }
                    for (frames, inputs) in ready
                        .chunks_mut(batch_size)
                        .zip(unsealed.chunks_mut(batch_size))
                    {
                        let wires = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
                        let sealed =
                            experimental_combined::seal_cuda_batch(&wires, &bib, &key, sec)?;
                        // Release plaintext for this chunk before allocating its frames.
                        for input in inputs {
                            drop(std::mem::take(input));
                        }
                        if sealed.len() != frames.len() {
                            return Err("missing protected bundle".into());
                        }
                        for (frame, wire) in frames.iter_mut().zip(sealed) {
                            frame.extend(wire);
                        }
                    }
                    unsealed.clear();
                }
                db.accept_batch(&ready)?;
                ready.clear();
                forwarder.thread().unpark();
            }
        }
        #[cfg(feature = "gpu-gcm")]
        if cuda {
            eprintln!("CUDA_GCM tx={}", Software::cuda_gcm_targets(&key)?);
            eprintln!("CUDA_LAUNCHES tx={}", Software::cuda_gcm_launches(&key)?);
            if streams == 2 {
                eprintln!("CUDA_SPLITS tx={}", Software::cuda_gcm_splits(&key)?);
            }
        }
        loop {
            thread::park();
        }
    }
    fs::create_dir_all("receipts")?;
    #[cfg(feature = "pq")]
    if use_pq && Path::new("pq.package").try_exists()? {
        handles = Some(pq::receive(&session, &fs::read("pq.package")?)?);
    }
    fs::create_dir_all("output")?;
    let listener = TcpListener::bind(&args[2])?;
    let mut archive = pipeline.then(|| db.plain_forwarder()).transpose()?;
    fs::write("ready", [])?;
    // Only the lost-ACK harness requests a reset after the first publication.
    let mut wait_for_reset = std::env::var("BPNODE_TEST_RESET_FIRST_ACK").as_deref() == Ok("1");
    let mut first_seen = false;
    // Receive, commit, stage files, then publish and acknowledge in order.
    // Rendezvous channels bound each stage to a single group.
    // PQ negotiation and the first controlled reset stay synchronous.
    #[allow(unused_mut)]
    let mut handles = handles.map(Arc::new);
    let config = ReceiveConfig {
        frame_limit: if window { frame_limit } else { MAX_FRAME },
        timeout,
        batched,
        batch_size,
        sec,
    };
    let mut stager = None;
    loop {
        if pipeline && !wait_for_reset && stager.is_none() {
            let rx = config.start(
                listener.try_clone()?,
                handles.clone().ok_or("missing keys")?,
            )?;
            let committed = start_admission(
                rx,
                archive.take().ok_or("missing archive")?,
                count,
                segment_bytes,
            )?;
            stager = Some(Stager::start(committed, count, segment_bytes)?);
        }
        let mut reset_probe = None;
        let (opened, staged) = if let Some(worker) = &stager {
            let (group, files) = worker.rx.recv().map_err(|_| "sink staging stopped")??;
            (group, Some((files, &worker.linked)))
        } else {
            let (stream, _) = listener.accept()?;
            reset_probe = wait_for_reset.then(|| stream.try_clone()).transpose()?;
            #[allow(unused_mut)]
            let Some((mut link, frame)) = config.first(stream) else {
                continue;
            };
            #[cfg(feature = "pq")]
            if use_pq {
                if frame[..8] != session[..8] {
                    continue;
                }
                if frame[8..16] == u64::MAX.to_be_bytes() {
                    let Ok(b) = Bundle::decode(&frame[16..]) else {
                        continue;
                    };
                    if b.source != Ipn(10, 1)
                        || b.destination != Ipn(50, 1)
                        || b.sequence != u64::MAX
                    {
                        continue;
                    }
                    let Ok(keys) = pq::receive(&session, b.payload) else {
                        continue;
                    };
                    if Path::new("pq.package").try_exists()? && fs::read("pq.package")? != b.payload
                    {
                        continue;
                    }
                    db.accept(&frame)?;
                    publish(".", "pq.package", b.payload)?;
                    handles = Some(Arc::new(keys));
                    eprintln!("BPK1 installed ML-KEM-768 ML-DSA-65");
                    if let Err(e) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
                        eprintln!("Package ACK lost: {e}");
                    }
                    continue;
                }
            }
            let Some(keys) = handles.as_deref() else {
                continue;
            };
            let Some(opened) =
                config.open(&listener, link, frame, keys, window && !wait_for_reset)?
            else {
                continue;
            };
            (opened, None)
        };
        #[cfg(feature = "gpu-gcm")]
        let key = &handles.as_deref().ok_or("missing keys")?.0;
        #[cfg(feature = "pq")]
        let expected_session = use_pq.then_some(&session);
        #[cfg(not(feature = "pq"))]
        let expected_session = None;
        // Reborrow from the moved group without copying payloads. A
        // pipeline worker already checked this entire group before commit.
        let records = Opened::records(
            &opened.frames,
            &opened.plaintext,
            count,
            segment_bytes,
            expected_session,
        );
        if let Some((files, linked)) = staged {
            if records.len() != opened.frames.len() {
                return Err("inconsistent staged records".into());
            }
            files.link()?;
            // The next group can now reuse temporary names. Its final
            // links still wait for this publisher to finish every ACK.
            linked.send(())?;
            sync_publication(Path::new("."), &records, count)?;
        } else if pipeline {
            if !opened.admit(&db, &records, count)? {
                continue;
            }
            publish_group(Path::new("."), &records, count, &mut SyncPool::default())?;
        }
        for ((mut link, frame), (i, data)) in
            opened.links.into_iter().zip(opened.frames).zip(records)
        {
            if !pipeline {
                if let Err(e) = db.accept(&frame) {
                    if e.kind() == std::io::ErrorKind::InvalidData {
                        break;
                    }
                    return Err(e.into());
                }
            }
            // A relay can exit after the sink writes its first ACK but before recording it.
            if cuda && i == 0 && std::mem::replace(&mut first_seen, true) {
                eprintln!("CUDA_GCM replay=0");
            }
            if i + 1 < count {
                if !pipeline {
                    publish("receipts", &format!("{i:06}-00000.adu"), data)?;
                    publish("output", &format!("ground-{i:06}.ts"), &data[40..])?;
                }
            } else {
                for j in 0..i {
                    let receipt = fs::read(format!("receipts/{j:06}-00000.adu"))?;
                    if !valid_record(&receipt, j, count, segment_bytes)
                        || receipt[4..20] != data[4..20]
                        || fs::read(format!("output/ground-{j:06}.ts"))? != receipt[40..]
                    {
                        return Err("receipt or published output mismatch".into());
                    }
                }
                #[cfg(feature = "gpu-gcm")]
                if cuda {
                    eprintln!("CUDA_GCM rx={}", Software::cuda_gcm_targets(key)?);
                    eprintln!("CUDA_LAUNCHES rx={}", Software::cuda_gcm_launches(key)?);
                    if streams == 2 {
                        eprintln!("CUDA_SPLITS rx={}", Software::cuda_gcm_splits(key)?);
                    }
                }
                publish("output", "complete", data)?;
            }
            if let Some(probe) = reset_probe.take() {
                // Bound the test rendezvous and require a real reset. Still exercise
                // the normal send path below, including its handling of the error.
                fs::write("reset-ready", [])?;
                probe.set_read_timeout(Some(timeout))?;
                match probe.peek(&mut [0]) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err("expected connection reset before first ACK".into()),
                }
                wait_for_reset = false;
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
    }
}

type Keys = (bpsec_crypto::KeyHandle, bpsec_crypto::KeyHandle);

struct Opened {
    links: Vec<StcpConnection>,
    frames: Vec<Vec<u8>>,
    plaintext: Vec<Vec<u8>>,
}

impl Opened {
    fn records<'a>(
        frames: &[Vec<u8>],
        plaintext: &'a [Vec<u8>],
        count: usize,
        segment_bytes: u32,
        session: Option<&[u8; 16]>,
    ) -> Vec<(usize, &'a [u8])> {
        // Bind the outer ID to the authenticated payload and bundle
        // sequence before opening a database transaction.
        frames
            .iter()
            .zip(plaintext)
            .map_while(|(frame, plain)| {
                let bundle = Bundle::decode(plain).ok()?;
                let i = usize::try_from(bundle.sequence).ok()?;
                let data = bundle.payload;
                if bundle.source != Ipn(10, 1)
                    || bundle.destination != Ipn(50, 1)
                    || !valid_record(data, i, count, segment_bytes)
                    || frame[..8] != data[4..12]
                    || frame[8..16] != bundle.sequence.to_be_bytes()
                {
                    return None;
                }
                if session.is_some_and(|id| data[4..20] != *id) {
                    return None;
                }
                Some((i, data))
            })
            .collect()
    }

    fn admit(&self, db: &Store, records: &[(usize, &[u8])], count: usize) -> std::io::Result<bool> {
        if records.len() != self.frames.len()
            || records
                .iter()
                .enumerate()
                .any(|(slot, (i, _))| *i + 1 == count && slot + 1 != records.len())
        {
            return Ok(false);
        }
        match db.accept_batch(&self.frames) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Ok(false),
            Err(e) => Err(e),
        }
    }
}

type GroupReceiver = mpsc::Receiver<std::io::Result<Opened>>;

/// Only pre-provisioned pipeline traffic uses this stage. Publish and
/// ACK in the original order, after both SQLite and the file barriers.
fn start_admission(
    rx: GroupReceiver,
    db: Store,
    count: usize,
    segment_bytes: u32,
) -> std::io::Result<GroupReceiver> {
    let (tx, committed) = mpsc::sync_channel(0);
    thread::Builder::new()
        .name("sink-admit".into())
        .spawn(move || {
            for item in rx {
                let result = item.and_then(|group| {
                    let records = Opened::records(
                        &group.frames,
                        &group.plaintext,
                        count,
                        segment_bytes,
                        None,
                    );
                    let valid = group.admit(&db, &records, count)?;
                    Ok(valid.then_some(group))
                });
                match result {
                    Ok(None) => continue,
                    Ok(Some(group)) => {
                        if tx.send(Ok(group)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        })?;
    Ok(committed)
}

#[derive(Clone, Copy)]
struct ReceiveConfig {
    frame_limit: usize,
    timeout: Duration,
    batched: bool,
    batch_size: usize,
    sec: Ipn,
}

impl ReceiveConfig {
    fn first(self, stream: TcpStream) -> Option<(StcpConnection, Vec<u8>)> {
        let mut link = StcpConnection::new(stream, self.frame_limit, self.timeout).ok()?;
        let frame = link.receive().ok()?;
        (frame.len() >= 16).then_some((link, frame))
    }

    fn start(self, listener: TcpListener, keys: Arc<Keys>) -> std::io::Result<GroupReceiver> {
        let (tx, rx) = mpsc::sync_channel(0);
        thread::Builder::new()
            .name("sink-open".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let result = stream.and_then(|s| {
                        let Some((link, frame)) = self.first(s) else {
                            return Ok(None);
                        };
                        self.open(&listener, link, frame, &keys, true)
                    });
                    match result {
                        Ok(None) => continue,
                        Ok(Some(group)) => {
                            if tx.send(Ok(group)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            break;
                        }
                    }
                }
            })?;
        Ok(rx)
    }

    fn open(
        self,
        listener: &TcpListener,
        link: StcpConnection,
        frame: Vec<u8>,
        (key, bib): &Keys,
        window: bool,
    ) -> std::io::Result<Option<Opened>> {
        let Self {
            frame_limit,
            timeout,
            batched,
            batch_size,
            sec,
        } = self;
        #[cfg(not(feature = "gpu-gcm"))]
        let _ = (batched, batch_size);
        let mut group = vec![(link, frame)];
        // Drain only connections already queued. Never wait to fill a group.
        // This fixture carries one data record (or EOF) per STCP frame.
        if window {
            listener.set_nonblocking(true)?;
            while group.len() < 16 {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                let Ok(mut next) = StcpConnection::new(stream, frame_limit, timeout) else {
                    break;
                };
                let Ok(data) = next.receive() else { break };
                if data.len() <= 16 {
                    break;
                }
                group.push((next, data));
            }
            listener.set_nonblocking(false)?;
        }
        #[cfg(feature = "gpu-gcm")]
        let decrypted = if batched {
            // Validate every subgroup before any member is admitted to custody.
            let mut plain = Vec::with_capacity(group.len());
            let opened = group.chunks(batch_size).try_for_each(|chunk| {
                let wires = chunk
                    .iter()
                    .map(|(_, frame)| &frame[16..])
                    .collect::<Vec<_>>();
                experimental_combined::open_cuda_batch(&wires, bib, key, sec)
                    .map(|part| plain.extend(part))
            });
            if opened.is_err() {
                return Ok(None);
            }
            Some(plain)
        } else {
            None
        };
        let (links, frames): (Vec<_>, Vec<_>) = group.into_iter().unzip();
        let open_individually = || {
            frames
                .iter()
                .map_while(|frame| experimental_combined::open(&frame[16..], bib, key, sec).ok())
                .collect()
        };
        #[cfg(feature = "gpu-gcm")]
        let plaintext = decrypted.unwrap_or_else(open_individually);
        #[cfg(not(feature = "gpu-gcm"))]
        let plaintext = open_individually();
        Ok(Some(Opened {
            links,
            frames,
            plaintext,
        }))
    }
}

// Thread CPU excludes time sleeping for storage. A slow but cheap disk
// wait should not by itself trigger a reduction in concurrency.
#[cfg(target_os = "linux")]
fn sync_cpu() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable, and its contents are used only on success.
    (unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } == 0)
        .then(|| Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

#[cfg(not(target_os = "linux"))]
fn sync_cpu() -> Option<Duration> {
    None
}

struct SyncWorker {
    send: mpsc::SyncSender<fs::File>,
    done: mpsc::Receiver<std::io::Result<Option<Duration>>>,
}

impl SyncWorker {
    fn start() -> std::io::Result<Self> {
        // At least four workers for a full group of 32, so every
        // completion fits even if none have been collected yet.
        let (send, jobs) = mpsc::sync_channel::<fs::File>(8);
        let (results, done) = mpsc::sync_channel(8);
        thread::Builder::new()
            .name("sink-sync".into())
            .spawn(move || {
                for file in jobs {
                    let start = sync_cpu();
                    let result = file.sync_all();
                    drop(file);
                    let cost = start.and_then(|a| sync_cpu()?.checked_sub(a));
                    if results.send(result.map(|()| cost)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { send, done })
    }
}

struct SyncPool {
    workers: Vec<SyncWorker>,
    limit: usize,
    samples: u32,
    cost: Duration,
}

impl Default for SyncPool {
    fn default() -> Self {
        Self {
            workers: Vec::new(),
            samples: 0,
            cost: Duration::ZERO,
            limit: if sync_cpu().is_some() { 16 } else { 8 },
        }
    }
}

impl SyncPool {
    fn account(&mut self, count: u32, total: Option<Duration>) {
        // About 100 us per small file on the test host. Require at
        // least two full groups of evidence before each reduction.
        if self.limit == 4 {
            return;
        }
        if let Some(cpu) = total {
            self.cost = self.cost.saturating_add(cpu);
            self.samples += count;
            if self.samples < 64 {
                return;
            }
            let budget = Duration::from_micros(if self.limit == 16 { 250 } else { 500 });
            let expensive = self.cost > budget * self.samples;
            self.samples = 0;
            self.cost = Duration::ZERO;
            if !expensive {
                return;
            }
        } else if self.limit <= 8 {
            return;
        }
        self.limit /= 2;
        eprintln!("SINK_SYNC_LIMIT={}", self.limit);
    }

    fn stage(&mut self, files: &[(PathBuf, PathBuf, &[u8])]) -> std::io::Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        if files.len() > 32 {
            return Err(std::io::Error::other("oversized publication group"));
        }
        // Large writes have fewer opportunities for parallelism and
        // already overlap expensive writes on the staging thread.
        let large = files
            .iter()
            .any(|(_, _, data)| data.len() > 256 * 1024 + 40);
        let cap = if large { self.limit.min(8) } else { self.limit };
        let width = files.len().min(cap);
        while self.workers.len() < width {
            self.workers.push(SyncWorker::start()?);
        }
        let workers = &self.workers[..width];
        let stopped = || std::io::Error::other("file sync worker stopped");
        let mut submitted = 0;
        let mut status =
            files
                .iter()
                .zip(workers.iter().cycle())
                .try_for_each(|((tmp, _, bytes), worker)| {
                    let file = write_temp(tmp, bytes)?;
                    worker.send.send(file).map_err(|_| stopped())?;
                    submitted += 1;
                    Ok(())
                });
        let mut cpu = Some(Duration::ZERO);
        // Always drain the submitted prefix, including after the first error.
        for worker in workers.iter().cycle().take(submitted) {
            match worker.done.recv().unwrap_or_else(|_| Err(stopped())) {
                Ok(cost) => cpu = cpu.and_then(|v| v.checked_add(cost?)),
                Err(e) => status = status.and(Err(e)),
            }
        }
        status?;
        if !large && submitted >= 8 {
            self.account(submitted as u32, cpu);
        }
        Ok(())
    }
}

/// The only owner of the staging names waits for the ordered publisher
/// to finish linking before it starts the next group. This keeps replay
/// checks stable and bounds work ahead of the directory barriers.
struct Stager {
    rx: mpsc::Receiver<std::io::Result<(Opened, Staged)>>,
    linked: mpsc::SyncSender<()>,
}

impl Stager {
    fn start(committed: GroupReceiver, count: usize, segment_bytes: u32) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(0);
        let (linked, released) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("sink-stage".into())
            .spawn(move || {
                let mut pool = SyncPool::default();
                for item in committed {
                    let result = item.and_then(|group| {
                        let records = Opened::records(
                            &group.frames,
                            &group.plaintext,
                            count,
                            segment_bytes,
                            None,
                        );
                        if records.len() != group.frames.len() {
                            return Err(std::io::Error::other("inconsistent admitted records"));
                        }
                        let files = stage_group(Path::new("."), &records, count, &mut pool)?;
                        Ok((group, files))
                    });
                    let failed = result.is_err();
                    if tx.send(result).is_err() || failed || released.recv().is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { rx, linked })
    }
}

/// Only successfully synchronized files may be linked into the published set.
struct Staged(Vec<(PathBuf, PathBuf)>);

impl Staged {
    fn link(self) -> std::io::Result<()> {
        for (tmp, path) in self.0 {
            bpsec_bplib_rust::relay_store::publish_new(&tmp, &path)?;
        }
        Ok(())
    }
}

fn stage_group(
    root: &Path,
    records: &[(usize, &[u8])],
    count: usize,
    pool: &mut SyncPool,
) -> std::io::Result<Staged> {
    let mut files = Vec::with_capacity(2 * records.len());
    for (slot, &(i, data)) in records.iter().enumerate() {
        if i + 1 == count {
            continue;
        }
        if let Some((_, prior)) = records[..slot].iter().find(|(j, _)| *j == i) {
            if *prior != data {
                return Err(std::io::Error::other("conflicting record"));
            }
            continue;
        }
        for (dir, name, bytes) in [
            ("receipts", format!("{i:06}-00000.adu"), data),
            ("output", format!("ground-{i:06}.ts"), &data[40..]),
        ] {
            let dir = root.join(dir);
            let path = dir.join(name);
            if path.try_exists()? {
                if fs::read(&path)? != bytes {
                    return Err(std::io::Error::other("conflicting published file"));
                }
            } else {
                files.push((dir.join(format!("partial-{slot}")), path, bytes));
            }
        }
    }
    pool.stage(&files)?;
    Ok(Staged(
        files
            .into_iter()
            .map(|(tmp, path, _)| (tmp, path))
            .collect(),
    ))
}

fn publish_group(
    root: &Path,
    records: &[(usize, &[u8])],
    count: usize,
    pool: &mut SyncPool,
) -> std::io::Result<()> {
    stage_group(root, records, count, pool)?.link()?;
    sync_publication(root, records, count)
}

fn sync_publication(root: &Path, records: &[(usize, &[u8])], count: usize) -> std::io::Result<()> {
    // Include replayed files: a crash can occur after link but before sync.
    if records.iter().any(|(i, _)| i + 1 < count) {
        for dir in ["receipts", "output"] {
            bpsec_bplib_rust::relay_store::sync_directory(&root.join(dir))?;
        }
    }
    Ok(())
}

/// A crash between link and unlink can leave a temporary name pointing
/// to published data. Always unlink that name before creating a new inode.
fn write_temp(tmp: &Path, bytes: &[u8]) -> std::io::Result<fs::File> {
    match fs::remove_file(tmp) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = fs::File::create_new(tmp)?;
    file.write_all(bytes)?;
    Ok(file)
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
        write_temp(&tmp, bytes)?.sync_all()?;
        bpsec_bplib_rust::relay_store::publish_new(&tmp, &path)?;
    }
    bpsec_bplib_rust::relay_store::sync_directory(Path::new(dir))
}
#[test]
fn validates_end_record_before_custody() {
    let mut end = [0; 40];
    end[..4].copy_from_slice(b"BPE1");
    end[23] = 1;
    end[35] = 1;
    assert!(valid_record(&end, 1, 2, 4096));
    assert!(!valid_record(&end[..39], 1, 2, 4096));
    end[35] = 2;
    assert!(!valid_record(&end, 1, 2, 4096));
}

#[test]
fn validates_configured_segment_before_custody() {
    for size in [4096u32, 16384, 65536, 262144, 1048576] {
        let mut record = vec![0u8; 40 + size as usize];
        record[..4].copy_from_slice(b"BPD1");
        record[31] = 1;
        record[35] = 1;
        record[36..40].copy_from_slice(&size.to_be_bytes());
        assert!(valid_record(&record, 0, 2, size));
        assert!(!valid_record(&record, 0, 2, size * 2));
        assert!(!valid_record(&record[..record.len() - 1], 0, 2, size));
        record[39] = 1;
        assert!(!valid_record(&record, 0, 2, size));
        let mut eof = [0u8; 40];
        eof[..4].copy_from_slice(b"BPE1");
        eof[23] = 1;
        eof[35] = 1;
        assert!(valid_record(&eof, 1, 2, size));
    }
}

#[test]
fn publication_replays_and_stale_staging_links_preserve_files() {
    let root = std::env::temp_dir().join(format!(
        "publication-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    for name in ["receipts", "output"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    let mut pool = SyncPool::default();
    let a = [7; 56];
    let b = [8; 56];
    let records: &[(usize, &[u8])] = &[(0, &a), (1, &b), (2, &[0; 40])];
    publish_group(&root, &records[..1], 3, &mut pool).unwrap();
    let first = root.join("output/ground-000000.ts");
    let link = root.join("output/partial-0");
    // Simulate a crash after linking a complete file but before unlinking
    // the temporary name. A different sequence will reuse this slot.
    fs::hard_link(&first, &link).unwrap();
    publish_group(&root, &records[1..], 3, &mut pool).unwrap();
    assert_eq!(fs::read(&first).unwrap(), a[40..]);
    assert!(!root.join("output/complete").exists());
    fs::remove_file(root.join("output/ground-000001.ts")).unwrap();
    publish_group(&root, records, 3, &mut pool).unwrap();
    assert_eq!(
        fs::read(root.join("output/ground-000001.ts")).unwrap(),
        b[40..]
    );
    assert_eq!(fs::read(root.join("receipts/000001-00000.adu")).unwrap(), b);
    assert!(publish_group(&root, &[(0, &b)], 3, &mut pool).is_err());
    assert_eq!(fs::read(&first).unwrap(), a[40..]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn publication_failure_drains_submitted_jobs_before_full_group_retry() {
    let root = std::env::temp_dir().join(format!(
        "stage-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    for name in ["receipts", "output"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    let mut pool = SyncPool::default();
    let data: Vec<_> = (0..16).map(|i| [i as u8; 56]).collect();
    let records: Vec<_> = data.iter().map(|v| v.as_slice()).enumerate().collect();
    let obstruction = root.join("output/partial-1");
    fs::create_dir(&obstruction).unwrap();
    assert!(publish_group(&root, &records, 17, &mut pool).is_err());
    assert!(!root.join("receipts/000000-00000.adu").exists());
    assert!(!root.join("output/ground-000000.ts").exists());
    fs::remove_dir(obstruction).unwrap();
    publish_group(&root, &records, 17, &mut pool).unwrap();
    assert!(matches!(pool.workers.len(), 8 | 16));
    for (i, bytes) in records {
        assert_eq!(
            fs::read(root.join(format!("receipts/{i:06}-00000.adu"))).unwrap(),
            bytes
        );
        assert_eq!(
            fs::read(root.join(format!("output/ground-{i:06}.ts"))).unwrap(),
            bytes[40..]
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn staging_is_private_and_link_conflicts_never_replace_the_winner() {
    let root = std::env::temp_dir().join(format!(
        "staged-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let receipts = root.join("receipts");
    let output = root.join("output");
    fs::create_dir(&receipts).unwrap();
    fs::create_dir(&output).unwrap();
    let mut pool = SyncPool::default();
    let records: &[(usize, &[u8])] = &[(0, &[11; 56])];
    let files = stage_group(&root, records, 2, &mut pool).unwrap();
    let receipt = receipts.join("000000-00000.adu");
    let payload = output.join("ground-000000.ts");
    assert!(!receipt.exists() && !payload.exists());
    assert_eq!(fs::read(output.join("partial-0")).unwrap(), [11; 16]);
    fs::write(&payload, [9; 16]).unwrap();
    assert!(files.link().is_err());
    assert_eq!(fs::read(&payload).unwrap(), [9; 16]);
    assert!(publish_group(&root, records, 2, &mut pool).is_err());
    fs::remove_file(&payload).unwrap();
    publish_group(&root, records, 2, &mut pool).unwrap();
    assert_eq!(fs::read(&payload).unwrap(), [11; 16]);
    assert_eq!(fs::read(&receipt).unwrap(), [11; 56]);
    // A replay with no missing files must still check both directories.
    fs::remove_file(&payload).unwrap();
    fs::remove_dir(&output).unwrap();
    assert!(sync_publication(&root, records, 2).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn sync_budget_preserves_the_full_group_at_every_width() {
    let mut pool = SyncPool {
        limit: 16,
        ..SyncPool::default()
    };
    for (cost, limit) in [(250, 16), (251, 8), (500, 8), (501, 4), (1, 4)] {
        let before = pool.limit;
        pool.account(32, Some(Duration::from_micros(cost * 32)));
        assert_eq!(pool.limit, before);
        pool.account(32, Some(Duration::from_micros(cost * 32)));
        assert_eq!(pool.limit, limit);
    }
    let root = std::env::temp_dir().join(format!(
        "sync-budget-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let files: Vec<_> = (0..32)
        .map(|i| (root.join(i.to_string()), PathBuf::new(), b"test".as_slice()))
        .collect();
    for width in [16, 8, 4, 4] {
        pool.limit = width;
        pool.stage(&files).unwrap();
        assert!(pool
            .workers
            .iter()
            .all(|w| matches!(w.done.try_recv(), Err(mpsc::TryRecvError::Empty))));
    }
    for (file, _, bytes) in files {
        assert_eq!(fs::read(file).unwrap(), bytes);
    }
    fs::remove_dir_all(root).unwrap();
    pool.limit = 16;
    pool.account(32, None);
    assert_eq!(pool.limit, 8);
}
