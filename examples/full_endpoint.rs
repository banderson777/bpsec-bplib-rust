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

// Frame a key package for transmission before the protected records.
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

type EndpointResult<T> = Result<T, Box<dyn std::error::Error>>;
// Select the local application role and its I/O settings.
struct Endpoint {
    address: String,
    count: usize,
    #[cfg(feature = "pq")]
    use_pq: bool,
    window: bool,
    pipeline: bool,
    cuda: bool,
    batched: bool,
    #[cfg(feature = "gpu-gcm")]
    streams: usize,
    segment_bytes: u32,
    batch_size: usize,
    #[cfg(feature = "pq")]
    session: [u8; 16],
    db: Store,
    timeout: Duration,
    sec: Ipn,
}
/// Check one snapshot of the device setting before opening a contact.
fn cuda_requested(
    setting: Option<&std::ffi::OsStr>,
    compiled: bool,
    use_pq: bool,
) -> EndpointResult<bool> {
    let cuda = setting.is_some();
    if cuda && (setting != Some("1".as_ref()) || !compiled || use_pq) {
        return Err("BPNODE_CUDA_GCM=1 requires gpu-gcm and pre-provisioned keys".into());
    }
    Ok(cuda)
}

// Resolve transport options before opening a contact.
fn transport_settings(use_pq: bool) -> EndpointResult<(bool, bool, bool)> {
    let cuda = cuda_requested(
        std::env::var_os("BPNODE_CUDA_GCM").as_deref(),
        cfg!(feature = "gpu-gcm"),
        use_pq,
    )?;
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
    Ok((cuda, window, pipeline))
}
// Read host and accelerator options for record processing.
fn device_settings(cuda: bool) -> EndpointResult<(bool, usize)> {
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
    Ok((batched, streams))
}
// Determine record boundaries for the configured segment size.
fn record_sizes(use_pq: bool, batched: bool) -> EndpointResult<(u32, usize)> {
    let segment_bytes = match std::env::var_os("BPNODE_SEGMENT_BYTES") {
        None => 4096u32,
        Some(value) if !use_pq => match value.to_str().and_then(|v| v.parse::<u32>().ok()) {
            Some(n @ (4096 | 16384 | 65536 | 262144 | 1048576)) => n,
            _ => return Err("invalid BPNODE_SEGMENT_BYTES".into()),
        },
        _ => return Err("segment override requires pre-provisioned keys".into()),
    };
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
    Ok((segment_bytes, batch_size))
}
// Prepare the cryptographic state needed by the selected endpoint.
fn provision(use_pq: bool, _cuda: bool, _streams: usize) -> EndpointResult<Option<Keys>> {
    use bpsec_crypto::{SoftwareCryptoProvider as Software, Usage};
    let handles = if use_pq {
        None
    } else {
        let key = Software::load("video.key", Usage::Confidentiality)?;
        #[cfg(feature = "gpu-gcm")]
        let key = if _cuda {
            Software::enable_cuda_gcm_streams(key, 0, _streams)?
        } else {
            key
        };
        Some((
            key,
            Software::load("../../integrity.key", Usage::Integrity)?,
        ))
    };
    Ok(handles)
}
#[cfg(feature = "gpu-gcm")]
use bpsec_crypto::SoftwareCryptoProvider as Software;
/// Run a source or sink. Reject malformed transfers without acknowledging
/// them. Local persistence failures must surface to the supervisor.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (args, count, use_pq) = arguments()?;
    let (cuda, window, pipeline) = transport_settings(use_pq)?;
    let (batched, streams) = device_settings(cuda)?;
    let (segment_bytes, batch_size) = record_sizes(use_pq, batched)?;
    let handles = provision(use_pq, cuda, streams)?;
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
    let endpoint = Endpoint {
        address: args[2].clone(),
        count,
        #[cfg(feature = "pq")]
        use_pq,
        cuda,
        window,
        pipeline,
        batched,
        #[cfg(feature = "gpu-gcm")]
        streams,
        segment_bytes,
        batch_size,
        #[cfg(feature = "pq")]
        session,
        db,
        timeout,
        sec,
    };
    if args[1] == "source" {
        endpoint.source(handles)
    } else {
        endpoint.sink(handles)
    }
}
impl Endpoint {
    // Launch forwarding after the contact settings have been resolved.
    fn start_forwarder(&self) -> EndpointResult<thread::JoinHandle<()>> {
        let peer = self.address.parse()?;
        let timeout = self.timeout;
        let out = self.db.plain_forwarder()?;
        let forward = if self.pipeline {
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
        Ok(forwarder)
    }
    // Read application input and submit protected records to the network.
    fn source(self, handles: Option<Keys>) -> EndpointResult<()> {
        #[cfg(feature = "pq")]
        let (use_pq, session) = (self.use_pq, self.session);
        #[cfg(feature = "pq")]
        let count = self.count;
        #[cfg(feature = "pq")]
        let db = &self.db;

        #[cfg(feature = "gpu-gcm")]
        let (cuda, streams) = (self.cuda, self.streams);
        #[cfg(feature = "pq")]
        let mut handles = handles;
        #[cfg(feature = "pq")]
        let saved = if use_pq { pq::restore(&session)? } else { None };
        #[cfg(feature = "pq")]
        let first = if use_pq {
            resume_index(db, &session, saved.as_ref(), count)?
        } else {
            0
        };
        #[cfg(not(feature = "pq"))]
        let first = 0;
        let forwarder = self.start_forwarder()?;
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
        let keys = handles.ok_or("missing session keys")?;
        self.dispatch(first, &keys, &forwarder)?;
        #[cfg(feature = "gpu-gcm")]
        let key = keys.0;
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
    // Send the next input to the worker selected by the current configuration.
    fn dispatch(
        &self,
        first: usize,
        keys: &Keys,
        forwarder: &thread::JoinHandle<()>,
    ) -> EndpointResult<()> {
        let (key, bib) = keys;
        let (db, batched, sec, count) = (&self.db, self.batched, self.sec, self.count);
        #[cfg(feature = "gpu-gcm")]
        let batch_size = self.batch_size;
        let mut ready = Vec::with_capacity(16);
        #[cfg(feature = "gpu-gcm")]
        let mut unsealed = Vec::with_capacity(16);
        for i in first..count {
            let (mut frame, wire) = self.input_frame(i)?;
            if batched {
                // Keep the original buffer until sealing. Only the protected
                // wire needs to be copied behind the 16-byte custody ID.
                #[cfg(feature = "gpu-gcm")]
                unsealed.push(wire);
                #[cfg(not(feature = "gpu-gcm"))]
                return Err("GPU batching requires gpu-gcm".into());
            } else {
                frame.extend(experimental_combined::seal(&wire, bib, key, sec)?);
            }
            ready.push(frame);
            // Never wait for a held segment with unsent input in memory.
            if ready.len() == 16
                || i + 1 == count
                || !Path::new(&format!("input/{:08}.adu", i + 1)).try_exists()?
            {
                #[cfg(feature = "gpu-gcm")]
                if batched {
                    seal_group(&mut ready, &mut unsealed, batch_size, bib, key, sec)?;
                }
                db.accept_batch(&ready)?;
                ready.clear();
                forwarder.thread().unpark();
            }
        }
        Ok(())
    }
    // Read the next framed unit of application input.
    fn input_frame(&self, i: usize) -> EndpointResult<(Vec<u8>, Vec<u8>)> {
        let (segment_bytes, count, sec) = (self.segment_bytes, self.count, self.sec);
        #[cfg(feature = "pq")]
        let (use_pq, session) = (self.use_pq, self.session);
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
        Ok((frame, wire))
    }
    // Receive protected records and publish verified output.
    fn sink(self, handles: Option<Keys>) -> EndpointResult<()> {
        let (pipeline, window, timeout, batched, batch_size, sec, segment_bytes) = (
            self.pipeline,
            self.window,
            self.timeout,
            self.batched,
            self.batch_size,
            self.sec,
            self.segment_bytes,
        );
        let frame_limit = segment_bytes as usize + 4096;
        let db = &self.db;
        #[cfg(feature = "pq")]
        let (use_pq, session) = (self.use_pq, self.session);
        #[cfg(feature = "pq")]
        let mut handles = handles;
        fs::create_dir_all("receipts")?;
        #[cfg(feature = "pq")]
        if use_pq && Path::new("pq.package").try_exists()? {
            handles = Some(pq::receive(&session, &fs::read("pq.package")?)?);
        }
        fs::create_dir_all("output")?;
        let listener = TcpListener::bind(&self.address)?;
        let archive = pipeline.then(|| db.plain_forwarder()).transpose()?;
        fs::write("ready", [])?;
        // Only the lost-ACK harness requests a reset after the first publication.
        let wait_for_reset = std::env::var("BPNODE_TEST_RESET_FIRST_ACK").as_deref() == Ok("1");
        let progress = Publication {
            first_seen: false,
            wait_for_reset,
        };
        // Receive, commit, stage files, then publish and acknowledge in order.
        // Rendezvous channels bound each stage to a single group.
        // PQ negotiation and the first controlled reset stay synchronous.
        let handles = handles.map(Arc::new);
        let config = ReceiveConfig {
            frame_limit: if window { frame_limit } else { MAX_FRAME },
            timeout,
            batched,
            batch_size,
            sec,
        };
        self.receive_loop(listener, handles, config, progress, archive)
    }
    // Process incoming records until completion or terminal failure.
    fn receive_loop(
        &self,
        listener: TcpListener,
        mut handles: Option<Arc<Keys>>,
        config: ReceiveConfig,
        mut progress: Publication,
        mut archive: Option<Store>,
    ) -> EndpointResult<()> {
        let (count, segment_bytes, pipeline, db) =
            (self.count, self.segment_bytes, self.pipeline, &self.db);
        #[cfg(feature = "pq")]
        let (use_pq, session) = (self.use_pq, self.session);
        let mut stager = None;
        loop {
            let mut start_pipeline = || -> EndpointResult<()> {
                if pipeline && !progress.wait_for_reset && stager.is_none() {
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
                Ok(())
            };
            start_pipeline()?;
            let mut reset_probe = None;
            let (opened, staged) = if let Some(worker) = &stager {
                let (group, files) = worker.rx.recv().map_err(|_| "sink staging stopped")??;
                (group, Some((files, &worker.linked)))
            } else {
                let Some(group) = self.receive_group(
                    &listener,
                    &mut handles,
                    config,
                    progress.wait_for_reset,
                    &mut reset_probe,
                )?
                else {
                    continue;
                };
                (group, None)
            };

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
            let finalize_group = || -> EndpointResult<bool> {
                if let Some((files, linked)) = staged {
                    check_staged_records(records.len(), opened.frames.len())?;
                    files.link()?;
                    // The next group can now reuse temporary names. Its final
                    // links still wait for this publisher to finish every ACK.
                    linked.send(())?;
                    sync_publication(Path::new("."), &records, count)?;
                } else if pipeline {
                    if !opened.admit(db, &records, count)? {
                        return Ok(false);
                    }
                    publish_group(Path::new("."), &records, count, &mut SyncPool::default())?;
                }
                Ok(true)
            };
            if !finalize_group()? {
                continue;
            }
            self.publish_records(
                opened.links,
                opened.frames,
                records,
                &mut progress,
                reset_probe,
                handles.as_deref(),
            )?;
        }
    }
}

type Keys = (bpsec_crypto::KeyHandle, bpsec_crypto::KeyHandle);

// Keep authenticated plaintext associated with its record metadata.
struct Opened {
    links: Vec<StcpConnection>,
    frames: Vec<Vec<u8>>,
    plaintext: Vec<Vec<u8>>,
}

impl Opened {
    // Obtain the records for the current processing group.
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

    // Validate the incoming record before adding it to the receiving queue.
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

// Supply receiver limits and publication options to the delivery path.
#[derive(Clone, Copy)]
struct ReceiveConfig {
    frame_limit: usize,
    timeout: Duration,
    batched: bool,
    batch_size: usize,
    sec: Ipn,
}

impl ReceiveConfig {
    // Read the first framed record from a newly accepted connection.
    fn first(self, stream: TcpStream) -> Option<(StcpConnection, Vec<u8>)> {
        let mut link = StcpConnection::new(stream, self.frame_limit, self.timeout).ok()?;
        let frame = link.receive().ok()?;
        (frame.len() >= 16).then_some((link, frame))
    }

    // Start the configured operation after initialization.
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

    // Authenticate the initial frame and any immediately available peers as one group.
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

// Choose the processor for the file synchronization worker.
#[cfg(not(target_os = "linux"))]
fn sync_cpu() -> Option<Duration> {
    None
}

// Manage synchronization requests assigned to one background worker.
struct SyncWorker {
    send: mpsc::SyncSender<fs::File>,
    done: mpsc::Receiver<std::io::Result<Option<Duration>>>,
}

impl SyncWorker {
    // Start the configured operation after initialization.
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

// Distribute file synchronization across a bounded set of workers.
struct SyncPool {
    workers: Vec<SyncWorker>,
    limit: usize,
    samples: u32,
    cost: Duration,
}

impl Default for SyncPool {
    // Use the initial state before receiving any records.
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
    // Update delivery accounting for the processed records.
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

    // Prepare output before making the final file visible.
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
    // Start the configured operation after initialization.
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
    // Publish a staged file at its final name.
    fn link(self) -> std::io::Result<()> {
        for (tmp, path) in self.0 {
            bpsec_bplib_rust::relay_store::publish_new(&tmp, &path)?;
        }
        Ok(())
    }
}

// Prepare a group of output records before publication.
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

// Apply the publication policy to all staged records in the group.
fn publish_group(
    root: &Path,
    records: &[(usize, &[u8])],
    count: usize,
    pool: &mut SyncPool,
) -> std::io::Result<()> {
    stage_group(root, records, count, pool)?.link()?;
    sync_publication(root, records, count)
}

// Synchronize staged content and publication metadata before completing delivery.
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
// [T110] Validate the end record before accepting custody.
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

// [T109] Require configured segment dimensions before durable admission.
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

// [T106] Preserve published data during replay with stale staging links.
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

// [T105] Drain pending publication jobs before replaying a failed group.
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

// [T107] Isolate staging and preserve the winner of a publication race.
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

// [T108] Keep groups intact under each synchronization worker budget.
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

// Track output paths and state across the publication steps.
struct Publication {
    first_seen: bool,
    wait_for_reset: bool,
}
impl Endpoint {
    // Collect the next group for authenticated delivery.
    fn receive_group(
        &self,
        listener: &TcpListener,
        handles: &mut Option<Arc<Keys>>,
        config: ReceiveConfig,
        wait_for_reset: bool,
        reset_probe: &mut Option<TcpStream>,
    ) -> EndpointResult<Option<Opened>> {
        let (stream, _) = listener.accept()?;
        *reset_probe = wait_for_reset.then(|| stream.try_clone()).transpose()?;
        #[allow(unused_mut)]
        let Some((mut link, frame)) = config.first(stream) else {
            return Ok(None);
        };
        #[cfg(feature = "pq")]
        if self.use_pq {
            if frame[..8] != self.session[..8] {
                return Ok(None);
            }
            if frame[8..16] == u64::MAX.to_be_bytes() {
                self.install_package(handles, &frame, &mut link)?;
                return Ok(None);
            }
        }
        let Some(keys) = handles.as_deref() else {
            return Ok(None);
        };
        Ok(config.open(listener, link, frame, keys, self.window && !wait_for_reset)?)
    }
    // Validate and install the transfer key package before opening protected records.
    #[cfg(feature = "pq")]
    fn install_package(
        &self,
        handles: &mut Option<Arc<Keys>>,
        frame: &[u8],
        link: &mut StcpConnection,
    ) -> EndpointResult<()> {
        let Ok(b) = Bundle::decode(&frame[16..]) else {
            return Ok(());
        };
        if b.source != Ipn(10, 1) || b.destination != Ipn(50, 1) || b.sequence != u64::MAX {
            return Ok(());
        }
        let Ok(keys) = pq::receive(&self.session, b.payload) else {
            return Ok(());
        };
        if Path::new("pq.package").try_exists()? && fs::read("pq.package")? != b.payload {
            return Ok(());
        }
        self.db.accept(frame)?;
        publish(".", "pq.package", b.payload)?;
        *handles = Some(Arc::new(keys));
        eprintln!("BPK1 installed ML-KEM-768 ML-DSA-65");
        if let Err(e) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
            eprintln!("Package ACK lost: {e}");
        }
        Ok(())
    }
    // Make verified records available to the receiving application.
    fn publish_records(
        &self,
        links: Vec<StcpConnection>,
        frames: Vec<Vec<u8>>,
        records: Vec<(usize, &[u8])>,
        progress: &mut Publication,
        mut reset_probe: Option<TcpStream>,
        keys: Option<&Keys>,
    ) -> EndpointResult<()> {
        for ((mut link, frame), (i, data)) in links.into_iter().zip(frames).zip(records) {
            if !self.pipeline && !self.accept_record(&frame)? {
                break;
            }
            if self.cuda && i == 0 && std::mem::replace(&mut progress.first_seen, true) {
                eprintln!("CUDA_GCM replay=0");
            }
            self.publish_record(i, data, keys)?;
            if let Some(probe) = reset_probe.take() {
                verify_reset(probe, self.timeout)?;
                progress.wait_for_reset = false;
            }
            ack_record(&mut link, &frame, i)?;
        }
        Ok(())
    }
    // Apply the receiver's acceptance checks to one record.
    fn accept_record(&self, frame: &[u8]) -> EndpointResult<bool> {
        if let Err(e) = self.db.accept(frame) {
            if e.kind() == std::io::ErrorKind::InvalidData {
                return Ok(false);
            }
            return Err(e.into());
        }
        Ok(true)
    }
    // Complete delivery of one verified record.
    fn publish_record(&self, i: usize, data: &[u8], _keys: Option<&Keys>) -> EndpointResult<()> {
        let (count, pipeline, segment_bytes) = (self.count, self.pipeline, self.segment_bytes);
        if i + 1 < count {
            if !pipeline {
                publish("receipts", &format!("{i:06}-00000.adu"), data)?;
                publish("output", &format!("ground-{i:06}.ts"), &data[40..])?;
            }
        } else {
            verify_receipts(i, data, count, segment_bytes)?;
            #[cfg(feature = "gpu-gcm")]
            if self.cuda {
                let key = &_keys.ok_or("missing keys")?.0;
                let streams = self.streams;
                eprintln!("CUDA_GCM rx={}", Software::cuda_gcm_targets(key)?);
                eprintln!("CUDA_LAUNCHES rx={}", Software::cuda_gcm_launches(key)?);
                if streams == 2 {
                    eprintln!("CUDA_SPLITS rx={}", Software::cuda_gcm_splits(key)?);
                }
            }
            publish("output", "complete", data)?;
        }
        Ok(())
    }
}
// Compare durable receipt evidence with the records expected for this transfer.
fn verify_receipts(i: usize, data: &[u8], count: usize, segment_bytes: u32) -> EndpointResult<()> {
    for j in 0..i {
        let receipt = fs::read(format!("receipts/{j:06}-00000.adu"))?;
        if !valid_record(&receipt, j, count, segment_bytes)
            || receipt[4..20] != data[4..20]
            || fs::read(format!("output/ground-{j:06}.ts"))? != receipt[40..]
        {
            return Err("receipt or published output mismatch".into());
        }
    }
    Ok(())
}
// Bound the fault test and require a TCP reset before the first acknowledgment.
fn verify_reset(probe: TcpStream, timeout: Duration) -> EndpointResult<()> {
    // Bound the test rendezvous and require a real reset. Still exercise
    // the normal send path below, including its handling of the error.
    fs::write("reset-ready", [])?;
    probe.set_read_timeout(Some(timeout))?;
    match probe.peek(&mut [0]) {
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => return Err(e.into()),
        Ok(_) => return Err("expected connection reset before first ACK".into()),
    }
    Ok(())
}
// Send the record identity after publication. A lost response permits durable replay.
fn ack_record(link: &mut StcpConnection, frame: &[u8], i: usize) -> EndpointResult<()> {
    // The peer can disappear after publication but before receiving the ACK.
    // Leave the durable record intact. On replay, accept checks its digest
    // and publish verifies the existing bytes before we acknowledge again.
    if let Err(error) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
        use std::io::ErrorKind::*;
        match error.kind() {
            BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected | TimedOut
            | WouldBlock => {
                eprintln!("Custody ACK lost for sequence {i}: {error}");
                return Ok(());
            }
            _ => return Err(error.into()),
        }
    }
    Ok(())
}
/// A partial decode must never authorize linking any staged files.
fn check_staged_records(records: usize, frames: usize) -> EndpointResult<()> {
    if records != frames {
        return Err("inconsistent staged records".into());
    }
    Ok(())
}

// Encrypt and authenticate a group before transmission.
#[cfg(feature = "gpu-gcm")]
fn seal_group(
    ready: &mut [Vec<u8>],
    unsealed: &mut Vec<Vec<u8>>,
    batch_size: usize,
    bib: &bpsec_crypto::KeyHandle,
    key: &bpsec_crypto::KeyHandle,
    sec: Ipn,
) -> EndpointResult<()> {
    // Keep durable transaction grouping independent of the GPU limit.
    check_inputs(unsealed.len(), ready.len())?;
    for (frames, inputs) in ready
        .chunks_mut(batch_size)
        .zip(unsealed.chunks_mut(batch_size))
    {
        let wires = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let sealed = experimental_combined::seal_cuda_batch(&wires, bib, key, sec)?;
        // Release plaintext for this chunk before allocating its frames.
        for input in inputs {
            drop(std::mem::take(input));
        }
        append_sealed(frames, sealed)?;
    }
    unsealed.clear();
    Ok(())
}

/// Reject unmatched input before calling the device.
#[cfg(any(feature = "gpu-gcm", test))]
fn check_inputs(inputs: usize, frames: usize) -> EndpointResult<()> {
    if inputs != frames {
        return Err("missing input bundle".into());
    }
    Ok(())
}

/// Check the complete return count before modifying any header in this chunk.
#[cfg(any(feature = "gpu-gcm", test))]
fn append_sealed(frames: &mut [Vec<u8>], sealed: Vec<Vec<u8>>) -> EndpointResult<()> {
    if sealed.len() != frames.len() {
        return Err("missing protected bundle".into());
    }
    for (frame, wire) in frames.iter_mut().zip(sealed) {
        frame.extend(wire);
    }
    Ok(())
}

// Parse application options and reject invalid combinations.
fn arguments() -> EndpointResult<(Vec<String>, usize, bool)> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 || !matches!(args[1].as_str(), "source" | "sink") {
        return Err("usage: full_endpoint source|sink ADDRESS RECORD_COUNT".into());
    }
    let count: usize = args[3].parse()?;
    if count == 0 || count - 1 > u32::MAX as usize {
        return Err("invalid record count including EOF".into());
    }
    let use_pq = std::env::var_os("BPNODE_DEMO_PQ").is_some();
    require_pq_support(use_pq, cfg!(feature = "pq"))?;
    Ok((args, count, use_pq))
}

/// Reject a requested key package when the implementation is absent.
fn require_pq_support(use_pq: bool, compiled: bool) -> EndpointResult<()> {
    if use_pq && !compiled {
        return Err("build with --features pq".into());
    }
    Ok(())
}

/// [T645] Reject unsupported key and device combinations before starting I/O.
#[test]
fn endpoint_capability_policy() {
    let on = Some("1".as_ref());
    assert!(cuda_requested(on, true, false).unwrap());
    assert!(!cuda_requested(None, true, false).unwrap());
    assert!(cuda_requested(Some("0".as_ref()), true, false).is_err());
    assert!(cuda_requested(on, false, false).is_err());
    assert!(cuda_requested(on, true, true).is_err());
    require_pq_support(false, false).unwrap();
    require_pq_support(true, true).unwrap();
    assert!(require_pq_support(true, false).is_err());
}

/// [T646] Reject missing or surplus records before publishing a chunk.
/// These sentinel bytes exercise framing only, without invoking encryption.
#[test]
fn reject_incomplete_publication() {
    let mut frames = vec![vec![1], vec![2]];
    for count in [0, 1, 3] {
        assert!(check_staged_records(count, 2).is_err());
        assert!(check_inputs(count, 2).is_err());
        assert!(append_sealed(&mut frames, vec![vec![9]; count]).is_err());
        assert_eq!(frames, [vec![1], vec![2]]);
    }
    check_staged_records(2, 2).unwrap();
    check_inputs(2, 2).unwrap();
    append_sealed(&mut frames, vec![vec![3], vec![4]]).unwrap();
    assert_eq!(frames, [vec![1, 3], vec![2, 4]]);
}

// [T365] Enforce every segment header field before custody admission.
#[test]
fn every_record_header_field_is_required_before_admission() {
    let mut record = [0; 44];
    record[..4].copy_from_slice(b"BPD1");
    record[31] = 1;
    record[35] = 1;
    record[39] = 4;
    assert!(valid_record(&record, 0, 2, 4));
    for byte in [0, 23, 27, 31, 35, 39] {
        let mut invalid = record;
        invalid[byte] ^= 1;
        assert!(!valid_record(&invalid, 0, 2, 4));
    }
    assert!(!valid_record(&record[..43], 0, 2, 4));
    assert!(!valid_record(&record, 2, 2, 4));
    if let Some(too_many) = (u32::MAX as usize).checked_add(2) {
        assert!(!valid_record(&record, 0, too_many, 4));
    }
}

#[cfg(test)]
mod assurance {
    use super::*;
    // Obtain the bytes needed by the current operation.
    fn data() -> Vec<u8> {
        let mut d = vec![0u8; 44];
        d[..4].copy_from_slice(b"BPD1");
        d[31] = 1;
        d[35] = 1;
        d[39] = 4;
        d
    }
    // [T385] Match recovered bundle addresses and outer frame identity with the selected session.
    #[test]
    fn bind_opened_payload_to_authenticated_envelope() {
        let session = [0u8; 16];
        for field in 0..=6 {
            let mut payload = data();
            let mut frame = vec![0; 16];
            if field == 3 {
                payload[0] = 0;
            }
            if field == 4 {
                frame[0] = 1;
            }
            if field == 5 {
                frame[15] = 1;
            }
            if field == 6 {
                payload[19] = 1;
            }
            let wire = Bundle {
                source: Ipn(if field == 1 { 11 } else { 10 }, 1),
                destination: Ipn(if field == 2 { 49 } else { 50 }, 1),
                sequence: 0,
                creation_time_ms: 9,
                lifetime_ms: 1000,
                report_to: Some(Ipn(10, 0)),
                payload: &payload,
            }
            .encode_with_primary_crc();
            let plain = [wire];
            let frames = [frame];
            let result = Opened::records(&frames, &plain, 2, 4, Some(&session));
            assert_eq!(result.len(), usize::from(field == 0));
        }
    }
    // [T386] Reject incomplete and misordered end records and roll back conflicting groups.
    #[test]
    fn no_partial_commit_on_early_eof_or_conflict() {
        let db = Store::open(Path::new(":memory:")).unwrap();
        let mut group = Opened {
            links: vec![],
            frames: vec![vec![1; 17], vec![2; 17]],
            plaintext: vec![],
        };
        let record = data();
        let rows = [(0, &record[..]), (1, &record[..])];
        assert!(!group.admit(&db, &rows[..1], 2).unwrap());
        assert!(!group
            .admit(&db, &[(1, &record[..]), (0, &record[..])], 2)
            .unwrap());
        assert!(db.pending_sequences(-1, 5).unwrap().is_empty());
        assert!(group.admit(&db, &rows, 2).unwrap());
        group.frames[0] = vec![3; 17];
        group.frames[1][16] = 4;
        assert!(!group.admit(&db, &rows, 2).unwrap());
        assert_eq!(db.pending_sequences(-1, 5).unwrap().len(), 2);
    }
    // [T387] Preserve published outputs on conflicting replay and enforce staging limits.
    #[test]
    fn synchronization_limits_and_conflicting_publication() {
        let root = std::env::temp_dir().join(format!("sync-limits-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        for name in ["receipts", "output"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let mut pool = SyncPool::default();
        pool.limit = 16;
        pool.account(64, None);
        pool.account(64, None);
        assert_eq!(pool.limit, 8);
        let data = vec![7; 256 * 1024 + 41];
        let files = vec![(root.join("temp"), root.join("final"), data.as_slice()); 33];
        assert!(pool.stage(&files).is_err());
        let records = [(0, &data[..]), (0, &data[..])];
        publish_group(&root, &records, 2, &mut pool).unwrap();
        assert_eq!(
            fs::read(root.join("output/ground-000000.ts")).unwrap(),
            data[40..]
        );
        assert!(stage_group(&root, &[(0, &data), (0, &[3; 44])], 2, &mut pool).is_err());
        let path = root.to_str().unwrap();
        publish(path, "done", b"one").unwrap();
        publish(path, "done", b"one").unwrap();
        assert!(publish(path, "done", b"two").is_err());
        assert_eq!(fs::read(root.join("done")).unwrap(), b"one");
        fs::remove_dir_all(root).unwrap();
    }
    // [T388] Verify stored record session and output bytes before EOF publication.
    #[test]
    fn receipt_and_session_consistency() {
        if std::env::var_os("QUAL_RECEIPTS").is_none() {
            let root = std::env::temp_dir().join(format!("receipts-{}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "assurance::receipt_and_session_consistency",
                    "--nocapture",
                ])
                .current_dir(&root)
                .env("QUAL_RECEIPTS", "1")
                .output()
                .unwrap();
            fs::remove_dir_all(root).unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        fs::create_dir("output").unwrap();
        fs::create_dir("receipts").unwrap();
        let expected = data();
        for field in 0..4 {
            let mut d = data();
            if field == 1 {
                d[0] = 0;
            }
            if field == 2 {
                d[19] = 1;
            }
            fs::write("receipts/000000-00000.adu", &d).unwrap();
            if field == 3 {
                d[42] = 1;
            }
            fs::write("output/ground-000000.ts", &d[40..]).unwrap();
            assert_eq!(verify_receipts(1, &expected, 2, 4).is_ok(), field == 0);
        }
    }
    // [T389] Require the complete transport identity before opening a record.
    #[test]
    fn truncated_transport_identity_has_no_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = ReceiveConfig {
            frame_limit: 128,
            timeout: Duration::from_secs(2),
            batched: false,
            batch_size: 16,
            sec: Ipn(10, 0),
        };
        for size in [15, 16, 17] {
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let mut link = StcpConnection::new(client, 128, cfg.timeout).unwrap();
            link.send(&vec![4; size]).unwrap();
            let (stream, _) = listener.accept().unwrap();
            assert_eq!(cfg.first(stream).is_some(), size >= 16);
        }
    }
}

#[cfg(all(test, feature = "pq"))]
mod recovery {
    use super::*;
    // Resolve the selected peer or endpoint for this exchange.
    fn endpoint() -> Endpoint {
        Endpoint {
            address: "127.0.0.1:0".into(),
            count: 2,
            use_pq: true,
            window: false,
            pipeline: false,
            cuda: false,
            batched: false,
            #[cfg(feature = "gpu-gcm")]
            streams: 1,
            segment_bytes: 4,
            batch_size: 16,
            session: [0; 16],
            db: Store::open(Path::new(":memory:")).unwrap(),
            timeout: Duration::from_secs(2),
            sec: Ipn(10, 0),
        }
    }
    // [T412] Match a persisted package receipt and contiguous session identifiers before resumption.
    #[test]
    fn resume_requires_exact_control_and_contiguous_ids() {
        let saved = pq::Source {
            packet: b"cached packet".to_vec(),
            timestamp: 12345,
            keys: bpsec_crypto::SoftwareCryptoProvider::relay_vectors(),
        };
        let session = [3; 16];
        for case in ["ok", "missing", "id", "digest", "limit", "session", "gap"] {
            let db = endpoint().db;
            let mut control = package_frame(&session, &saved);
            if case == "id" {
                control[0] ^= 1;
            }
            if case == "digest" {
                control[20] ^= 1;
            }
            db.accept(&control).unwrap();
            let mut data = session[..8].to_vec();
            data.extend_from_slice(&u64::from(case == "gap").to_be_bytes());
            if case == "session" {
                data[5] ^= 1;
            }
            data.push(1);
            db.accept(&data).unwrap();
            let result = resume_index(
                &db,
                &session,
                (case != "missing").then_some(&saved),
                usize::from(case != "limit"),
            );
            if case == "ok" {
                assert_eq!(result.unwrap(), 1);
            } else {
                assert_eq!(
                    result.unwrap_err().kind(),
                    std::io::ErrorKind::InvalidData,
                    "{case}"
                );
            }
        }
    }
    // [T413] Reject wrong session address and control sequence before package installation.
    #[test]
    fn control_envelope_binding_before_install() {
        let ep = endpoint();
        let listener = TcpListener::bind(&ep.address).unwrap();
        let cfg = ReceiveConfig {
            frame_limit: MAX_FRAME,
            timeout: ep.timeout,
            batched: false,
            batch_size: 16,
            sec: ep.sec,
        };
        let mut handles = None;
        for field in 0..5 {
            let mut b = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(ep.sec),
                sequence: u64::MAX,
                creation_time_ms: 12345,
                lifetime_ms: 60000,
                payload: b"not a package",
            };
            let mut frame = ep.session[..8].to_vec();
            frame.extend(u64::MAX.to_be_bytes());
            match field {
                0 => frame[0] ^= 1,
                1 => b.source = Ipn(11, 1),
                2 => b.destination = Ipn(51, 1),
                3 => b.sequence = 7,
                _ => {}
            }
            frame.extend(b.encode_with_block_crcs());
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let mut link = StcpConnection::new(peer, MAX_FRAME, ep.timeout).unwrap();
            link.send(&frame).unwrap();
            assert!(ep
                .receive_group(&listener, &mut handles, cfg, false, &mut None)
                .unwrap()
                .is_none());
            assert!(handles.is_none() && ep.db.oldest().unwrap().is_none());
        }
    }
    // [T415] Keep the original durable frame on exact replay and conflicting reuse.
    #[test]
    fn conflicting_receipt_preserves_first_frame() {
        let ep = endpoint();
        let mut frame = vec![1u8; 30];
        assert!(ep.accept_record(&frame).unwrap());
        assert!(ep.accept_record(&frame).unwrap());
        frame[19] ^= 1;
        assert!(!ep.accept_record(&frame).unwrap());
        assert_ne!(ep.db.oldest().unwrap().unwrap(), frame);
        frame[19] ^= 1;
        assert_eq!(ep.db.oldest().unwrap().unwrap(), frame);
    }
    // Exercise end-of-input handling in the receiver.
    fn eof() -> Opened {
        let mut data = vec![0; 40];
        data[..4].copy_from_slice(b"BPE1");
        let plain = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            sequence: 0,
            creation_time_ms: 12345,
            lifetime_ms: 60000,
            payload: &data,
        }
        .encode_with_primary_crc();
        Opened {
            links: vec![],
            frames: vec![vec![0; 17]],
            plaintext: vec![plain],
        }
    }
    // [T416] Stop admission and staging on downstream loss or an inconsistent group without publishing a partial record.
    #[test]
    fn stager_terminates_on_peer_loss_or_inconsistent_group() {
        let timeout = Duration::from_secs(3);
        for case in ["invalid", "publisher", "link", "admit"] {
            let (send, recv) = mpsc::sync_channel(0);
            let staged = Stager::start(recv, 1, 4).unwrap();
            let mut group = eof();
            if case == "invalid" {
                group.plaintext.clear();
            }
            if case == "publisher" {
                drop(staged);
                send.send(Ok(group)).unwrap();
            } else {
                send.send(Ok(group)).unwrap();
                let result = staged.rx.recv_timeout(timeout).unwrap();
                if case == "invalid" {
                    assert!(result.is_err());
                } else {
                    let (_, files) = result.unwrap();
                    assert!(files.0.is_empty());
                    if case == "admit" {
                        staged.linked.send(()).unwrap();
                        drop(send);
                    } else {
                        drop(staged.linked);
                    }
                }
                assert!(matches!(
                    staged.rx.recv_timeout(timeout),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                ));
                continue;
            }
            let (ack, done) = mpsc::channel();
            thread::spawn(move || ack.send(send.send(Ok(eof())).is_err()).unwrap());
            assert_eq!(done.recv_timeout(timeout), Ok(true));
        }
        let (send, recv) = mpsc::sync_channel(0);
        let worker = start_admission(recv, endpoint().db, 1, 4).unwrap();
        drop(worker);
        send.send(Ok(eof())).unwrap();
        let (ack, done) = mpsc::channel();
        thread::spawn(move || ack.send(send.send(Ok(eof())).is_err()).unwrap());
        assert_eq!(done.recv_timeout(timeout), Ok(true));
        sync_publication(Path::new("absent"), &[(0, &[])], 1).unwrap();
    }
    // [T414] Require valid source record format and session before constructing a bundle.
    #[test]
    fn source_rejects_wrong_session_before_enqueue() {
        if std::env::var_os("DTN_INPUT_TEST").is_none() {
            let root = std::env::temp_dir().join(format!("source-{}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "recovery::source_rejects_wrong_session_before_enqueue",
                    "--nocapture",
                ])
                .current_dir(&root)
                .env("DTN_INPUT_TEST", "1")
                .output()
                .unwrap();
            fs::remove_dir_all(root).unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let ep = endpoint();
        fs::create_dir("input").unwrap();
        let mut data = vec![0; 44];
        data[..4].copy_from_slice(b"BPD1");
        data[31] = 1;
        data[35] = 1;
        data[39] = 4;
        for i in [0, 19, 40] {
            data[i] ^= 1;
            fs::write("input/00000000.adu", &data).unwrap();
            assert_eq!(ep.input_frame(0).is_ok(), i == 40);
            data[i] ^= 1;
        }
        assert!(ep.db.oldest().unwrap().is_none());
    }
}

// Test-only clock selection. A bad clock ID must disable CPU accounting,
// not disable the file synchronization barrier.
#[cfg(all(test, target_os = "linux"))]
mod libc {
    pub(super) use ::libc::{timespec, CLOCK_THREAD_CPUTIME_ID};
    thread_local! {pub(super) static BAD_CLOCK:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
    // Read the requested system clock into the caller-provided timespec.
    pub(super) unsafe fn clock_gettime(clock: ::libc::clockid_t, ts: *mut timespec) -> i32 {
        let which = if BAD_CLOCK.replace(false) { -1 } else { clock };
        // SAFETY: the caller provides writable timespec storage for the libc call.
        unsafe { ::libc::clock_gettime(which, ts) }
    }
}
#[cfg(all(test, target_os = "linux", feature = "pq"))]
mod qualification {
    use super::*;
    // Allocate an isolated output directory for the test.
    fn directory(suffix: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("endpoint-{}-{suffix}", std::process::id()));
        fs::create_dir(&root).unwrap();
        root
    }
    // [T434] Bound sync workers on CPU clock failure and terminate if the result receiver disappears.
    #[test]
    fn clock_failure_and_sync_receiver_loss() {
        super::libc::BAD_CLOCK.set(true);
        let pool = SyncPool::default();
        assert_eq!(pool.limit, 8);
        assert!(sync_cpu().is_some());
        let root = directory("sync");
        let path = root.join("out");
        let SyncWorker { send, done } = SyncWorker::start().unwrap();
        drop(done);
        send.send(fs::File::create(&path).unwrap()).unwrap();
        let (finished, wait) = mpsc::channel();
        thread::spawn(move || {
            let file = fs::File::open(path).unwrap();
            for _ in 0..10 {
                if send.send(file.try_clone().unwrap()).is_err() {
                    finished.send(()).unwrap();
                    return;
                }
            }
        });
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        fs::remove_dir_all(root).unwrap();
    }
    // Resolve the selected peer or endpoint for this exchange.
    fn endpoint(db: Store) -> Endpoint {
        Endpoint {
            address: "127.0.0.1:0".into(),
            count: 2,
            use_pq: false,
            window: false,
            pipeline: false,
            cuda: false,
            batched: false,
            #[cfg(feature = "gpu-gcm")]
            streams: 1,
            segment_bytes: 4,
            batch_size: 16,
            session: [0; 16],
            db,
            timeout: Duration::from_secs(2),
            sec: Ipn(10, 0),
        }
    }
    // [T435] Propagate failed durable admission and distinguish a duplicate identity from failed storage.
    #[test]
    fn commit_error_is_not_a_duplicate() {
        let root = directory("commit");
        let file = root.join("records.db");
        let ep = endpoint(Store::open(&file).unwrap());
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.execute_batch("CREATE TRIGGER no_insert BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END;").unwrap();
        let mut frame = vec![4; 32];
        assert!(ep.accept_record(&frame).is_err());
        let group = Opened {
            links: vec![],
            frames: vec![frame.clone()],
            plaintext: vec![],
        };
        assert!(group.admit(&ep.db, &[(0, b"data")], 2).is_err());
        assert!(ep.db.oldest().unwrap().is_none());
        conn.execute_batch("DROP TRIGGER no_insert").unwrap();
        assert!(ep.accept_record(&frame).unwrap());
        frame[16] ^= 1;
        assert!(!ep.accept_record(&frame).unwrap());
        drop(ep);
        drop(conn);
        fs::remove_dir_all(root).unwrap();
    }
    // Prepare both sides of the local exchange.
    fn pair() -> (StcpConnection, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        (
            StcpConnection::new(socket, 4096, Duration::from_secs(1)).unwrap(),
            peer,
        )
    }
    // [T436] Suppress publication and acknowledgment when a frame conflicts with a receipt.
    #[test]
    fn publication_stops_at_first_conflicting_receipt() {
        let ep = endpoint(Store::open(Path::new(":memory:")).unwrap());
        let mut frame = vec![2; 32];
        ep.db.accept(&frame).unwrap();
        frame[17] = 3;
        let (link, mut peer) = pair();
        let mut state = Publication {
            first_seen: false,
            wait_for_reset: false,
        };
        ep.publish_records(
            vec![link],
            vec![frame],
            vec![(0, b"conflict")],
            &mut state,
            None,
            None,
        )
        .unwrap();
        use std::io::Read;
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        assert_eq!(ep.db.oldest().unwrap().unwrap(), vec![2; 32]);
    }
    // [T437] Close the inbound stream when the downstream worker no longer accepts opened groups.
    #[test]
    fn open_worker_releases_listener_on_consumer_exit() {
        let cfg = ReceiveConfig {
            frame_limit: 4096,
            timeout: Duration::from_secs(1),
            batched: false,
            batch_size: 16,
            sec: Ipn(10, 0),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let rx = cfg
            .start(
                listener,
                Arc::new(bpsec_crypto::SoftwareCryptoProvider::relay_vectors()),
            )
            .unwrap();
        drop(rx);
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(cfg.timeout)).unwrap();
        client.write_all(&17u32.to_be_bytes()).unwrap();
        client.write_all(&[0; 17]).unwrap();
        use std::io::Read;
        assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    }
    // Check that GPU group rejects unmatched inputs.
    #[cfg(feature = "gpu-gcm")]
    #[test]
    fn gpu_group_rejects_unmatched_inputs() {
        let (bib, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let mut frames = vec![vec![0; 16]];
        let before = frames.clone();
        assert!(seal_group(&mut frames, &mut Vec::new(), 1, &bib, &key, Ipn(10, 0)).is_err());
        assert_eq!(frames, before);
    }
    // Check that GPU open stops before admission on invalid group.
    #[cfg(feature = "gpu-gcm")]
    #[test]
    fn gpu_open_stops_before_admission_on_invalid_group() {
        let (bib, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let cfg = ReceiveConfig {
            frame_limit: 4096,
            timeout: Duration::from_secs(1),
            batched: true,
            batch_size: 16,
            sec: Ipn(10, 0),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (link, _peer) = pair();
        let opened = cfg.open(&listener, link, vec![0; 17], &(key, bib), false);
        assert!(opened.unwrap().is_none());
    }

    // [T457] Enforce accelerator configuration dependencies for keys and batches and streams.
    #[test]
    fn gpu_configuration_boundaries() {
        use std::process::Command;
        const CASE: &str = "DTN_DEVICE_CASE";
        if let Ok(case) = std::env::var(CASE) {
            let on = case != "disabled";
            assert_eq!(
                transport_settings(false).is_ok(),
                cfg!(feature = "gpu-gcm") && case != "bad-flag"
            );
            assert!(transport_settings(true).is_err());
            assert_eq!(
                device_settings(on).is_ok(),
                matches!(case.as_str(), "enabled" | "bad-flag")
            );
            assert_eq!(record_sizes(false, on).is_ok(), on);
            return;
        }
        for (case, flag, batch, streams) in [
            ("enabled", "1", "1", "2"),
            ("disabled", "1", "1", "2"),
            ("bad-flag", "0", "1", "2"),
            ("bad-batch", "1", "0", "2"),
            ("bad-streams", "1", "1", "3"),
            ("unbatched", "1", "", "2"),
        ] {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "qualification::gpu_configuration_boundaries",
                "--nocapture",
            ])
            .env(CASE, case);
            for (k, _) in std::env::vars_os() {
                if k.to_string_lossy().starts_with("BPNODE_") {
                    cmd.env_remove(k);
                }
            }
            if !batch.is_empty() {
                cmd.env("BPNODE_GCM_BATCH", batch);
            }
            let output = cmd
                .env("BPNODE_CUDA_GCM", flag)
                .env("BPNODE_GCM_STREAMS", streams)
                .env("BPNODE_GCM_BATCH_SIZE", "8")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "{case} {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    // [T458] Distinguish a read deadline from a connection reset before acknowledgment.
    #[test]
    fn reset_probe_timeout_is_not_a_reset() {
        if std::env::var_os("DTN_RESET_TIMEOUT_CHILD").is_some() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let err =
                verify_reset(listener.accept().unwrap().0, Duration::from_millis(10)).unwrap_err();
            assert!(matches!(
                err.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
            return;
        }
        let dir = directory("reset");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "qualification::reset_probe_timeout_is_not_a_reset",
            ])
            .env("DTN_RESET_TIMEOUT_CHILD", "1")
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(out.status.success() && dir.join("reset-ready").exists());
        fs::remove_dir_all(dir).unwrap();
    }
    // [T459] Propagate hard accept errors when gathering a receive window.
    #[test]
    fn window_accept_error_propagates() {
        // A shut-down Linux listener returns a hard error instead of an empty window.
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: the live listener owns the descriptor through shutdown.
        assert_eq!(
            unsafe { ::libc::shutdown(listener.as_raw_fd(), ::libc::SHUT_RD) },
            0
        );
        let (link, _peer) = pair();
        let cfg = ReceiveConfig {
            frame_limit: 4096,
            timeout: Duration::from_secs(1),
            batched: false,
            batch_size: 16,
            sec: Ipn(10, 0),
        };
        let (bib, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        assert_eq!(
            cfg.open(&listener, link, vec![0; 17], &(key, bib), true)
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// [T651] A stale batch setting must fail before a CPU-only source admits any frames.
    /// Exercise the private fallback only after checking normal option validation.
    #[cfg(not(feature = "gpu-gcm"))]
    #[test]
    fn unsupported_batch_before_custody() {
        if std::env::var_os("DTN_CPU_BATCH_TEST").is_none() {
            let root = directory("cpu-batch");
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "qualification::unsupported_batch_before_custody"])
                .env("DTN_CPU_BATCH_TEST", "1")
                .current_dir(&root)
                .output()
                .unwrap();
            fs::remove_dir_all(root).unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stdout)
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed; 0 failed"));
            return;
        }
        assert!(cuda_requested(Some("1".as_ref()), false, false).is_err());
        fs::create_dir("input").unwrap();
        let mut first = [0u8; 44];
        first[..4].copy_from_slice(b"BPD1");
        first[31] = 1;
        first[35] = 1;
        first[39] = 4;
        let mut last = [0u8; 40];
        last[..4].copy_from_slice(b"BPE1");
        last[23] = 1;
        last[35] = 1;
        fs::write("input/00000000.adu", first).unwrap();
        fs::write("input/00000001.adu", last).unwrap();
        let (bib, key) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
        let keys = (key, bib);
        let forwarder = thread::spawn(|| {});
        let mut ep = endpoint(Store::open(Path::new(":memory:")).unwrap());
        ep.batched = true;
        let error = ep.dispatch(0, &keys, &forwarder).unwrap_err();
        assert_eq!(error.to_string(), "GPU batching requires gpu-gcm");
        assert!(ep.db.oldest().unwrap().is_none());
        ep.batched = false;
        ep.dispatch(0, &keys, &forwarder).unwrap();
        assert_eq!(ep.db.pending_identities(0, 3).unwrap().len(), 2);
        forwarder.join().unwrap();
    }

    /// [T652] Test host replay bookkeeping with a supplied diagnostic flag.
    /// This calls no device API. Each pre-admitted record still needs its own exact ACK.
    #[test]
    fn publication_replay_observation() {
        let mut ep = endpoint(Store::open(Path::new(":memory:")).unwrap());
        ep.count = 3;
        ep.pipeline = true;
        for (enabled, index, prior, expected) in [
            (false, 0, true, true),
            (true, 1, true, true),
            (true, 0, false, true),
            (true, 0, true, true),
            (true, 1, false, false),
            (false, 0, false, false),
        ] {
            ep.cuda = enabled;
            let mut state = Publication {
                first_seen: prior,
                wait_for_reset: false,
            };
            let frame = vec![index as u8 + 1; 32];
            ep.db.accept(&frame).unwrap();
            let (link, peer) = pair();
            let mut client = StcpConnection::new(peer, 4096, Duration::from_secs(1)).unwrap();
            ep.publish_records(
                vec![link],
                vec![frame.clone()],
                vec![(index, &[0u8; 44])],
                &mut state,
                None,
                None,
            )
            .unwrap();
            assert_eq!(state.first_seen, expected);
            assert!(!state.wait_for_reset);
            assert!(ep.db.is_pending(&frame).unwrap());
            assert_eq!(
                client.receive().unwrap(),
                [&b"ACK1"[..], &frame[..16]].concat()
            );
        }
    }
}
