//! Contact-plan runner for the local lunar mission scenario.
//! Each ingress socket represents one configured adjacency and its upstream identity.
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    host_custody::{Store, MAX_FRAME},
};
use std::{
    env,
    error::Error,
    fs, io,
    io::Read,
    net::{SocketAddr, TcpListener},
    path::Path,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
/// Return Unix milliseconds for the shared simulated contact schedule.
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
// Identify the next hop available for this destination.
struct Route {
    peer: u64,
    addr: SocketAddr,
    windows: Vec<(u64, u64)>,
    since: Instant,
    hold: Duration,
}
// Group the simulated links used by the node.
struct Links {
    inputs: Vec<(u64, TcpListener)>,
    routes: Vec<Route>,
}
// Parse period and phase pairs. Reject unsupported phases and incomplete pairs.
fn windows(fields: &[&str]) -> Result<Vec<(u64, u64)>> {
    let mut windows = Vec::new();
    for pair in fields.chunks(2) {
        let [period, phase] = pair else {
            return Err("incomplete window".into());
        };
        let period: u64 = period.parse()?;
        let phase: u64 = phase.parse()?;
        if period < 2 || !period.is_multiple_of(2) || phase > 1 {
            return Err("invalid contact window".into());
        }
        windows.push((period, phase));
    }
    Ok(windows)
}
// Read inbound listeners and scheduled outbound routes from the local links file.
fn read_links(dir: &Path) -> Result<Links> {
    let mut inputs = Vec::new();
    let mut routes = Vec::new();
    for line in fs::read_to_string(dir.join("links"))?.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["in", peer, addr] => {
                let listener = TcpListener::bind(addr)?;
                listener.set_nonblocking(true)?;
                inputs.push((peer.parse::<u64>()?, listener));
            }
            ["out", peer, addr, fields @ ..] => {
                let windows = windows(fields)?;
                routes.push(Route {
                    peer: peer.parse()?,
                    addr: addr.parse()?,
                    windows,
                    since: Instant::now(),
                    hold: Duration::ZERO,
                });
            }
            _ => return Err("invalid adjacency".into()),
        }
    }
    Ok(Links { inputs, routes })
}
/// Run one durable node until the scenario supervisor terminates it.
fn serve(dir: &Path, epoch: u64) -> Result<()> {
    #[cfg(not(feature = "pause"))]
    if dir.join("pause.conf").try_exists()? {
        return Err("pause.conf requires the Cargo feature `pause`".into());
    }
    #[cfg(feature = "pause")]
    let policy = bpsec_bplib_rust::pause::Policy::load(&dir.join("pause.conf"))?
        .ok_or("pause policy required")?;
    let store = Store::open(&dir.join("store.db"))?;
    let Links { inputs, mut routes } = read_links(dir)?;
    let timeout = Duration::from_secs(2);
    #[cfg(feature = "pause")]
    let (mut interval, mut limiter, mut ingress, mut sequence) = (
        Instant::now(),
        bpsec_bplib_rust::pause::PauseLimiter::default(),
        0,
        0u64,
    );
    println!("ready");
    loop {
        for (peer, listener) in &inputs {
            match listener.accept() {
                Ok((sock, _)) => {
                    #[cfg(not(feature = "pause"))]
                    let result = store.receive_one(sock, timeout);
                    #[cfg(feature = "pause")]
                    let result = {
                        if interval.elapsed() >= Duration::from_secs(1) {
                            interval = Instant::now();
                            ingress = 0;
                        }
                        let mut p = policy.clone();
                        p.upstream = *peer;
                        sequence += 1;
                        store.receive_controlled(
                            sock,
                            timeout,
                            Some(p),
                            &mut ingress,
                            sequence,
                            &mut limiter,
                        )
                    };
                    if let Err(e) = result {
                        eprintln!("receive {peer}: {e}");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        let mut forward_ready = || {
            for r in &mut routes {
                let Some(t) = now()?.checked_sub(epoch) else {
                    break;
                };
                if r.windows
                    .iter()
                    .any(|&(period, phase)| (t % period) / (period / 2) != phase)
                    || r.since.elapsed() < r.hold
                {
                    continue;
                }
                #[cfg(feature = "pause")]
                let result = store.forward_controlled(
                    r.addr,
                    timeout,
                    Some(policy.clone().for_downstream(r.peer)),
                );
                #[cfg(not(feature = "pause"))]
                let result = store
                    .forward_one(r.addr, timeout)
                    .map(|sent| (sent, Duration::ZERO));
                match result {
                    Ok((true, hold)) => {
                        r.since = Instant::now();
                        r.hold = hold;
                        println!("sent {t} {} {}", r.peer, hold.as_secs());
                        break;
                    }
                    Ok((false, _)) => break,
                    Err(e) => {
                        eprintln!("forward {}: {e}", r.peer);
                        r.since = Instant::now();
                        r.hold = Duration::from_millis(100);
                    }
                }
            }
            Ok::<_, Box<dyn Error>>(())
        };
        forward_ready()?;
        thread::sleep(Duration::from_millis(5));
    }
}
/// Read at most one maximum-size ADU plus a sentinel byte. This also bounds
/// non-regular files and files that grow after being opened.
fn read_payload(input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input exceeds maximum frame payload",
        ));
    }
    Ok(bytes)
}

/// Stage one frame per file atomically. Keep the existing single-file
/// CRC-32C command unchanged. Only this command opts in to GPU transfers.
#[cfg(feature = "gpu")]
fn inject_batch(dir: &Path, source: u64, first: u64, service: u64, files: &[&str]) -> Result<()> {
    use bpsec_bplib_rust::bundle::batch::X25Batch;
    if files.is_empty() || files.len() > 4096 {
        return Err("expected 1 to 4096 files".into());
    }
    first
        .checked_add(files.len() as u64 - 1)
        .ok_or("sequence overflow")?;
    let mut remaining = 32 * 1024 * 1024;
    let mut payloads = Vec::with_capacity(files.len());
    for path in files {
        let payload = read_payload(fs::File::open(path)?, remaining.min(MAX_FRAME - 16))?;
        remaining -= payload.len();
        payloads.push(payload);
    }
    let stamp = now()?
        .checked_sub(946_684_800_000)
        .ok_or("clock before DTN epoch")?;
    let bundles: Vec<_> = payloads
        .iter()
        .enumerate()
        .map(|(i, payload)| Bundle {
            source: Ipn(source, service),
            destination: Ipn(10, service),
            report_to: Some(Ipn(0, 0)),
            sequence: first + i as u64,
            creation_time_ms: stamp,
            lifetime_ms: 86_400_000,
            payload,
        })
        .collect();
    let mut encoder = X25Batch::automatic();
    let mut frames = encoder.encode(&bundles);
    for (frame, bundle) in frames.iter_mut().zip(bundles) {
        if frame.len() > MAX_FRAME - 16 {
            return Err("encoded frame exceeds host limit".into());
        }
        // The local frame ID is outside the checksummed wire.
        frame.splice(
            ..0,
            source
                .to_be_bytes()
                .into_iter()
                .chain(bundle.sequence.to_be_bytes()),
        );
    }
    Store::open(&dir.join("store.db"))?.accept_batch(&frames)?;
    println!(
        "stored {} bundles using {} CRC-16",
        frames.len(),
        if encoder.used_cuda() { "CUDA" } else { "CPU" }
    );
    Ok(())
}

/// Dispatch node service, BPv7 source encapsulation, or Houston payload extraction.
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){
 ["run",dir,epoch]=>serve(Path::new(dir),epoch.parse()?),
 #[cfg(feature = "gpu")]
 ["inject-x25-batch",dir,source,seq,service,files @ ..] =>
     inject_batch(Path::new(dir), source.parse()?, seq.parse()?,service.parse()?,files),
["inject",dir,source,seq,service,file]=>inject(dir,source,seq,service,file),
["extract",file,out]=>extract(file,out),
 _=>Err("expected run DIR EPOCH_MS | inject DIR SOURCE SEQUENCE SERVICE FILE | extract FRAME OUTPUT".into())}
}

// Admit an input file to the node's persistent source queue.
fn inject(dir: &str, source: &str, seq: &str, service: &str, file: &str) -> Result<()> {
    let src: u64 = source.parse()?;
    let seq: u64 = seq.parse()?;
    let service = service.parse()?;
    let payload = read_payload(fs::File::open(file)?, MAX_FRAME - 16)?;
    let b = Bundle {
        source: Ipn(src, service),
        destination: Ipn(10, service),
        report_to: Some(Ipn(0, 0)),
        sequence: seq,
        creation_time_ms: now()? - 946684800000,
        lifetime_ms: 86400000,
        payload: &payload,
    };
    let mut frame = src.to_be_bytes().to_vec();
    frame.extend(seq.to_be_bytes());
    frame.extend(b.encode_with_crc32c());
    Store::open(&Path::new(dir).join("store.db"))?.accept(&frame)?;
    Ok(())
}
// Read the stored transfer frame and write the recovered application payload.
fn extract(file: &str, out: &str) -> Result<()> {
    let frame = fs::read(file)?;
    let b = Bundle::decode(frame.get(16..).ok_or("short frame")?)?;
    if b.destination != Ipn(10, b.source.1) {
        return Err("wrong destination".into());
    }
    fs::write(out, b.payload)?;
    println!("{} {} {}", b.source.0, b.sequence, b.source.1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accept the boundary and reject oversize streams without reading to EOF.
    #[test]
    fn bounded_lunar_injection() {
        assert_eq!(read_payload(&[1; 32][..], 32).unwrap(), [1; 32]);
        let mut source = &[2; 100][..];
        assert_eq!(
            read_payload(&mut source, 32).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(source.len(), 67);
    }
}

// [T369] Check period and phase independently on paired lunar windows.
#[test]
fn window_phase_and_period_boundaries() {
    for fields in [&["0", "0"][..], &["3", "0"], &["2", "2"], &["2"]] {
        assert!(windows(fields).is_err());
    }
    assert_eq!(windows(&["2", "1", "4", "0"]).unwrap(), [(2, 1), (4, 0)]);
}

// Supplemental contact qualification.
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
mod contact_checks {
    use super::*;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/listener_stop.rs"
    ));
    /// Require the listener to report shutdown immediately instead of waiting for the deadline.
    #[test]
    fn closed_scheduled_listener_is_terminal() {
        check_listener(
            "contact_checks::closed_scheduled_listener_is_terminal",
            false,
            || {
                std::fs::write("links", "in 10 127.0.0.1:0\n").unwrap();
                std::fs::write("pause.conf","enabled=true\nlocal_node=20\nupstream_node=10\ndownstream_node=30\nstorage_bytes=10000000\ningress_bytes_per_second=10000000\nstorage_percent=90\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=2\n").unwrap();
                *serve(Path::new("."), 0)
                    .unwrap_err()
                    .downcast::<io::Error>()
                    .unwrap()
            },
        );
    }
}
