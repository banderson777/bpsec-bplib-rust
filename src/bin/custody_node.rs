//! Run a durable host relay, sink, or enqueue a file at a source relay.
use bpsec_bplib_rust::host_custody::{Store, MAX_FRAME};
use std::{
    env,
    error::Error,
    fs::File,
    io::{self, Read},
    net::{SocketAddr, TcpListener},
    path::Path,
    thread,
    time::Duration,
};

/// Forward ordinary custody traffic with bounded idle and connection retry
/// delays. Minimal builds never wait for a second message after the ACK.
#[cfg(not(feature = "pause"))]
fn forward_plain(out: Store, peer: SocketAddr, timeout: Duration, window: bool, pipeline: bool) {
    let forward = if pipeline {
        Store::forward_ready_window
    } else if window {
        Store::forward_plain_window
    } else {
        Store::forward_plain_batch
    };
    loop {
        match forward(&out, peer, timeout) {
            Ok(true) => (),
            Ok(false) => thread::park_timeout(Duration::from_millis(100)),
            Err(err) => {
                eprintln!("forward to {peer}: {err}");
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

/// Enqueue a file or run one durable relay/sink. Reject unavailable options
/// before creating the database or opening the listener.
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();

    match args.as_slice() {
        [cmd, db, key, file] if cmd == "enqueue" => {
            enqueue(db, key, file)?;
        }
        [cmd, db, listen, next, config @ ..] if cmd == "run" && config.len() <= 1 => {
            run(db, listen, next, config)?;
        }
        _ => {
            let option = pause_usage(cfg!(feature = "pause"));
            return Err(format!("usage: custody_node enqueue DB HEX_ID FILE | run DB LISTEN NEXT_ADDR_OR_sink{option}").into());
        }
    }
    Ok(())
}

/// Advertise the optional argument only for a PAUSE-enabled executable.
fn pause_usage(compiled: bool) -> &'static str {
    if compiled {
        " [PAUSE_CONFIG]"
    } else {
        ""
    }
}

/// [T640] Keep the exact optional syntax and omit its separator in reduced builds.
#[test]
fn usage_matches_pause_capability() {
    assert_eq!(pause_usage(true), " [PAUSE_CONFIG]");
    assert_eq!(pause_usage(false), "");
}

// Read the input file and queue it under the supplied transfer identifier.
fn enqueue(db: &str, key: &str, file: &str) -> Result<(), Box<dyn Error>> {
    if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a 32-digit hexadecimal ID".into());
    }
    let mut frame = Vec::new();
    for pos in (0..32).step_by(2) {
        frame.push(u8::from_str_radix(&key[pos..pos + 2], 16)?);
    }
    File::open(file)?
        .take((MAX_FRAME - 16 + 1) as u64)
        .read_to_end(&mut frame)?;
    Store::open(Path::new(db))?.accept(&frame)?;
    Ok(())
}
// Validate STCP window dependencies before opening durable storage.
#[cfg(not(feature = "pause"))]
fn pipeline_settings() -> Result<(bool, bool), Box<dyn Error>> {
    let window = match env::var_os("BPNODE_STCP_WINDOW") {
        None => false,
        Some(v) if v == "16" => true,
        _ => return Err("invalid BPNODE_STCP_WINDOW".into()),
    };
    let pipeline = match env::var_os("BPNODE_STCP_PIPELINE") {
        None => false,
        Some(v) if v == "1" && window => true,
        _ => return Err("pipeline requires BPNODE_STCP_WINDOW=16".into()),
    };
    if pipeline {
        eprintln!("STCP_PIPELINE=16");
    }
    Ok((window, pipeline))
}
// Drive the selected protocol operation until completion or error.
fn run(db: &str, listen: &str, next: &str, config: &[String]) -> Result<(), Box<dyn Error>> {
    let timeout = Duration::from_secs(10);
    #[cfg(not(feature = "pause"))]
    if !config.is_empty() {
        return Err("PAUSE_CONFIG requires the Cargo feature `pause`".into());
    }
    #[cfg(feature = "pause")]
    let policy = config
        .first()
        .map(|path| bpsec_bplib_rust::pause::Policy::load(Path::new(path)))
        .transpose()?
        .flatten();
    let addr: Option<SocketAddr> = if next == "sink" {
        None
    } else {
        Some(next.parse()?)
    };
    #[cfg(not(feature = "pause"))]
    let (window, pipeline) = pipeline_settings()?;
    #[cfg(feature = "pause")]
    if env::var_os("BPNODE_STCP_PIPELINE").is_some() {
        return Err("pipeline is unavailable with PAUSE".into());
    }
    let store = Store::open(Path::new(db))?;
    let listener = TcpListener::bind(listen)?;
    #[cfg(not(feature = "pause"))]
    let mut forwarder = None;
    if let Some(peer) = addr {
        #[cfg(feature = "pause")]
        let out = Store::open(Path::new(db))?;
        #[cfg(not(feature = "pause"))]
        let out = store.plain_forwarder()?;
        #[cfg(not(feature = "pause"))]
        {
            forwarder = Some(thread::spawn(move || {
                forward_plain(out, peer, timeout, window, pipeline)
            }));
        }
        #[cfg(feature = "pause")]
        {
            start_routes(peer, &policy, out, timeout)?;
        }
    }
    let accept_loop = move || -> Result<(), Box<dyn Error>> {
        #[cfg(feature = "pause")]
        let (mut window, mut limiter, mut ingress, mut sequence) = (
            std::time::Instant::now(),
            bpsec_bplib_rust::pause::PauseLimiter::default(),
            0,
            0u64,
        );
        let incoming = listener.incoming();
        // std may retry EINTR internally. Exercise the application retry as well,
        // followed by a real accept and the existing hard shutdown test.
        #[cfg(test)]
        let incoming = std::iter::once(Err(io::ErrorKind::Interrupted.into())).chain(incoming);
        for stream in incoming {
            match stream {
                Ok(stream) => {
                    #[cfg(not(feature = "pause"))]
                    let wake = || {
                        if let Some(worker) = &forwarder {
                            worker.thread().unpark();
                        }
                    };
                    // Wake on durable admission even if the ACK is lost.
                    #[cfg(not(feature = "pause"))]
                    let result = if pipeline {
                        store.receive_plain_window(&listener, stream, timeout, wake)
                    } else {
                        store.receive_observed(stream, timeout, |_, committed| {
                            if committed {
                                wake();
                            }
                        })
                    };
                    #[cfg(feature = "pause")]
                    let result = {
                        if window.elapsed() >= Duration::from_secs(1) {
                            window = std::time::Instant::now();
                            ingress = 0;
                        }
                        sequence = sequence.wrapping_add(1);
                        store.receive_controlled(
                            stream,
                            timeout,
                            policy.clone(),
                            &mut ingress,
                            sequence,
                            &mut limiter,
                        )
                    };
                    if let Err(err) = result {
                        eprintln!("receive: {err}");
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    };
    accept_loop()
}
// Start forwarding to the configured peer using the local flow-control policy.
#[cfg(feature = "pause")]
fn start_routes(
    peer: SocketAddr,
    policy: &Option<bpsec_bplib_rust::pause::Policy>,
    out: Store,
    timeout: Duration,
) -> Result<(), Box<dyn Error>> {
    use std::time::Instant;
    let mut routes = vec![(peer, policy.clone(), (Instant::now(), Duration::ZERO))];
    if let Some(p) = policy.clone() {
        if let Some((other, node)) = p.alternate {
            if other == peer || node == p.downstream {
                return Err("alternate must be a distinct peer".into());
            }
            routes.push((
                other,
                Some(p.for_downstream(node)),
                (Instant::now(), Duration::ZERO),
            ));
        }
    }
    thread::spawn(move || loop {
        if let Some((addr, profile, ready)) = routes
            .iter_mut()
            .find(|(_, _, (since, delay))| since.elapsed() >= *delay)
        {
            match out.forward_controlled(*addr, timeout, profile.clone()) {
                Ok((true, delay)) => *ready = (Instant::now(), delay),
                Ok((false, _)) => thread::sleep(Duration::from_millis(100)),
                Err(err) => {
                    eprintln!("forward to {addr}: {err}");
                    *ready = (Instant::now(), Duration::from_secs(1));
                }
            }
        } else if let Some(deadline) = routes
            .iter()
            .map(|(_, _, (since, delay))| delay.saturating_sub(since.elapsed()))
            .min()
        {
            thread::sleep(deadline.min(Duration::from_secs(3600)));
        }
    });
    Ok(())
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
    /// Require the custody listener to survive signals and propagate shutdown.
    #[test]
    fn interrupted_custody_listener_retries_until_shutdown() {
        check_listener(
            "contact_checks::interrupted_custody_listener_retries_until_shutdown",
            true,
            || {
                *run("queue.db", "127.0.0.1:0", "sink", &[])
                    .unwrap_err()
                    .downcast::<io::Error>()
                    .unwrap()
            },
        );
    }
}
