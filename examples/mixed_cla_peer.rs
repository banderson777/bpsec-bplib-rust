// SPDX-License-Identifier: Apache-2.0
//! Fixed-route Linux peer for the mixed 20-node CLA regression.
use bpsec_bplib_rust::{
    epp, ltp, read_stcp_frame,
    security_profile::Profile,
    tcpcl::{receive_bundle, send_bundle, SessionInit},
    tcpcl_tls::{credentials, negotiate, Transport},
    write_stcp_frame,
};
use std::{
    env, fs, io,
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    path::Path,
    thread,
    time::{Duration, Instant},
};

const LIMIT: usize = 17_000;
const WAIT: Duration = Duration::from_secs(30);

/// Reject malformed resource limits before announcing readiness.
fn setting(name: &str, fallback: usize, limit: usize) -> io::Result<usize> {
    let Some(raw) = env::var_os(name) else {
        return Ok(fallback);
    };
    raw.to_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=limit).contains(n))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, name.to_owned()))
}

/// Restrict this Linux peer and any subsequently spawned worker to one already permitted CPU.
fn place_peer() -> io::Result<()> {
    let Some(raw) = env::var_os("BPLTP_CPU") else {
        return Ok(());
    };
    let cpu = raw
        .to_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n < libc::CPU_SETSIZE as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "BPLTP_CPU"))?;
    let size = std::mem::size_of::<libc::cpu_set_t>();
    // SAFETY: cpu_set_t is a plain bit mask, passed with its exact size.
    // The index is in bounds and pid 0 selects only the calling thread.
    unsafe {
        let mut mask: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, size, &mut mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        if !libc::CPU_ISSET(cpu, &mask) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BPLTP_CPU outside allowed set",
            ));
        }
        libc::CPU_ZERO(&mut mask);
        libc::CPU_SET(cpu, &mut mask);
        if libc::sched_setaffinity(0, size, &mask) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One native adapter per side of a test process.
enum Link {
    Files,
    Datagram(UdpSocket),
    Stcp(TcpStream),
    Ion(TcpStream),
    Tcp(Box<dyn Transport>, SessionInit, usize),
    Packet(epp::Channel),
    Receiver(Box<ltp::Receiver>, usize, Duration),
    Sender(SocketAddrV4, u64, bool),
    Reusable(ltp::Outduct),
}

/// Signal that the inbound socket is bound before the supervisor starts the previous node.
fn ready() {
    println!("ready");
}

/// Use consecutive test IPN nodes 10 through 28, then the fixed lab receiver 50.
fn open(mode: &str, node: u16, base: u16, active: bool, reverse: bool) -> io::Result<Link> {
    let (peer, port) = neighbor(node, base, active, reverse);
    let addr = |p| SocketAddrV4::new(Ipv4Addr::LOCALHOST, p);
    let link = match mode {
        "file" => Link::Files,
        "udp" => open_datagram(addr(port), active)?,
        "epp" => {
            let (a, b) = if active {
                (port - 1, port)
            } else {
                (port, port - 1)
            };
            Link::Packet(epp::Channel::open(addr(a), addr(b))?)
        }
        "ltp" | "ltpepp" if active => ltp_sender(mode, node, addr(port))?,
        "ltp" | "ltpepp" => ltp_induct(mode, peer, addr(port))?,
        "stcp" | "v4" | "tls" => return open_stream(mode, node, peer, addr(port), active, reverse),
        _ => return Err(io::Error::other("invalid test link")),
    };
    if !active {
        ready();
    }
    Ok(link)
}

impl Link {
    /// Accept one complete serialized bundle, bounding datagram polling.
    fn receive(&mut self, i: usize) -> io::Result<Vec<u8>> {
        let end = Instant::now() + WAIT;
        let mut wire = Vec::new();
        let mut buffer = [0; epp::MAX_BUNDLE + 9];
        while Instant::now() < end {
            let admit = |data: &[u8]| {
                wire.extend_from_slice(data);
                Ok(())
            };
            match self {
                Self::Datagram(socket) => return receive_datagram(socket),
                Self::Files => return fs::read(format!("input-{i}")),
                Self::Ion(socket) => {
                    return receive_ion(socket);
                }
                Self::Stcp(socket) => return read_stcp_frame(socket, LIMIT),
                Self::Tcp(socket, local, _) => {
                    return receive_bundle(socket, local, LIMIT).map(|(_, data)| data)
                }
                Self::Packet(channel) => {
                    // This receiver has exactly one admission credit.
                    if channel.poll(&mut buffer, admit)? {
                        return Ok(wire);
                    }
                    channel.wait_readable(end.saturating_duration_since(Instant::now()))?;
                }
                Self::Receiver(rx, budget, cap) => {
                    if rx.poll_limited(*budget, admit)? {
                        return Ok(wire);
                    }
                    rx.wait_readable((*cap).min(end.saturating_duration_since(Instant::now())))?;
                    continue;
                }
                Self::Sender(..) | Self::Reusable(_) => unreachable!(),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    /// Wait for a complete LTP report or TCPCL transfer ACK where applicable.
    fn send(&mut self, i: usize, wire: &[u8]) -> io::Result<()> {
        match self {
            Self::Datagram(socket) => {
                if socket.send(wire)? != wire.len() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(())
            }
            Self::Files => fs::write(format!("output-{i}"), wire),
            Self::Stcp(socket) => write_stcp_frame(socket, wire, LIMIT),
            Self::Tcp(socket, peer, cap) => send_bundle(socket, peer, i as u64 + 1, *cap, wire),
            Self::Reusable(outduct) => {
                outduct.transfer_started(wire, || ltp::Availability::Open, || {})
            }
            Self::Packet(channel) => channel.send(wire),
            Self::Sender(peer, engine, wrapped) => {
                let send = if *wrapped { ltp::send_epp } else { ltp::send };
                send(*peer, *engine, wire, Duration::from_secs(1))
            }
            Self::Receiver(..) | Self::Ion(_) => unreachable!(),
        }
    }
}

/// Return the isolated peer's timestamp on the same clock as SO_TIMESTAMPNS.
fn realtime_ns() -> io::Result<u128> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .map_err(io::Error::other)
}

/// Reserve space *before* receiving, including the active transfer in the bound.
/// Only the forwarding thread creates and touches the LTP outduct. The inbound
/// link can own a non-Send TLS session and stays on the original thread.
fn relay_queued(
    incoming: &mut Link,
    make_outduct: impl FnOnce() -> io::Result<Link> + Send,
    count: usize,
    capacity: usize,
    width: usize,
    timed: bool,
    capture: bool,
) -> io::Result<()> {
    use std::sync::mpsc::{sync_channel, TryRecvError};
    let (submit, jobs) = sync_channel::<Vec<u8>>(capacity);
    let (recycle, credits) = sync_channel(capacity);
    for _ in 0..capacity {
        recycle.send(()).unwrap();
    }
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("ltp-forward".into())
            .spawn_scoped(scope, move || -> io::Result<()> {
                let mut out = make_outduct()?;
                let mut batch = Vec::with_capacity(width);
                let mut i = 0;
                while let Ok(first) = jobs.recv() {
                    batch.push(first);
                    // Probe once, then take only work already available.
                    while i > 0 && batch.len() < width {
                        let Ok(frame) = jobs.try_recv() else { break };
                        batch.push(frame);
                    }
                    let start = if timed { realtime_ns()? } else { 0 };
                    if width == 1 {
                        out.send(i, &batch[0])?;
                    } else {
                        let send_window = || {
                            let frames: Vec<_> = batch.iter().map(Vec::as_slice).collect();
                            let Link::Sender(peer, engine, wrapped) = &out else {
                                return Err(io::ErrorKind::InvalidInput.into());
                            };
                            let mut sender = ltp::Outduct::new(
                                *peer,
                                *engine,
                                *wrapped,
                                ltp::Options {
                                    segment_bytes: ltp::MAX_BLOCK,
                                    checkpoint_ms: 1000,
                                    ..Default::default()
                                },
                            )?;
                            let repeats = sender.send_window(&frames)?;
                            if timed {
                                println!("sessions {i} {width} {} {repeats}", batch.len());
                            }
                            Ok::<_, io::Error>(())
                        };
                        send_window()?;
                    }
                    let mut return_credits = || {
                        let end = if timed { realtime_ns()? } else { 0 };
                        for wire in batch.drain(..) {
                            if timed {
                                println!("forward {i} {start} {end}");
                            }
                            drop(wire);
                            recycle.send(()).map_err(|_| io::ErrorKind::BrokenPipe)?;
                            i += 1;
                        }
                        Ok::<_, io::Error>(())
                    };
                    return_credits()?;
                }
                Ok(())
            })?;
        let mut stalls = 0;
        let received = (|| -> io::Result<()> {
            for i in 0..count {
                match credits.try_recv() {
                    Ok(()) => (),
                    Err(TryRecvError::Empty) => {
                        stalls += 1;
                        credits.recv().map_err(|_| io::ErrorKind::BrokenPipe)?;
                    }
                    Err(TryRecvError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
                let wire = incoming.receive(i)?;
                if timed {
                    println!("arrival {i} {}", realtime_ns()?);
                }
                if capture {
                    fs::write(format!("wire-{i}"), &wire)?;
                }
                submit.send(wire).map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            Ok(())
        })();
        drop(submit);
        worker
            .join()
            .map_err(|_| io::Error::other("LTP worker panicked"))??;
        received?;
        if timed {
            println!("queue {capacity} {stalls}");
        }
        Ok(())
    })
}

/// Only the endpoint processes load a payload key. Relay bytes stay protected.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    let [_, id, input, output, base, count, service] = args.as_slice() else {
        return Err("expected NODE IN OUT PORT_BASE COUNT SERVICE".into());
    };
    let parse_config = || {
        let node: u16 = id.parse()?;
        let base: u16 = base.parse()?;
        let count: usize = count.parse()?;
        if !(10..=50).contains(&node)
            || !(1024..=65000).contains(&base)
            || !(1..=100).contains(&count)
            || (node == 10) != (input == "file")
            || (node == 50) != (output == "file")
        {
            return Err("invalid test configuration".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((node, base, count))
    };
    let (node, base, count) = parse_config()?;
    use bpsec_crypto::{SoftwareCryptoProvider, Usage};
    let key;
    let profile = if node == 10 || node == 50 {
        let usage = match service.as_str() {
            "bib" => Usage::Integrity,
            "bcb" => Usage::Confidentiality,
            _ => return Err("invalid mode".into()),
        };
        key = SoftwareCryptoProvider::load("key", usage)?;
        Some(match usage {
            Usage::Integrity => Profile::Integrity(&key),
            Usage::Confidentiality => Profile::Confidentiality(&key),
        })
    } else {
        None
    };
    let configure_traffic = || {
        if matches!(input.as_str(), "ltp" | "ltpepp") || matches!(output.as_str(), "ltp" | "ltpepp")
        {
            place_peer()?;
        }
        let reverse = service == "reverse";
        let timed = reverse || service == "timed";
        if timed && !(11..=28).contains(&node) {
            return Err("timed relay outside orbital route".into());
        }
        let traffic = match env::var("BPLTP_PRIORITY") {
            Err(env::VarError::NotPresent) => ltp::Traffic::Unmarked,
            Ok(v) if v == "0" => ltp::Traffic::Unmarked,
            Ok(v) if v == "1" && reverse => ltp::Traffic::Custody,
            Ok(v) if v == "1" => ltp::Traffic::Data,
            _ => return Err("BPLTP_PRIORITY must be 0 or 1".into()),
        };
        ltp::set_thread_traffic(traffic);
        Ok::<_, Box<dyn std::error::Error>>((reverse, timed, traffic))
    };
    let (reverse, timed, traffic) = configure_traffic()?;
    let queue_limits = || {
        let slots = match env::var_os("BPLTP_FORWARD_SLOTS").as_deref() {
            None => 0,
            Some(v) if v == "0" => 0,
            _ => setting("BPLTP_FORWARD_SLOTS", 0, 64)?,
        };
        let width = setting("BPLTP_TX_SESSIONS", 1, ltp::WINDOW_MAX)?;
        if width > 1
            && (width > slots
                || env::var_os("LAB_ION_REPORT_PORT").is_some()
                || env::var_os("LAB_LTP_REUSE").is_some_and(|v| v != "0"))
        {
            return Err("concurrent sessions need enough slots and a dedicated peer socket".into());
        }
        Ok::<_, Box<dyn std::error::Error>>((slots, width))
    };
    let (slots, width) = queue_limits()?;
    let mut incoming = open(input, node, base, false, reverse)?;
    if use_queue(slots, profile.is_none(), output) {
        relay_queued(
            &mut incoming,
            || {
                ltp::set_thread_traffic(traffic);
                open(output, node, base, true, reverse)
            },
            count,
            slots,
            width,
            timed,
            service != "relay",
        )?;
        return Ok(());
    }
    let mut forward_serial = || {
        let mut outgoing = open(output, node, base, true, reverse)?;
        for i in 0..count {
            let mut wire = incoming.receive(i)?;
            if timed {
                println!("arrival {i} {}", realtime_ns()?);
            }
            if let Some(p) = &profile {
                if node == 10 {
                    wire = p.protect(&wire)?;
                }
            }
            if service != "relay" {
                fs::write(format!("wire-{i}"), &wire)?;
            }
            if let Some(p) = &profile {
                if node == 50 {
                    wire = p.accept(&wire)?;
                }
            }
            outgoing.send(i, &wire)?;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    forward_serial()?;
    Ok(())
}

// Resolve the next contact address for this peer.
fn neighbor(node: u16, base: u16, active: bool, reverse: bool) -> (u16, u16) {
    let higher = if node == 28 { 50 } else { node + 1 };
    let next = if reverse { node - 1 } else { higher };
    let peer = if active {
        next
    } else if reverse {
        higher
    } else {
        node - 1
    };
    let port = base + 2 * if active { next } else { node };
    (peer, port)
}
// Bind the datagram socket used for the selected packet service.
fn open_datagram(address: SocketAddrV4, active: bool) -> io::Result<Link> {
    let socket = UdpSocket::bind(if active {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
    } else {
        address
    })?;
    if active {
        socket.connect(address)?;
    }
    socket.set_read_timeout(Some(WAIT))?;
    Ok(Link::Datagram(socket))
}
// Configure an outbound LTP engine for the test peer.
fn ltp_sender(mode: &str, node: u16, address: SocketAddrV4) -> io::Result<Link> {
    let wrapped = mode == "ltpepp";
    Ok(match env::var_os("LAB_LTP_REUSE").as_deref() {
        None => Link::Sender(address, node.into(), wrapped),
        Some(v) if v == "0" => Link::Sender(address, node.into(), wrapped),
        Some(v) if v == "1" => Link::Reusable(ltp::Outduct::new(
            address,
            node.into(),
            wrapped,
            ltp::Options {
                segment_bytes: ltp::MAX_BLOCK,
                checkpoint_ms: 1000,
                ..Default::default()
            },
        )?),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "LAB_LTP_REUSE")),
    })
}
// Set up the receive side of the LTP exchange.
fn ltp_induct(mode: &str, peer: u16, address: SocketAddrV4) -> io::Result<Link> {
    let bind = if mode == "ltpepp" {
        ltp::Receiver::bind_epp
    } else {
        ltp::Receiver::bind
    };
    let mut rx = bind(address, Ipv4Addr::LOCALHOST, peer.into())?;
    rx.configure(ltp::Options {
        sessions: setting("BPLTP_RX_SESSIONS", 2, 16)?,
        ..Default::default()
    })?;
    Ok(Link::Receiver(
        Box::new(rx),
        setting("BPLTP_RX_BUDGET", 32, 32)?,
        Duration::from_millis(setting("BPLTP_RX_WAIT_MS", 1000, 30000)? as u64),
    ))
}
// Open the stream transport for the requested peer direction.
fn open_stream(
    mode: &str,
    node: u16,
    peer: u16,
    address: SocketAddrV4,
    active: bool,
    reverse: bool,
) -> io::Result<Link> {
    let stream = if active {
        TcpStream::connect_timeout(&address.into(), WAIT)?
    } else {
        let listener = TcpListener::bind(address)?;
        ready();
        listener.accept()?.0
    };
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    stream.set_nodelay(true)?;
    if mode == "stcp" {
        return Ok(if !active && node == (if reverse { 12 } else { 17 }) {
            Link::Ion(stream)
        } else {
            Link::Stcp(stream)
        });
    }
    tcp_link(mode, node, peer, active, stream)
}
// Resolve the stream contact used for this exchange.
fn tcp_link(mode: &str, node: u16, peer: u16, active: bool, stream: TcpStream) -> io::Result<Link> {
    let tls = if mode == "tls" {
        Some(credentials(
            Path::new("ca.pem"),
            Path::new("peer.pem"),
            Path::new("peer.key"),
        )?)
    } else {
        None
    };
    let segment = setting("LAB_TCPCL_SEGMENT", 512, LIMIT)?;
    let local = SessionInit {
        node_id: format!("ipn:{node}.0"),
        keepalive_seconds: 0,
        segment_mru: segment as u64,
        transfer_mru: LIMIT as u64,
    };
    let (socket, remote) = negotiate(stream, active, &local, tls.as_ref())?;
    if remote.node_id != format!("ipn:{}.0", if node == 50 { 28 } else { peer }) {
        return Err(io::Error::other("unexpected TCPCL peer"));
    }
    Ok(Link::Tcp(
        socket,
        if active { remote } else { local },
        segment,
    ))
}

// Read one datagram from the active contact.
fn receive_datagram(socket: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; LIMIT + 1];
    let size = socket.recv(&mut bytes)?;
    if !(1..=LIMIT).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    bytes.truncate(size);
    Ok(bytes)
}

// Receive traffic from the ION interoperability peer.
fn receive_ion(socket: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut reader = bpsec_bplib_rust::connection::DeadlineStream::new(socket, WAIT)?;
    bpsec_bplib_rust::read_ion_stcp_frame(&mut reader, LIMIT)
}

// Determine whether the configured path needs queued forwarding.
fn use_queue(slots: usize, relay: bool, output: &str) -> bool {
    slots > 0 && relay && matches!(output, "ltp" | "ltpepp")
}
