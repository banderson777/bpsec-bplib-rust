//! Shared LTP and direct EPP links for static BP endpoints. The ordinary
//! workers below handle non-custodial traffic. Protected roles reuse only
//! the links and retain custody independently of transport completion.
//! Use the existing local durable queues, delivery callback and contact gate.
use super::*;
#[cfg(feature = "epp")]
use bpsec_bplib_rust::epp;
#[cfg(feature = "ltp")]
use bpsec_bplib_rust::ltp;
#[cfg(feature = "epp")]
use std::sync::{Arc, Weak};
use std::{io, net::SocketAddrV4};

/// Both directions must share the same framing and connected peer.
#[cfg(feature = "epp")]
pub(super) fn open_direct(
    _id: usize,
    local: SocketAddrV4,
    peer: SocketAddrV4,
) -> io::Result<epp::Channel> {
    if spp_requested() {
        #[cfg(feature = "spp")]
        return epp::Channel::open_spp(local, peer, spp_contacts::get(_id, local, peer)?);
        #[cfg(not(feature = "spp"))]
        return Err(io::ErrorKind::Unsupported.into());
    }
    epp::Channel::open(local, peer)
}

/// Direct EPP has a single bidirectional packet channel. Keep the socket
/// alive until both worker owners stop. Reconfiguration requires a restart.
#[cfg(feature = "epp")]
pub(super) fn channel() -> io::Result<Arc<epp::Channel>> {
    static OWNER: Mutex<Weak<epp::Channel>> = Mutex::new(Weak::new());
    let mut guard = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(link) = guard.upgrade() {
        return Ok(link);
    }
    let endpoint = |name| {
        std::env::var(name)
            .map_err(io::Error::other)?
            .parse::<SocketAddrV4>()
            .map_err(io::Error::other)
    };
    let link = Arc::new(open_direct(
        0,
        endpoint("RUST_BPNODE_LISTEN")?,
        endpoint("RUST_BPNODE_PEER")?,
    )?);
    *guard = Arc::downgrade(&link);
    Ok(link)
}

/// Load the primary packet contact once per worker. Invalid values fail
/// startup rather than falling back to the one-second laboratory interval.
#[cfg(feature = "ltp")]
pub(super) fn ltp_options() -> io::Result<ltp::Options> {
    let read = |name: &str, default: u32| -> io::Result<u32> {
        match std::env::var(format!("RUST_BPNODE_LTP_{name}")) {
            Ok(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
                s.parse().map_err(io::Error::other)
            }
            Err(std::env::VarError::NotPresent) => Ok(default),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    };
    let o = ltp::Options::default();
    ltp::Options {
        one_way_ms: read("ONE_WAY_LIGHT_TIME_MS", o.one_way_ms)?,
        margin_ms: read("PROCESSING_MARGIN_MS", o.margin_ms)?,
        checkpoint_ms: read("CHECKPOINT_TIMEOUT_MS", 0)?,
        report_ms: read("REPORT_TIMEOUT_MS", 0)?,
        max_retries: read("MAX_RETRIES", o.max_retries)?,
        segment_bytes: read("MAX_SEGMENT_BYTES", o.segment_bytes as u32)? as usize,
        sessions: read("MAX_ACTIVE_SESSIONS", o.sessions as u32)? as usize,
        suspend: match read("SUSPEND_ON_CONTACT_LOSS", 1)? {
            0 => false,
            1 => true,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        },
    }
    .resolve()
}

/// Select one service at startup. A missing engine denotes direct BP.
/// EPI 1 is only available when LTP and EPP are both compiled.
pub(super) enum Outbound {
    #[cfg(feature = "epp")]
    Direct(Arc<epp::Channel>),
    #[cfg(feature = "ltp")]
    Reliable(ltp::Outduct),
}

impl Outbound {
    /// Keep the local channel handoff distinct from the LTP report exchange.
    pub(super) fn submit(
        &mut self,
        wire: &[u8],
        _stop: &mpsc::Receiver<()>,
        _stopping: &mut bool,
    ) -> io::Result<()> {
        self.submit_started(wire, _stop, _stopping, || {})
    }

    // Notify the caller when submission starts and observe shutdown during the link exchange.
    pub(super) fn submit_started(
        &mut self,
        wire: &[u8],
        _stop: &mpsc::Receiver<()>,
        _stopping: &mut bool,
        started: impl FnOnce(),
    ) -> io::Result<()> {
        match self {
            #[cfg(feature = "epp")]
            Self::Direct(link) => {
                link.send(wire)?;
                started();
                Ok(())
            }
            #[cfg(feature = "ltp")]
            Self::Reliable(sender) => sender.transfer_started(
                wire,
                || {
                    if !matches!(_stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                        *_stopping = true;
                        ltp::Availability::Stop
                    } else if contact_open(PRIMARY_CONTACT) {
                        ltp::Availability::Open
                    } else {
                        ltp::Availability::Paused
                    }
                },
                started,
            ),
        }
    }
}

/// One receiver and reusable buffer per active packet contact.
pub(super) enum Inbound {
    #[cfg(feature = "epp")]
    Direct(Arc<epp::Channel>, Box<[u8; epp::MAX_BUNDLE + 9]>),
    #[cfg(feature = "ltp")]
    Reliable(Box<ltp::Receiver>),
}

/// Read the bounded datagram allowance once before starting the owner.
/// Explicit pacing retains the old one-EPP-packet cadence.
pub(super) fn turn_budget(reliable: bool) -> io::Result<usize> {
    let fallback = if reliable { 32 } else { 4 };
    let configured = match std::env::var("RUST_BPNODE_RX_BUDGET") {
        Ok(v) if v.bytes().all(|b| b.is_ascii_digit()) => v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=32).contains(n))
            .ok_or(io::ErrorKind::InvalidInput)?,
        Err(std::env::VarError::NotPresent) => fallback,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    Ok(
        if !reliable && std::env::var_os("BPNODE_WORKER_SLEEP_MS").is_some() {
            1
        } else {
            configured
        },
    )
}

impl Inbound {
    /// Check both descriptors before a turn. A timer expiry also needs
    /// service. On socket errors retain paced retries and check shutdown.
    pub(super) fn wait_turn(&self, other: Option<&Self>) -> bool {
        #[cfg(unix)]
        {
            let cap = Duration::from_millis(10);
            match (self, other) {
                #[cfg(feature = "epp")]
                (Self::Direct(a, _), Some(Self::Direct(b, _))) => {
                    a.wait_readable_pair(Some(b), cap).is_ok()
                }
                #[cfg(feature = "epp")]
                (Self::Direct(a, _), None) => a.wait_readable(cap).is_ok(),
                #[cfg(feature = "ltp")]
                (Self::Reliable(a), Some(Self::Reliable(b))) => {
                    a.wait_readable_pair(Some(b), cap).is_ok()
                }
                #[cfg(feature = "ltp")]
                (Self::Reliable(a), None) => a.wait_readable(cap).is_ok(),
                #[cfg(all(feature = "ltp", feature = "epp"))]
                _ => false,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = other;
            false
        }
    }

    /// Pass complete BP SDUs to the same durable admission path.
    pub(super) fn poll(
        &mut self,
        budget: usize,
        admit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<bool> {
        match self {
            #[cfg(feature = "epp")]
            Self::Direct(link, buf) => link.drain(buf, budget, admit).map(|n| n != 0),
            #[cfg(feature = "ltp")]
            Self::Reliable(rx) => {
                rx.set_available(contact_open(PRIMARY_CONTACT));
                rx.poll_limited(budget, admit)
            }
        }
    }
}

/// Dispatch ordinary bundles, retaining the frame on rejection, timeout or
/// storage error. Never map a link report to a BP custody acceptance.
pub(super) fn sender(
    workers: &mut Workers,
    store: Store,
    peer: SocketAddrV4,
    engine: Option<u64>,
    epp: bool,
    report_node: Option<u64>,
    pacing: Duration,
) -> io::Result<()> {
    let mut link = match (engine, epp, peer) {
        #[cfg(feature = "epp")]
        (None, true, _) => Outbound::Direct(channel()?),
        #[cfg(feature = "ltp")]
        (Some(id), encap, peer) => {
            Outbound::Reliable(ltp::Outduct::new(peer, id, encap, ltp_options()?)?)
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    workers.start("bpnode-packet-out".into(), move |stop| {
        let mut seen = 0;
        let mut idle = Duration::ZERO;
        while events::SEND.wait(&stop, &mut seen, pacing, idle) {
            let mut stopping = false;
            let result = (|| {
                if !contact_open(PRIMARY_CONTACT) {
                    return Ok(false);
                }
                let Some(frame) = store.reserved_send(None).map_err(io::Error::other)? else {
                    return Ok(false);
                };
                let now = dtn_now_ms().ok_or(io::ErrorKind::InvalidData)?;
                if discard_expired(&store, &frame, now, report_node, None)? {
                    return Ok(false);
                }
                let wire = &frame[16..];
                store.check_ltp_send(&frame)?;
                link.submit(wire, &stop, &mut stopping)?;
                store.complete_ltp(&frame)?;
                count_transfer(&EGRESS_TOTALS, wire.len());
                Ok(true)
            })();
            if stopping {
                break;
            }
            idle = if matches!(result, Ok(true)) {
                Duration::ZERO
            } else {
                dtn_now_ms()
                    .map(|now| events::dispatch_delay(&store, now))
                    .unwrap_or(events::RESYNC)
            };
            note_forward(result);
        }
    })
}

/// Own the induct and one inbox writer for the life of this worker. Decode
/// before admitting. Backpressure or rejection suppresses the link report.
pub(super) fn receiver(
    local: SocketAddrV4,
    engine: Option<u64>,
    epp: bool,
    pacing: Duration,
) -> io::Result<Ingress> {
    let mut rx = match (engine, epp, local) {
        #[cfg(feature = "epp")]
        (None, true, _) => Inbound::Direct(channel()?, Box::new([0; epp::MAX_BUNDLE + 9])),
        #[cfg(feature = "ltp")]
        (Some(engine), encap, local) => {
            let ip = std::env::var("RUST_BPNODE_LTP_PEER_IP")
                .map_err(io::Error::other)?
                .parse()
                .map_err(io::Error::other)?;
            let mut induct = if encap {
                #[cfg(feature = "epp")]
                {
                    ltp::Receiver::bind_epp(local, ip, engine)?
                }
                #[cfg(not(feature = "epp"))]
                {
                    return Err(io::ErrorKind::Unsupported.into());
                }
            } else {
                ltp::Receiver::bind(local, ip, engine)?
            };
            induct.configure(ltp_options()?)?;
            Inbound::Reliable(Box::new(induct))
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    let store = Store::open(std::path::Path::new(INBOX)).map_err(io::Error::other)?;
    let mut workers = Workers::default();
    let automatic = std::env::var_os("BPNODE_WORKER_SLEEP_MS").is_none();
    let budget = turn_budget(engine.is_some())?;
    workers.start("bpnode-packet-in".into(), move |stop| {
        let mut failed = false;
        loop {
            let delay =
                if automatic && !failed && contact_open(PRIMARY_CONTACT) && rx.wait_turn(None) {
                    Duration::ZERO
                } else {
                    pacing.max(Duration::from_millis(1))
                };
            if !wait_for_worker_cycle(&stop, delay) {
                break;
            }
            let result = rx.poll(budget, |wire| {
                let _lease = Budget::node()?.reserve(wire.len() + 16)?;
                let accepted =
                    decode_local_data(wire).and_then(|_| store.accept(&incoming_frame(wire)));
                record_ingress(wire.len(), accepted.is_ok());
                accepted
            });
            failed = result.is_err();
            if let Err(error) = result {
                eprintln!("BPNode packet receive: {error}");
            }
        }
    })?;
    Ok(Ingress {
        _workers: workers,
        delivery: Default::default(),
    })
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
mod flight_checks {
    use super::*;
    use crate::assurance::cases;
    use std::{net::UdpSocket, path::Path};
    // [T508] Validate packet transport selection and configuration limits.
    #[test]
    fn packet_limits_and_transport_selection() {
        cases(
            "native_packet::flight_checks::packet_limits_and_transport_selection",
            &[
                ("bad", "RX_BUDGET=bad"),
                ("bad", "RX_BUDGET=0"),
                ("bad", "RX_BUDGET=33"),
                ("max", "RX_BUDGET=32"),
                ("ltp", "LTP_MAX_RETRIES="),
                ("ltp", "LTP_MAX_RETRIES=x"),
            ],
            |case| match case {
                "ltp" => assert!(ltp_options().is_err()),
                "max" => assert_eq!(turn_budget(false).unwrap(), 32),
                _ => assert!(turn_budget(false).is_err()),
            },
        );
    }
    // [T507] Drain direct EPP traffic and recover across a contact change.
    #[test]
    fn direct_epp_contact_drains_and_recovers() {
        let local = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fields = format!(
            "EPP=1 LISTEN={} PEER={}",
            local.local_addr().unwrap(),
            peer.local_addr().unwrap()
        );
        drop(local);
        drop(peer);
        cases(
            "native_packet::flight_checks::direct_epp_contact_drains_and_recovers",
            &[("direct", &fields)],
            |_| {
                let addr = |key: &str| std::env::var(key).unwrap().parse::<SocketAddrV4>().unwrap();
                let peer = UdpSocket::bind(addr("RUST_BPNODE_PEER")).unwrap();
                peer.connect(addr("RUST_BPNODE_LISTEN")).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let db = Store::open(Path::new("rust-bpnode.db")).unwrap();
                let make = |n| Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: if n == 1 { 1 } else { dtn_now_ms().unwrap() },
                    sequence: n,
                    lifetime_ms: 60000,
                    payload: b"science",
                };
                let valid = make(2);
                for b in [make(1), valid] {
                    bpsec_bplib_rust::flight_ingress::admit(&db, &b).unwrap();
                }
                RustBpNode_SetContacts(0);
                assert!(RustBpNode_StartIngress());
                assert!(RustBpNode_StartEgress());
                assert!(!RustBpNode_StartEgress());
                thread::sleep(Duration::from_millis(20));
                assert_eq!(db.pending_sequences(0, 4).unwrap().len(), 2);
                RustBpNode_SetContacts(1);
                let mut data = [0; 4096];
                let n = peer.recv(&mut data).unwrap();
                let inbox = Store::open(Path::new(INBOX)).unwrap();
                let start = Instant::now();
                while db.oldest().unwrap().is_some() {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    thread::yield_now();
                }
                peer.send(&data[..n]).unwrap();
                while inbox.oldest().unwrap().is_none() {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    thread::sleep(Duration::from_millis(1));
                }
                let frame = inbox.oldest().unwrap().unwrap();
                let decoded = decode_local_data(&frame[16..]).unwrap();
                assert_eq!(
                    (decoded.sequence, decoded.payload),
                    (2, b"science".as_slice())
                );
                RustBpNode_StopEgress();
                RustBpNode_StopIngress();
            },
        );
    }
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
    use crate::assurance::cases;
    // [T522] Open and restart raw and encapsulated LTP inducts across closed and open contacts.
    #[test]
    fn ltp_induct_modes_release_on_shutdown() {
        cases(
            "native_packet::mission_checks::ltp_induct_modes_release_on_shutdown",
            &[
                ("raw", "LTP_PEER_IP=127.0.0.1"),
                ("epp", "LTP_PEER_IP=127.0.0.1"),
            ],
            |case| {
                let local = "127.0.0.1:0".parse().unwrap();
                RustBpNode_SetContacts(0);
                let ingress =
                    receiver(local, Some(1), case == "epp", Duration::from_millis(1)).unwrap();
                drop(ingress);
                RustBpNode_SetContacts(1);
                let restarted =
                    receiver(local, Some(1), case == "epp", Duration::from_millis(1)).unwrap();
                drop(restarted);
            },
        );
    }
    // [T521] Bound a paced packet turn without reducing the reliable budget.
    #[test]
    fn explicit_pacing_limits_only_datagram_turns() {
        if std::env::var_os("BP_PACE_TEST").is_some() {
            assert_eq!(turn_budget(false).unwrap(), 1);
            assert_eq!(turn_budget(true).unwrap(), 12);
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_packet::mission_checks::explicit_pacing_limits_only_datagram_turns",
            ])
            .env("BP_PACE_TEST", "1")
            .env("BPNODE_WORKER_SLEEP_MS", "1")
            .env("RUST_BPNODE_RX_BUDGET", "12")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed")
        );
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
    // [T564] Stop a live raw or encapsulated LTP transfer without releasing its pending frame.
    #[test]
    fn withdraw_ltp_contact_before_shutdown() {
        crate::assurance::cases(
            "native_packet::dispatch_checks::withdraw_ltp_contact_before_shutdown",
            &[("raw", ""), ("encap", "")],
            |case| {
                let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                let std::net::SocketAddr::V4(peer) = sock.local_addr().unwrap() else {
                    unreachable!()
                };
                sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let mut out = Outbound::Reliable(
                    ltp::Outduct::new(peer, 10, case == "encap", ltp_options().unwrap()).unwrap(),
                );
                let (tx, rx) = mpsc::channel();
                let mut stopping = false;
                RustBpNode_SetContacts(0);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        std::thread::sleep(Duration::from_millis(35));
                        RustBpNode_SetContacts(1);
                        let mut buf = [0; 4096];
                        assert!(sock.recv(&mut buf).unwrap() > 0);
                        tx.send(()).unwrap();
                    });
                    assert!(out.submit(b"queued", &rx, &mut stopping).is_err());
                });
                assert!(stopping);
                let db = Store::open("withdraw".as_ref()).unwrap();
                let frame = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"waiting",
                };
                bpsec_bplib_rust::flight_ingress::admit(&db, &frame).unwrap();
                let mut workers = Workers::default();
                sender(
                    &mut workers,
                    db,
                    peer,
                    Some(10),
                    case == "encap",
                    None,
                    Duration::ZERO,
                )
                .unwrap();
                assert!(sock.recv(&mut [0; 4096]).unwrap() > 0);
                drop(workers);
                let db = Store::open("withdraw".as_ref()).unwrap();
                assert_eq!(db.pending_sequences(0, 2).unwrap().len(), 1);
            },
        );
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
    // [T595] Keep the original source frame durable on worker shutdown before a link report.
    #[test]
    fn stop_during_ltp_checkpoint_retains_source() {
        crate::assurance::cases(
            "native_packet::resilience_checks::stop_during_ltp_checkpoint_retains_source",
            &[("stop", "")],
            |_| {
                let dst = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                dst.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let std::net::SocketAddr::V4(peer) = dst.local_addr().unwrap() else {
                    unreachable!()
                };
                let mut workers = Workers::default();
                let store = Store::open("rust-bpnode.db".as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"checkpoint",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let original = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                sender(
                    &mut workers,
                    store,
                    peer,
                    Some(10),
                    false,
                    None,
                    Duration::from_millis(2),
                )
                .unwrap();
                assert!(dst.recv(&mut [0; 2048]).unwrap() > 0);
                drop(workers);
                let reopened = Store::open("rust-bpnode.db".as_ref()).unwrap();
                assert_eq!(reopened.oldest().unwrap().unwrap(), original);
            },
        );
    }
    // [T596] Admit only the subsequent valid bundle after a rejected BP image under both receive policies.
    #[test]
    fn paced_and_automatic_induct_recover_after_bad_datagram() {
        use std::{fs, net::UdpSocket, path::Path, process::Command};
        if std::env::var_os("DTN_INDUCT_CHILD").is_none() {
            for mode in ["paced", "automatic"] {
                let root = std::env::temp_dir()
                    .join(format!("induct-retry-{}-{mode}", std::process::id()));
                fs::create_dir(&root).unwrap();
                let local = UdpSocket::bind("127.0.0.1:0").unwrap();
                let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.current_dir(&root).args(["--exact","native_packet::resilience_checks::paced_and_automatic_induct_recover_after_bad_datagram","--nocapture"]).env("DTN_INDUCT_CHILD",mode)
.env("RUST_BPNODE_LISTEN",local.local_addr().unwrap().to_string())
.env("RUST_BPNODE_PEER",peer.local_addr().unwrap().to_string())
.env_remove("BPNODE_WORKER_SLEEP_MS");
                if mode == "paced" {
                    cmd.env("BPNODE_WORKER_SLEEP_MS", "2");
                }
                drop((local, peer));
                let out = cmd.output().unwrap();
                fs::remove_dir_all(root).unwrap();
                let log = String::from_utf8_lossy(&out.stderr);
                assert!(
                    out.status.success() && log.contains("BPNode packet receive:"),
                    "{mode} {log}"
                );
            }
            return;
        }
        let addr = |k| std::env::var(k).unwrap().parse::<SocketAddrV4>().unwrap();
        let local = addr("RUST_BPNODE_LISTEN");
        let peer = addr("RUST_BPNODE_PEER");
        let sender = epp::Channel::open(peer, local).unwrap();
        RustBpNode_SetContacts(1);
        let worker = receiver(local, None, true, Duration::from_millis(2)).unwrap();
        sender.send(&[0xff]).unwrap();
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 2,
            lifetime_ms: 60000,
            payload: b"recovered",
        }
        .encode_with_crc32c();
        sender.send(&wire).unwrap();
        let store = Store::open(Path::new(INBOX)).unwrap();
        let start = Instant::now();
        while store.oldest().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(4));
            thread::sleep(Duration::from_millis(2));
        }
        drop(worker);
        assert_eq!(store.pending_sequences(0, 4).unwrap().len(), 1);
        assert_eq!(&store.oldest().unwrap().unwrap()[16..], wire);
    }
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
    /// A connected UDP socket reports a closed peer via POLLERR on Linux.
    /// Check paced recovery and the next valid admission after the peer rebinds.
    #[test]
    fn induct_recovers_from_peer_socket_error() {
        use std::{net::UdpSocket, path::Path};
        let local = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fields = format!(
            "LISTEN={} PEER={}",
            local.local_addr().unwrap(),
            peer.local_addr().unwrap()
        );
        drop((local, peer));
        crate::assurance::cases(
            "native_packet::contact_checks::induct_recovers_from_peer_socket_error",
            &[("error", &fields)],
            |_| {
                let addr = |k| std::env::var(k).unwrap().parse::<SocketAddrV4>().unwrap();
                let local = addr("RUST_BPNODE_LISTEN");
                let peer = addr("RUST_BPNODE_PEER");
                let link = channel().unwrap();
                link.send(b"probe").unwrap();
                assert_eq!(
                    link.wait_readable(Duration::from_secs(1))
                        .unwrap_err()
                        .to_string(),
                    "EPP socket poll error"
                );
                RustBpNode_SetContacts(1);
                let worker = receiver(local, None, true, Duration::from_millis(4)).unwrap();
                let end = Instant::now() + Duration::from_secs(5);
                while link.wait_readable(Duration::ZERO).is_err() {
                    assert!(Instant::now() < end);
                    thread::sleep(Duration::from_millis(2));
                }
                let source = epp::Channel::open(peer, local).unwrap();
                let wire = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"ok",
                }
                .encode_with_crc32c();
                source.send(&wire).unwrap();
                let inbox = Store::open(Path::new(INBOX)).unwrap();
                while inbox.oldest().unwrap().is_none() {
                    assert!(Instant::now() < end);
                    thread::sleep(Duration::from_millis(2));
                }
                drop(worker);
                assert_eq!(&inbox.oldest().unwrap().unwrap()[16..], wire);
            },
        );
    }
}
