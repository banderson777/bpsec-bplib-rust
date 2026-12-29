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
