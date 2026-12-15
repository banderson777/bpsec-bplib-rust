//! Native LTP and direct EPP workers for static, non-custodial BP endpoints.
//! Use the existing local durable queues, delivery callback and contact gate.
use super::*;
#[cfg(feature = "epp")]
use bpsec_bplib_rust::epp;
#[cfg(feature = "ltp")]
use bpsec_bplib_rust::ltp;
#[cfg(feature = "epp")]
use std::sync::{Arc, Weak};
use std::{io, net::SocketAddrV4};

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
    let link = Arc::new(epp::Channel::open(
        endpoint("RUST_BPNODE_LISTEN")?,
        endpoint("RUST_BPNODE_PEER")?,
    )?);
    *guard = Arc::downgrade(&link);
    Ok(link)
}

/// Select one service at startup. A missing engine denotes direct BP.
/// EPI 1 is only available when LTP and EPP are both compiled.
enum Outbound {
    #[cfg(feature = "epp")]
    Direct(Arc<epp::Channel>),
    #[cfg(feature = "ltp")]
    Reliable(SocketAddrV4, u64, bool),
}

impl Outbound {
    /// Keep the local channel handoff distinct from the LTP report exchange.
    fn submit(&self, wire: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(feature = "epp")]
            Self::Direct(link) => link.send(wire),
            #[cfg(feature = "ltp")]
            Self::Reliable(peer, engine, false) => {
                ltp::send(*peer, *engine, wire, Duration::from_secs(1))
            }
            #[cfg(all(feature = "ltp", feature = "epp"))]
            Self::Reliable(peer, engine, true) => {
                ltp::send_epp(*peer, *engine, wire, Duration::from_secs(1))
            }
            #[cfg(all(feature = "ltp", not(feature = "epp")))]
            Self::Reliable(_, _, true) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

/// One receiver and reusable buffer per active packet contact.
enum Inbound {
    #[cfg(feature = "epp")]
    Direct(Arc<epp::Channel>, Box<[u8; epp::MAX_BUNDLE + 9]>),
    #[cfg(feature = "ltp")]
    Reliable(ltp::Receiver),
}

impl Inbound {
    /// Pass complete BP SDUs to the same durable admission path.
    fn poll(&mut self, admit: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<bool> {
        match self {
            #[cfg(feature = "epp")]
            Self::Direct(link, buf) => link.poll(buf, admit),
            #[cfg(feature = "ltp")]
            Self::Reliable(rx) => rx.poll(admit),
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
    let link = match (engine, epp, peer) {
        #[cfg(feature = "epp")]
        (None, true, _) => Outbound::Direct(channel()?),
        #[cfg(feature = "ltp")]
        (Some(id), encap, peer) => Outbound::Reliable(peer, id, encap),
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    workers.start("bpnode-packet-out".into(), move |stop| {
        let mut seen = 0;
        let mut idle = Duration::ZERO;
        while events::SEND.wait(&stop, &mut seen, pacing, idle) {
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
                link.submit(wire)?;
                store.complete_ltp(&frame)?;
                count_transfer(&EGRESS_TOTALS, wire.len());
                Ok(true)
            })();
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
            let induct = if encap {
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
            Inbound::Reliable(induct)
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    let store = Store::open(std::path::Path::new(INBOX)).map_err(io::Error::other)?;
    let mut workers = Workers::default();
    workers.start("bpnode-packet-in".into(), move |stop| {
        while wait_for_worker_cycle(&stop, pacing.max(Duration::from_millis(1))) {
            let result = rx.poll(|wire| {
                let _lease = Budget::node()?.reserve(wire.len() + 16)?;
                let accepted =
                    decode_local_data(wire).and_then(|_| store.accept(&incoming_frame(wire)));
                record_ingress(wire.len(), accepted.is_ok());
                accepted
            });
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
