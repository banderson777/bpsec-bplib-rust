//! Native LTP workers for static, non-custodial BP endpoints.
//! Use the existing local durable queues, delivery callback and contact gate.
use super::*;
use bpsec_bplib_rust::ltp;
use std::{io, net::SocketAddrV4};

/// Dispatch ordinary bundles, retaining the frame on rejection, timeout or
/// storage error. Never map a link report to a BP custody acceptance.
pub(super) fn sender(
    workers: &mut Workers,
    store: Store,
    peer: SocketAddrV4,
    engine: u64,
    report_node: Option<u64>,
    pacing: Duration,
) -> io::Result<()> {
    workers.start("bpnode-ltp-out".into(), move |stop| {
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
                ltp::send(peer, engine, wire, Duration::from_secs(1))?;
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
pub(super) fn receiver(local: SocketAddrV4, engine: u64, pacing: Duration) -> io::Result<Ingress> {
    let ip = std::env::var("RUST_BPNODE_LTP_PEER_IP")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let mut rx = ltp::Receiver::bind(local, ip, engine)?;
    let store = Store::open(std::path::Path::new(INBOX)).map_err(io::Error::other)?;
    let mut workers = Workers::default();
    workers.start("bpnode-ltp-in".into(), move |stop| {
        while wait_for_worker_cycle(&stop, pacing.max(Duration::from_millis(1))) {
            let result = rx.poll(|wire| {
                let _lease = Budget::node()?.reserve(wire.len() + 16)?;
                let accepted =
                    decode_local_data(wire).and_then(|_| store.accept(&incoming_frame(wire)));
                record_ingress(wire.len(), accepted.is_ok());
                accepted
            });
            if let Err(error) = result {
                eprintln!("BPNode LTP receive: {error}");
            }
        }
    })?;
    Ok(Ingress {
        _workers: workers,
        delivery: Default::default(),
    })
}
