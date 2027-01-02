// SPDX-License-Identifier: Apache-2.0
//! Validate a complete egress plan before installing a worker generation.
//! Dropping a partially started Workers still stops and joins every lane.
use super::*;
use std::{net::SocketAddr, sync::Arc};
const OUTBOX: &str = "rust-bpnode.db";

// Hold resolved transmission options for worker startup.
struct Plan {
    peer: SocketAddr,
    pacing: Duration,
    report_node: Option<u64>,
    #[cfg(any(feature = "epp", feature = "ltp"))]
    epp: bool,
    #[cfg(any(feature = "epp", feature = "ltp"))]
    ltp_engine: Option<u64>,
    #[cfg(feature = "tcpcl")]
    tcpcl: Option<(String, String)>,
    #[cfg(feature = "tcpcl")]
    alternate: Option<AlternatePeer>,
    #[cfg(feature = "tcpcl")]
    table: Option<Arc<native_routes::Routes>>,
    #[cfg(feature = "tcpcl")]
    key: Option<Arc<bpsec_crypto::KeyHandle>>,
    #[cfg(feature = "tcpcl")]
    burst: usize,
    #[cfg(feature = "tcpcl")]
    delay: Duration,
}

// Select the initial scheduling interval for this contact.
fn initial_pacing() -> Option<Duration> {
    if let Err(error) = Budget::node() {
        eprintln!("BPNode: {error}");
        return None;
    }
    if legacy_ccs().is_err()
        || tcpcl_timeout().is_err()
        || custody_retry_ms().is_err()
        || endpoint_pair().is_err()
    {
        return None;
    }
    let pacing = worker_sleep()?;
    if RustBpNode_LoadRoutes() == 0 {
        return None;
    }

    Some(pacing)
}

// Read the peer address selected for this route.
fn configured_peer(table: Option<&native_routes::Routes>) -> Result<Option<SocketAddr>, ()> {
    if let Some(t) = table {
        return Ok(Some(t.contacts[0].address));
    }
    match std::env::var("RUST_BPNODE_PEER") {
        Ok(value) => value.parse().map(Some).map_err(|_| ()),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(()),
    }
}

// Check that the requested transport supports the selected mode.
fn transport_ok(peer: SocketAddr, epp: bool, engine: Option<u64>, tcp: bool) -> bool {
    if engine.is_some() || epp {
        return packet_allowed(tcp, engine)
            && peer.is_ipv4()
            && peer.port() != 0
            && !peer.ip().is_unspecified();
    }
    transport_compiled(tcp)
}

// Verify that custody replies can reach the upstream custodian.
fn return_path(
    peer: SocketAddr,
    alternate: Option<&AlternatePeer>,
    tcp: bool,
    table: bool,
) -> bool {
    if alternate.is_some_and(|a| a.address == peer || !tcp) {
        return false;
    }
    if transit_custody_enabled()
        && (!tcp || (!transit_duplex_ccs() && alternate.is_none() && !table))
    {
        eprintln!("transit custody requires a primary TCPCL route and a configured return path");
        return false;
    }
    true
}

// Read the retry interval and reject invalid enabled settings.
#[cfg(feature = "tcpcl")]
fn redial(enabled: bool) -> Option<Duration> {
    if !enabled {
        return Some(Duration::ZERO);
    }
    let ms = u32::try_from(
        configured_node("RUST_BPNODE_TCPCL_REDIAL_MS")
            .ok()?
            .unwrap_or(1000),
    )
    .ok()?;
    enabled_redial(ms)
}

/// Convert an enabled retry interval. Only the disabled path may return zero.
#[cfg(feature = "tcpcl")]
fn enabled_redial(ms: u32) -> Option<Duration> {
    (ms != 0).then_some(Duration::from_millis(ms.into()))
}

// Resolve the local protection key and reject combinations incompatible with transit.
fn endpoint_key(tcp: bool) -> Option<Option<Arc<bpsec_crypto::KeyHandle>>> {
    let key = tcpcl_bcb_key("RUST_BPNODE_TCPCL_BCB_KEY_FILE", tcp).ok()?;
    if has_transit_routes().ok()? && (key.is_some() || !tcp) {
        return None;
    }
    Some(key.map(Arc::new))
}

impl Plan {
    // Read the local configuration or stored material before starting the operation.
    fn load(
        peer: SocketAddr,
        pacing: Duration,
        epp: bool,
        ltp_engine: Option<u64>,
        table: Option<Arc<native_routes::Routes>>,
    ) -> Option<Self> {
        let tcpcl = tcpcl_identities().ok()?;
        let tcp = tcpcl.is_some();
        if !transport_ok(peer, epp, ltp_engine, tcp) {
            return None;
        }
        let alternate = alternate_peer().ok()?;
        if !return_path(peer, alternate.as_ref(), tcp, table.is_some()) {
            return None;
        }
        let key = endpoint_key(tcp)?;
        #[cfg(not(feature = "tcpcl"))]
        let _ = key;
        Some(Self {
            peer,
            pacing,
            report_node: expiration_report_node().ok()?,
            #[cfg(any(feature = "ltp", feature = "epp"))]
            epp,
            #[cfg(any(feature = "ltp", feature = "epp"))]
            ltp_engine,
            #[cfg(feature = "tcpcl")]
            tcpcl,
            #[cfg(feature = "tcpcl")]
            table,
            #[cfg(feature = "tcpcl")]
            alternate,
            #[cfg(feature = "tcpcl")]
            key,
            #[cfg(feature = "tcpcl")]
            burst: tcpcl_session_bundles().ok()?,
            #[cfg(feature = "tcpcl")]
            delay: redial(tcp)?,
        })
    }

    // Apply the resolved worker configuration before accepting traffic.
    fn install(self) -> bool {
        let mut worker = EGRESS.lock().unwrap_or_else(|error| error.into_inner());
        if worker.is_some() {
            return false;
        }
        let mut workers = Workers::default();
        if !self.start(&mut workers) {
            return false;
        }
        *worker = Some(workers);
        true
    }

    // Start the configured operation after initialization.
    fn start(self, workers: &mut Workers) -> bool {
        let Self {
            peer,
            report_node,
            pacing,
            #[cfg(any(feature = "ltp", feature = "epp"))]
            epp,
            #[cfg(any(feature = "ltp", feature = "epp"))]
            ltp_engine,
            #[cfg(feature = "tcpcl")]
            tcpcl,
            #[cfg(feature = "tcpcl")]
            alternate,
            #[cfg(feature = "tcpcl")]
            table,
            #[cfg(feature = "tcpcl")]
            key,
            #[cfg(feature = "tcpcl")]
            burst,
            #[cfg(feature = "tcpcl")]
            delay,
        } = self;
        #[cfg(feature = "tcpcl")]
        let rolling = {
            let (Ok(slots), Ok(ms)) = (
                configured_node("RUST_BPNODE_TCPCL_CUSTODY_WINDOW"),
                configured_node("RUST_BPNODE_TCPCL_EGRESS_TIMEOUT_MS"),
            ) else {
                return false;
            };
            let Ok(policy) = RollingWindow::parse(slots, ms, workers.stopping.clone()) else {
                return false;
            };
            if policy.is_some() && tcpcl.is_none() {
                return false;
            }
            policy
        };

        let outbox = std::path::Path::new(OUTBOX);
        let Ok(store) = Store::open(outbox) else {
            return false;
        };
        if !start_handoff(workers, pacing, report_node) {
            return false;
        }
        #[cfg(any(feature = "ltp", feature = "epp"))]
        if ltp_engine.is_some() || epp {
            return start_packet(workers, store, peer, ltp_engine, epp, pacing, report_node);
        }
        #[cfg(feature = "tcpcl")]
        if let Some((local, remote)) = tcpcl {
            return TcpPlan {
                local,
                remote,
                alternate,
                table,
                key,
                burst,
                delay,
                rolling,
                peer,
                pacing,
                report_node,
            }
            .start(workers, store);
        }
        #[cfg(feature = "stcp")]
        return start_stream(workers, store, peer, pacing, report_node);
        #[cfg(not(feature = "stcp"))]
        true
    }
}

// Keep maintenance state between forwarding iterations.
struct RouteMaintenance {
    path: Option<std::path::PathBuf>,
    last: String,
    checked: Instant,
    cursor: ExpiryScan,
    next_expiry: Instant,
}

impl RouteMaintenance {
    // Initialize maintenance tracking for the outbound route.
    fn new() -> Self {
        Self {
            path: std::env::var_os("RUST_BPNODE_ROUTING_TABLE").map(std::path::PathBuf::from),
            last: String::new(),
            checked: Instant::now(),
            cursor: ExpiryScan::default(),
            next_expiry: Instant::now(),
        }
    }

    // Refresh route state before the next scheduling pass.
    fn update(&mut self, output: &Store, report_node: Option<u64>) -> std::io::Result<bool> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        if self.checked.elapsed() >= Duration::from_secs(1) {
            self.checked = Instant::now();
            if let Err(e) = native_routes::refresh(path, &mut self.last) {
                eprintln!("Rust BPNode retaining active routing plan: {e}");
            }
        }
        if Instant::now() < self.next_expiry {
            return Ok(false);
        }
        let (Some(plan), Some(now)) = (native_routes::active(), dtn_now_ms()) else {
            return Ok(false);
        };
        let full = expire_unrouted(output, &plan, now, report_node, &mut self.cursor)?;
        self.next_expiry = Instant::now()
            + if full {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            };
        Ok(full)
    }
}

// Wait for redial eligibility or shutdown before returning a lane to dispatch.
#[cfg(feature = "tcpcl")]
fn resume_lane(
    stop: &mpsc::Receiver<()>,
    redial: &mut ContactRedial,
    ready: &std::sync::atomic::AtomicBool,
) -> bool {
    // The graph worker still expires bundles while this peer waits to redial.
    if let Some(at) = redial.eligible_at.take() {
        if !wait_for_worker_cycle(stop, at.saturating_duration_since(Instant::now())) {
            return false;
        }
    }
    ready.store(true, Ordering::Release);
    events::SEND.notify();
    true
}

/// Limit subsequent passes without waiting for a minimum batch size.
/// Sample elapsed work only for automatic pacing after a nonempty pass.
fn handoff_delay(
    automatic: bool,
    moved: bool,
    limited: bool,
    pacing: Duration,
    interval: Duration,
    elapsed: impl FnOnce() -> Duration,
) -> Duration {
    if !automatic {
        return pacing;
    }
    if !moved {
        return Duration::ZERO;
    }
    let target = if limited {
        pacing
    } else {
        pacing.max(interval)
    };
    target.saturating_sub(elapsed())
}

// Compute the next wake-up from queue eligibility, redial and idle bounds.
#[cfg(feature = "tcpcl")]
fn static_delay(
    queue: &Store,
    redial: Option<Instant>,
    idle: Duration,
    immediate: bool,
) -> Duration {
    if immediate {
        return Duration::ZERO;
    }
    let Some(now) = dtn_now_ms() else { return idle };
    let delay = events::dispatch_delay(queue, now);
    redial.map_or(delay, |at| {
        delay.min(at.saturating_duration_since(Instant::now()))
    })
}

/// Require a compiled packet transport and the explicit relay role.
fn packet_relay_enabled(compiled: bool, role: Option<&str>) -> bool {
    compiled && role == Some("relay")
}

/// [T638] A stale relay setting cannot activate LTP on an STCP-only node.
#[test]
fn relay_handoff_requires_transport_and_role() {
    assert!(packet_relay_enabled(true, Some("relay")));
    assert!(!packet_relay_enabled(false, Some("relay")));
    for role in [None, Some("source"), Some("destination"), Some("Relay")] {
        assert!(!packet_relay_enabled(true, role));
    }
}

/// Serialize protected relay handoffs with the outduct that consumes them.
/// The profile validator rejects simultaneous direct EPP and LTP roles.
#[cfg(any(feature = "ltp", feature = "epp"))]
fn coordinate_packet_handoff(ltp: bool, direct: bool) -> bool {
    ltp || direct
}

// Start a single inbox-to-outbox owner for committed relay work.
fn start_handoff(workers: &mut Workers, pacing: Duration, report_node: Option<u64>) -> bool {
    let outbox = std::path::Path::new(OUTBOX);
    // A single handoff owner copies committed inbox work to the outbox.
    let ltp_relay = packet_relay_enabled(
        cfg!(feature = "ltp"),
        std::env::var("RUST_BPNODE_LTP_ROLE").ok().as_deref(),
    );
    // Direct EPP relays share the writer with offers too. Automatic
    // coalescing and LTP-specific timing remain exclusive to LTP.
    #[cfg(any(feature = "ltp", feature = "epp"))]
    let coordinated = coordinate_packet_handoff(
        ltp_relay,
        packet_relay_enabled(
            cfg!(feature = "epp"),
            std::env::var("RUST_BPNODE_EPP_ROLE").ok().as_deref(),
        ),
    );
    let automatic = ltp_relay && std::env::var_os("BPNODE_WORKER_SLEEP_MS").is_none();
    #[cfg(feature = "ltp")]
    let Ok(interval) = secure_epp::handoff_interval(ltp_relay) else {
        return false;
    };
    #[cfg(not(feature = "ltp"))]
    let interval = Duration::ZERO;
    let Ok(output) = Store::open(outbox) else {
        return false;
    };
    workers
        .start("bpnode-handoff".into(), move |stop| {
            let mut inbox = None;
            let mut route = RouteMaintenance::new();
            let mut next_cleanup = Instant::now();
            let mut seen = 0;
            let mut idle = Duration::ZERO;
            let mut delay = pacing;
            while events::HANDOFF.wait(&stop, &mut seen, delay, idle) {
                delay = pacing;
                idle = events::RESYNC;
                let result = (|| {
                    if route.update(&output, report_node)? {
                        idle = Duration::ZERO;
                    }
                    if inbox.is_none() && std::path::Path::new(INBOX).is_file() {
                        inbox = Some(
                            Store::open(std::path::Path::new(INBOX))
                                .map_err(std::io::Error::other)?,
                        );
                    }
                    if let Some(input) = &inbox {
                        let started = Instant::now();
                        #[cfg(any(feature = "ltp", feature = "epp"))]
                        let (moved, limited) = if coordinated {
                            secure_epp::relay_handoff(input, &output, !interval.is_zero())?
                        } else {
                            (flush_native_handoffs(input, &output)?, false)
                        };
                        #[cfg(not(any(feature = "ltp", feature = "epp")))]
                        let (moved, limited) = (flush_native_handoffs(input, &output)?, false);
                        delay = handoff_delay(automatic, moved, limited, pacing, interval, || {
                            started.elapsed()
                        });
                        if moved {
                            events::SEND.notify();
                            idle = Duration::ZERO;
                        }
                        if Instant::now() >= next_cleanup {
                            next_cleanup = Instant::now() + Duration::from_secs(1);
                            input
                                .prune_transit_history(&output)
                                .map_err(std::io::Error::other)?;
                        }
                    }
                    Ok::<_, std::io::Error>(())
                })();
                if let Err(error) = result {
                    delay = pacing;
                    if retry_queue_pressure(&error) {
                        idle = Duration::ZERO;
                    } else {
                        eprintln!("Rust BPNode report handoff: {error}");
                    }
                }
                if route.path.is_some() {
                    idle = idle.min(route.next_expiry.saturating_duration_since(Instant::now()));
                }
            }
        })
        .is_ok()
}

// Start a packet sender with the configured transport, peer and pacing.
#[cfg(any(feature = "ltp", feature = "epp"))]
fn start_packet(
    workers: &mut Workers,
    store: Store,
    peer: SocketAddr,
    ltp_engine: Option<u64>,
    epp: bool,
    pacing: Duration,
    report_node: Option<u64>,
) -> bool {
    let std::net::SocketAddr::V4(peer) = peer else {
        return false;
    };
    if protected_packet() {
        if let Err(e) = secure_epp::sender(workers, store, pacing) {
            eprintln!("BPNode packet egress: {e}");
            return false;
        }

        return true;
    }
    native_packet::sender(workers, store, peer, ltp_engine, epp, report_node, pacing).is_ok()
}

// Store stream addressing and limits for one egress worker.
#[cfg(feature = "tcpcl")]
struct TcpPlan {
    local: String,
    remote: String,
    peer: SocketAddr,
    alternate: Option<AlternatePeer>,
    table: Option<Arc<native_routes::Routes>>,
    burst: usize,
    delay: Duration,
    rolling: Option<RollingWindow>,
    key: Option<Arc<bpsec_crypto::KeyHandle>>,
    report_node: Option<u64>,
    pacing: Duration,
}
#[cfg(feature = "tcpcl")]
impl TcpPlan {
    // Start the configured operation after initialization.
    fn start(self, workers: &mut Workers, store: Store) -> bool {
        let Self {
            local,
            remote,
            peer,
            alternate,
            table,
            burst,
            delay,
            rolling,
            key,
            report_node,
            pacing,
        } = self;
        let outbox = std::path::Path::new(OUTBOX);
        let alt_dest = alternate.as_ref().map(|route| route.destination);
        let mut routes = vec![(PRIMARY_CONTACT, peer, remote, store, burst)];
        if let Some(t) = &table {
            for (i, c) in t.contacts.iter().enumerate().skip(1) {
                let Ok(q) = Store::open(outbox) else {
                    return false;
                };
                routes.push((1u32 << i, c.address, c.peer.clone(), q, burst));
            }
        } else if let Some(route) = alternate {
            let Ok(second) = Store::open(outbox) else {
                return false;
            };
            routes.push((ALTERNATE_CONTACT, route.address, route.eid, second, 1));
        }
        let graph_mode = table.as_ref().is_some_and(|t| t.graph_root().is_some());
        let mut slots = Vec::new();
        for (contact, address, remote, queue, batch) in routes {
            let (sender, receiver) = mpsc::sync_channel::<std::collections::VecDeque<i64>>(1);
            let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            if graph_mode {
                slots.push(DispatchSlot {
                    ready: ready.clone(),
                    sender,
                });
            }
            let local = local.clone();

            let key = key.clone();
            let rolling = rolling.clone();
            if workers
                .start(format!("bpnode-egress-{contact}"), move |stop| {
                    let mut redial = ContactRedial {
                        delay,
                        eligible_at: None,
                    };
                    let mut seen = 0;
                    let mut idle = Duration::ZERO;
                    loop {
                        let mut scheduled = std::collections::VecDeque::new();
                        let frame = if graph_mode {
                            // The dispatcher owns every sender. Its exit disconnects
                            // blocked receivers, including during partial startup.
                            if !wait_for_worker_cycle(&stop, pacing) {
                                break;
                            }
                            let Ok(mut ids) = receiver.recv() else { break };
                            #[cfg(all(
                                test,
                                feature = "stcp",
                                feature = "tcpcl",
                                feature = "ltp",
                                feature = "epp",
                                feature = "spp"
                            ))]
                            graph_boundary::dequeued();
                            if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                                break;
                            }
                            let Some(seq) = ids.pop_front() else { continue };
                            scheduled = ids;
                            queue.reserved_send(Some(seq))
                        } else {
                            if !events::SEND.wait(&stop, &mut seen, pacing, idle) {
                                break;
                            }
                            idle = events::RESYNC;
                            let Some(now) = dtn_now_ms() else {
                                continue;
                            };
                            let snapshot = native_routes::active();
                            queue.reserved_eligible(now, |frame| {
                                if let Some(t) = &snapshot {
                                    return !DispatchClaim::held(frame)
                                        && planned_contact(t, &queue, frame, now, key.as_deref())
                                            == Some(contact.trailing_zeros() as usize);
                                }
                                alt_dest.is_some_and(|d| uses_alternate(frame, d))
                                    == (contact == ALTERNATE_CONTACT)
                            })
                        };

                        let result = frame.map_err(std::io::Error::other).and_then(|frame| {
                            forward_tcpcl_route(
                                &queue,
                                frame,
                                address,
                                &local,
                                &remote,
                                key.as_deref(),
                                report_node,
                                contact,
                                &mut redial,
                                batch,
                                graph_mode.then_some(&mut scheduled),
                                rolling.as_ref(),
                            )
                        });
                        let retry = result.as_ref().err().is_some_and(retry_queue_pressure);
                        if let Err(error) = &result {
                            if !retry {
                                eprintln!("Rust BPNode forward: {error}");
                            }
                        }
                        if graph_mode {
                            if !resume_lane(&stop, &mut redial, &ready) {
                                break;
                            }
                        } else {
                            idle = static_delay(
                                &queue,
                                redial.eligible_at,
                                idle,
                                retry || matches!(result, Ok(true)),
                            );
                        }
                    }
                })
                .is_err()
            {
                return false;
            }
        }
        if graph_mode {
            let Ok(queue) = Store::open(outbox) else {
                return false;
            };
            if workers
                .start("bpnode-graph-dispatch".into(), move |stop| {
                    let mut seen = 0;
                    let mut idle = Duration::ZERO;
                    while events::SEND.wait(&stop, &mut seen, pacing, idle) {
                        idle = events::RESYNC;
                        if let (Some(now), Some(plan)) = (dtn_now_ms(), native_routes::active()) {
                            if let Err(err) = trace_tcpcl("queue_select", || {
                                dispatch_graph(&queue, &plan, now, key.as_deref(), &slots, burst)
                            }) {
                                eprintln!("Rust BPNode graph dispatch: {err}");
                            }
                            idle = events::dispatch_delay(&queue, now);
                        }
                    }
                })
                .is_err()
            {
                return false;
            }
        }
        true
    }
}

// Run the stream sender while the worker owns its queue and contact.
#[cfg(feature = "stcp")]
fn start_stream(
    workers: &mut Workers,
    store: Store,
    peer: SocketAddr,
    pacing: Duration,
    report_node: Option<u64>,
) -> bool {
    #[cfg(feature = "stcp")]
    workers
        .start("bpnode-egress".into(), move |stop| {
            let mut seen = 0;
            let mut idle = Duration::ZERO;
            while events::SEND.wait(&stop, &mut seen, pacing, idle) {
                let result = (|| {
                    if let (Some(now), Some(frame)) = (
                        dtn_now_ms(),
                        store.reserved_frame(None).map_err(std::io::Error::other)?,
                    ) {
                        if discard_expired(&store, &frame, now, report_node, None)? {
                            return Ok(false);
                        }
                    }
                    if !contact_open(PRIMARY_CONTACT) {
                        return Ok(false);
                    }
                    let sent = store.forward_wire_len(peer, Duration::from_secs(1))?;
                    if let Some(bytes) = sent {
                        count_transfer(&EGRESS_TOTALS, bytes);
                    }
                    Ok(sent.is_some())
                })();
                idle = if matches!(result, Ok(true))
                    || result.as_ref().err().is_some_and(retry_queue_pressure)
                {
                    Duration::ZERO
                } else {
                    dtn_now_ms()
                        .map(|now| events::dispatch_delay(&store, now))
                        .unwrap_or(events::RESYNC)
                };
                note_forward(result);
            }
        })
        .is_ok()
}

// Start the configured operation after initialization.
pub(super) fn start() -> bool {
    let Some(pacing) = initial_pacing() else {
        return false;
    };
    let Ok(epp) = packet_mode() else { return false };
    let Ok(engine) = configured_node("RUST_BPNODE_LTP_ENGINE_ID") else {
        return false;
    };
    let table = native_routes::active();
    match configured_peer(table.as_deref()) {
        Ok(Some(peer)) => Plan::load(peer, pacing, epp, engine, table).is_some_and(Plan::install),
        Ok(None) => {
            (!epp || std::env::var_os("RUST_BPNODE_LTP_PEER_ID").is_some())
                && engine.is_none()
                && !transit_custody_enabled()
        }
        Err(()) => false,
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
mod flight_checks {
    use super::*;
    use crate::assurance::cases;
    use std::fs;
    // [T505] Reject conflicting outbound transport settings.
    #[test]
    fn reject_ambiguous_outbound_profiles() {
        cases("egress::flight_checks::reject_ambiguous_outbound_profiles",&[
("initial","CCS_FORMAT=bad"),("initial","TCPCL_TIMEOUT_MS=4294967296"),("initial","CUSTODY_RETRY_MS=4294967296"),("initial","LUNAR_PAIR=bad"),("initial","ROUTING_TABLE=missing"),
("plain",""),("transit","ACCEPT_TRANSIT_CUSTODY=1"),("no_stream","RELAY_NODE=50"),
("key","RELAY_NODE=50 TCPCL_BCB_KEY_FILE=key"),
("bad","PEER=127.0.0.1:1 EPP=1 TCPCL_LOCAL_EID=ipn:10.0 TCPCL_PEER_EID=ipn:20.0"),
("bad","PEER=127.0.0.1:1 TCPCL_LOCAL_EID=ipn:10.0 TCPCL_PEER_EID=ipn:20.0 ACCEPT_TRANSIT_CUSTODY=1"),
("bad","PEER=127.0.0.1:1 TCPCL_CUSTODY_WINDOW=2 TCPCL_EGRESS_TIMEOUT_MS=1000"),
("bad","EPP=1"),("bad","LTP_ENGINE_ID=10"),("bad","ACCEPT_TRANSIT_CUSTODY=1"),("inbox","PEER=127.0.0.1:1 LTP_HANDOFF_MS=2"),
],|name|{
let peer="127.0.0.1:5001".parse().unwrap();
let alt=AlternatePeer{destination:50,address:"127.0.0.1:5002".parse().unwrap(),eid:"ipn:20.0".into()};
match name{
"initial"=>assert!(initial_pacing().is_none()),
"plain"=>{
assert!(start());
assert!(transport_ok(peer,true,None,false));
for addr in ["[::1]:1","127.0.0.1:0","0.0.0.0:1"]{assert!(!transport_ok(addr.parse().unwrap(),true,None,false));}
assert!(!transport_ok(peer,true,None,true));
assert!(!return_path(alt.address,Some(&alt),true,false));
assert!(!return_path(peer,Some(&alt),false,false));
assert!(return_path(peer,Some(&alt),true,false));
assert!(return_path(peer,None,true,false));
},
"transit"=>{
assert!(!return_path(peer,None,false,true));
assert!(!return_path(peer,None,true,false));
assert!(return_path(peer,None,true,true));
assert!(return_path(peer,Some(&alt),true,false));
assert!(!start());
},
"key"=>{fs::write("key",[2;32]).unwrap();assert!(endpoint_key(true).is_none());},
"no_stream"=>{assert!(endpoint_key(false).is_none());assert!(endpoint_key(true).is_some());},
"inbox"=>{assert!(!start_handoff(&mut Workers::default(),Duration::ZERO,None));},
_=>assert!(!start()),
}
});
    }
    // [T504] Check redial behavior and expiry across queue pages.
    #[test]
    fn redial_and_paged_expiry() {
        // A disabled interval is distinct from an invalid enabled zero interval.
        assert_eq!(redial(false), Some(Duration::ZERO));
        assert_eq!(enabled_redial(0), None);
        assert_eq!(enabled_redial(1), Some(Duration::from_millis(1)));
        cases(
            "egress::flight_checks::redial_and_paged_expiry",
            &[("page", "ROUTING_TABLE=routes")],
            |_| {
                fs::write("routes", "ipn:20.0 127.0.0.1:39001 send 50").unwrap();
                assert_eq!(RustBpNode_LoadRoutes(), 1);
                let store = Store::open(":memory:".as_ref()).unwrap();
                for i in 1..=33u8 {
                    store.accept(&[i; 17]).unwrap();
                }
                let mut route = RouteMaintenance::new();
                assert!(route.update(&store, None).unwrap());
                assert!(!route.update(&store, None).unwrap());
                for closed in [true, false] {
                    let (tx, rx) = mpsc::channel();
                    if closed {
                        tx.send(()).unwrap();
                    }
                    let ready = std::sync::atomic::AtomicBool::new(false);
                    let mut redial = ContactRedial {
                        delay: Duration::ZERO,
                        eligible_at: Some(Instant::now() + Duration::from_millis(1)),
                    };
                    assert_eq!(resume_lane(&rx, &mut redial, &ready), !closed);
                    assert_eq!(ready.load(Ordering::Acquire), !closed);
                }
            },
        );
    }
    // [T506] Retire expired data and send surviving STCP data after contact opens.
    #[test]
    fn stcp_egress_reopens_after_expiration() {
        use std::{net::TcpListener, path::Path};
        cases(
            "egress::flight_checks::stcp_egress_reopens_after_expiration",
            &[("stream", "")],
            |_| {
                let store = Store::open(Path::new(OUTBOX)).unwrap();
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let deadline = Instant::now() + Duration::from_secs(8);
                let mut expected = Vec::new();
                for i in 1..=2 {
                    let b = Bundle {
                        source: Ipn(10, 1),
                        destination: Ipn(50, 1),
                        sequence: i,
                        creation_time_ms: if i == 1 { 1 } else { dtn_now_ms().unwrap() },
                        lifetime_ms: 60000,
                        report_to: Some(Ipn(0, 0)),
                        payload: b"radio",
                    };
                    expected = b.encode_with_crc32c();
                    store.accept(&incoming_frame(&expected)).unwrap();
                }
                let reader = Store::open(Path::new(OUTBOX)).unwrap();
                let mut workers = Workers::default();
                RustBpNode_SetContacts(0);
                assert!(start_stream(
                    &mut workers,
                    store,
                    listener.local_addr().unwrap(),
                    Duration::from_millis(1),
                    None
                ));
                while reader.pending_sequences(0, 3).unwrap().len() > 1 {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(2));
                }
                assert!(listener.accept().is_err());
                RustBpNode_SetContacts(1);
                let client = loop {
                    if let Ok((s, _)) = listener.accept() {
                        break s;
                    }
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(2));
                };
                let sink = Store::open(":memory:".as_ref()).unwrap();
                sink.receive_one(client, Duration::from_secs(3)).unwrap();
                assert_eq!(sink.oldest().unwrap().unwrap(), incoming_frame(&expected));
                while reader.oldest().unwrap().is_some() {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(2));
                }
                drop(workers);
            },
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
    use crate::assurance::cases;
    // [T555] Retain undispatched data through graph and static worker teardown after a broken contact.
    #[test]
    fn preserve_work_over_graph_shutdown() {
        cases(
            "egress::dispatch_checks::preserve_work_over_graph_shutdown",
            &[
                (
                    "graph",
                    "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 TCPCL_CUSTODY_WINDOW=4",
                ),
                ("static", "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0"),
                ("handoff", "LTP_ROLE=relay"),
                ("blocked", "LTP_HANDOFF_MS=2 PEER=127.0.0.1:1"),
                ("packet", "EPP=1 LTP_PEER_ID=20"),
                ("invalid", "TCPCL_REDIAL_MS=0"),
            ],
            |case| {
                let mut workers = Workers::default();
                if case == "packet" {
                    assert!(start());
                    return;
                }
                if case == "invalid" {
                    assert!(redial(true).is_none());
                    return;
                }
                if case == "blocked" {
                    assert!(!start());
                    return;
                }
                if case == "handoff" {
                    assert!(start_handoff(&mut workers, Duration::from_millis(1), None));
                    events::SEND.notify();
                    drop(workers);
                    return;
                }
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                let routes = format!(
                    "{}ipn:20.0 {peer} send 20",
                    if case == "graph" {
                        "cgr 10\nlink 10 20 0 9999999999999 1000000 1\n"
                    } else {
                        ""
                    }
                );
                std::fs::write("routes", routes).unwrap();
                native_routes::load().unwrap();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"work",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let saved = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                let plan = Plan::load(
                    peer,
                    Duration::from_millis(2),
                    false,
                    None,
                    native_routes::active(),
                )
                .unwrap();
                assert!(plan.start(&mut workers));
                events::SEND.notify();
                let deadline = Instant::now() + Duration::from_secs(4);
                let contact = loop {
                    if let Ok((socket, _)) = listener.accept() {
                        break socket;
                    }
                    assert!(Instant::now() < deadline, "no {case} connection");
                    thread::sleep(Duration::from_millis(5));
                };
                RustBpNode_SetContacts(0);
                drop(contact);
                drop(workers);
                assert_eq!(store.oldest().unwrap().unwrap(), saved);
            },
        );
    }
    // [T556] Keep the STCP sender idle on a closed contact without losing the waiting record.
    #[test]
    fn closed_stcp_queue_survives_an_unavailable_peer() {
        cases(
            "egress::dispatch_checks::closed_stcp_queue_survives_an_unavailable_peer",
            &[("closed", "")],
            |_| {
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let view = Store::open(OUTBOX.as_ref()).unwrap();
                RustBpNode_SetContacts(0);
                let b = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"held",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &b).unwrap();
                let mut workers = Workers::default();
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                assert!(start_stream(
                    &mut workers,
                    store,
                    listener.local_addr().unwrap(),
                    Duration::from_millis(1),
                    None
                ));
                for _ in 0..5 {
                    events::SEND.notify();
                    thread::sleep(Duration::from_millis(10));
                }
                assert!(listener.accept().is_err());
                drop(workers);
                assert_eq!(view.pending_sequences(0, 8).unwrap().len(), 1);
            },
        );
    }
}

// Supplemental recovery qualification.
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
mod recovery_checks {
    use super::*;
    // [T570] Bound the handoff scan and preserve queued records on invalid worker configuration or storage failure.
    #[test]
    fn handoff_scans_multiple_pages_and_stops_on_storage_failure() {
        crate::assurance::cases(
            "egress::recovery_checks::handoff_scans_multiple_pages_and_stops_on_storage_failure",
            &[
                ("paged", "ROUTING_TABLE=routes"),
                ("failed", ""),
                (
                    "invalid",
                    "LTP_ROLE=relay LTP_HANDOFF_MS=999999999999999 PEER=127.0.0.1:1",
                ),
            ],
            |mode| {
                if mode == "invalid" {
                    assert!(!start());
                    return;
                }
                let mut workers = Workers::default();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                if mode == "failed" {
                    std::fs::write(INBOX, b"invalid database contents for recovery").unwrap();
                } else {
                    std::fs::write("routes", "ipn:20.0 127.0.0.1:39001 send 50").unwrap();
                    assert_eq!(RustBpNode_LoadRoutes(), 1);
                    for i in 1..=40u8 {
                        store.accept(&[i; 17]).unwrap();
                    }
                }
                assert!(start_handoff(&mut workers, Duration::from_millis(2), None));
                for _ in 0..6 {
                    events::HANDOFF.notify();
                    std::thread::sleep(Duration::from_millis(12));
                }
                drop(workers);
                if mode == "failed" {
                    assert!(store.oldest().unwrap().is_none());
                } else {
                    assert_eq!(store.pending_sequences(0, 50).unwrap().len(), 40);
                }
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
    // [T592] Recover from exhausted frame credits and confirm the original transfer identity at handoff and STCP acknowledgment.
    #[test]
    fn capacity_release_resumes_the_same_frame() {
        crate::assurance::cases(
            "egress::resilience_checks::capacity_release_resumes_the_same_frame",
            &[
                ("handoff", "MEMORY_BYTES=65536"),
                ("stream", "MEMORY_BYTES=65536"),
            ],
            |mode| {
                let budget = bpsec_bplib_rust::memory::Budget::node().unwrap();
                let mut workers = Workers::default();
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                let mut payload = [0u8; 2048];
                payload[0] = 42;
                let wire = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: &payload,
                }
                .encode_with_crc32c();
                let stream = mode == "stream";
                let input = Store::open(if stream {
                    OUTBOX.as_ref()
                } else {
                    INBOX.as_ref()
                })
                .unwrap();
                store_incoming_wire(&input, &wire).unwrap();
                let frame = input.oldest().unwrap().unwrap();
                let pacing = Duration::from_millis(2);
                let lease = budget.reserve(14336).unwrap();
                let reserve = budget.reserve(2048).unwrap();
                RustBpNode_SetContacts(1);
                if stream {
                    assert!(start_stream(
                        &mut workers,
                        Store::open(OUTBOX.as_ref()).unwrap(),
                        peer,
                        pacing,
                        None
                    ));
                } else {
                    input.stage_transit_handoff(&frame).unwrap();
                    assert!(start_handoff(&mut workers, pacing, None));
                }
                let until = Instant::now() + Duration::from_secs(6);
                let tick = || {
                    assert!(Instant::now() < until, "{mode} {:?}", budget.usage());
                    std::thread::sleep(Duration::from_millis(1));
                };
                while budget.usage().waits == 0 {
                    tick();
                }
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                drop((lease, reserve));
                if stream {
                    let mut socket = loop {
                        match listener.accept() {
                            Ok((s, _)) => break s,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => tick(),
                            Err(e) => panic!("{e}"),
                        }
                    };
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut bytes = vec![0; 4 + frame.len()];
                    std::io::Read::read_exact(&mut socket, &mut bytes).unwrap();
                    assert_eq!(&bytes[4..], frame);
                    std::io::Write::write_all(
                        &mut socket,
                        &[&20u32.to_be_bytes()[..], b"ACK1", &frame[..16]].concat(),
                    )
                    .unwrap();
                    while input.is_pending(&frame).unwrap() {
                        tick();
                    }
                } else {
                    let out = Store::open(OUTBOX.as_ref()).unwrap();
                    while out.oldest().unwrap().is_none() {
                        tick();
                    }
                    assert_eq!(out.oldest().unwrap().unwrap(), frame);
                }
                drop(workers);
                assert_eq!(budget.usage().current, 0);
            },
        );
    }
    // [T593] Deliver the graph-selected wire image over negotiated TCPCL and retire the acknowledged record.
    #[test]
    fn rolling_graph_delivers_and_releases_the_admitted_frame() {
        use bpsec_bplib_rust::{
            connection::DeadlineStream,
            tcpcl::{handshake, receive_bundle, SessionInit},
        };
        use std::thread;
        crate::assurance::cases(
            "egress::resilience_checks::rolling_graph_delivers_and_releases_the_admitted_frame",
            &[(
                "graph",
                "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 TCPCL_CUSTODY_WINDOW=4",
            )],
            |_| {
                let mut workers = Workers::default();
                assert_eq!(redial(false), Some(Duration::ZERO));
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                let routes = format!(
                    "cgr 10\nlink 10 20 0 9999999999999 1000000 1\nipn:20.0 {peer} send 20"
                );
                std::fs::write("routes", routes).unwrap();
                native_routes::load().unwrap();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"work",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let saved = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                let plan = Plan::load(
                    peer,
                    Duration::from_millis(2),
                    false,
                    None,
                    native_routes::active(),
                )
                .unwrap();
                assert!(plan.start(&mut workers));
                events::SEND.notify();
                let deadline = Instant::now() + Duration::from_secs(4);
                let mut contact = loop {
                    if let Ok((socket, _)) = listener.accept() {
                        break socket;
                    }
                    assert!(Instant::now() < deadline, "no graph connection");
                    thread::sleep(Duration::from_millis(5));
                };
                let local = SessionInit {
                    node_id: "ipn:20.0".into(),
                    keepalive_seconds: 0,
                    segment_mru: 4096,
                    transfer_mru: 17000,
                };
                let mut stream = DeadlineStream::new(&mut contact, Duration::from_secs(4)).unwrap();
                assert_eq!(
                    handshake(&mut stream, false, &local).unwrap().node_id,
                    "ipn:10.0"
                );
                let (_, wire) = receive_bundle(&mut stream, &local, 17000).unwrap();
                assert_eq!(wire, &saved[16..]);
                while store.is_pending(&saved).unwrap() {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(2));
                }
                RustBpNode_SetContacts(0);
                drop(workers);
                assert!(store.oldest().unwrap().is_none());
            },
        );
    }
    /// Stage the entire pass before invoking the real coordinated writer. No
    /// worker can drain this private queue while the fixture is being built.
    fn staged_handoff(count: u8) -> (bool, bool) {
        let input = Store::open(":memory:".as_ref()).unwrap();
        let output = Store::open(":memory:".as_ref()).unwrap();
        for id in 1..=count {
            let frame = [id; 40];
            input.accept(&frame).unwrap();
            input.stage_transit_handoff(&frame).unwrap();
        }
        let result = secure_epp::relay_handoff(&input, &output, true).unwrap();
        assert_eq!(
            output.pending_sequences(0, 9).unwrap().len(),
            usize::from(count)
        );
        for id in 1..=count {
            assert!(output.is_pending(&[id; 40]).unwrap());
        }
        assert_eq!(
            secure_epp::relay_handoff(&input, &output, true).unwrap(),
            (false, false)
        );
        result
    }

    /// [T648] Check writer selection and both sides of the eight-record
    /// pacing boundary. T467 exercises the concurrent chain, where the
    /// scheduler is free to split eight arrivals across several passes.
    #[test]
    fn packet_handoff_writer_selection() {
        // Isolate the global writer turns and memory budget from other tests.
        crate::assurance::cases(
            "egress::resilience_checks::packet_handoff_writer_selection",
            &[("pacing", "")],
            |_| {
                for (ltp, direct, expected) in [
                    (false, false, false),
                    (false, true, true),
                    (true, false, true),
                ] {
                    assert_eq!(coordinate_packet_handoff(ltp, direct), expected);
                }

                // Hold every other pacing input fixed. A full pass uses the short
                // cadence. A partial pass allows more time to coalesce new arrivals.
                let pacing = Duration::from_millis(4);
                let interval = Duration::from_millis(12);
                let elapsed = || Duration::from_millis(1);
                for (count, expected_limit, remaining_ms) in [(7, false, 11), (8, true, 3)] {
                    let (moved, limited) = staged_handoff(count);
                    assert_eq!((moved, limited), (true, expected_limit));
                    assert_eq!(
                        handoff_delay(true, moved, limited, pacing, interval, elapsed),
                        Duration::from_millis(remaining_ms)
                    );
                }
            },
        );
    }

    // [T594] Join a paced LTP handoff owner and reopen the empty queue.
    #[test]
    fn explicitly_paced_ltp_relay_stops_cleanly() {
        use std::{fs, process::Command};
        if std::env::var_os("DTN_PACED_RELAY").is_some() {
            let mut workers = Workers::default();
            assert!(start_handoff(&mut workers, Duration::from_millis(2), None));
            events::HANDOFF.notify();
            drop(workers);
            let queue = Store::open(OUTBOX.as_ref()).unwrap();
            assert!(queue.oldest().unwrap().is_none());
            return;
        }
        let root = std::env::temp_dir().join(format!("paced-handoff-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .current_dir(&root)
            .args([
                "--exact",
                "egress::resilience_checks::explicitly_paced_ltp_relay_stops_cleanly",
                "--nocapture",
            ])
            .env("DTN_PACED_RELAY", "1")
            .env("RUST_BPNODE_LTP_ROLE", "relay")
            .env("BPNODE_WORKER_SLEEP_MS", "2")
            .output()
            .unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed; 0 failed"),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

// Only this Linux test target can arm the one-shot pressure fixture.
// Non-test code resolves retry_queue_pressure directly from the application.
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
use contact_checks::observed_retry as retry_queue_pressure;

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

    /// Test-only memory holders live in the isolated static-route child. The first
    /// failed scan must wait out the real pressure timeout. On the next failed
    /// scan the worker drops the leases itself, before checking availability.
    struct PressureTrial {
        holds: [bpsec_bplib_rust::memory::Lease; 2],
        listener: std::net::TcpListener,
        timed_out: bool,
    }

    static PRESSURE: std::sync::Mutex<Option<PressureTrial>> = std::sync::Mutex::new(None);
    static RETRIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Return the unmodified production result. Record the second result so
    /// a subsequent successful connection cannot mask a missed retry branch.
    pub(super) fn observed_retry(error: &std::io::Error) -> bool {
        // Report handoff can fail a reservation too (decision 615). It must
        // never consume either step intended for the primary contact worker.
        if std::thread::current().name() != Some("bpnode-egress-1") {
            return crate::retry_queue_pressure(error);
        }
        let mut slot = PRESSURE.lock().unwrap();
        let Some(trial) = slot.as_mut() else {
            drop(slot);
            return crate::retry_queue_pressure(error);
        };
        if !trial.timed_out {
            let retry = crate::retry_queue_pressure(error);
            assert!(!retry && Budget::node().unwrap().usage().waits > 0);
            trial.timed_out = true;
            return retry;
        }
        assert_eq!(
            trial.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(slot.take().unwrap().holds);
        drop(slot);
        let retry = crate::retry_queue_pressure(error);
        RETRIED.store(retry, std::sync::atomic::Ordering::Release);
        retry
    }

    /// Deny new threads in a disposable child. Failure must leave no published worker.
    #[test]
    fn thread_limit_rejects_partial_start() {
        crate::assurance::cases(
            "egress::contact_checks::thread_limit_rejects_partial_start",
            &[("startup", "")],
            |_| {
                let mut workers = Workers::default();
                let peer = "127.0.0.1:39001".parse().unwrap();
                let plan = Plan::load(peer, Duration::from_millis(2), false, None, None).unwrap();
                let tcp = TcpPlan {
                    local: "ipn:10.0".into(),
                    remote: "ipn:20.0".into(),
                    peer,
                    alternate: None,
                    table: None,
                    burst: 1,
                    delay: Duration::from_secs(1),
                    rolling: None,
                    key: None,
                    report_node: None,
                    pacing: Duration::from_millis(1),
                };
                let queue = Store::open(OUTBOX.as_ref()).unwrap();
                let mut old = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: Only the current child changes its own soft limit. Root is exempt.
                unsafe {
                    if libc::geteuid() == 0 {
                        return;
                    }
                    assert_eq!(libc::getrlimit(libc::RLIMIT_NPROC, &mut old), 0);
                    assert_eq!(
                        libc::setrlimit(libc::RLIMIT_NPROC, &libc::rlimit { rlim_cur: 0, ..old }),
                        0
                    );
                }
                let first = plan.start(&mut workers);
                let second = tcp.start(&mut workers, queue);
                // SAFETY: restore the original limit before attempting a successful start.
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &old) }, 0);
                assert!(!first && !second);
                assert!(workers.threads.is_empty());
                assert!(start_handoff(&mut workers, Duration::from_millis(2), None));
                drop(workers);
            },
        );
    }

    /// Wait for capacity recovery or a refused graph connection before shutting down.
    /// Both paths must leave the original durable bundle eligible for replay.
    #[test]
    fn pressure_retry_and_graph_redial_preserve_source() {
        use std::thread;
        crate::assurance::cases(
            "egress::contact_checks::pressure_retry_and_graph_redial_preserve_source",
            &[
                (
                    "graph",
                    "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 TCPCL_REDIAL_MS=8000",
                ),
                (
                    "static",
                    "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 MEMORY_BYTES=65536",
                ),
            ],
            |case| {
                let mut workers = Workers::default();
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                let routes = format!(
                    "{}ipn:20.0 {peer} send 20",
                    if case == "graph" {
                        "cgr 10\nlink 10 20 0 9999999999999 1000000 1\n"
                    } else {
                        ""
                    }
                );
                std::fs::write("routes", routes).unwrap();
                native_routes::load().unwrap();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"work",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let saved = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                let budget = Budget::node().unwrap();
                if case == "static" {
                    *PRESSURE.lock().unwrap() = Some(PressureTrial {
                        holds: [
                            budget.reserve(14336).unwrap(),
                            budget.reserve(2048).unwrap(),
                        ],
                        listener: listener.try_clone().unwrap(),
                        timed_out: false,
                    });
                }
                if case == "graph" {
                    socket2::SockRef::from(&listener)
                        .shutdown(std::net::Shutdown::Both)
                        .unwrap();
                }
                let plan = Plan::load(
                    peer,
                    Duration::from_millis(2),
                    false,
                    None,
                    native_routes::active(),
                )
                .unwrap();
                assert!(plan.start(&mut workers));
                events::SEND.notify();
                let deadline = Instant::now() + Duration::from_secs(4);
                if case == "static" {
                    let socket = loop {
                        if let Ok((s, _)) = listener.accept() {
                            break s;
                        }
                        assert!(Instant::now() < deadline);
                        thread::sleep(Duration::from_millis(2));
                    };
                    assert!(RETRIED.load(std::sync::atomic::Ordering::Acquire));
                    assert!(PRESSURE.lock().unwrap().is_none());
                    drop(socket);
                } else {
                    thread::sleep(Duration::from_millis(300));
                }
                drop(workers);
                assert!(Instant::now() < deadline);
                assert_eq!(store.oldest().unwrap().unwrap(), saved);
            },
        );
    }
}

// All coordination is confined to a single child process in this test target.
#[cfg(all(
    test,
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
pub(super) mod graph_boundary {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    static EXPIRE: AtomicBool = AtomicBool::new(false);
    static EXPIRED: AtomicBool = AtomicBool::new(false);

    /// Simulate the end of the selected window between lookup and the first write.
    pub(crate) fn checked_route(
        mut route: native_routes::Dispatch,
        checked: u64,
    ) -> native_routes::Dispatch {
        if EXPIRE.load(Ordering::SeqCst) {
            route.latest_start = checked - 1;
            EXPIRED.store(true, Ordering::SeqCst);
        }
        route
    }

    static DENY: AtomicBool = AtomicBool::new(false);
    type Rendezvous = (mpsc::Sender<()>, mpsc::Receiver<()>);
    static PAUSE: Mutex<Option<Rendezvous>> = Mutex::new(None);

    /// Exercise partial startup after the egress worker has been registered.
    pub(crate) fn spawning(name: &str) -> std::io::Result<()> {
        if name == "bpnode-graph-dispatch" && DENY.swap(false, Ordering::SeqCst) {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    /// Suspend one selected lane between channel receive and the normal stop check.
    pub(super) fn dequeued() {
        let pending = PAUSE.lock().unwrap().take();
        if let Some((arrived, resume)) = pending {
            arrived.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(6)).unwrap();
        }
    }

    /// Failed dispatcher launch and shutdown after dequeue must preserve the original
    /// database record. Neither interrupted generation may open a TCP connection.
    #[test]
    fn interrupted_dispatch_preserves_ownership() {
        crate::assurance::cases(
            "egress::graph_boundary::interrupted_dispatch_preserves_ownership",
            &[(
                "graph",
                "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 TCPCL_CUSTODY_WINDOW=4",
            )],
            |_| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                let routes = format!(
                    "cgr 10\nlink 10 20 0 9999999999999 1000000 1\nipn:20.0 {peer} send 20"
                );
                std::fs::write("routes", routes).unwrap();
                native_routes::load().unwrap();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"retain on shutdown",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let saved = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                let plan = || {
                    Plan::load(
                        peer,
                        Duration::from_millis(2),
                        false,
                        None,
                        native_routes::active(),
                    )
                    .unwrap()
                };
                let mut first = Workers::default();
                DENY.store(true, Ordering::SeqCst);
                assert!(!plan().start(&mut first));
                assert!(!DENY.load(Ordering::SeqCst));
                assert!(!first.threads.is_empty());
                drop(first);
                assert_eq!(store.oldest().unwrap().unwrap(), saved);

                let (arrived, wait) = mpsc::channel();
                let (resume, held) = mpsc::channel();
                *PAUSE.lock().unwrap() = Some((arrived, held));
                let mut second = Workers::default();
                assert!(plan().start(&mut second));
                events::SEND.notify();
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                for (stop, _) in &second.threads {
                    stop.send(()).unwrap();
                }
                resume.send(()).unwrap();
                events::HANDOFF.notify();
                events::SEND.notify();
                for (_, handle) in second.threads.drain(..) {
                    handle.join().unwrap();
                }
                drop(second);
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                assert_eq!(store.oldest().unwrap().unwrap(), saved);
            },
        );
    }

    /// Finish TCPCL negotiation, expire the selected route before writing a transfer
    /// and require a closed stream with no transfer bytes and an unchanged outbox.
    #[test]
    fn expired_dispatch_sends_no_transfer() {
        use bpsec_bplib_rust::{
            connection::DeadlineStream,
            tcpcl::{handshake, SessionInit},
        };
        use std::io::Read;
        crate::assurance::cases(
            "egress::graph_boundary::expired_dispatch_sends_no_transfer",
            &[(
                "graph",
                "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:10.0 TCPCL_CUSTODY_WINDOW=4",
            )],
            |_| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let peer = listener.local_addr().unwrap();
                std::fs::write(
                    "routes",
                    format!(
                        "cgr 10\nlink 10 20 0 9999999999999 1000000 1\nipn:20.0 {peer} send 20"
                    ),
                )
                .unwrap();
                native_routes::load().unwrap();
                let store = Store::open(OUTBOX.as_ref()).unwrap();
                let msg = Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(20, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: dtn_now_ms().unwrap(),
                    sequence: 1,
                    lifetime_ms: 60000,
                    payload: b"retain on expiry",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &msg).unwrap();
                let saved = store.oldest().unwrap().unwrap();
                RustBpNode_SetContacts(1);
                let plan = Plan::load(
                    peer,
                    Duration::from_millis(2),
                    false,
                    None,
                    native_routes::active(),
                )
                .unwrap();
                EXPIRE.store(true, Ordering::SeqCst);
                let mut workers = Workers::default();
                assert!(plan.start(&mut workers));
                events::SEND.notify();
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    if let Ok((socket, _)) = listener.accept() {
                        break socket;
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(2));
                };
                let local = SessionInit {
                    node_id: "ipn:20.0".into(),
                    keepalive_seconds: 0,
                    segment_mru: 4096,
                    transfer_mru: 17000,
                };
                let mut stream = DeadlineStream::new(&mut socket, Duration::from_secs(4)).unwrap();
                handshake(&mut stream, false, &local).unwrap();
                assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
                assert!(EXPIRED.load(Ordering::SeqCst));
                RustBpNode_SetContacts(0);
                drop(workers);
                assert_eq!(store.oldest().unwrap().unwrap(), saved);
            },
        );
    }
}
