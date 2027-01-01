// SPDX-License-Identifier: Apache-2.0
//! One negotiated outbound contact. Only the worker that owns the socket
//! mutates this state. Never hold a database transaction across duplex I/O.
use super::*;
use bpsec_bplib_rust::{
    bpsec::custody_transfer,
    connection::DeadlineStream,
    host_custody::QueuedFrame,
    tcpcl::{DuplexInbox, SessionInit},
    tcpcl_tls::Session,
};
use std::{collections::VecDeque, io, net::TcpStream};

// Read the DTN clock in milliseconds and fail if it is unavailable.
fn now_ms() -> io::Result<u64> {
    dtn_now_ms().ok_or_else(|| io::Error::other("DTN wall clock unavailable"))
}

// Restrict batching to compatible local sources and active scheduling policies.
fn batch_allowed(relay: bool, rolling: bool, scheduled: bool, multiple: bool) -> bool {
    !relay && (rolling || (scheduled && multiple))
}

// Allow a bounded retry only when no claim or route change requires reselection.
fn retry_allowed(budget: bool, transit: bool, claimed: bool, routed: bool) -> bool {
    budget && transit && !claimed && !routed
}

// Check that an open contact can accept another custodial batch member.
fn can_refill(batchable: bool, custodial: bool, refused: bool, open: bool) -> bool {
    batchable && custodial && !refused && open
}

// Recheck the contact and selected route immediately before the first write.
fn can_start(unchanged: bool, open: bool, routed: bool, permitted: bool) -> bool {
    unchanged && open && (!routed || permitted)
}

// Associate a worker result with the pending transmission.
#[derive(Default)]
struct Feedback {
    outstanding: Vec<CustodyOffer>,
    replies: VecDeque<Vec<u8>>,
    refused: bool,
}

impl Feedback {
    // Check whether the current contact still has work awaiting completion.
    fn pending(&self) -> bool {
        !self.outstanding.is_empty() || !self.replies.is_empty()
    }

    // Apply the completed transmission result to the stored state.
    fn commit(
        &mut self,
        store: &Store,
        local_node: &str,
        expected_peer: &str,
        incoming: &[u8],
    ) -> io::Result<()> {
        if Bundle::decode_legacy_admin(incoming).is_ok_and(|b| b.payload.starts_with(&[0x82, 13])) {
            let time = now_ms()?;
            let local_admin = tcpcl_admin_eid(local_node)?;
            let remote = tcpcl_admin_eid(expected_peer)?;
            let signals = current_custody_signals(incoming, remote, local_admin, time)?;
            self.refused |= apply_offer_signals(store, &mut self.outstanding, &signals)?;
            if transit_custody_enabled() {
                if let Some(dest) = peer_scope(local_node, expected_peer)? {
                    apply_transit_ccs(store, incoming, local_admin, remote, dest, time)?;
                }
            }
            return Ok(());
        }
        if self.replies.len() >= 8 {
            return Err(io::Error::other("TCPCL reply queue full"));
        }
        let mut reply = None;
        let result = admit_reverse_transfer(incoming, local_node, expected_peer, &mut reply);
        record_ingress(incoming.len(), result.is_ok());
        result?;
        if let Some(reply) = reply {
            self.replies.push_back(reply);
        }
        Ok(())
    }

    // Determine whether this transfer has a matching acknowledgment.
    fn acknowledged(&mut self, frame: &[u8]) {
        if let Some(i) = self
            .outstanding
            .iter()
            .position(|o| frame.starts_with(&o.id))
        {
            let subject = &mut self.outstanding[i];
            subject.trace("acked");
            subject.acknowledged = true;
            if subject.accepted {
                self.outstanding.swap_remove(i);
                count_forwarded();
            }
        }
    }
}

// Describe a queued item being evaluated for transmission.
enum Candidate {
    Ready(QueuedFrame),
    End,
    Idle,
}

// Indicate the next action after one scheduling iteration.
enum Step {
    Retry,
    Drain,
    Sent { batchable: bool, custodial: bool },
}

// Describe a peer and the state needed to use its contact.
struct Contact<'a> {
    store: &'a Store,
    session: Session<DeadlineStream<'a>>,
    local: SessionInit,
    peer: SessionInit,
    duplex: DuplexInbox,
    id: u64,
    contact: u32,
    key: Option<&'a bpsec_crypto::KeyHandle>,
    end: Instant,
    timeout: Duration,
    exchange: &'a Mutex<Instant>,
    probe: Option<&'a TcpStream>,
    rolling: Option<&'a RollingWindow>,
    burst: usize,
    report_node: Option<u64>,
    source_batch: Option<(Ipn, Ipn)>,
    relay_node: Option<u64>,
    alternate: Option<u64>,
    feedback: Feedback,
    offered: Vec<[u8; 16]>,
    claims: Vec<DispatchClaim>,
    writer_retries: usize,
}

impl Contact<'_> {
    // Bound the next I/O deadline by the contact lifetime and oldest outstanding offer.
    fn renew(&self, idle: Instant) -> io::Result<Instant> {
        // The oldest live offer bounds even reverse-channel exchanges.
        let deadline = self
            .feedback
            .outstanding
            .iter()
            .map(|o| o.started + self.timeout)
            .min()
            .unwrap_or(idle)
            .min(self.end);
        *self
            .exchange
            .lock()
            .map_err(|_| io::Error::other("exchange clock poisoned"))? = deadline;
        Ok(deadline)
    }

    // Read incoming data for the current exchange.
    fn receive(&mut self, phase: &str) -> io::Result<()> {
        trace_tcpcl(phase, || {
            self.duplex
                .receive_with_commit(&mut self.session.stream(), &self.local, &mut |data| {
                    self.feedback
                        .commit(self.store, &self.local.node_id, &self.peer.node_id, data)
                })
        })
    }

    // Send queued return traffic before requesting more outbound data.
    fn send_reply(&mut self) -> io::Result<bool> {
        let Some(reply) = self.feedback.replies.pop_front() else {
            return Ok(false);
        };
        self.id += 1;
        self.duplex.send_with_commit(
            &mut self.session.stream(),
            &self.local,
            &self.peer,
            self.id,
            4096,
            &reply,
            &mut |data| {
                self.feedback
                    .commit(self.store, &self.local.node_id, &self.peer.node_id, data)
            },
        )?;
        Ok(true)
    }

    // Process outstanding work before leaving this scheduling step.
    fn drain(&mut self) -> io::Result<()> {
        while self.feedback.pending() {
            if !self.send_reply()? {
                self.receive("egress_wait_ccs")?;
            }
        }
        if self.feedback.refused {
            return Err(io::Error::other("downstream refused custody"));
        }
        Ok(())
    }

    // Check whether pending work can be dispatched now.
    fn ready(&self, len: usize) -> io::Result<bool> {
        if let Some(w) = self.rolling {
            if w.stopping.load(Ordering::Acquire) || !contact_open(self.contact) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            return Ok(Instant::now() < self.renew(Instant::now() + self.timeout)?);
        }
        Ok(self.offered.is_empty()
            || !defer_batch_member(
                len,
                self.end.saturating_duration_since(Instant::now()),
                self.timeout,
            ))
    }

    // Reserve dispatch ownership only if the selected route still matches this contact.
    fn claim(&mut self, frame: &[u8], now: u64, len: usize) -> io::Result<bool> {
        let Some(plan) = native_routes::active() else {
            return Ok(true);
        };
        if wire_dispatch(&plan, self.store, frame, now, len).map(|r| r.contact)
            != Some(self.contact.trailing_zeros() as usize)
            || !contact_open(self.contact)
        {
            return Ok(false);
        }
        let Some(claim) = DispatchClaim::take(frame) else {
            return Ok(false);
        };
        if !self.store.is_pending(frame)? {
            return Ok(false);
        }
        self.claims.push(claim);
        Ok(true)
    }

    // A failed BEGIN IMMEDIATE did not arm the offer. Service inbound traffic
    // before rebuilding the image, without moving any live offer's deadline.
    fn busy(&mut self, frame: &[u8], transit: bool) -> io::Result<Step> {
        #[cfg(test)]
        super::tests::observe_busy_writer();
        let Some(probe) = self.probe else {
            return Ok(Step::Drain);
        };
        if !retry_allowed(
            self.writer_retries < 2,
            transit,
            !self.claims.is_empty(),
            native_routes::active().is_some(),
        ) {
            return Ok(Step::Drain);
        }
        let left = self
            .renew(Instant::now() + self.timeout)?
            .saturating_duration_since(Instant::now());
        let tick = Duration::from_millis(1);
        if left <= tick {
            return Ok(Step::Drain);
        }
        if self.session.buffered() || wait_duplex(probe, tick)? {
            self.receive("arm_duplex")?;
        }
        if self.feedback.refused
            || !self.feedback.replies.is_empty()
            || self.feedback.outstanding.is_empty()
            || !self.store.is_pending(frame)?
        {
            return Ok(Step::Drain);
        }
        self.writer_retries += 1;
        Ok(Step::Retry)
    }

    // Register the custody offer before transmission so a reply cannot outrun durable state.
    fn arm(
        &mut self,
        frame: &[u8],
        image: &EgressImage<'_>,
        now: u64,
        pinned: Option<&[u8]>,
    ) -> io::Result<Option<Step>> {
        let Some(transfer) = image.custody else {
            return Ok(None);
        };
        tcpcl_admin_eid(&self.peer.node_id)?;
        if transfer.admin != tcpcl_admin_eid(&self.local.node_id)? {
            return Err(io::Error::other(
                "custody transfer belongs to a different custodian",
            ));
        }
        let remaining = self
            .exchange
            .lock()
            .map_err(|_| io::Error::other("exchange clock poisoned"))?
            .saturating_duration_since(Instant::now());
        let wait = offer_writer_wait(self.timeout, remaining, self.feedback.pending());
        let mut offer = match trace_tcpcl("arm", || {
            CustodyOffer::arm(
                self.store,
                frame,
                &image.subject,
                transfer,
                now,
                &self.peer.node_id,
                wait,
                pinned,
            )
        }) {
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && !self.feedback.outstanding.is_empty() =>
            {
                return self.busy(frame, image.transit.is_some()).map(Some)
            }
            other => other?,
        };
        self.writer_retries = 0;
        if self.rolling.is_some() {
            offer.claim = self.claims.pop();
        }
        offer.trace("offer");
        self.feedback.outstanding.push(offer);
        Ok(None)
    }

    /// Revalidate after the durable commit and at the first actual write.
    fn send_wire(&mut self, frame: &[u8], wire: &[u8]) -> io::Result<()> {
        let plan = native_routes::active();
        let checked_at = now_ms()?;
        let dispatch = plan
            .as_ref()
            .and_then(|p| wire_dispatch(p, self.store, frame, checked_at, wire.len()));
        #[cfg(all(
            test,
            feature = "stcp",
            feature = "tcpcl",
            feature = "ltp",
            feature = "epp",
            feature = "spp"
        ))]
        let dispatch = dispatch.map(|r| super::egress::graph_boundary::checked_route(r, checked_at));
        let may_start = || {
            let same = match (&plan, native_routes::active()) {
                (Some(old), Some(current)) => std::sync::Arc::ptr_eq(old, &current),
                (None, None) => true,
                _ => false,
            };
            can_start(
                same,
                contact_open(self.contact),
                plan.is_some(),
                dispatch.as_ref().is_some_and(|route| {
                    route.contact == self.contact.trailing_zeros() as usize
                        && route.permits(checked_at, dtn_now_ms())
                }),
            )
        };
        let mut writer = ContactWriter {
            stream: self.session.stream(),
            may_start: Some(&may_start),
        };
        self.id += 1;
        trace_tcpcl("egress_ack", || {
            self.duplex.send_with_commit(
                &mut writer,
                &self.local,
                &self.peer,
                self.id,
                65536,
                wire,
                &mut |data| {
                    self.feedback
                        .commit(self.store, &self.local.node_id, &self.peer.node_id, data)
                },
            )
        })
    }

    // Serialize the current data extent and update send progress after submission.
    fn transmit(&mut self, frame: &[u8]) -> io::Result<Step> {
        let image = egress_image(self.store, frame, now_ms()?, self.relay_node)?;
        // Pin only immutable local subjects. Clockless age and transit
        // metadata must still be rebuilt on each attempt.
        let pin = image.custody.is_some()
            && image.transit.is_none()
            && matches!(image.subject, std::borrow::Cow::Borrowed(_));
        let protected = self
            .key
            .filter(|_| image.apply_bcb)
            .map(|key| protected_source_image(self.store, frame, &image.subject, key, pin))
            .transpose()?;
        let wire = protected.as_deref().unwrap_or(&image.subject);
        let now = now_ms()?;
        if !self.claim(frame, now, wire.len())? {
            return Ok(Step::Drain);
        }
        if let Some(step) = self.arm(frame, &image, now, protected.as_deref().filter(|_| pin))? {
            return Ok(step);
        }
        self.transfer(
            frame,
            wire,
            image.custody.is_some(),
            image.transit.is_some() || self.source_batch.is_some(),
        )
    }

    // Process one scheduled transfer on the active contact.
    fn transfer(
        &mut self,
        frame: &[u8],
        wire: &[u8],
        custodial: bool,
        batchable: bool,
    ) -> io::Result<Step> {
        let sent = self.send_wire(frame, wire);
        if sent.as_ref().is_err_and(contact_deferred) {
            // No bytes sent. Leave the durable retry but do not wait for a CCS.
            if custodial {
                self.feedback.outstanding.pop();
            }
            return Ok(Step::Drain);
        }
        sent?;
        count_transfer(&EGRESS_TOTALS, wire.len());
        if custodial {
            self.feedback.acknowledged(frame);
        } else {
            self.store.release_local(frame)?;
            count_forwarded();
        }
        if self.rolling.is_none() {
            self.offered.push(frame[..16].try_into().unwrap());
        }
        Ok(Step::Sent {
            batchable,
            custodial,
        })
    }

    // Check that the pending work can use this contact.
    fn compatible(&self, candidate: &[u8]) -> bool {
        let Some(wire) = candidate.get(16..) else {
            return false;
        };
        match self.source_batch {
            Some((local, dest)) => source_batch_destination(wire, local) == Some(dest),
            None => {
                transit_destination(wire, self.relay_node).is_some()
                    && custody_transfer(wire).is_ok_and(|ct| ct.is_some())
            }
        }
    }

    // Choose eligible work for the next dispatch.
    fn select(
        &self,
        scheduled: Option<&mut VecDeque<i64>>,
        now: u64,
    ) -> io::Result<Option<QueuedFrame>> {
        let plan = native_routes::active();
        if let Some(ids) = scheduled.filter(|q| self.rolling.is_none() || !q.is_empty()) {
            while let Some(seq) = ids.pop_front() {
                let candidate = match self.store.reserved_send(Some(seq)) {
                    Ok(None) => continue,
                    other => burst_candidate(other)?,
                };
                let Some(candidate) = candidate else { break };
                if self.rolling.is_some() || self.compatible(&candidate) {
                    return Ok(Some(candidate));
                }
            }
            return Ok(None);
        }
        burst_candidate(self.store.reserved_eligible(now, |candidate| {
            self.eligible(candidate, plan.as_deref(), now)
        }))
    }

    // Filter queued records against the active contact and existing offers.
    fn eligible(&self, candidate: &[u8], plan: Option<&native_routes::Routes>, now: u64) -> bool {
        if self.offered.iter().any(|id| candidate.starts_with(id))
            || self
                .feedback
                .outstanding
                .iter()
                .any(|o| candidate.starts_with(&o.id))
            || (self.rolling.is_none() && !self.compatible(candidate))
        {
            return false;
        }
        if let Some(t) = plan {
            !DispatchClaim::held(candidate)
                && planned_contact(t, self.store, candidate, now, self.key)
                    == Some(self.contact.trailing_zeros() as usize)
        } else {
            self.rolling.is_none()
                || self.alternate.is_some_and(|d| uses_alternate(candidate, d))
                    == (self.contact == ALTERNATE_CONTACT)
        }
    }

    // Check whether the contact is currently usable.
    fn live(&self, idle: Instant) -> io::Result<bool> {
        if let Some(w) = self.rolling {
            if w.stopping.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= self.renew(idle)? {
                if self.feedback.pending() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Check the active contact for new data or control events.
    fn poll(&mut self, room: bool, idle: &mut Instant) -> io::Result<bool> {
        let Some(probe) = self.probe else {
            return Ok(false);
        };
        let before = self.feedback.outstanding.len();
        if !self.session.buffered() {
            let phase = if room {
                "egress_idle"
            } else {
                "egress_window_full"
            };
            let remaining = self.renew(*idle)?.saturating_duration_since(Instant::now());
            match trace_tcpcl(phase, || wait_duplex(probe, remaining)) {
                Ok(false) => return Ok(true),
                Err(e) if before == 0 && e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok(false)
                }
                Err(e) => return Err(e),
                Ok(true) => {}
            }
        }
        self.receive("egress_wait_ccs")?;
        if self.feedback.outstanding.len() < before {
            *idle = Instant::now() + self.timeout;
        }
        Ok(true)
    }

    // Select the next eligible frame without duplicating an outstanding offer.
    fn next_candidate(&self, scheduled: Option<&mut VecDeque<i64>>) -> io::Result<Candidate> {
        let now = now_ms()?;
        let Some(next) = self.select(scheduled, now)? else {
            return Ok(Candidate::Idle);
        };
        if self.rolling.is_some() && !self.compatible(&next) {
            return Ok(Candidate::End);
        }
        if discard_expired(self.store, &next, now, self.report_node, None)? {
            return Ok(Candidate::Idle);
        }
        Ok(Candidate::Ready(next))
    }

    // Add eligible work while the negotiated window has capacity.
    fn refill(
        &mut self,
        mut scheduled: Option<&mut VecDeque<i64>>,
        batchable: bool,
        custodial: bool,
    ) -> io::Result<Option<QueuedFrame>> {
        let mut idle = Instant::now() + self.timeout;
        while self.live(idle)? {
            if self.send_reply()? {
                continue;
            }
            if !can_refill(
                batchable,
                custodial,
                self.feedback.refused,
                contact_open(self.contact),
            ) {
                break;
            }
            let room = self.rolling.map_or_else(
                || self.offered.len() < self.burst,
                |w| self.feedback.outstanding.len() < w.slots,
            );
            if room {
                match self.next_candidate(scheduled.as_deref_mut())? {
                    Candidate::Ready(frame) => return Ok(Some(frame)),
                    Candidate::End => break,
                    Candidate::Idle => {}
                }
            }
            if !self.poll(room, &mut idle)? {
                break;
            }
        }
        Ok(None)
    }

    // Drive the selected protocol operation until completion or error.
    fn run(
        &mut self,
        initial: impl AsRef<[u8]>,
        mut scheduled: Option<&mut VecDeque<i64>>,
    ) -> io::Result<()> {
        let mut first = Some(initial);
        let mut current: Option<QueuedFrame> = None;
        loop {
            let frame = current
                .as_deref()
                .or_else(|| first.as_ref().map(AsRef::as_ref))
                .expect("scheduled frame");
            if !self.ready(frame.len())? {
                break;
            }
            match self.transmit(frame)? {
                Step::Retry => continue,
                Step::Drain => break,
                Step::Sent {
                    batchable,
                    custodial,
                } => {
                    // Free the sender slot before selecting another frame.
                    drop(first.take());
                    drop(current.take());
                    current = self.refill(scheduled.as_deref_mut(), batchable, custodial)?;
                    if current.is_none() {
                        break;
                    }
                }
            }
        }
        self.drain()
    }
}

/// Release ordinary traffic after TCPCL ACK and custodial traffic after matching CCS.
#[allow(clippy::too_many_arguments)] // Keep the existing transport call signature.
// Negotiate the expected peer, exchange the selected frame and honor custody before release.
pub(super) fn send_connected_frame(
    store: &Store,
    initial: impl AsRef<[u8]>,
    mut socket: std::net::TcpStream,
    timeout: Duration,
    local_node: &str,
    expected_peer: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
    burst: usize,
    report_node: Option<u64>,
    contact: u32,
    scheduled: Option<&mut std::collections::VecDeque<i64>>,
    rolling: Option<&RollingWindow>,
) -> std::io::Result<()> {
    // A fixed batch shares one deadline. Rolling sessions also enforce
    // a renewable idle budget and an absolute contact lifetime.
    socket.set_nodelay(true)?;
    let probe = rolling.map(|_| socket.try_clone()).transpose()?;
    // Winsock can keep a duplicated socket alive past the contact deadline.
    // Signal EOF even on early return, after the session releases its stream.
    #[cfg(windows)]
    struct EndContact<'a>(&'a std::net::TcpStream);
    #[cfg(windows)]
    impl Drop for EndContact<'_> {
        // Release owned resources when the value leaves scope.
        fn drop(&mut self) {
            let _ = self.0.shutdown(std::net::Shutdown::Write);
        }
    }
    #[cfg(windows)]
    let _end_contact = probe.as_ref().map(EndContact);
    let lifetime = rolling.map_or(timeout, |w| w.lifetime);
    let end = Instant::now() + lifetime;
    let exchange = Mutex::new(Instant::now() + timeout);
    let socket = bpsec_bplib_rust::connection::DeadlineStream::new(&mut socket, lifetime)?
        .with_exchange_deadline(&exchange);
    let limit = Budget::node()?.wire_limit(RustBpNode_TcpclBundleLimit());
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: u64::from(limit.min(65536)),
        transfer_mru: u64::from(limit),
        node_id: local_node.to_owned(),
    };
    let (session, peer) = trace_tcpcl("egress_negotiate", || {
        bpsec_bplib_rust::tcpcl_tls::negotiate_session(
            socket,
            true,
            &local,
            tcpcl_tls_context()?.as_ref(),
        )
    })?;
    if peer.node_id != expected_peer {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected TCPCL peer identity",
        ));
    }
    let relay_node = configured_transit(
        initial
            .as_ref()
            .get(16..)
            .ok_or(io::ErrorKind::InvalidData)?,
    )?;
    // Keep active sources on the original destination and service.
    let alternate = if rolling.is_some() && native_routes::active().is_none() {
        alternate_peer()?.map(|a| a.destination)
    } else {
        None
    };
    let source_batch = if batch_allowed(
        relay_node.is_some(),
        rolling.is_some(),
        scheduled.is_some(),
        burst > 1,
    ) {
        tcpcl_admin_eid(local_node).ok().and_then(|local| {
            source_batch_destination(initial.as_ref().get(16..)?, local).map(|dest| (local, dest))
        })
    } else {
        None
    };

    let mut state = Contact {
        store,
        session,
        local,
        peer,
        duplex: DuplexInbox::with_budget(Budget::node()?),
        id: 0,
        contact,
        key,
        end,
        timeout,
        exchange: &exchange,
        probe: probe.as_ref(),
        rolling,
        burst,
        report_node,
        source_batch,
        relay_node,
        alternate,
        feedback: Feedback::default(),
        offered: Vec::new(),
        claims: Vec::new(),
        writer_retries: 0,
    };
    state.run(initial, scheduled)
}

#[cfg(test)]
#[path = "../../tests/support/mcdc.rs"]
mod mcdc;

// [TCP11] Demonstrate independent effects on contact eligibility and writer backoff.
#[test]
fn mcdc_contact_decisions() {
    mcdc::observe("batch_allowed", batch_allowed, &[3, 4, 5, 6, 7]);
    mcdc::observe("retry_allowed", retry_allowed, &[12]);
    mcdc::observe("can_refill", can_refill, &[13]);
    mcdc::observe("can_start", can_start, &[12, 13, 15]);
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
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"sample",
        }
    }
    // [T513] Gate rolling contact claims on availability and pending state and bound reply backlog.
    #[test]
    fn rolling_contact_claims_and_feedback() {
        cases(
            "transmission::flight_checks::rolling_contact_claims_and_feedback",
            &[("control", ""), ("route", "ROUTING_TABLE=routes")],
            |case| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let (_other, _) = listener.accept().unwrap();
                let timeout = Duration::from_secs(10);
                let end = Instant::now() + timeout;
                let exchange = Mutex::new(end);
                let rolling = RollingWindow::parse(Some(4), Some(5000), Default::default())
                    .unwrap()
                    .unwrap();
                let store = Store::open(":memory:".as_ref()).unwrap();
                let init = |node_id: &str| SessionInit {
                    node_id: node_id.into(),
                    segment_mru: 4096,
                    transfer_mru: 4096,
                    keepalive_seconds: 0,
                };
                let mut c = Contact {
                    store: &store,
                    session: Session::Plain(DeadlineStream::new(&mut tcp, timeout).unwrap()),
                    local: init("ipn:10.0"),
                    peer: init("ipn:20.0"),
                    duplex: DuplexInbox::default(),
                    id: 0,
                    contact: 1,
                    key: None,
                    end,
                    timeout,
                    exchange: &exchange,
                    probe: None,
                    rolling: Some(&rolling),
                    burst: 4,
                    report_node: None,
                    source_batch: None,
                    relay_node: Some(50),
                    alternate: None,
                    feedback: Feedback::default(),
                    offered: vec![],
                    claims: vec![],
                    writer_retries: 0,
                };
                let now = now_ms().unwrap();
                let mut bundle = sample();
                bundle.creation_time_ms = now;
                let frame = incoming_frame(&bundle.encode_with_custody(1, 2, Ipn(10, 0)));
                RustBpNode_SetContacts(1);
                if case == "route" {
                    std::fs::write("routes", "ipn:20.0 127.0.0.1:39001 transit 50").unwrap();
                    native_routes::load().unwrap();
                    let plan = native_routes::active().unwrap();
                    assert!(c.eligible(&frame, Some(&plan), now));
                    c.contact = 2;
                    assert!(!c.claim(&frame, now, frame.len() - 16).unwrap());
                    c.contact = 1;
                    assert!(!c.claim(&frame, now, frame.len() - 16).unwrap());
                    store.accept(&frame).unwrap();
                    RustBpNode_SetContacts(0);
                    assert!(!c.claim(&frame, now, frame.len() - 16).unwrap());
                    RustBpNode_SetContacts(1);
                    assert!(c.claim(&frame, now, frame.len() - 16).unwrap());
                    assert!(!c.eligible(&frame, Some(&plan), now));
                    c.claims.clear();
                    c.contact = 2;
                    assert!(!c.eligible(&frame, Some(&plan), now));
                    assert!(matches!(c.transmit(&frame).unwrap(), Step::Drain));
                    return;
                }
                assert!(c.eligible(&frame, None, now));
                c.contact = ALTERNATE_CONTACT;
                assert!(!c.eligible(&frame, None, now));
                c.contact = 1;
                c.offered.push(frame[..16].try_into().unwrap());
                assert!(!c.eligible(&frame, None, now));
                c.offered.clear();
                store.accept(&incoming_frame(&bundle.encode())).unwrap();
                let mut schedule = VecDeque::from([1]);
                assert!(matches!(
                    c.next_candidate(Some(&mut schedule)).unwrap(),
                    Candidate::End
                ));
                assert!(matches!(
                    c.next_candidate(Some(&mut schedule)).unwrap(),
                    Candidate::End
                ));
                let expired = incoming_frame(&sample().encode_with_custody(1, 2, Ipn(10, 0)));
                store.accept(&expired).unwrap();
                schedule.push_back(2);
                assert!(matches!(
                    c.next_candidate(Some(&mut schedule)).unwrap(),
                    Candidate::Idle
                ));
                assert!(!store.is_pending(&expired).unwrap());
                let past = Instant::now() - Duration::from_secs(1);
                assert!(!c.live(past).unwrap());
                c.feedback.replies = VecDeque::from(vec![vec![0]; 8]);
                assert!(c.feedback.pending());
                assert!(c
                    .feedback
                    .commit(&store, "ipn:10.0", "ipn:20.0", &[0])
                    .is_err());
                assert_eq!(c.live(past).unwrap_err().kind(), io::ErrorKind::TimedOut);
                c.feedback.replies.clear();
                assert!(c.ready(1).unwrap());
                c.end = past;
                assert!(!c.ready(1).unwrap());
                RustBpNode_SetContacts(0);
                assert_eq!(c.ready(1).unwrap_err().kind(), io::ErrorKind::Interrupted);
                RustBpNode_SetContacts(1);
                rolling.stopping.store(true, Ordering::Release);
                assert_eq!(c.ready(1).unwrap_err().kind(), io::ErrorKind::Interrupted);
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
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"sample",
        }
    }
    // [T523] Bound retries against pending state and deadlines and drain reverse control replies in order.
    #[test]
    fn writer_pressure_and_reverse_replies() {
        cases(
            "transmission::mission_checks::writer_pressure_and_reverse_replies",
            &[("pressure", "")],
            |_| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let probe = tcp.try_clone().unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                let timeout = Duration::from_secs(10);
                let end = Instant::now() + timeout;
                let exchange = Mutex::new(end);
                let rolling = RollingWindow::parse(Some(4), Some(5000), Default::default())
                    .unwrap()
                    .unwrap();
                let store = Store::open(":memory:".as_ref()).unwrap();
                let init = |node_id: &str| SessionInit {
                    node_id: node_id.into(),
                    segment_mru: 4096,
                    transfer_mru: 4096,
                    keepalive_seconds: 0,
                };
                let mut c = Contact {
                    store: &store,
                    session: Session::Plain(DeadlineStream::new(&mut tcp, timeout).unwrap()),
                    local: init("ipn:10.0"),
                    peer: init("ipn:20.0"),
                    duplex: DuplexInbox::default(),
                    id: 0,
                    contact: 1,
                    key: None,
                    end,
                    timeout,
                    exchange: &exchange,
                    probe: Some(&probe),
                    rolling: Some(&rolling),
                    burst: 4,
                    report_node: None,
                    source_batch: None,
                    relay_node: Some(50),
                    alternate: None,
                    feedback: Feedback::default(),
                    offered: vec![],
                    claims: vec![],
                    writer_retries: 0,
                };
                let now = now_ms().unwrap();
                let mut bundle = sample();
                bundle.creation_time_ms = now;
                let frame = incoming_frame(&bundle.encode_with_custody(1, 2, Ipn(10, 0)));
                RustBpNode_SetContacts(1);

                let transfer = custody_transfer(&frame[16..]).unwrap().unwrap();
                let image = EgressImage {
                    subject: std::borrow::Cow::Borrowed(&frame[16..]),
                    apply_bcb: false,
                    custody: Some(transfer),
                    transit: Some(50),
                };

                let wrong = EgressImage {
                    custody: Some(bpsec_bplib_rust::custody::CustodyTransfer {
                        admin: Ipn(77, 0),
                        ..transfer
                    }),
                    ..image
                };
                assert!(c.arm(&frame, &wrong, now, None).is_err());
                assert!(matches!(c.busy(&frame, false).unwrap(), Step::Drain));
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                let offer = CustodyOffer {
                    started: Instant::now(),
                    claim: None,
                    id: frame[..16].try_into().unwrap(),
                    digest: bpsec_crypto::sha256(&frame),
                    transfer,
                    destination: bundle.destination,
                    acknowledged: false,
                    accepted: false,
                };
                c.feedback.outstanding.push(offer);
                assert!(!c.eligible(&frame, None, now));
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                store.accept(&frame).unwrap();
                c.feedback.refused = true;
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                c.feedback.refused = false;
                c.feedback.replies.push_back(vec![1]);
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                c.feedback.replies.clear();
                for expected in 1..=2 {
                    assert!(matches!(c.busy(&frame, true).unwrap(), Step::Retry));
                    assert_eq!(c.writer_retries, expected);
                }
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                c.writer_retries = 0;
                c.end = Instant::now();
                assert!(matches!(c.busy(&frame, true).unwrap(), Step::Drain));
                assert!(c.refill(None, false, false).is_err());
                c.feedback.outstanding.clear();
                assert!(c.refill(None, false, false).unwrap().is_none());
                c.end = end;
                let local = init("ipn:20.0");
                let reader = std::thread::spawn(move || {
                    let mut io = DeadlineStream::new(&mut peer, timeout).unwrap();
                    for expected in [b"reply".as_slice(), b"second"] {
                        let (_, wire) =
                            bpsec_bplib_rust::tcpcl::receive_bundle(&mut io, &local, 4096).unwrap();
                        assert_eq!(wire, expected);
                    }
                });
                c.feedback.replies.push_back(b"reply".to_vec());
                c.drain().unwrap();
                c.feedback.replies.push_back(b"second".to_vec());
                assert!(c.refill(None, false, false).unwrap().is_none());
                assert_eq!(c.id, 2);
                assert!(!c.feedback.pending());
                reader.join().unwrap();
                RustBpNode_SetContacts(0);
                for custodial in [true, false] {
                    assert!(matches!(
                        c.transfer(&frame, &frame[16..], custodial, false).unwrap(),
                        Step::Drain
                    ));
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
    // [T591] Preserve pending offers across writer contention, clockless rebuild, wrong route, reset and reverse traffic.
    #[test]
    fn interrupted_offers_and_first_write_checks() {
        crate::assurance::cases(
            "transmission::resilience_checks::interrupted_offers_and_first_write_checks",
            &[
                ("age", ""),
                ("busy", ""),
                ("reverse", ""),
                ("eof", ""),
                ("reset", ""),
                ("wrong-lane", "ROUTING_TABLE=routes"),
                ("right-lane", "ROUTING_TABLE=routes"),
            ],
            |mode| {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let probe = tcp.try_clone().unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                let timeout = Duration::from_secs(10);
                let end = Instant::now() + timeout;
                let exchange = Mutex::new(end);
                let rolling = RollingWindow::parse(Some(4), Some(5000), Default::default())
                    .unwrap()
                    .unwrap();
                let store = Store::open("queue.db".as_ref()).unwrap();
                let init = |node_id: &str| SessionInit {
                    node_id: node_id.into(),
                    segment_mru: 4096,
                    transfer_mru: 4096,
                    keepalive_seconds: 0,
                };
                let mut c = Contact {
                    store: &store,
                    session: Session::Plain(DeadlineStream::new(&mut tcp, timeout).unwrap()),
                    local: init("ipn:10.0"),
                    peer: init("ipn:20.0"),
                    duplex: DuplexInbox::default(),
                    id: 0,
                    contact: 1,
                    key: None,
                    end,
                    timeout,
                    exchange: &exchange,
                    probe: Some(&probe),
                    rolling: Some(&rolling),
                    burst: 4,
                    report_node: None,
                    source_batch: None,
                    relay_node: None,
                    alternate: None,
                    feedback: Feedback::default(),
                    offered: vec![],
                    claims: vec![],
                    writer_retries: 0,
                };
                let now = now_ms().unwrap();
                let sample = |n| {
                    incoming_frame(
                        &Bundle {
                            source: Ipn(10, 1),
                            destination: Ipn(50, 1),
                            report_to: Some(Ipn(10, 0)),
                            creation_time_ms: now,
                            sequence: n,
                            lifetime_ms: 60000,
                            payload: b"science",
                        }
                        .encode_with_custody(1, n, Ipn(10, 0)),
                    )
                };
                let frame = sample(1);
                store.accept(&frame).unwrap();
                let image = egress_image(&store, &frame, now, None).unwrap();
                RustBpNode_SetContacts(3);
                match mode {
                    "age" => {
                        let data = Bundle {
                            source: Ipn(10, 1),
                            destination: Ipn(50, 1),
                            report_to: Some(Ipn(0, 0)),
                            creation_time_ms: 0,
                            sequence: 2,
                            lifetime_ms: 60000,
                            payload: b"clockless",
                        };
                        let mut plain = data.encode_with_custody_crc32c(
                            bpsec_bplib_rust::custody::CustodyTransfer {
                                admin: Ipn(10, 0),
                                sequence_id: 1,
                                sequence_number: 2,
                            },
                        );
                        let index = plain.windows(3).position(|w| w == [0x86, 13, 2]).unwrap();
                        plain.splice(index..index, [0x85, 7, 3, 0, 0, 0x41, 13]);
                        let aged = incoming_frame(&plain);
                        store.accept(&aged).unwrap();
                        let built = egress_image(&store, &aged, now + 100, None).unwrap();
                        assert!(matches!(built.subject, std::borrow::Cow::Owned(_)));
                        assert!(built.custody.is_some());
                        RustBpNode_SetContacts(0);
                        assert!(matches!(c.transmit(&aged), Ok(Step::Drain)));
                        assert!(store.is_pending(&aged).unwrap());
                        assert!(c.feedback.outstanding.is_empty());
                    }
                    "busy" => {
                        let writer = rusqlite::Connection::open("queue.db").unwrap();
                        let other = sample(2);
                        store.accept(&other).unwrap();
                        let second = egress_image(&store, &other, now, None).unwrap();
                        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
                        assert_eq!(
                            c.arm(&frame, &image, now, None).err().unwrap().kind(),
                            io::ErrorKind::WouldBlock
                        );
                        assert!(c.feedback.outstanding.is_empty());
                        writer.execute_batch("ROLLBACK").unwrap();
                        assert!(c.arm(&frame, &image, now, None).unwrap().is_none());
                        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
                        assert!(matches!(
                            c.arm(&other, &second, now, None),
                            Ok(Some(Step::Drain))
                        ));
                        writer.execute_batch("ROLLBACK").unwrap();
                        let bad = EgressImage {
                            subject: std::borrow::Cow::Borrowed(&[0]),
                            ..second
                        };
                        assert_ne!(
                            c.arm(&other, &bad, now, None).err().unwrap().kind(),
                            io::ErrorKind::WouldBlock
                        );
                        assert_eq!(c.feedback.outstanding.len(), 1);
                        assert!(store.is_pending(&other).unwrap());
                    }
                    "reverse" => {
                        std::io::Write::write_all(&mut peer, &[0xff]).unwrap();
                        peer.shutdown(std::net::Shutdown::Write).unwrap();
                        assert!(c.busy(&frame, true).is_err());
                        assert_eq!(c.writer_retries, 0);
                    }
                    "eof" | "reset" => {
                        if mode == "reset" {
                            socket2::SockRef::from(&peer)
                                .set_linger(Some(Duration::ZERO))
                                .unwrap();
                        }
                        drop(peer);
                        let result = c.poll(true, &mut (Instant::now() + timeout));
                        if mode == "eof" {
                            assert!(matches!(result, Ok(false)));
                        } else {
                            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
                        }
                    }
                    _ => {
                        std::fs::write("routes", "ipn:20.0 127.0.0.1:39001 transit 50").unwrap();
                        native_routes::load().unwrap();
                        if mode == "wrong-lane" {
                            c.contact = 2;
                        } else {
                            peer.shutdown(std::net::Shutdown::Write).unwrap();
                        }
                        assert!(c.send_wire(&frame, &image.subject).is_err());
                        peer.set_nonblocking(true).unwrap();
                        let read = peer.peek(&mut [0]);
                        if mode == "wrong-lane" {
                            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                        } else {
                            assert_eq!(read.unwrap(), 1);
                        }
                    }
                }
                assert!(store.is_pending(&frame).unwrap());
            },
        );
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
    use bpsec_bplib_rust::tcpcl_tls::{credentials, negotiate_session};
    use std::path::Path;

    /// Issue short-lived endpoint certificates in the test child's private directory.
    fn issue() {
        let run = |cmd: &str| {
            let result = std::process::Command::new("openssl")
                .args(cmd.split_whitespace())
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        run("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=Fixture -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.crt");
        for node in [10, 20] {
            run(&format!("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=node{node} -keyout {node}.key -out leaf.csr"));
            std::fs::write("leaf.ext",format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth,serverAuth,1.3.6.1.5.5.7.3.35\nsubjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5:ipn:{node}.0\n")).unwrap();
            run(&format!("x509 -req -days 1 -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -extfile leaf.ext -out {node}.crt"));
        }
    }

    /// Process pending TLS plaintext immediately in both the writer retry and idle paths.
    /// Neither invalid control byte may release the accepted source frame.
    #[test]
    fn pending_plaintext_precedes_socket_wait() {
        crate::assurance::cases(
            "transmission::contact_checks::pending_plaintext_precedes_socket_wait",
            &[("poll", ""), ("writer", "")],
            |mode| {
                issue();
                let keys = |id| {
                    credentials(
                        Path::new("ca.crt"),
                        Path::new(&format!("{id}.crt")),
                        Path::new(&format!("{id}.key")),
                    )
                    .unwrap()
                };

                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let probe = tcp.try_clone().unwrap();
                let (mut peer, _) = listener.accept().unwrap();
                let timeout = Duration::from_secs(10);
                let end = Instant::now() + timeout;
                let exchange = Mutex::new(end);
                let rolling = RollingWindow::parse(Some(4), Some(5000), Default::default())
                    .unwrap()
                    .unwrap();
                let store = Store::open("queue.db".as_ref()).unwrap();
                let init = |node_id: &str| SessionInit {
                    node_id: node_id.into(),
                    segment_mru: 4096,
                    transfer_mru: 4096,
                    keepalive_seconds: 0,
                };

                let (hold, release) = std::sync::mpsc::channel::<()>();
                let server = std::thread::spawn(move || {
                    let io = DeadlineStream::new(&mut peer, timeout).unwrap();
                    let (mut tls, other) =
                        negotiate_session(io, false, &init("ipn:20.0"), Some(&keys(20))).unwrap();
                    assert_eq!(other.node_id, "ipn:10.0");
                    std::io::Write::write_all(tls.stream(), &[42, 0xff]).unwrap();
                    let _ = release.recv_timeout(timeout);
                });
                let socket = DeadlineStream::new(&mut tcp, timeout).unwrap();
                let (mut session, other) =
                    negotiate_session(socket, true, &init("ipn:10.0"), Some(&keys(10))).unwrap();
                assert_eq!(other.node_id, "ipn:20.0");
                let mut marker = [0];
                std::io::Read::read_exact(session.stream(), &mut marker).unwrap();
                assert_eq!(marker, [42]);
                assert!(session.buffered());
                let mut c = Contact {
                    store: &store,
                    session,
                    local: init("ipn:10.0"),
                    peer: init("ipn:20.0"),
                    duplex: DuplexInbox::default(),
                    id: 0,
                    contact: 1,
                    key: None,
                    end,
                    timeout,
                    exchange: &exchange,
                    probe: Some(&probe),
                    rolling: Some(&rolling),
                    burst: 4,
                    report_node: None,
                    source_batch: None,
                    relay_node: None,
                    alternate: None,
                    feedback: Feedback::default(),
                    offered: vec![],
                    claims: vec![],
                    writer_retries: 0,
                };

                let now = now_ms().unwrap();
                let frame = incoming_frame(
                    &Bundle {
                        source: Ipn(10, 1),
                        destination: Ipn(50, 1),
                        report_to: Some(Ipn(10, 0)),
                        creation_time_ms: now,
                        sequence: 1,
                        lifetime_ms: 60000,
                        payload: b"pending",
                    }
                    .encode_with_custody(1, 1, Ipn(10, 0)),
                );
                store.accept(&frame).unwrap();
                RustBpNode_SetContacts(1);
                if mode == "poll" {
                    assert!(c.poll(false, &mut (Instant::now() + timeout)).is_err());
                } else {
                    assert!(c.busy(&frame, true).is_err());
                }
                assert!(!c.session.buffered());
                assert!(store.is_pending(&frame).unwrap());
                drop(hold);
                server.join().unwrap();
            },
        );
    }
}
