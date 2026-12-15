//! Protected direct BP/EPP on a managed duplex contact (CCSDS 734.20-O-1
//! B2.1.6). Data flows toward the MOC. A distinct BIB key on each hop
//! authorizes the return CCS. A packet write never retires an offer.
//! The keyless relay requires a trusted data link for upstream admission.
use super::*;
use bpsec_bplib_rust::{
    bib::{add_payload_bib_with_scope, verify_payload_bib_with_scope, IntegrityScope},
    bpsec,
    custody::CustodyTransfer,
    epp::{Channel, MAX_BUNDLE},
};
use std::{env, io, io::Read, net::SocketAddrV4, path::Path};

/// One configured pair per process. The optional intermediate node owns
/// two separate channels and no payload decryption material.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Source,
    Relay,
    Destination,
}

/// Administrative neighbors and application endpoints for one active role.
struct Plan {
    role: Role,
    source: Ipn,
    dest: Ipn,
    local: Ipn,
    upstream: Option<Ipn>,
    downstream: Option<Ipn>,
}

/// Require explicit deployment choices. Never guess a key, role or neighbor.
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "incompatible protected EPP configuration or bundle",
    )
}

/// Validate reciprocal static endpoints before starting either worker.
fn address(name: &str) -> io::Result<SocketAddrV4> {
    env::var(name)
        .ok()
        .and_then(|s| s.parse::<SocketAddrV4>().ok())
        .filter(|a| {
            a.port() != 0
                && !a.ip().is_unspecified()
                && !a.ip().is_multicast()
                && !a.ip().is_broadcast()
        })
        .ok_or_else(invalid)
}

impl Plan {
    /// Bind IPN service 1 data to service 0 custody identities. At each
    /// endpoint the relay ID identifies the adjacent custodian. At a
    /// relay it identifies this node, which forwards to the destination.
    fn read() -> io::Result<Self> {
        let (source, dest) = lunar_pair()?.endpoints();
        let origin = Ipn(source.0, 0);
        let end = Ipn(dest.0, 0);
        let relay = configured_node("RUST_BPNODE_EPP_RELAY_NODE")?.map(|n| Ipn(n, 0));
        if relay == Some(origin) || relay == Some(end) {
            return Err(invalid());
        }
        // A relay may be preceded by another relay. Pin that immediate
        // custodian separately from the end-to-end BCB source.
        let previous = configured_node("RUST_BPNODE_EPP_UPSTREAM_NODE")?.map(|n| Ipn(n, 0));
        if previous.is_some() && (previous == relay || previous == Some(end)) {
            return Err(invalid());
        }
        let (role, local, upstream, downstream) = match env::var("RUST_BPNODE_EPP_ROLE").as_deref()
        {
            Ok("source") => (Role::Source, origin, None, Some(relay.unwrap_or(end))),
            Ok("relay") => (
                Role::Relay,
                relay.ok_or_else(invalid)?,
                Some(previous.unwrap_or(origin)),
                Some(end),
            ),
            Ok("destination") => (Role::Destination, end, Some(relay.unwrap_or(origin)), None),
            _ => return Err(invalid()),
        };
        if previous.is_some() && role != Role::Relay {
            return Err(invalid());
        }
        Ok(Self {
            role,
            source,
            dest,
            local,
            upstream,
            downstream,
        })
    }

    /// Enforce the application pair even at a keyless relay. The C
    /// source uses its administrative EID as Report-to and may supply
    /// Bundle Age instead of wall time. Only incoming links accept this form.
    fn check(&self, b: &Bundle<'_>) -> io::Result<()> {
        if b.source != self.source
            || b.destination != self.dest
            || (self.role == Role::Source && b.creation_time_ms == 0)
            || b.lifetime_ms == 0
            || (b.report_to != Ipn(0, 0)
                && !(self.role != Role::Source && b.report_to == Ipn(self.source.0, 0)))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Destination applications never forward. Sources and relays must name
/// the selected MOC as the final destination, even across a table update.
pub(super) fn route_matches(local: u64, destination: u64) -> bool {
    Plan::read().is_ok_and(|p| {
        p.local.0 == local && (p.role == Role::Destination || p.dest.0 == destination)
    })
}

/// Reject cross-transport settings and missing or surplus role-specific
/// parameters. No plaintext fallback is permitted for incomplete profiles.
pub(super) fn validate() -> io::Result<()> {
    let p = Plan::read()?;
    let local = address("RUST_BPNODE_LISTEN")?;
    let peer = address("RUST_BPNODE_PEER")?;
    if env::var("RUST_BPNODE_EPP").as_deref() != Ok("1")
        || local == peer
        || legacy_ccs()?.is_some()
        || expiration_report_node()?.is_some()
        || [
            "LTP_ENGINE_ID",
            "LTP_PEER_ID",
            "LTP_PEER_IP",
            "ACCEPT_LOCAL_CUSTODY",
            "ACCEPT_TRANSIT_CUSTODY",
            "TRANSIT_DUPLEX_CCS",
            "TRANSIT_RETRY_BCB_KEY_FILE",
            "TCPCL_BCB_KEY_FILE",
            "TCPCL_IN_BCB_KEY_FILE",
            "ROUTING_TABLE",
            "RELAY_NODE",
            "ALT_RELAY_NODE",
        ]
        .iter()
        .any(|name| env::var_os(format!("RUST_BPNODE_{name}")).is_some())
    {
        return Err(invalid());
    }
    for (name, needed) in [
        ("UPSTREAM_LISTEN", p.role == Role::Relay),
        ("UPSTREAM_PEER", p.role == Role::Relay),
        ("BCB_KEY_FILE", p.role != Role::Relay),
        ("UPSTREAM_BIB_KEY_FILE", p.upstream.is_some()),
        ("DOWNSTREAM_BIB_KEY_FILE", p.downstream.is_some()),
    ] {
        if env::var_os(format!("RUST_BPNODE_EPP_{name}")).is_some() != needed {
            return Err(invalid());
        }
    }
    if p.role == Role::Relay {
        let a = address("RUST_BPNODE_EPP_UPSTREAM_LISTEN")?;
        let b = address("RUST_BPNODE_EPP_UPSTREAM_PEER")?;
        if a == b || [a, b].iter().any(|v| *v == local || *v == peer) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Load exact-length binary keys at worker startup without logging paths
/// or bytes. HMAC and AES use separate files and different sizes.
fn key<const N: usize>(name: &str) -> io::Result<[u8; N]> {
    let mut file = std::fs::File::open(env::var_os(name).ok_or_else(invalid)?)?;
    let mut bytes = [0u8; N];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Create the source CT block with the durable cFE bundle sequence.
/// Check the encrypted size before inserting. Reserve room on a relay
/// route for three potentially wider CBOR integers and a block length.
pub(super) fn admit(store: &Store, b: &Bundle<'_>) -> io::Result<()> {
    let p = Plan::read()?;
    p.check(b)?;
    if p.role != Role::Source || b.payload.len() > MAX_BUNDLE {
        return Err(invalid());
    }
    let _lease = Budget::node()?.reserve(3 * (b.payload.len() + 256))?;
    let wire = b.encode_with_custody_crc32c(CustodyTransfer {
        admin: p.local,
        sequence_id: 1,
        sequence_number: b.sequence,
    });
    let margin = if p.downstream == Some(Ipn(p.dest.0, 0)) {
        0
    } else {
        32
    };
    if bpsec::protected_len_for_pair(&wire, lunar_pair()?).map_err(io::Error::other)? + margin
        > MAX_BUNDLE
    {
        return Err(invalid());
    }
    store.accept(&incoming_frame(&wire))
}

/// Offer one eligible frame. Pin exact source ciphertext and peer authority
/// atomically before the datagram is visible. A relay forwards opaque BCB
/// bytes with its own custody ID and applies BP forwarding updates once.
fn offer(
    store: &Store,
    link: &Channel,
    p: &Plan,
    secret: Option<&[u8; 32]>,
    now: u64,
    retry: u64,
) -> io::Result<bool> {
    if !contact_open(PRIMARY_CONTACT) {
        return Ok(false);
    }
    let Some(frame) = store
        .reserved_eligible(now, |_| true)
        .map_err(io::Error::other)?
    else {
        return Ok(false);
    };
    if discard_expired(store, &frame, now, None, None)? {
        return Ok(false);
    }
    let wire = &frame[16..];
    let transfer = bpsec::custody_transfer(wire)
        .map_err(io::Error::other)?
        .ok_or_else(invalid)?;
    if transfer.admin != p.local {
        return Err(invalid());
    }
    let image = match (p.role, secret) {
        (Role::Source, Some(k)) => {
            let b = Bundle::decode_legacy_lab(wire).map_err(io::Error::other)?;
            p.check(&b)?;
            protected_source_image(store, &frame, wire, k, true)?
        }
        (Role::Relay, None) => {
            p.check(&bpsec::protected_custody_metadata(wire).map_err(io::Error::other)?)?;
            transit_wire(store, &frame, now, p.dest.0)?
        }
        _ => return Err(invalid()),
    };
    if image.len() > MAX_BUNDLE {
        return Err(invalid());
    }
    // A command or schedule transition may have closed the contact
    // during BCB processing. Leave the frame eligible if it did.
    if !contact_open(PRIMARY_CONTACT) {
        return Ok(false);
    }
    let peer = format!("ipn:{}.0", p.downstream.ok_or_else(invalid)?.0);
    if !store.arm_transmission(
        &frame,
        Some(&peer),
        now,
        now.saturating_add(retry),
        Duration::from_millis(100),
        secret.map(|_| image.as_slice()),
    )? {
        return Ok(false);
    }
    link.send(&image)?;
    count_transfer(&EGRESS_TOTALS, image.len());
    Ok(true)
}

/// Schedule independent data egress. Return signals are produced directly
/// by the receiving worker after a durable commit, including duplicate offers.
pub(super) fn sender(workers: &mut Workers, store: Store, pacing: Duration) -> io::Result<()> {
    let plan = Plan::read()?;
    if plan.role == Role::Destination {
        return Ok(());
    }
    let link = native_packet::channel()?;
    let secret = (plan.role == Role::Source)
        .then(|| key::<32>("RUST_BPNODE_EPP_BCB_KEY_FILE"))
        .transpose()?;
    let retry = custody_retry_ms()?;
    workers.start("bpnode-epp-offer".into(), move |stop| {
        let mut seen = 0;
        let mut idle = Duration::ZERO;
        while events::SEND.wait(&stop, &mut seen, pacing, idle) {
            let Some(now) = dtn_now_ms() else {
                idle = events::RESYNC;
                continue;
            };
            let result = offer(&store, &link, &plan, secret.as_ref(), now, retry);
            idle = if matches!(result, Ok(true)) {
                Duration::ZERO
            } else {
                events::dispatch_delay(&store, now)
            };
            note_forward(result);
        }
    })
}

/// Commit the protected relay handoff or verify AES-GCM and durably enqueue
/// local plaintext. Only return a CCS after these operations succeed.
fn accept(
    store: &Store,
    p: &Plan,
    secret: Option<&[u8; 32]>,
    wire: &[u8],
    now: u64,
) -> io::Result<Vec<u8>> {
    let previous = p.upstream.ok_or_else(invalid)?;
    let b = bpsec::protected_custody_metadata(wire).map_err(io::Error::other)?;
    p.check(&b)?;
    let transfer = bpsec::custody_transfer(wire)
        .map_err(io::Error::other)?
        .ok_or_else(invalid)?;
    // Zero is not an epoch. A clockless offer must carry a usable
    // Bundle Age. The shared transit transaction also charges residence.
    let age = if b.creation_time_ms == 0 {
        bpsec::bundle_age_ms(wire)
            .map_err(io::Error::other)?
            .ok_or_else(invalid)?
    } else {
        now.saturating_sub(b.creation_time_ms)
    };
    if transfer.admin != previous || age > b.lifetime_ms {
        return Err(invalid());
    }
    match (p.role, secret) {
        (Role::Relay, None) => {
            stage_bounded_transit(store, wire, p.local, previous, now, true, None, MAX_BUNDLE)?
                .ok_or_else(invalid)
        }
        (Role::Destination, Some(k)) => {
            let opened = bpsec::unprotect_for_pair_delivery(k, wire, lunar_pair()?)
                .map_err(io::Error::other)?;
            let mut reply = None;
            stage_custody_reply(store, &opened, p.local, transfer, now, Some(&mut reply))?;
            reply.ok_or_else(invalid)
        }
        _ => Err(invalid()),
    }
}

/// Require the provisioned neighbor's full-scope HMAC before decoding
/// a CCS. The durable peer association, current lifetime, endpoint pair
/// and accepted sequence range are additional release prerequisites.
fn signal(store: &Store, p: &Plan, mac: &[u8; 64], wire: &[u8], now: u64) -> io::Result<()> {
    let peer = p.downstream.ok_or_else(invalid)?;
    let ccs = verify_payload_bib_with_scope(wire, mac, peer, IntegrityScope::FULL)
        .map_err(io::Error::other)?;
    apply_transit_ccs(store, &ccs, p.local, peer, p.dest.0, now)?;
    events::SEND.notify();
    Ok(())
}

/// Bind the primary link once. A relay has a second, independent upstream
/// socket. Alternate polls so a stream of offers cannot starve releases.
/// No queue lock or transaction spans a socket operation.
pub(super) fn receiver(pacing: Duration) -> io::Result<Ingress> {
    let p = Plan::read()?;
    let primary = native_packet::channel()?;
    let upstream = if p.role == Role::Relay {
        Some(Channel::open(
            address("RUST_BPNODE_EPP_UPSTREAM_LISTEN")?,
            address("RUST_BPNODE_EPP_UPSTREAM_PEER")?,
        )?)
    } else {
        None
    };
    let up = p
        .upstream
        .map(|_| key::<64>("RUST_BPNODE_EPP_UPSTREAM_BIB_KEY_FILE"))
        .transpose()?;
    let down = p
        .downstream
        .map(|_| key::<64>("RUST_BPNODE_EPP_DOWNSTREAM_BIB_KEY_FILE"))
        .transpose()?;
    if up.is_some() && up == down {
        return Err(invalid());
    }
    let secret = (p.role == Role::Destination)
        .then(|| key::<32>("RUST_BPNODE_EPP_BCB_KEY_FILE"))
        .transpose()?;
    let inbox = Store::open(Path::new(INBOX)).map_err(io::Error::other)?;
    let output = Store::open(Path::new("rust-bpnode.db")).map_err(io::Error::other)?;
    let mut workers = Workers::default();
    workers.start("bpnode-epp-in".into(), move |stop| {
        let mut buf = Box::new([0; MAX_BUNDLE + 9]);
        while wait_for_worker_cycle(&stop, pacing.max(Duration::from_millis(1))) {
            let Some(now) = dtn_now_ms() else { continue };
            if let Some(mac) = &down {
                if let Err(e) = primary.poll(&mut buf, |wire| {
                    let _lease = Budget::node()?.reserve(3 * wire.len() + 512)?;
                    let result = signal(&output, &p, mac, wire, now);
                    record_ingress(wire.len(), result.is_ok());
                    result
                }) {
                    eprintln!("EPP custody response: {e}")
                }
            }
            if let Some(mac) = &up {
                let channel = upstream.as_ref().unwrap_or(&primary);
                if let Err(e) = channel.poll(&mut buf, |wire| {
                    let _lease = Budget::node()?.reserve(5 * wire.len() + 2048)?;
                    let result = accept(&inbox, &p, secret.as_ref(), wire, now);
                    record_ingress(wire.len(), result.is_ok());
                    let reply =
                        add_payload_bib_with_scope(&result?, mac, p.local, IntegrityScope::FULL)
                            .map_err(io::Error::other)?;
                    channel.send(&reply)?;
                    count_transfer(&EGRESS_TOTALS, reply.len());
                    Ok(())
                }) {
                    eprintln!("EPP custody offer: {e}")
                }
            }
        }
    })?;
    Ok(Ingress {
        _workers: workers,
        delivery: Default::default(),
    })
}

#[cfg(test)]
#[path = "secure_epp_tests.rs"]
mod tests;
