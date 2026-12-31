// SPDX-License-Identifier: Apache-2.0
//! Protected direct BP/EPP or segmented LTP (raw UDP or EPI 1) on a
//! managed duplex contact. Data flows toward the MOC. A distinct BIB key on each hop
//! authorizes the return CCS. A packet write never retires an offer.
//! The keyless relay requires a trusted data link for upstream admission.
use super::native_packet::{Inbound, Outbound};
use super::*;
#[cfg(feature = "epp")]
use bpsec_bplib_rust::epp::Channel;
#[cfg(not(feature = "ltp"))]
use bpsec_bplib_rust::epp::MAX_BUNDLE;
#[cfg(feature = "ltp")]
use bpsec_bplib_rust::ltp;
#[cfg(feature = "ltp")]
use bpsec_bplib_rust::ltp::MAX_BLOCK as MAX_BUNDLE;
use bpsec_bplib_rust::{
    bib::{add_payload_bib_with_scope, verify_payload_bib_with_scope, IntegrityScope},
    bpsec,
    custody::CustodyTransfer,
};
use std::{env, io, net::SocketAddrV4, path::Path};

/// One configured pair per process. The optional intermediate node owns
/// two separate channels and no payload decryption material.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Source,
    Relay,
    Destination,
}

/// Administrative neighbors and application endpoints for one active role.
#[derive(Clone, Copy)]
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
        "incompatible protected packet configuration or bundle",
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

/// The role selects the security namespace. EPP=1 with an LTP role
/// means encapsulated LTP (EPI 1), never direct BP (EPI 4).
fn reliable() -> bool {
    env::var_os("RUST_BPNODE_LTP_ROLE").is_some()
}

/// Look up only the active profile's keys and neighboring identities.
fn setting(suffix: &str) -> String {
    let prefix = if reliable() { "LTP" } else { "EPP" };
    format!("RUST_BPNODE_{prefix}_{suffix}")
}

/// Bound pending signed responses separately from the one in transmission.
/// Only protected LTP nodes with an upstream neighbor create this channel.
#[cfg(feature = "ltp")]
fn reply_capacity(role: Role) -> io::Result<usize> {
    let name = "RUST_BPNODE_LTP_REPLY_QUEUE";
    let Some(value) = env::var_os(name) else {
        return Ok(64);
    };
    value
        .to_str()
        .filter(|s| role != Role::Source && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=1024).contains(n))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "RUST_BPNODE_LTP_REPLY_QUEUE requires 1..=1024 on a destination or relay",
            )
        })
}

/// Resolve the local and remote LTP engines independently of the IPN EIDs.
/// The relay's second induct filters the preceding engine and its source IP.
#[cfg(feature = "ltp")]
fn engines(relay: bool) -> io::Result<(u64, u64, Option<u64>)> {
    let local = configured_node("RUST_BPNODE_LTP_ENGINE_ID")?.ok_or_else(invalid)?;
    let remote = configured_node("RUST_BPNODE_LTP_PEER_ID")?.ok_or_else(invalid)?;
    let previous = configured_node("RUST_BPNODE_LTP_UPSTREAM_PEER_ID")?;
    let ip = env::var("RUST_BPNODE_LTP_PEER_IP")
        .ok()
        .and_then(|v| v.parse::<std::net::Ipv4Addr>().ok())
        .ok_or_else(invalid)?;
    if remote == local
        || previous.is_some() != relay
        || previous.is_some_and(|v| v == local || v == remote)
        || ip != *address("RUST_BPNODE_PEER")?.ip()
    {
        return Err(invalid());
    }
    Ok((local, remote, previous))
}

impl Plan {
    /// Bind IPN service 1 data to service 0 custody identities. At each
    /// endpoint the relay ID identifies the adjacent custodian. At a
    /// relay it identifies this node. The next custodian may be another relay.
    fn read() -> io::Result<Self> {
        let (source, dest) = endpoint_pair()?.endpoints();
        let origin = Ipn(source.0, 0);
        let end = Ipn(dest.0, 0);
        let read_neighbors = || {
            let relay = configured_node(&setting("RELAY_NODE"))?.map(|n| Ipn(n, 0));
            if relay == Some(origin) || relay == Some(end) {
                return Err(invalid());
            }
            // A relay may be preceded by another relay. Pin that immediate
            // custodian separately from the end-to-end BCB source.
            let previous = configured_node(&setting("UPSTREAM_NODE"))?.map(|n| Ipn(n, 0));
            if previous.is_some() && (previous == relay || previous == Some(end)) {
                return Err(invalid());
            }
            // Only the immediate successor may authenticate custody acceptance.
            // Keep the end-to-end destination separate from this hop identity.
            let next = configured_node("RUST_BPNODE_LTP_DOWNSTREAM_NODE")?.map(|n| Ipn(n, 0));
            if let Some(n) = next {
                if !reliable() || n == origin || Some(n) == relay || Some(n) == previous {
                    return Err(invalid());
                }
            }
            Ok::<_, io::Error>((relay, previous, next))
        };
        let (relay, previous, next) = read_neighbors()?;
        let (role, local, upstream, downstream) = match env::var(setting("ROLE")).as_deref() {
            Ok("source") => (Role::Source, origin, None, Some(relay.unwrap_or(end))),
            Ok("relay") => (
                Role::Relay,
                relay.ok_or_else(invalid)?,
                Some(previous.unwrap_or(origin)),
                Some(next.unwrap_or(end)),
            ),
            Ok("destination") => (Role::Destination, end, Some(relay.unwrap_or(origin)), None),
            _ => return Err(invalid()),
        };
        profile_compat::validate_route(
            relay,
            role == Role::Relay,
            upstream == Some(origin) && downstream == Some(end),
        )?;
        if (previous.is_some() || next.is_some()) && role != Role::Relay {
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
        {
            return Err(invalid());
        }
        // Check report authority separately from the role-specific clock rule.
        if b.report_to != Some(Ipn(0, 0))
            && !(self.role != Role::Source && b.report_to == Some(Ipn(self.source.0, 0)))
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
    profile_compat::log_selection(p.local.0, p.source.0, p.dest.0);
    let validate_transport = || {
        source_limits(p.role)?;
        let local = address("RUST_BPNODE_LISTEN")?;
        let peer = address("RUST_BPNODE_PEER")?;
        if reliable() {
            #[cfg(not(feature = "ltp"))]
            return Err(invalid());
            #[cfg(feature = "ltp")]
            {
                engines(p.role == Role::Relay)?;
                reply_capacity(p.role)?;
                ReplyPolicy::read(p.role)?;
                handoff_interval(p.role == Role::Relay)?;
                release_wait(p.role == Role::Relay)?;
                refused_interval(p.role)?;
                native_packet::ltp_options()?;
            }
        } else if (!spp_requested() && env::var("RUST_BPNODE_EPP").as_deref() != Ok("1"))
            || ["ENGINE_ID", "PEER_ID", "PEER_IP"]
                .iter()
                .any(|n| env::var_os(format!("RUST_BPNODE_LTP_{n}")).is_some())
        {
            return Err(invalid());
        }
        Ok::<_, io::Error>((local, peer))
    };
    let (local, peer) = validate_transport()?;
    if local == peer
        || legacy_ccs()?.is_some()
        || expiration_report_node()?.is_some()
        || [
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
    let validate_role = || {
        for (name, needed) in [
            ("UPSTREAM_LISTEN", p.role == Role::Relay),
            ("UPSTREAM_PEER", p.role == Role::Relay),
            ("BCB_KEY_FILE", p.role != Role::Relay),
            ("UPSTREAM_BIB_KEY_FILE", p.upstream.is_some()),
            ("DOWNSTREAM_BIB_KEY_FILE", p.downstream.is_some()),
        ] {
            if env::var_os(setting(name)).is_some() != needed {
                return Err(invalid());
            }
        }
        if p.role == Role::Relay {
            let a = address(&setting("UPSTREAM_LISTEN"))?;
            let b = address(&setting("UPSTREAM_PEER"))?;
            if a == b || [a, b].iter().any(|v| *v == local || *v == peer) {
                return Err(invalid());
            }
        }
        Ok::<_, io::Error>(())
    };
    validate_role()?;
    Ok(())
}

/// Load exact-length binary keys at worker startup without logging paths
/// or bytes. HMAC and AES use separate files and different sizes.
fn key(name: &str, usage: bpsec_crypto::Usage) -> io::Result<bpsec_crypto::KeyHandle> {
    bpsec_crypto::SoftwareCryptoProvider::load(env::var_os(name).ok_or_else(invalid)?, usage)
        .map_err(io::Error::other)
}

use super::writer_queue::WriteQueue;

static OUTBOX_WRITES: WriteQueue = WriteQueue::new();

static INBOX_WRITES: WriteQueue = WriteQueue::new();

/// Bound coalescing to short intervals on automatic protected LTP relays.
/// An explicit worker sleep or short custody retry keeps the previous cadence.
#[cfg(feature = "ltp")]
pub(super) fn handoff_interval(relay: bool) -> io::Result<Duration> {
    let value = env::var_os("RUST_BPNODE_LTP_HANDOFF_MS");
    if !relay || env::var_os("BPNODE_WORKER_SLEEP_MS").is_some() || custody_retry_ms()? < 1000 {
        return if value.is_some() {
            Err(invalid())
        } else {
            Ok(Duration::ZERO)
        };
    }
    let Some(value) = value else {
        return Ok(Duration::from_millis(24));
    };
    let ms = value
        .to_str()
        .and_then(parse_worker_sleep)
        .filter(|d| *d <= Duration::from_millis(50))
        .ok_or_else(invalid)?;
    Ok(ms)
}

/// A connected UDP refusal is evidence about this peer, not just one
/// bundle. Limit fresh offers while the peer is unavailable. Preserve
/// explicit pacing and the schedule of short retries and delayed links.
#[cfg(feature = "ltp")]
fn refused_interval(role: Role) -> io::Result<Duration> {
    let value = env::var_os("RUST_BPNODE_LTP_REFUSED_MS");
    if role != Role::Relay
        || env::var_os("BPNODE_WORKER_SLEEP_MS").is_some()
        || custody_retry_ms()? < 1000
        || native_packet::ltp_options()?.one_way_ms != 0
    {
        return if value.is_some() {
            Err(invalid())
        } else {
            Ok(Duration::ZERO)
        };
    }
    let Some(value) = value else {
        return Ok(Duration::from_millis(100));
    };
    value
        .to_str()
        .and_then(parse_worker_sleep)
        .filter(|d| *d <= Duration::from_millis(250))
        .ok_or_else(invalid)
}

/// Apply the floor to the next sender cycle only. An arrival can wake
/// an idle worker, but cannot make a refused peer ready. Keep the error
/// intact for logging and leave every durable retry deadline untouched.
fn pace_refusal(
    result: io::Result<()>,
    interval: Duration,
    delay: &mut Duration,
) -> io::Result<()> {
    if matches!(&result, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused) {
        *delay = (*delay).max(interval);
    }
    result
}

/// Limit how long a dedicated receiver may wait for the next offer.
/// Restrict pairing to the same short-path profile as the independent
/// relay workers. Zero disables the extra wait.
#[cfg(feature = "ltp")]
fn release_wait(relay: bool) -> io::Result<Duration> {
    release_wait_for(relay, cfg!(unix))
}

/// A host without the wait facility may never accept an explicit pairing delay.
#[cfg(feature = "ltp")]
fn release_wait_for(relay: bool, supported: bool) -> io::Result<Duration> {
    let value = env::var_os("RUST_BPNODE_LTP_RELEASE_WAIT_US");
    if !supported
        || !relay
        || handoff_interval(relay)?.is_zero()
        || native_packet::ltp_options()?.one_way_ms != 0
    {
        return if value.is_some() {
            Err(invalid())
        } else {
            Ok(Duration::ZERO)
        };
    }
    let Some(value) = value else {
        return Ok(Duration::from_micros(500));
    };
    value
        .to_str()
        .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|&n| n <= 1000)
        .map(Duration::from_micros)
        .ok_or_else(invalid)
}

/// Coordinate authenticated delivery with local retirement on the same
/// inbox. No turn covers decryption or application publication.
pub(super) fn destination_write<T>(write: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let _turn = (env::var("RUST_BPNODE_LTP_ROLE").as_deref() == Ok("destination"))
        .then(|| INBOX_WRITES.enter(Duration::from_secs(10)))
        .transpose()?;
    write()
}

/// Coalesce when either automatic pacing or the build policy requests it.
fn batch_handoffs(automatic: bool, configured: bool) -> bool {
    automatic || configured
}

/// The owner commits to the outbox, then retires the inbox copy. Give
/// each database its own turn so unrelated commits can still overlap.
pub(super) fn relay_handoff(
    input: &Store,
    output: &Store,
    batch: bool,
) -> io::Result<(bool, bool)> {
    let wait = Duration::from_secs(10);
    let (count, limited) = input.handoff_pass(
        output,
        batch_handoffs(batch, cfg!(feature = "handoff-batching")),
        || OUTBOX_WRITES.enter(wait),
        || INBOX_WRITES.enter(wait),
    )?;
    Ok((count != 0, limited))
}

/// Reuse a connection only within a running source generation. Do not hold
/// the worker lifecycle lock across a write. Discard a failed connection.
fn with_admission(
    slot: &Mutex<Option<Store>>,
    path: &Path,
    insert: impl FnOnce(&Store) -> io::Result<u64>,
) -> io::Result<u64> {
    let mut slot = slot.lock().map_err(|_| invalid())?;
    if slot.is_none() {
        *slot = Some(Store::open(path).map_err(io::Error::other)?);
    }
    // Direct EPP and LTP both arm on the same outbox as admission.
    // Queue before inserting so a bounded offer never races our fsync.
    let _turn = OUTBOX_WRITES.enter(Duration::from_secs(10))?;
    let result = insert(slot.as_ref().ok_or_else(invalid)?);
    if result.is_err() {
        *slot = None;
    }
    result
}

/// One borrowed application record in a protected LTP source group.
#[repr(C)]
pub struct SourceAdu {
    pub data: *const u8,
    pub len: usize,
}

/// Admit a ready group in one FULL transaction. No partial success, no
/// waiting for additional records. Existing single ADU calls are unchanged.
///
/// # Safety
/// The caller supplies an aligned array of count descriptors and readable
/// immutable payloads for this synchronous call. No pointers are retained.
#[no_mangle]
pub unsafe extern "C" fn RustBpNode_AdmitGroup(
    records: *const SourceAdu,
    count: usize,
    source: u64,
    destination: u64,
) -> bool {
    if records.is_null() || !(1..=64).contains(&count) || !reliable() {
        return false;
    }
    let Some(creation_time_ms) = dtn_now_ms() else {
        return false;
    };
    if !matches!(expiration_report_node(), Ok(None) | Ok(Some(0))) {
        return false;
    }
    let lifetime_ms = match env::var("RUST_BPNODE_ADU_LIFETIME_MS") {
        Ok(raw) => match raw.parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => return false,
        },
        Err(env::VarError::NotPresent) => 300_000,
        Err(_) => return false,
    };
    let Ok(_lease) =
        Budget::node().and_then(|b| b.reserve(count * std::mem::size_of::<Bundle<'_>>()))
    else {
        return false;
    };
    let mut bundles = Vec::with_capacity(count);
    // SAFETY: descriptors and payloads remain borrowed only until commit.
    for adu in unsafe { std::slice::from_raw_parts(records, count) } {
        if adu.data.is_null() || !(1..=65536).contains(&adu.len) {
            return false;
        }
        bundles.push(Bundle {
            source: Ipn(source, 1),
            destination: Ipn(destination, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms,
            lifetime_ms,
            sequence: 0,
            // SAFETY: each descriptor names a live input buffer.
            payload: unsafe { std::slice::from_raw_parts(adu.data, adu.len) },
        });
    }
    if admit_group(&mut bundles).is_err() {
        return false;
    }
    events::SEND.notify();
    true
}

/// Source limits are independent of signed reply collection at the next hop.
fn source_limits(role: Role) -> io::Result<(usize, usize)> {
    let parse = |name: &str, max: usize, default: usize| {
        let Some(raw) = env::var_os(name) else {
            return Ok(default);
        };
        raw.to_str()
            .filter(|s| reliable() && role == Role::Source && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(invalid)
    };
    Ok((
        parse("RUST_BPNODE_SQL_ADMIT_GROUP", 64, 1)?,
        parse("RUST_BPNODE_SQL_RELEASE_GROUP", 32, 32)?,
    ))
}

/// Synchronous single-record callers never wait for other producers.
pub(super) fn admit(b: &mut Bundle<'_>) -> io::Result<u64> {
    let sequence = admit_group(std::slice::from_mut(b))?;
    b.sequence = sequence;
    Ok(sequence)
}

/// Only locally originated bundles are grouped. Incoming custody admission
/// still commits before a positive transport report or signed response.
fn admit_group(bundles: &mut [Bundle<'_>]) -> io::Result<u64> {
    let p = Plan::read()?;
    let (limit, _) = source_limits(p.role)?;
    if p.role != Role::Source || bundles.is_empty() || bundles.len() > limit {
        return Err(invalid());
    }
    let mut largest = 0;
    for b in bundles.iter() {
        p.check(b)?;
        if b.payload.is_empty() || b.payload.len() > MAX_BUNDLE {
            return Err(invalid());
        }
        largest = largest.max(b.payload.len());
    }
    // The caller owns input slices. Only one encoded frame lives at a time.
    let _lease = Budget::node()?.reserve(3 * (largest + 256))?;
    let pair = endpoint_pair()?;
    let insert = |store: &Store| {
        store.accept_sequenced_group(bundles.len(), |i, sequence| {
            let b = &mut bundles[i];
            b.sequence = sequence;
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
            if bpsec::protected_len_for_pair(&wire, pair).map_err(io::Error::other)? + margin
                > MAX_BUNDLE
            {
                return Err(invalid());
            }
            Ok(incoming_frame(&wire))
        })
    };
    let slot = if reliable() {
        EGRESS
            .lock()
            .map_err(|_| invalid())?
            .as_ref()
            .and_then(|w| w.admission.clone())
    } else {
        None
    };
    // Before startup and for direct EPP, keep the per-call connection.
    let local = Mutex::new(None);
    with_admission(
        slot.as_deref().unwrap_or(&local),
        Path::new("rust-bpnode.db"),
        insert,
    )
}

/// One verified response per egress generation. The receiver retains its
/// existing memory reservation until the writer confirms a durable commit
/// or gives the response back. The sender never waits for a response.
#[derive(Default)]
pub(super) struct RelayRelease {
    wait: Duration,
    state: Mutex<ReleaseState>,
    changed: std::sync::Condvar,
}

// Track custody releases awaiting authenticated processing.
#[derive(Default)]
enum ReleaseState {
    #[default]
    Idle,
    Pending {
        ccs: Vec<u8>,
        local: Ipn,
        peer: Ipn,
        dest: Ipn,
    },
    Committed,
}

impl RelayRelease {
    /// Wait without a database turn. If the sender already owns the slot at
    /// timeout, reacquiring the mutex waits for its definitive transaction
    /// result. Never tell LTP that the CCS succeeded on a mere handoff.
    fn submit(&self, ccs: Vec<u8>, p: &Plan) -> io::Result<Option<Vec<u8>>> {
        let mut state = self.state.lock().map_err(|_| invalid())?;
        if !matches!(*state, ReleaseState::Idle) {
            return Ok(Some(ccs));
        }
        *state = ReleaseState::Pending {
            ccs,
            local: p.local,
            peer: p.downstream.ok_or_else(invalid)?,
            dest: p.dest,
        };
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, self.wait, |s| {
                matches!(s, ReleaseState::Pending { .. })
            })
            .map_err(|_| invalid())?;
        match std::mem::take(&mut *state) {
            ReleaseState::Committed => Ok(None),
            ReleaseState::Pending { ccs, .. } => Ok(Some(ccs)),
            ReleaseState::Idle => Err(invalid()),
        }
    }

    /// Called under the outbox writer turn. Recheck the neighbor, scope
    /// and signal lifetime after waiting. Invalid input takes the original
    /// receive path so it cannot block an unrelated transmission.
    fn try_pair(
        &self,
        p: &Plan,
        now: u64,
        arm: impl FnOnce(&mut dyn FnMut(&[u8]) -> bool) -> io::Result<bool>,
    ) -> io::Result<Option<bool>> {
        let mut state = self.state.lock().map_err(|_| invalid())?;
        let ReleaseState::Pending {
            ccs,
            local,
            peer,
            dest,
        } = &*state
        else {
            return Ok(None);
        };
        if *local != p.local || Some(*peer) != p.downstream || *dest != p.dest {
            return Ok(None);
        }
        let Ok(mut matches) = transit_ccs_match(ccs, *local, *peer, dest.0.into(), now) else {
            return Ok(None);
        };
        let committed = arm(&mut matches)?;
        if committed {
            *state = ReleaseState::Committed;
            self.changed.notify_one();
        }
        Ok(Some(committed))
    }
}

/// Offer one eligible frame. Pin exact source ciphertext and peer authority
/// atomically before the datagram is visible. A relay forwards opaque BCB
/// bytes with its own custody ID and applies BP forwarding updates once.
fn offer(
    store: &Store,
    transmit: impl FnMut(&[u8]) -> io::Result<()>,
    p: &Plan,
    secret: Option<&bpsec_crypto::KeyHandle>,
    now: u64,
    retry: u64,
    release: Option<&RelayRelease>,
) -> io::Result<bool> {
    let Some(frame) = eligible_offer(store, now)? else {
        return Ok(false);
    };
    let source_image = prepare_offer(store, &frame, p, secret)?;
    offer_with_clock(
        store,
        transmit,
        p,
        (frame, source_image),
        retry,
        release,
        dtn_now_ms,
    )
}

/// Skip closed contacts and already expired work before doing expensive protection.
/// The receipt time is only provisional until the outbox writer turn.
fn eligible_offer(
    store: &Store,
    now: u64,
) -> io::Result<Option<bpsec_bplib_rust::host_custody::QueuedFrame>> {
    if !contact_open(PRIMARY_CONTACT) {
        return Ok(None);
    }
    let Some(frame) = store.first_eligible(now).map_err(io::Error::other)? else {
        return Ok(None);
    };
    if discard_expired(store, &frame, now, None, None)? {
        return Ok(None);
    }
    Ok(Some(frame))
}

/// Check local custody and policy before joining the writer queue. Protect source
/// data here, but defer the opaque relay image until its residence time is final.
fn prepare_offer(
    store: &Store,
    frame: &[u8],
    p: &Plan,
    secret: Option<&bpsec_crypto::KeyHandle>,
) -> io::Result<Option<Vec<u8>>> {
    let wire = &frame[16..];
    let transfer = bpsec::custody_transfer(wire)
        .map_err(io::Error::other)?
        .ok_or_else(invalid)?;
    if transfer.admin != p.local {
        return Err(invalid());
    }
    match (p.role, secret) {
        (Role::Source, Some(k)) => {
            let b = Bundle::decode_legacy_lab(wire).map_err(io::Error::other)?;
            p.check(&b)?;
            protected_source_image(store, frame, wire, k, true).map(Some)
        }
        (Role::Relay, None) => {
            p.check(&bpsec::protected_custody_metadata(wire).map_err(io::Error::other)?)?;
            Ok(None)
        }
        _ => Err(invalid()),
    }
}

/// Arm a previously selected offer. The validated source image, if present,
/// is the exact ciphertext to pin. Selection and protection run outside the
/// bounded writer turn. Revalidate the durable age and contact inside it.
fn offer_with_clock(
    store: &Store,
    mut transmit: impl FnMut(&[u8]) -> io::Result<()>,
    p: &Plan,
    (frame, source_image): (bpsec_bplib_rust::host_custody::QueuedFrame, Option<Vec<u8>>),
    retry: u64,
    release: Option<&RelayRelease>,
    clock: impl FnOnce() -> Option<u64>,
) -> io::Result<bool> {
    let pin = source_image.is_some();
    #[cfg(all(test, feature = "epp"))]
    tests::before_arm();
    let budget = Duration::from_millis(100);
    let started = Instant::now();
    let turn = OUTBOX_WRITES.enter(budget)?;
    // A delayed handoff can lower receipt_times.dtn_ms without advancing
    // the clock. Re-read age even in the same tick, before arming custody.
    let now = clock().ok_or_else(invalid)?;
    if discard_expired(store, &frame, now, None, None)? {
        return Ok(false);
    }
    let image = match source_image {
        Some(image) => image,
        None => transit_wire(store, &frame, now, p.dest.0)?,
    };
    if image.len() > MAX_BUNDLE {
        return Err(invalid());
    }
    // A command or schedule transition may have closed the contact
    // during BCB processing. Leave the frame eligible if it did.
    if !contact_open(PRIMARY_CONTACT) {
        return Ok(false);
    }
    let arm_offer = || {
        let peer = format!("ipn:{}.0", p.downstream.ok_or_else(invalid)?.0);
        let remaining = || {
            budget
                .checked_sub(started.elapsed())
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
        };
        let due = now.saturating_add(retry);
        let paired = if let Some(slot) = release {
            slot.try_pair(p, now, |matches| {
                store.arm_relay_and_release(&frame, &peer, now, due, remaining()?, matches)
            })?
        } else {
            None
        };
        let armed = match paired {
            Some(result) => result,
            None => store.arm_transmission(
                &frame,
                Some(&peer),
                now,
                due,
                remaining()?,
                pin.then_some(image.as_slice()),
            )?,
        };
        Ok::<_, io::Error>(armed)
    };
    let armed = arm_offer()?;
    if !armed {
        return Ok(false);
    }
    drop(turn);
    // A link report confirms only transport admission. Keep the frame,
    // protected image and peer association until a verified CCS or expiry.
    transmit(&image)?;
    count_transfer(&EGRESS_TOTALS, image.len());
    Ok(true)
}

/// One managed source per process. The sender publishes each prefix on
/// completion or when a verified signal arrives, whichever comes first.
/// A crash loses this volatile list, never the durable retry or ciphertext.
type Dispatch = ([u8; 16], [u8; 32], u64);
// Record outstanding transmissions so later responses can be correlated.
#[derive(Default)]
pub(super) struct Dispatches(Mutex<Vec<Dispatch>>);

impl Dispatches {
    /// The sender never waits on storage from inside the LTP callback. If
    /// publication fails the pinned rows remain retryable instead of granting
    /// authority to an unconfirmed peer.
    fn publish(&self, store: &Store, peer: &str) -> io::Result<()> {
        let sent = std::mem::take(&mut *self.0.lock().map_err(|_| invalid())?);
        store.publish_ltp(peer, &sent)
    }
}

type Completion = mpsc::Receiver<io::Result<()>>;
// Keep per-session state until the contact completes or fails.
struct Session {
    image: Vec<u8>,
    dispatch: Dispatch,
    done: mpsc::Sender<io::Result<()>>,
}

/// One outduct per slot. Only the source thread stages offers, and it drains
/// every completion before staging another group. Dropping the senders wakes
/// idle workers. Workers::drop interrupts active sessions through their gates.
fn session_pool(
    workers: &mut Workers,
    plan: &Plan,
    width: usize,
) -> io::Result<Vec<mpsc::SyncSender<Session>>> {
    let mut slots = Vec::new();
    if width > 1 {
        for i in 0..width {
            let mut link = data_link(plan)?;
            let dispatched = workers.dispatches.clone().ok_or_else(invalid)?;
            let (tx, rx) = mpsc::sync_channel::<Session>(0);
            workers.start(format!("ltp-session-{i}"), move |stop| {
                let mut stopping = false;
                while let Ok(job) = rx.recv() {
                    let result = link.submit_started(&job.image, &stop, &mut stopping, || {
                        dispatched
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(job.dispatch);
                    });
                    let _ = job.done.send(result);
                    if stopping {
                        break;
                    }
                }
            })?;
            slots.push(tx);
        }
    }
    Ok(slots)
}

// Resolve the maximum concurrent outbound session count.
fn tx_width(value: Option<&std::ffi::OsStr>) -> io::Result<usize> {
    let Some(value) = value else { return Ok(1) };
    value
        .to_str()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|n| (1..=8).contains(n))
        .ok_or_else(invalid)
}

/// Optional rate for protected bundle bytes offered by a pipelined
/// source. The contact scheduler still accounts for transport overhead.
fn tx_rate(value: Option<&std::ffi::OsStr>, width: usize) -> io::Result<Option<u64>> {
    let Some(value) = value else { return Ok(None) };
    let bps = value
        .to_str()
        .filter(|s| width > 1 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    Ok(Some(bps))
}

// Estimate the time required to send the bytes at the configured link rate.
fn serialization_time(bytes: usize, bps: u64) -> Duration {
    // Images are bounded by MAX_BUNDLE. Round up to avoid rate overshoot.
    Duration::from_nanos((bytes as u64 * 8_000_000_000).div_ceil(bps))
}

/// Wait on the offer worker's shutdown channel, never on a transport
/// worker or under the database write turn. Do not hold up a due retry.
struct LaunchPacer<'a> {
    rate: u64,
    stop: &'a mpsc::Receiver<()>,
    stopped: bool,
}

impl LaunchPacer<'_> {
    // Wait until the scheduled work can proceed.
    fn wait(&mut self, delay: Duration, remaining: Duration) -> bool {
        if delay >= remaining {
            return false;
        }
        self.stopped = !matches!(
            self.stop.recv_timeout(delay),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        !self.stopped
    }
}

// Group source records for bounded pipelined admission.
struct SourceBurst<'a> {
    store: &'a Store,
    plan: &'a Plan,
    dispatched: &'a Dispatches,
    secret: &'a bpsec_crypto::KeyHandle,
    retry: u64,
}

impl SourceBurst<'_> {
    /// Only first offers can share a commit. A retry uses the original
    /// single-offer path, including ciphertext authentication.
    fn send(
        &self,
        now: u64,
        limit: usize,
        mut pacer: Option<&mut LaunchPacer<'_>>,
        mut transmit: impl FnMut(&[u8], Dispatch) -> io::Result<Option<Completion>>,
    ) -> io::Result<usize> {
        if !contact_open(PRIMARY_CONTACT) {
            return Ok(0);
        }
        let frames = self
            .store
            .ltp_prefix(now, limit)
            .map_err(io::Error::other)?;
        if frames.len() < 2 {
            return Ok(0);
        }
        let eligible_images = || {
            let mut images = Vec::new();
            for frame in &frames {
                if self.store.protected_retry(frame)?.is_some() {
                    break;
                }
                let wire = &frame[16..];
                let Ok(Some(ct)) = bpsec::custody_transfer(wire) else {
                    break;
                };
                let Ok(b) = Bundle::decode_legacy_lab(wire) else {
                    break;
                };
                if ct.admin != self.plan.local
                    || self.plan.check(&b).is_err()
                    || !matches!(lifetime(self.store, frame, &b, now)?, Lifetime::Current)
                {
                    break;
                }
                let image = protected_source_image(self.store, frame, wire, self.secret, false)?;
                if image.len() > MAX_BUNDLE {
                    break;
                }
                images.push(image);
            }
            Ok::<_, io::Error>(images)
        };
        let images = eligible_images()?;
        if images.len() < 2 {
            return Ok(0);
        }
        let peer = format!("ipn:{}.0", self.plan.downstream.ok_or_else(invalid)?.0);
        let group: Vec<_> = frames
            .iter()
            .zip(&images)
            .map(|(f, w)| (f.as_ref(), w.as_slice()))
            .collect();
        // An interrupted publication can leave only the current prefix.
        // Never carry a stale notification into another burst.
        self.dispatched.0.lock().map_err(|_| invalid())?.clear();
        let stage_window = || -> io::Result<Option<u64>> {
            #[cfg(all(test, feature = "epp"))]
            tests::before_arm();
            let start = Instant::now();
            let budget = Duration::from_millis(100);
            let turn = OUTBOX_WRITES.enter(budget)?;
            let armed = dtn_now_ms().ok_or_else(invalid)?;
            let due = armed.saturating_add(self.retry);
            if !contact_open(PRIMARY_CONTACT)
                || !self.store.stage_ltp(
                    &group,
                    &peer,
                    armed,
                    due,
                    budget
                        .checked_sub(start.elapsed())
                        .ok_or(io::ErrorKind::WouldBlock)?,
                )?
            {
                return Ok(None);
            }
            drop(turn);
            Ok(Some(due))
        };
        let Some(due) = stage_window()? else {
            return Ok(0);
        };
        let mut pending = Vec::new();
        let mut result = (|| {
            let mut count = 0;
            let mut gap = Duration::ZERO;
            for (frame, wire) in group {
                if let Some(p) = pacer.as_deref_mut() {
                    let now = dtn_now_ms().ok_or_else(invalid)?;
                    if !p.wait(gap, Duration::from_millis(due.saturating_sub(now))) {
                        break;
                    }
                    gap = serialization_time(wire.len(), p.rate);
                }
                // Revalidate after pacing. The session timer starts only
                // inside the outduct after its checkpoint is submitted.
                let at = dtn_now_ms().ok_or_else(invalid)?;
                if at >= due
                    || !contact_open(PRIMARY_CONTACT)
                    || !self.store.staged_ltp_pending(frame, &peer, wire, due)?
                    || discard_expired(self.store, frame, at, None, None)?
                {
                    break;
                }
                let entry = (
                    frame[..16].try_into().unwrap(),
                    bpsec_crypto::sha256(frame),
                    at.saturating_add(self.retry),
                );
                if let Some(done) = transmit(wire, entry)? {
                    pending.push((wire.len(), done));
                } else {
                    count_transfer(&EGRESS_TOTALS, wire.len());
                    count_forwarded();
                }
                count += 1;
            }
            Ok(count)
        })();
        // Even if staging a later entry failed, every earlier session must
        // finish before its dispatch list can be published or reused.
        for (len, done) in pending {
            match done.recv().map_err(|_| invalid()).and_then(|r| r) {
                Ok(()) => {
                    count_transfer(&EGRESS_TOTALS, len);
                    count_forwarded();
                }
                Err(error) => result = Err(error),
            }
        }
        let _turn = OUTBOX_WRITES.enter(Duration::from_secs(10))?;
        self.dispatched.publish(self.store, &peer)?;
        result
    }
}

/// For a successful default LTP burst, charge work already done
/// against the pacing interval. Explicit per-offer sleeps remain absolute.
fn after_success(pacing: Duration, remaining: usize, burst_work: Option<Duration>) -> Duration {
    if remaining > 0 {
        Duration::ZERO
    } else {
        pacing.saturating_sub(burst_work.unwrap_or_default())
    }
}

/// Schedule independent data egress. Return signals are produced
/// after a durable commit, including for duplicate offers. An independent
/// LTP worker handles retransmission of responses on delayed contacts.
pub(super) fn sender(workers: &mut Workers, store: Store, pacing: Duration) -> io::Result<()> {
    let read_window = || {
        let plan = Plan::read()?;
        let width = tx_width(env::var_os("RUST_BPNODE_LTP_TX_WINDOW").as_deref())?;
        let rate = tx_rate(env::var_os("RUST_BPNODE_LTP_TX_BPS").as_deref(), width)?;
        if width > 1 && (plan.role != Role::Source || !reliable()) {
            return Err(invalid());
        }
        Ok::<_, io::Error>((plan, width, rate))
    };
    let (plan, width, rate) = read_window()?;
    if plan.role == Role::Destination {
        return Ok(());
    }
    if plan.role == Role::Source && reliable() {
        workers.admission = Some(Default::default());
    }
    let open_link = || {
        let link = data_link(&plan)?;
        let secret = (plan.role == Role::Source)
            .then(|| {
                key(
                    &setting("BCB_KEY_FILE"),
                    bpsec_crypto::Usage::Confidentiality,
                )
            })
            .transpose()?;
        let retry = custody_retry_ms()?;
        // Budget both the data and the independent signed CCS exchange on
        // a delayed path. An explicit operator setting retains precedence.
        #[cfg(feature = "ltp")]
        let retry = match &link {
            Outbound::Reliable(sender) if env::var_os("RUST_BPNODE_CUSTODY_RETRY_MS").is_none() => {
                let o = sender.options();
                retry.max(2 * u64::from(o.checkpoint_ms.max(o.report_ms)))
            }
            _ => retry,
        };
        Ok::<_, io::Error>((link, secret, retry))
    };
    let (mut link, secret, retry) = open_link()?;
    // Keep explicit mission pacing per offer. With the default schedule,
    // amortize one worker wake over a bounded run of successful LTP sessions.
    let mut configure_dispatch = || {
        let burst = reliable() && env::var_os("BPNODE_WORKER_SLEEP_MS").is_none();
        let grouped = grouped_source(burst, plan.role == Role::Source, retry >= 1000, {
            #[cfg(feature = "ltp")]
            {
                matches!(&link,Outbound::Reliable(sender) if sender.options().one_way_ms==0 || width > 1)
            }
            #[cfg(not(feature = "ltp"))]
            {
                false
            }
        });
        if width > 1 && !grouped {
            return Err(invalid());
        }
        if grouped {
            store.enable_ltp_staging().map_err(io::Error::other)?;
            workers.dispatches = Some(Default::default());
        }
        #[cfg(all(feature = "ltp", unix))]
        if reliable() && plan.role == Role::Relay {
            let wait = release_wait(true)?;
            if !wait.is_zero() {
                workers.relay_release = Some(std::sync::Arc::new(RelayRelease {
                    wait,
                    ..Default::default()
                }));
            }
        }
        #[cfg(feature = "ltp")]
        let refused = if reliable() {
            refused_interval(plan.role)?
        } else {
            Duration::ZERO
        };
        #[cfg(not(feature = "ltp"))]
        let refused = Duration::ZERO;
        Ok::<_, io::Error>((burst, refused))
    };
    let (burst, refused) = configure_dispatch()?;
    let release = workers.relay_release.clone();
    let slots = session_pool(workers, &plan, width)?;
    let window = workers.dispatches.clone();
    workers.start("bpnode-packet-offer".into(), move |stop| {
        let mut seen = 0;
        let mut idle = Duration::ZERO;
        let mut remaining = 0usize;
        let mut delay = pacing;
        let mut started = None;
        while events::SEND.wait(&stop, &mut seen, delay, idle) {
            delay = pacing;
            if remaining == 0 && burst {
                remaining = 8;
                started = Some(Instant::now());
            }
            remaining = remaining.saturating_sub(1);
            let Some(now) = dtn_now_ms() else {
                remaining = 0;
                idle = events::RESYNC;
                continue;
            };
            let mut stopping = false;
            if let Some((dispatched, key)) = window
                .as_ref()
                .zip(secret.as_ref())
                .filter(|_| remaining > 0)
            {
                let source = SourceBurst {
                    store: &store,
                    plan: &plan,
                    dispatched,
                    secret: key,
                    retry,
                };
                let mut available = slots.iter();
                let limit = if slots.is_empty() {
                    remaining + 1
                } else {
                    width.min(remaining + 1)
                };
                let mut pacer = rate.map(|rate| LaunchPacer {
                    rate,
                    stop: &stop,
                    stopped: false,
                });
                let result = source.send(now, limit, pacer.as_mut(), |bytes, entry| {
                    if !slots.is_empty() {
                        let (done, result) = mpsc::channel();
                        available
                            .next()
                            .ok_or_else(invalid)?
                            .send(Session {
                                image: bytes.to_vec(),
                                dispatch: entry,
                                done,
                            })
                            .map_err(|_| invalid())?;
                        return Ok(Some(result));
                    }
                    link.submit_started(bytes, &stop, &mut stopping, || {
                        dispatched
                            .0
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(entry);
                    })?;
                    Ok(None)
                });
                if stopping || pacer.is_some_and(|p| p.stopped) {
                    break;
                }
                match result {
                    Ok(0) => (),
                    Ok(n) => {
                        remaining -= n - 1;
                        delay = after_success(pacing, remaining, started.map(|t| t.elapsed()));
                        idle = Duration::ZERO;
                        continue;
                    }
                    Err(e) => {
                        remaining = 0;
                        idle = events::dispatch_delay(&store, now);
                        note_forward(Err(e));
                        continue;
                    }
                }
            }
            let result = offer(
                &store,
                |bytes| {
                    pace_refusal(
                        link.submit(bytes, &stop, &mut stopping),
                        refused,
                        &mut delay,
                    )
                },
                &plan,
                secret.as_ref(),
                now,
                retry,
                release.as_deref(),
            );
            if stopping {
                break;
            }
            idle = if matches!(result, Ok(true)) {
                delay = after_success(pacing, remaining, started.map(|t| t.elapsed()));
                Duration::ZERO
            } else {
                remaining = 0;
                if retry_relay(burst, plan.role == Role::Relay, matches!(result, Ok(false))) {
                    // Already idle. Let a handoff wake us without a second pacing floor.
                    delay = Duration::ZERO;
                }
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
    secret: Option<&bpsec_crypto::KeyHandle>,
    wire: &[u8],
    now: u64,
) -> io::Result<Vec<u8>> {
    let verify_offer = || {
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
        Ok::<_, io::Error>((previous, transfer))
    };
    let (previous, transfer) = verify_offer()?;
    match (p.role, secret) {
        (Role::Relay, None) => {
            let turn = reliable()
                .then(|| INBOX_WRITES.enter(Duration::from_secs(10)))
                .transpose()?;
            let now = if turn.is_some() {
                dtn_now_ms().ok_or_else(invalid)?
            } else {
                now
            };
            stage_bounded_transit(store, wire, p.local, previous, now, true, None, MAX_BUNDLE)?
                .ok_or_else(invalid)
        }
        (Role::Destination, Some(k)) => {
            let opened = bpsec::unprotect_for_pair_delivery(k, wire, endpoint_pair()?)
                .map_err(io::Error::other)?;
            let mut reply = None;
            destination_write(|| {
                let at = if reliable() {
                    dtn_now_ms().ok_or_else(invalid)?
                } else {
                    now
                };
                stage_custody_reply(store, &opened, p.local, transfer, at, Some(&mut reply))
            })?;
            reply.ok_or_else(invalid)
        }
        _ => Err(invalid()),
    }
}

/// Require the provisioned neighbor's full-scope HMAC before decoding
/// a CCS. The durable peer association, current lifetime, endpoint pair
/// and accepted sequence range are additional release prerequisites.
fn signal(
    store: &Store,
    p: &Plan,
    mac: &bpsec_crypto::KeyHandle,
    wire: &[u8],
    now: u64,
) -> io::Result<()> {
    let received = Instant::now();
    let peer = p.downstream.ok_or_else(invalid)?;
    let ccs = verify_payload_bib_with_scope(wire, mac, peer, IntegrityScope::FULL)
        .map_err(io::Error::other)?;
    // Obtain the generation before the writer turn. Shutdown can join a
    // worker waiting for its turn while holding the lifecycle lock.
    let (window, release) = if reliable() {
        EGRESS
            .lock()
            .map_err(|_| invalid())?
            .as_ref()
            .map(|w| (w.dispatches.clone(), w.relay_release.clone()))
            .unwrap_or_default()
    } else {
        (None, None)
    };
    let ccs = if let Some(slot) = release.filter(|_| p.role == Role::Relay) {
        match slot.submit(ccs, p)? {
            None => return Ok(()),
            Some(ccs) => ccs,
        }
    } else {
        ccs
    };
    // Authenticate outside the turn. Direct EPP uses the caller's time
    // domain, including verification and queue residence in the age check.
    let turn = OUTBOX_WRITES.enter(Duration::from_secs(10))?;
    let now = if reliable() {
        dtn_now_ms().ok_or_else(invalid)?
    } else {
        now.saturating_add(u64::try_from(received.elapsed().as_millis()).unwrap_or(u64::MAX))
    };
    if let Some(d) = window.filter(|_| p.role == Role::Source) {
        let publish_releases = || {
            let matches = transit_ccs_match(&ccs, p.local, peer, p.dest.0.into(), now)?;
            let (_, limit) = source_limits(p.role)?;
            let sent = std::mem::take(&mut *d.0.lock().map_err(|_| invalid())?);
            store.publish_ltp_and_release_limited(
                &format!("ipn:{}.0", peer.0),
                &sent,
                matches,
                limit,
            )?;
            Ok::<_, io::Error>(())
        };
        publish_releases()?;
    } else {
        apply_transit_ccs(store, &ccs, p.local, peer, p.dest.0, now)?;
    }
    drop(turn);
    events::SEND.notify();
    Ok(())
}

/// Open a data outduct independent of the receiver for signed custody signals.
fn data_link(_p: &Plan) -> io::Result<Outbound> {
    #[cfg(feature = "ltp")]
    if reliable() {
        let (engine, _, _) = engines(_p.role == Role::Relay)?;
        return Ok(Outbound::Reliable(ltp::Outduct::new(
            address("RUST_BPNODE_PEER")?,
            engine,
            env::var_os("RUST_BPNODE_EPP").is_some(),
            native_packet::ltp_options()?,
        )?));
    }
    #[cfg(feature = "epp")]
    {
        Ok(Outbound::Direct(native_packet::channel()?))
    }
    #[cfg(not(feature = "epp"))]
    {
        Err(invalid())
    }
}

/// Reassemble one configured neighbor's traffic on its designated listener.
/// IP and engine filters are preliminary checks. BPSec authenticates the bundle.
#[cfg(feature = "ltp")]
fn induct(local: SocketAddrV4, peer: SocketAddrV4, remote: u64) -> io::Result<Inbound> {
    let mut rx = if env::var_os("RUST_BPNODE_EPP").is_some() {
        #[cfg(feature = "epp")]
        {
            ltp::Receiver::bind_epp(local, *peer.ip(), remote)?
        }
        #[cfg(not(feature = "epp"))]
        {
            return Err(invalid());
        }
    } else {
        ltp::Receiver::bind(local, *peer.ip(), remote)?
    };
    rx.configure(native_packet::ltp_options()?)?;
    Ok(Inbound::Reliable(Box::new(rx)))
}

/// Return signals originate a new LTP session using the downstream engine.
fn signal_induct(_p: &Plan) -> io::Result<Inbound> {
    #[cfg(feature = "ltp")]
    if reliable() {
        return induct(
            address("RUST_BPNODE_LISTEN")?,
            address("RUST_BPNODE_PEER")?,
            engines(_p.role == Role::Relay)?.1,
        );
    }
    #[cfg(feature = "epp")]
    {
        Ok(Inbound::Direct(
            native_packet::channel()?,
            Box::new([0; MAX_BUNDLE + 9]),
        ))
    }
    #[cfg(not(feature = "epp"))]
    {
        Err(invalid())
    }
}

/// Count and latency limits are independent of queued reply capacity.
#[cfg(feature = "ltp")]
#[derive(Clone, Copy)]
struct ReplyPolicy {
    limit: usize,
    wait: Duration,
}

#[cfg(feature = "ltp")]
impl ReplyPolicy {
    // Read available bytes into the caller's buffer and report progress.
    fn read(role: Role) -> io::Result<Self> {
        let limit = env::var_os("RUST_BPNODE_LTP_REPLY_BATCH");
        let wait = env::var_os("RUST_BPNODE_LTP_REPLY_WAIT_MS");
        let parse = |v: &std::ffi::OsStr| {
            v.to_str()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(invalid)
        };
        if role == Role::Source && (limit.is_some() || wait.is_some()) {
            return Err(invalid());
        }
        let limit = limit.as_deref().map(parse).transpose()?.unwrap_or(1);
        let ms = wait.as_deref().map(parse).transpose()?.unwrap_or(0);
        if !(1..=32).contains(&limit) || ms > 100 || (limit == 1 && ms != 0) {
            return Err(invalid());
        }
        Ok(Self {
            limit,
            wait: Duration::from_millis(ms as u64),
        })
    }
}

#[cfg(feature = "ltp")]
type QueuedReply = (Vec<u8>, bpsec_bplib_rust::memory::Lease, Instant);

/// Drain committed replies first, even if the previous report wait used
/// the entire coalescing budget. Only waiting for a *future* admission is
/// deadline-limited. Never reset the clock or exceed the configured batch.
#[cfg(feature = "ltp")]
fn gather(queue: &mpsc::Receiver<QueuedReply>, batch: &mut Vec<QueuedReply>, policy: ReplyPolicy) {
    while batch.len() < policy.limit {
        match queue.try_recv() {
            Ok(reply) => batch.push(reply),
            Err(mpsc::TryRecvError::Disconnected) => break,
            Err(mpsc::TryRecvError::Empty) => {
                let left = policy.wait.saturating_sub(batch[0].2.elapsed());
                if left.is_zero() {
                    break;
                }
                let Ok(reply) = queue.recv_timeout(left) else {
                    break;
                };
                batch.push(reply);
            }
        }
    }
}

/// Each entry is an unsigned response generated locally after durable
/// admission. Separate incompatible authorities instead of widening a range.
#[cfg(feature = "ltp")]
fn emit_replies(
    batch: &[QueuedReply],
    local: Ipn,
    upstream: Ipn,
    mut emit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    if batch.len() > 1 {
        if let Ok(combined) = bpsec_bplib_rust::custody::aggregate_acceptances(
            local,
            upstream,
            batch.iter().map(|item| item.0.as_slice()),
        ) {
            return emit(&combined);
        }
    }
    for item in batch {
        emit(&item.0)?;
    }
    Ok(())
}

/// A signed acceptance travels back on its own reliable session. Keep the
/// inbound worker free to receive reports and releases in both directions.
enum Replies {
    #[cfg(feature = "epp")]
    Direct(std::sync::Arc<Channel>, bpsec_crypto::KeyHandle, Ipn),
    #[cfg(feature = "ltp")]
    Queue(mpsc::SyncSender<QueuedReply>),
}
impl Replies {
    /// Never block the receiver on a slow return path. Saturation leaves the
    /// sender's offer live. Its retry regenerates the CCS from durable state.
    fn send(&self, wire: Vec<u8>) -> io::Result<()> {
        match self {
            #[cfg(feature = "epp")]
            Self::Direct(link, mac, local) => {
                let wire = add_payload_bib_with_scope(&wire, mac, *local, IntegrityScope::FULL)
                    .map_err(io::Error::other)?;
                link.send(&wire)?;
                count_transfer(&EGRESS_TOTALS, wire.len());
                Ok(())
            }
            #[cfg(feature = "ltp")]
            Self::Queue(queue) => {
                let lease = Budget::node()?.reserve(wire.capacity())?;
                queue
                    .try_send((wire, lease, Instant::now()))
                    .map_err(|_| io::ErrorKind::WouldBlock.into())
            }
        }
    }
}

/// A relay uses a separate upstream listener. A destination uses its primary
/// listener. Only the upstream neighbor can receive these signed responses.
fn data_induct(
    p: &Plan,
    _workers: &mut Workers,
    mac: bpsec_crypto::KeyHandle,
) -> io::Result<(Inbound, Replies)> {
    let induct_addresses = || {
        let relay = p.role == Role::Relay;
        let (local, peer) = if relay {
            (
                address(&setting("UPSTREAM_LISTEN"))?,
                address(&setting("UPSTREAM_PEER"))?,
            )
        } else {
            (address("RUST_BPNODE_LISTEN")?, address("RUST_BPNODE_PEER")?)
        };
        Ok::<_, io::Error>((relay, local, peer))
    };
    let (relay, local, peer) = induct_addresses()?;
    #[cfg(feature = "ltp")]
    if reliable() {
        let reply_link = || {
            let (engine, remote, prev) = engines(relay)?;
            let rx = induct(local, peer, prev.unwrap_or(remote))?;
            let link = Outbound::Reliable(ltp::Outduct::new(
                peer,
                engine,
                env::var_os("RUST_BPNODE_EPP").is_some(),
                native_packet::ltp_options()?,
            )?);
            let slots = reply_capacity(p.role)?;
            let policy = ReplyPolicy::read(p.role)?;
            Ok::<_, io::Error>((rx, link, slots, policy))
        };
        let (rx, mut link, slots, policy) = reply_link()?;
        let local = p.local;
        let upstream = p.upstream.ok_or_else(invalid)?;
        let budget = Budget::node()?;
        let scratch = budget.reserve(
            policy.limit * std::mem::size_of::<QueuedReply>()
                + if policy.limit > 1 { 4096 } else { 0 },
        )?;
        let (tx, queue) = mpsc::sync_channel::<QueuedReply>(slots);
        eprintln!("BPNode LTP custody reply slots={slots}");
        eprintln!(
            "BPNode LTP custody batch={} wait_ms={}",
            policy.limit,
            policy.wait.as_millis()
        );
        _workers.start("bpnode-ltp-ccs".into(), move |stop| {
            let _scratch = scratch;
            let mut batch = Vec::with_capacity(policy.limit);
            while matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                let first = match queue.recv_timeout(Duration::from_millis(25)) {
                    Ok(entry) => entry,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                batch.push(first);
                gather(&queue, &mut batch, policy);
                let mut stopping = false;
                let result = emit_replies(&batch, local, upstream, |ccs| {
                    let _lease = budget.reserve(3 * ccs.len() + 512)?;
                    let wire = add_payload_bib_with_scope(ccs, &mac, local, IntegrityScope::FULL)
                        .map_err(io::Error::other)?;
                    link.submit(&wire, &stop, &mut stopping)?;
                    count_transfer(&EGRESS_TOTALS, wire.len());
                    Ok(())
                });
                batch.clear();
                if let Err(e) = result {
                    eprintln!("LTP custody response transfer: {e}");
                }
                if stopping {
                    break;
                }
            }
        })?;
        return Ok((rx, Replies::Queue(tx)));
    }
    #[cfg(feature = "epp")]
    {
        let link = if relay {
            std::sync::Arc::new(native_packet::open_direct(1, local, peer)?)
        } else {
            native_packet::channel()?
        };
        Ok((
            Inbound::Direct(link.clone(), Box::new([0; MAX_BUNDLE + 9])),
            Replies::Direct(link, mac, p.local),
        ))
    }
    #[cfg(not(feature = "epp"))]
    {
        Err(invalid())
    }
}

/// Bind the primary link once. A relay has a second, independent upstream
/// socket. Independent databases can commit concurrently on busy relays.
/// No queue lock or transaction spans a socket operation.
pub(super) fn receiver(pacing: Duration) -> io::Result<Ingress> {
    let p = Plan::read()?;
    let load_ingress_keys = || {
        let up = p
            .upstream
            .map(|_| {
                key(
                    &setting("UPSTREAM_BIB_KEY_FILE"),
                    bpsec_crypto::Usage::Integrity,
                )
            })
            .transpose()?;
        let down = p
            .downstream
            .map(|_| {
                key(
                    &setting("DOWNSTREAM_BIB_KEY_FILE"),
                    bpsec_crypto::Usage::Integrity,
                )
            })
            .transpose()?;
        if let (Some(a), Some(b)) = (&up, &down) {
            a.check_integrity_pair(b).map_err(io::Error::other)?;
        }
        let secret = (p.role == Role::Destination)
            .then(|| {
                key(
                    &setting("BCB_KEY_FILE"),
                    bpsec_crypto::Usage::Confidentiality,
                )
            })
            .transpose()?;
        Ok::<_, io::Error>((up, down, secret))
    };
    let (up, down, secret) = load_ingress_keys()?;
    let inbox = Store::open(Path::new(INBOX)).map_err(io::Error::other)?;
    let output = Store::open(Path::new("rust-bpnode.db")).map_err(io::Error::other)?;
    let mut workers = Workers::default();
    let incoming = up
        .map(|key| data_induct(&p, &mut workers, key).map(|(rx, tx)| (rx, tx, inbox, secret)))
        .transpose()?;
    #[cfg_attr(not(all(feature = "ltp", unix)), allow(unused_mut))]
    let mut returning = down
        .map(|key| signal_induct(&p).map(|rx| (rx, key, output)))
        .transpose()?;
    #[cfg(all(feature = "ltp", unix))]
    if reliable() && p.role == Role::Relay && !handoff_interval(true)?.is_zero() {
        // A downstream FULL commit must not delay the next inbound admission.
        // Move the existing induct and connection. No additional message queue.
        start_induct(&mut workers, p, pacing, None, returning.take())?;
    }
    start_induct(&mut workers, p, pacing, incoming, returning)?;
    Ok(Ingress {
        _workers: workers,
        delivery: Default::default(),
    })
}

type DataPath = (Inbound, Replies, Store, Option<bpsec_crypto::KeyHandle>);
type SignalPath = (Inbound, bpsec_crypto::KeyHandle, Store);

/// Own one or both inducts until the ingress generation stops.
fn start_induct(
    workers: &mut Workers,
    p: Plan,
    pacing: Duration,
    mut incoming: Option<DataPath>,
    mut returning: Option<SignalPath>,
) -> io::Result<()> {
    let automatic = env::var_os("BPNODE_WORKER_SLEEP_MS").is_none();
    let budget = native_packet::turn_budget(reliable())?;
    // Give each dedicated custody induct first service every turn. Never
    // let an EPP data burst consume several offers before checking replies.
    let budget = if reliable() { budget } else { 1 };
    let name = if incoming.is_none() && p.role == Role::Relay {
        "bpnode-signal"
    } else {
        "bpnode-packet-in"
    };
    workers.start(name.into(), move |stop| {
        let paced = pacing.max(Duration::from_millis(1));
        let mut failed = false;
        loop {
            // Respect both deadlines when the inducts share one owner. Bound
            // shutdown latency and retain pacing on errors or closed contacts.
            let ready = || {
                let data = incoming.as_ref().map(|v| &v.0);
                let signals = returning.as_ref().map(|v| &v.0);
                match (data, signals) {
                    (Some(rx), other) => rx.wait_turn(other),
                    (None, Some(rx)) => rx.wait_turn(None),
                    _ => false,
                }
            };
            let delay =
                if immediate_poll(automatic, failed, contact_open(PRIMARY_CONTACT)) && ready() {
                    Duration::ZERO
                } else {
                    paced
                };
            if !wait_for_worker_cycle(&stop, delay) {
                break;
            }
            failed = true;
            let Some(now) = dtn_now_ms() else { continue };
            failed = false;
            if spp_requested() && !contact_open(PRIMARY_CONTACT) {
                continue;
            }
            if let Some((primary, mac, output)) = &mut returning {
                if let Err(e) = primary.poll(budget, |wire| {
                    let _lease = Budget::node()?.reserve(3 * wire.len() + 512)?;
                    let result = signal(output, &p, mac, wire, now);
                    record_ingress(wire.len(), result.is_ok());
                    result
                }) {
                    failed = true;
                    eprintln!("packet custody response: {e}")
                }
            }
            if spp_requested() && p.role == Role::Relay && !contact_open(2) {
                continue;
            }
            if let Some((channel, tx, inbox, secret)) = &mut incoming {
                if let Err(e) = channel.poll(budget, |wire| {
                    let _lease = Budget::node()?.reserve(5 * wire.len() + 2048)?;
                    let result = accept(inbox, &p, secret.as_ref(), wire, now);
                    record_ingress(wire.len(), result.is_ok());
                    tx.send(result?)
                }) {
                    failed = true;
                    eprintln!("packet custody offer: {e}")
                }
            }
        }
    })
}

/// An idle link must give the receiver its signal back. A sender with a
/// different plan, a stale CCS or a failed write cannot mark it committed.
#[cfg(all(test, feature = "ltp"))]
#[test]
fn paired_response_waits_for_commit() {
    let now = dtn_now_ms().unwrap();
    let peer = Ipn(30, 0);
    let p = Plan {
        role: Role::Relay,
        local: Ipn(20, 0),
        source: Ipn(10, 1),
        upstream: Some(Ipn(10, 0)),
        downstream: Some(peer),
        dest: Ipn(50, 1),
    };
    let ct = CustodyTransfer {
        admin: p.local,
        sequence_id: 1,
        sequence_number: 1,
    };
    let ccs = custody_reply(peer, ct, p.dest, now, 1, true).unwrap();
    assert_eq!(
        RelayRelease::default().submit(ccs.clone(), &p).unwrap(),
        Some(ccs.clone())
    );
    let slot = RelayRelease {
        wait: Duration::from_secs(5),
        ..Default::default()
    };
    thread::scope(|scope| {
        let submit = scope.spawn(|| slot.submit(ccs.clone(), &p).unwrap());
        let start = Instant::now();
        while !matches!(*slot.state.lock().unwrap(), ReleaseState::Pending { .. }) {
            assert!(start.elapsed() < Duration::from_secs(3));
            thread::yield_now();
        }
        let wrong = Plan {
            downstream: Some(Ipn(40, 0)),
            ..p
        };
        assert_eq!(slot.try_pair(&wrong, now, |_| panic!()).unwrap(), None);
        assert_eq!(slot.try_pair(&p, u64::MAX, |_| panic!()).unwrap(), None);
        assert!(slot
            .try_pair(&p, now, |_| Err(io::Error::other("fixture")))
            .is_err());
        assert_eq!(slot.try_pair(&p, now, |_| Ok(false)).unwrap(), Some(false));
        assert!(!submit.is_finished());
        assert_eq!(slot.try_pair(&p, now, |_| Ok(true)).unwrap(), Some(true));
        assert!(submit.join().unwrap().is_none());
    });
    assert_eq!(slot.try_pair(&p, now, |_| panic!()).unwrap(), None);
}

/// Only an explicit socket refusal can raise the next pacing floor.
#[test]
fn refused_peer_preserves_error_and_pacing() {
    let ms = Duration::from_millis;
    use io::ErrorKind::{ConnectionAborted, ConnectionRefused, TimedOut, WouldBlock};
    for (kind, interval, expected) in [
        (ConnectionRefused, 100, 100),
        (ConnectionRefused, 0, 5),
        (ConnectionRefused, 2, 5),
        (ConnectionAborted, 100, 5),
        (TimedOut, 100, 5),
        (WouldBlock, 100, 5),
    ] {
        let mut delay = ms(5);
        let err = pace_refusal(Err(kind.into()), ms(interval), &mut delay).unwrap_err();
        assert_eq!(err.kind(), kind);
        assert_eq!(delay, ms(expected));
    }
    let mut delay = ms(1);
    pace_refusal(Ok(()), ms(100), &mut delay).unwrap();
    assert_eq!(delay, ms(1));
}

/// Isolate process-wide mission settings. A misspelled key, mixed CLA
/// profile or incomplete security policy must never downgrade to ordinary BP.
#[cfg(all(test, feature = "ltp"))]
#[test]
fn protected_ltp_configuration() {
    use std::process::Command;
    if let Some(expected) = env::var_os("TEST_LTP_POLICY") {
        assert_eq!(packet_mode().is_ok(), expected == "valid");
        if let Ok(node) = env::var("TEST_NEXT") {
            let p = Plan::read().unwrap();
            assert_eq!(p.downstream, Some(Ipn(node.parse().unwrap(), 0)));
            assert_eq!(p.dest, Ipn(50, 1));
        }
        if let Ok(ms) = env::var("TEST_REFUSED") {
            assert_eq!(
                refused_interval(Plan::read().unwrap().role)
                    .unwrap()
                    .as_millis(),
                ms.parse::<u128>().unwrap()
            );
        }
        if let Ok(us) = env::var("TEST_RELEASE_WAIT") {
            assert_eq!(
                release_wait(true).unwrap().as_micros(),
                us.parse::<u128>().unwrap()
            );
        }
        if let Ok(ms) = env::var("TEST_INTERVAL") {
            assert_eq!(
                handoff_interval(true).unwrap().as_millis(),
                ms.parse::<u128>().unwrap()
            );
        }
        if let Ok(slots) = env::var("TEST_EXPECTED_SLOTS") {
            let p = Plan::read().unwrap();
            assert_eq!(
                reply_capacity(p.role).unwrap(),
                slots.parse::<usize>().unwrap()
            );
        }
        return;
    }
    let base = || {
        let mut command = Command::new(env::current_exe().unwrap());
        command.args([
            "--exact",
            "secure_epp::protected_ltp_configuration",
            "--nocapture",
        ]);
        for (name, _) in env::vars_os() {
            if name.to_string_lossy().starts_with("RUST_BPNODE_") {
                command.env_remove(name);
            }
        }
        command
            .env_remove("BPNODE_WORKER_SLEEP_MS")
            .env("RUST_BPNODE_LISTEN", "127.0.0.1:43100")
            .env("RUST_BPNODE_PEER", "127.0.0.1:43101")
            .env("RUST_BPNODE_LTP_ENGINE_ID", "100")
            .env("RUST_BPNODE_LTP_PEER_ID", "101")
            .env("RUST_BPNODE_LTP_PEER_IP", "127.0.0.1")
            .env("RUST_BPNODE_LTP_ROLE", "source")
            .env("RUST_BPNODE_LTP_BCB_KEY_FILE", "payload")
            .env("RUST_BPNODE_LTP_DOWNSTREAM_BIB_KEY_FILE", "hop1");
        command
    };
    let check = |cmd: &mut Command, valid: bool| {
        let out = cmd
            .env("TEST_LTP_POLICY", if valid { "valid" } else { "invalid" })
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let queue = "RUST_BPNODE_LTP_REPLY_QUEUE";
    let destination = || {
        let mut cmd = base();
        cmd.env("RUST_BPNODE_LTP_ROLE", "destination")
            .env_remove("RUST_BPNODE_LTP_DOWNSTREAM_BIB_KEY_FILE")
            .env("RUST_BPNODE_LTP_UPSTREAM_BIB_KEY_FILE", "hop1");
        cmd
    };
    let batch = "RUST_BPNODE_LTP_REPLY_BATCH";
    let wait = "RUST_BPNODE_LTP_REPLY_WAIT_MS";
    check(destination().env(batch, "32").env(wait, "100"), true);
    check(destination().env(batch, "4").env(wait, "0"), true);
    check(base().env(batch, "4"), false);
    check(destination().env(wait, "5"), false);
    for bad in ["", "0", "33", "-1", " 2", "+3"] {
        check(destination().env(batch, bad), false);
    }
    for bad in ["", "101", "-1", " 2", "+3"] {
        check(destination().env(batch, "8").env(wait, bad), false);
    }
    check(destination().env("TEST_EXPECTED_SLOTS", "64"), true);
    for n in ["1", "8", "32", "1024"] {
        check(
            destination().env(queue, n).env("TEST_EXPECTED_SLOTS", n),
            true,
        );
    }
    for n in [
        "",
        "0",
        "1025",
        " 8",
        "8 ",
        "+8",
        "-8",
        "8.0",
        "18446744073709551616",
    ] {
        check(destination().env(queue, n), false);
    }
    let mut relay = base();
    relay
        .env("RUST_BPNODE_LTP_ROLE", "relay")
        .env_remove("RUST_BPNODE_LTP_BCB_KEY_FILE")
        .env("RUST_BPNODE_LTP_RELAY_NODE", "42")
        .env("RUST_BPNODE_LTP_UPSTREAM_PEER_ID", "102")
        .env("RUST_BPNODE_LTP_UPSTREAM_BIB_KEY_FILE", "hop2")
        .env("RUST_BPNODE_LTP_UPSTREAM_LISTEN", "127.0.0.1:43102")
        .env("RUST_BPNODE_LTP_UPSTREAM_PEER", "127.0.0.1:43103");
    let refused = "RUST_BPNODE_LTP_REFUSED_MS";
    check(base().env(refused, "1"), false);
    check(destination().env(refused, "1"), false);
    check(relay.env("TEST_REFUSED", "100"), true);
    for value in ["0", "1", "100", "250"] {
        check(relay.env(refused, value).env("TEST_REFUSED", value), true);
    }
    relay.env_remove("TEST_REFUSED");
    for value in ["", " 5", "+2", "-1", "251", "0.5", "4294967296"] {
        check(relay.env(refused, value), false);
    }
    for (key, value) in [
        ("BPNODE_WORKER_SLEEP_MS", "1"),
        ("RUST_BPNODE_CUSTODY_RETRY_MS", "999"),
        ("RUST_BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS", "1"),
    ] {
        check(relay.env(key, value).env(refused, "1"), false);
        check(relay.env_remove(refused).env("TEST_REFUSED", "0"), true);
        relay.env_remove(key).env_remove("TEST_REFUSED");
    }
    let interval = "RUST_BPNODE_LTP_HANDOFF_MS";
    let wait = "RUST_BPNODE_LTP_RELEASE_WAIT_US";
    check(base().env(wait, "1"), false);
    check(destination().env(wait, "1"), false);
    if cfg!(unix) {
        check(relay.env("TEST_RELEASE_WAIT", "500"), true);
        for value in ["0", "1", "1000"] {
            check(relay.env(wait, value).env("TEST_RELEASE_WAIT", value), true);
        }
        relay.env_remove("TEST_RELEASE_WAIT");
        for value in ["", " 5", "+2", "-1", "1001", "0.5"] {
            check(relay.env(wait, value), false);
        }
        for (key, value) in [
            (interval, "0"),
            ("BPNODE_WORKER_SLEEP_MS", "1"),
            ("RUST_BPNODE_CUSTODY_RETRY_MS", "999"),
            ("RUST_BPNODE_LTP_ONE_WAY_LIGHT_TIME_MS", "1"),
        ] {
            check(relay.env(key, value).env(wait, "1"), false);
            relay.env_remove(key);
        }
        relay.env_remove(wait);
    }
    check(relay.env("TEST_INTERVAL", "24"), true);
    for valid in ["0", "1", "50"] {
        check(relay.env(interval, valid).env("TEST_INTERVAL", valid), true);
    }
    relay.env_remove("TEST_INTERVAL");
    for bad in ["", "51", " 4", "+1", "-1", "bad"] {
        check(relay.env(interval, bad), false);
    }
    check(base().env(interval, "1"), false);
    check(destination().env(interval, "1"), false);
    for (key, value) in [
        ("BPNODE_WORKER_SLEEP_MS", "1"),
        ("RUST_BPNODE_CUSTODY_RETRY_MS", "999"),
    ] {
        check(relay.env(interval, "1").env(key, value), false);
        check(relay.env_remove(interval).env("TEST_INTERVAL", "0"), true);
        relay.env_remove(key).env_remove("TEST_INTERVAL");
    }
    let next = "RUST_BPNODE_LTP_DOWNSTREAM_NODE";
    check(
        relay
            .env("TEST_EXPECTED_SLOTS", "64")
            .env("TEST_NEXT", "50"),
        true,
    );
    check(
        relay
            .env(next, "43")
            .env("TEST_NEXT", "43")
            .env(queue, "8")
            .env("TEST_EXPECTED_SLOTS", "8"),
        true,
    );
    relay
        .env_remove("TEST_NEXT")
        .env_remove("TEST_EXPECTED_SLOTS")
        .env("RUST_BPNODE_LTP_UPSTREAM_NODE", "30");
    for bad in ["0", "10", "30", "42", "bad"] {
        check(relay.env(next, bad), false);
    }
    check(base().env(next, "43"), false);
    check(destination().env(next, "43"), false);
    let admit = "RUST_BPNODE_SQL_ADMIT_GROUP";
    let release = "RUST_BPNODE_SQL_RELEASE_GROUP";
    check(base().env(admit, "64").env(release, "32"), true);
    check(base().env(admit, "65"), false);
    check(base().env(release, "33"), false);
    for name in [admit, release] {
        check(destination().env(name, "8"), false);
        for bad in ["", "0", "-1", "8x", " 4"] {
            check(base().env(name, bad), false);
        }
    }
    check(base().env(queue, "8"), false);
    check(
        base().env_remove("RUST_BPNODE_LTP_ROLE").env(queue, "8"),
        false,
    );
    check(&mut base(), true);
    check(base().env("RUST_BPNODE_EPP", "1"), cfg!(feature = "epp"));

    for (key, value) in [
        ("LTP_PEER_ID", "100"),
        ("LTP_PEER_IP", "127.0.0.2"),
        ("LTP_ROLE", "relay"),
        ("EPP_ROLE", "source"),
        ("LTP_UPSTREAM_PEER_ID", "98"),
        ("LTP_MISSPELLED_KEY_FILE", "key"),
    ] {
        let name = format!("RUST_BPNODE_{key}");
        check(base().env(name, value), false);
    }
    check(base().env_remove("RUST_BPNODE_LTP_BCB_KEY_FILE"), false);
    check(base().env_remove("RUST_BPNODE_LTP_ROLE"), false);
}

/// Aggregation is bounded even under backlog, and elapsed waits never
/// restart. Mixed sequence authorities retain their independent envelopes.
#[cfg(all(test, feature = "ltp"))]
#[test]
fn bounded_reply_collection() {
    let local = Ipn(20, 0);
    let peer = Ipn(10, 0);
    let (tx, rx) = mpsc::sync_channel(4);
    let add = |id, n, age| {
        let wire = custody_reply(
            local,
            CustodyTransfer {
                admin: peer,
                sequence_id: id,
                sequence_number: n,
            },
            Ipn(50, 1),
            120,
            n,
            true,
        )
        .unwrap();
        let lease = Budget::node().unwrap().reserve(wire.capacity()).unwrap();
        tx.send((wire, lease, Instant::now() - Duration::from_millis(age)))
            .unwrap();
    };
    add(1, 2, 0);
    add(1, 4, 0);
    add(1, 6, 200);
    add(2, 7, 0);
    let mut group = vec![rx.recv().unwrap()];
    gather(
        &rx,
        &mut group,
        ReplyPolicy {
            limit: 2,
            wait: Duration::ZERO,
        },
    );
    assert_eq!(group.len(), 2);
    let mut sent = Vec::new();
    emit_replies(&group, local, peer, |w| {
        sent.push(w.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        bpsec_bplib_rust::custody::decode_ccs_bundle(&sent[0], local, peer).unwrap()[0].ranges,
        vec![2..=2, 4..=4]
    );
    let mut group = vec![rx.recv().unwrap()];
    gather(
        &rx,
        &mut group,
        ReplyPolicy {
            limit: 8,
            wait: Duration::from_millis(50),
        },
    );
    // An old head still collects the other queued entry. Its different
    // sequence authority forces two independent responses at emission.
    assert_eq!(group.len(), 2);
    assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    sent.clear();
    emit_replies(&group, local, peer, |w| {
        sent.push(w.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(sent, vec![group[0].0.clone(), group[1].0.clone()]);
}

/// Model arrivals behind a long report wait. A stale batch must drain
/// exactly its cap, coalesce duplicate IDs, and leave gaps unacknowledged.
#[cfg(all(test, feature = "ltp"))]
#[test]
fn delayed_report_drains_ready_acceptances() {
    let local = Ipn(50, 0);
    let peer = Ipn(20, 0);
    let (tx, rx) = mpsc::sync_channel(5);
    let at = Instant::now() - Duration::from_secs(2);
    for n in [2, 1, 2, 4, 5] {
        let wire = custody_reply(
            local,
            CustodyTransfer {
                admin: peer,
                sequence_id: 1,
                sequence_number: n,
            },
            Ipn(50, 1),
            120,
            n,
            true,
        )
        .unwrap();
        let lease = Budget::node().unwrap().reserve(wire.capacity()).unwrap();
        tx.send((wire, lease, at)).unwrap();
    }
    let policy = ReplyPolicy {
        limit: 4,
        wait: Duration::from_millis(25),
    };
    let mut group = vec![rx.recv().unwrap()];
    gather(&rx, &mut group, policy);
    assert_eq!(group.len(), 4);
    let mut sent = Vec::new();
    emit_replies(&group, local, peer, |wire| {
        sent.push(wire.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(sent.len(), 1);
    let signals = bpsec_bplib_rust::custody::decode_ccs_bundle(&sent[0], local, peer).unwrap();
    assert_eq!(signals[0].ranges, vec![1..=2, 4..=4]);
    let mut tail = vec![rx.try_recv().unwrap()];
    drop(tx);
    gather(&rx, &mut tail, policy);
    assert_eq!(tail.len(), 1);
}

/// A blocked return link cannot stall the worker processing incoming CCS.
#[cfg(all(test, feature = "ltp"))]
#[test]
fn saturated_reply_queue_returns_backpressure() {
    let (tx, rx) = mpsc::sync_channel(1);
    let replies = Replies::Queue(tx);
    replies.send(vec![1]).unwrap();
    assert_eq!(
        replies.send(vec![2]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(rx.try_recv().unwrap().0, vec![1]);
    replies.send(vec![3]).unwrap();
}

#[cfg(all(test, feature = "epp"))]
#[path = "secure_epp_tests.rs"]
mod tests;

// Submit source records in groups subject to the session limit.
fn grouped_source(burst: bool, source: bool, retry_ok: bool, pipelined: bool) -> bool {
    burst && source && retry_ok && pipelined
}

// Revisit relay work that could not complete on the previous attempt.
fn retry_relay(burst: bool, relay: bool, empty: bool) -> bool {
    burst && relay && empty
}

// Decide whether queued work requires another poll without sleeping.
fn immediate_poll(automatic: bool, failed: bool, open: bool) -> bool {
    automatic && !failed && open
}

// [EPP05] Bound source grouping and relay polling and retry policy.
#[test]
fn mcdc_secure_epp_policy() {
    crate::decision::observe(
        "grouped_source",
        |[burst, source, retry_ok, pipelined]| grouped_source(burst, source, retry_ok, pipelined),
        &[15],
    );
    crate::decision::observe(
        "retry_relay",
        |[burst, relay, empty]| retry_relay(burst, relay, empty),
        &[7],
    );
    crate::decision::observe(
        "immediate_poll",
        |[automatic, failed, open]| immediate_poll(automatic, failed, open),
        &[5],
    );
}
