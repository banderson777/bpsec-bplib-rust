// SPDX-License-Identifier: Apache-2.0
//! Rust command state for the initial cFS BPNode interface.
use bpsec_bplib_rust::memory::Budget;
use std::sync::Mutex;

// Collect node activity for reporting through the flight interface.
#[derive(Default)]
struct Counters {
    accepted: u32,
    rejected: u32,
    deleted: u32,
    expired: u32,
}

static COUNTERS: Mutex<Counters> = Mutex::new(Counters {
    accepted: 0,
    rejected: 0,
    deleted: 0,
    expired: 0,
});

/// Apply a command classified by the cFE shim. Return true for a housekeeping request.
#[no_mangle]
pub extern "C" fn RustBpNode_Dispatch(command: u32) -> bool {
    let mut counters = COUNTERS.lock().unwrap_or_else(|error| error.into_inner());
    match command {
        0 | 6 => counters.accepted = counters.accepted.saturating_add(1),
        1 => {
            *counters = Counters::default();
            reset_bundle_counters(&mut counters);
        }
        2 => return true,
        4 => {
            reset_bundle_counters(&mut counters);
            counters.accepted = counters.accepted.saturating_add(1);
        }
        _ => counters.rejected = counters.rejected.saturating_add(1),
    }
    false
}

/// Reset the worker-owned bundle totals. The cFE task resets its ADU totals.
fn reset_bundle_counters(counters: &mut Counters) {
    FORWARDED.store(0, Ordering::Relaxed);
    RECEIVED.store(0, Ordering::Relaxed);
    counters.deleted = 0;
    counters.expired = 0;
}

/// Apply a validated individual node-counter reset from the cFE shim.
#[no_mangle]
pub extern "C" fn RustBpNode_ResetCounter(counter: u32) {
    let mut counters = COUNTERS.lock().unwrap_or_else(|error| error.into_inner());
    reset_counter(&mut counters, counter);
}

/// Reset one counter while preserving the C directive accounting rules.
fn reset_counter(counters: &mut Counters, counter: u32) {
    match counter {
        0 => {
            counters.accepted = 0;
            return;
        }
        1 => counters.rejected = 0,
        2 => FORWARDED.store(0, Ordering::Relaxed),
        4 => counters.deleted = 0,
        5 => counters.expired = 0,
        6 => RECEIVED.store(0, Ordering::Relaxed),
        3 => (), // ADU counters are owned by the cFE task.
        _ => {
            counters.rejected = counters.rejected.saturating_add(1);
            return;
        }
    }
    counters.accepted = counters.accepted.saturating_add(1);
}

/// Persist one startup counter increment using the native outbound database.
#[no_mangle]
pub extern "C" fn RustBpNode_AdvanceBootEra() -> u32 {
    match Store::open(std::path::Path::new("rust-bpnode.db"))
        .and_then(|store| store.advance_boot_era())
    {
        Ok(era) => era,
        Err(error) => {
            eprintln!("Rust BPNode startup counter: {error}");
            0
        }
    }
}

/// Compact the provisioned native queues and account for the mission directive.
#[no_mangle]
pub extern "C" fn RustBpNode_CleanStorage() {
    let mut success = true;
    for path in ["rust-bpnode.db", INBOX] {
        if let Err(error) = Store::compact_existing(std::path::Path::new(path)) {
            eprintln!("Rust BPNode storage cleanup {path}: {error}");
            success = false;
        }
    }
    RustBpNode_Dispatch(if success { 0 } else { 3 });
}

/// Maximum encoded bundle size for native TCPCL ingress, in bytes.
const TCPCL_BUNDLE_LIMIT: u32 = bpsec_bplib_rust::bundle::CCSDS_BUNDLE_LIMIT as u32;
static TCPCL_RECEIVE_LIMIT: AtomicU32 = AtomicU32::new(TCPCL_BUNDLE_LIMIT);

/// Set the maximum encoded size for subsequent native TCPCL receive sessions.
#[no_mangle]
pub extern "C" fn RustBpNode_SetTcpclBundleLimit(limit: u32) -> bool {
    if !(1..=TCPCL_BUNDLE_LIMIT).contains(&limit) {
        return false;
    }
    TCPCL_RECEIVE_LIMIT.store(limit, Ordering::Relaxed);
    true
}

/// Expose the enforced TCPCL bundle limit to mission housekeeping.
#[no_mangle]
pub extern "C" fn RustBpNode_TcpclBundleLimit() -> u32 {
    TCPCL_RECEIVE_LIMIT.load(Ordering::Relaxed)
}

/// Native C ABI for the two supported storage housekeeping measurements.
#[repr(C)]
pub struct StorageUsage {
    database_kb: i64,
    bundle_kb: i64,
    bundle_count: u32,
}

/// Return decimal kilobytes for all existing queues. Negative fields signal an error.
#[no_mangle]
pub extern "C" fn RustBpNode_StorageUsage() -> StorageUsage {
    let mut database = 0u64;
    let mut bundles = 0u64;
    let mut count = 0u32;
    for path in ["rust-bpnode.db", INBOX] {
        match Store::storage_usage(std::path::Path::new(path)) {
            Ok((db_bytes, bundle_bytes, rows)) => {
                database = database.saturating_add(db_bytes);
                bundles = bundles.saturating_add(bundle_bytes);
                count = count.saturating_add(u32::try_from(rows).unwrap_or(u32::MAX));
            }
            Err(error) => {
                eprintln!("Rust BPNode storage housekeeping {path}: {error}");
                return StorageUsage {
                    database_kb: -1,
                    bundle_kb: -1,
                    bundle_count: 0,
                };
            }
        }
    }
    StorageUsage {
        database_kb: (database / 1000) as i64,
        bundle_kb: (bundles / 1000) as i64,
        bundle_count: count,
    }
}

/// Return a consistent snapshot with accepted in the upper half and rejected in the lower half.
#[no_mangle]
pub extern "C" fn RustBpNode_Directives() -> u64 {
    let counters = COUNTERS.lock().unwrap_or_else(|error| error.into_inner());
    (u64::from(counters.accepted) << 32) | u64::from(counters.rejected)
}

/// Convert the mission epoch to milliseconds relative to 2000-01-01.
fn epoch_offset_ms(year: i64, day: i64, time_of_day_ms: i64) -> Option<i64> {
    let leap = |year: i64| year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    if !(1..=9999).contains(&year)
        || !(1..=365 + i64::from(leap(year))).contains(&day)
        || !(0..86_400_000).contains(&time_of_day_ms)
    {
        return None;
    }
    let days_before = |year: i64| {
        let prior = year - 1;
        prior * 365 + prior / 4 - prior / 100 + prior / 400
    };
    Some((days_before(year) - days_before(2000) + day - 1) * 86_400_000 + time_of_day_ms)
}

/// Correlate cFE mission TAI with platform monotonic milliseconds when the clock is valid.
#[no_mangle]
pub extern "C" fn RustBpNode_Correlation(
    clock_valid: bool,
    host_ms: i64,
    monotonic_ms: i64,
    epoch_year: i64,
    epoch_day: i64,
    epoch_time_ms: i64,
) -> i64 {
    if !clock_valid {
        return 0;
    }
    epoch_offset_ms(epoch_year, epoch_day, epoch_time_ms)
        .and_then(|offset| host_ms.checked_sub(monotonic_ms)?.checked_add(offset))
        .unwrap_or(0)
}

/// Queue the complete cFE message. Existing ABI callers may ignore its identity.
///
/// # Safety
/// The input pointer must name a readable buffer of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn RustBpNode_Admit(
    data: *const u8,
    len: usize,
    source: u64,
    dest: u64,
) -> bool {
    unsafe { RustBpNode_AdmitWithIdentity(data, len, source, dest, std::ptr::null_mut()) }
}

/// Native representation shared with cfs_bpnode_indication.h.
#[repr(C)]
pub struct BundleIdentity {
    source_node: u64,
    source_service: u64,
    creation_time_ms: u64,
    sequence: u64,
}

/// Return the assigned BP identity only after the queue transaction succeeds.
///
/// # Safety
/// The input must name `len` readable bytes. A non-null output must be aligned
/// and writable for one BundleIdentity and must not overlap the input.
#[no_mangle]
pub unsafe extern "C" fn RustBpNode_AdmitWithIdentity(
    data: *const u8,
    len: usize,
    source: u64,
    dest: u64,
    identity: *mut BundleIdentity,
) -> bool {
    use bpsec_bplib_rust::{
        bundle::{Bundle, Ipn},
        flight_ingress,
        host_custody::Store,
    };
    // cFE owns the buffer and guarantees it remains readable for this call.
    if data.is_null() || !(1..=65536).contains(&len) {
        return false;
    }
    let Some(creation_time_ms) = dtn_now_ms() else {
        return false;
    };
    let report_to = match expiration_report_node() {
        Ok(node) => node.unwrap_or(0),
        Err(_) => return false,
    };
    let lifetime_ms = match std::env::var("RUST_BPNODE_ADU_LIFETIME_MS") {
        Ok(value) => match value.parse::<u64>() {
            Ok(lifetime) if lifetime > 0 => lifetime,
            _ => return false,
        },
        Err(std::env::VarError::NotPresent) => 300_000,
        Err(_) => return false,
    };
    let max_wire = usize::MAX;
    #[cfg(feature = "ltp")]
    let max_wire = if std::env::var_os("RUST_BPNODE_LTP_ENGINE_ID").is_some() {
        bpsec_bplib_rust::ltp::MAX_BLOCK
    } else {
        max_wire
    };
    #[cfg(feature = "epp")]
    let max_wire = if spp_requested() || std::env::var_os("RUST_BPNODE_EPP").is_some() {
        bpsec_bplib_rust::epp::MAX_BUNDLE
    } else {
        max_wire
    };
    let mut bundle = Bundle {
        destination: Ipn(dest, 1),
        source: Ipn(source, 1),
        report_to: Some(Ipn(report_to, 0)),
        creation_time_ms,
        sequence: 0,
        lifetime_ms,
        payload: unsafe { std::slice::from_raw_parts(data, len) },
    };
    let mut admit = || {
        #[cfg(any(feature = "ltp", feature = "epp"))]
        if protected_packet() {
            return secure_epp::admit(&mut bundle);
        }
        let store =
            Store::open(std::path::Path::new("rust-bpnode.db")).map_err(std::io::Error::other)?;
        bundle.sequence = store
            .reserve_bundle_sequence()
            .map_err(std::io::Error::other)?;
        flight_ingress::admit_bounded(&store, &bundle, max_wire)?;
        Ok::<u64, std::io::Error>(bundle.sequence)
    };
    let Ok(sequence) = admit() else {
        return false;
    };
    events::SEND.notify();
    if !identity.is_null() {
        unsafe {
            identity.write(BundleIdentity {
                source_node: source,
                source_service: 1,
                creation_time_ms,
                sequence,
            });
        }
    }
    true
}

use std::{
    sync::{
        atomic::{AtomicU32, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Return the Linux lab wall time in BPv7 epoch milliseconds.
fn dtn_now_ms() -> Option<u64> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let epoch = UNIX_EPOCH + Duration::from_secs(946_684_800);
    u64::try_from(SystemTime::now().duration_since(epoch).ok()?.as_millis()).ok()
}

/// An explicit report collector enables reporting for locally originated bundles.
fn expiration_report_node() -> std::io::Result<Option<u64>> {
    configured_node("RUST_BPNODE_EXPIRATION_REPORT_NODE")
}

/// Parse an optional positive packed IPN node number from the deployment.
fn configured_node(name: &str) -> std::io::Result<Option<u64>> {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<u64>()
            .ok()
            .filter(|node| *node > 0)
            .map(Some)
            .ok_or_else(|| std::io::ErrorKind::InvalidInput.into()),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

/// Compare residence time plus the received Bundle Age with the advertised lifetime.
enum Lifetime {
    Current,
    Expired,
    MissingBaseline,
}

/// Expire only beyond the lifetime. Keep an unknown age baseline distinct from a current bundle.
fn lifetime(
    store: &Store,
    frame: &[u8],
    bundle: &Bundle<'_>,
    now_ms: u64,
) -> std::io::Result<Lifetime> {
    let Some(age) = current_bundle_age(store, frame, bundle, now_ms)? else {
        return Ok(Lifetime::MissingBaseline);
    };
    Ok(if age <= bundle.lifetime_ms {
        Lifetime::Current
    } else {
        Lifetime::Expired
    })
}

/// Recover the same age baseline for expiry and route feasibility after restart.
fn current_bundle_age(
    store: &Store,
    frame: &[u8],
    bundle: &Bundle<'_>,
    now_ms: u64,
) -> std::io::Result<Option<u64>> {
    let wire = &frame[16..];
    let age = if bundle.creation_time_ms == 0 {
        match (
            bpsec_bplib_rust::bpsec::bundle_age_ms(wire).ok().flatten(),
            store.receipt_time_ms(frame)?,
        ) {
            (Some(age), Some(received)) => age.saturating_add(now_ms.saturating_sub(received)),
            _ => {
                // Older queue entries without an age baseline cannot be delivered safely.
                return Ok(None);
            }
        }
    } else {
        now_ms.saturating_sub(bundle.creation_time_ms)
    };
    Ok(Some(age))
}

/// The custody subject is the forwarded BP image before endpoint protection.
#[cfg(feature = "tcpcl")]
struct EgressImage<'a> {
    subject: std::borrow::Cow<'a, [u8]>,
    apply_bcb: bool,
    custody: Option<bpsec_bplib_rust::custody::CustodyTransfer>,
    transit: Option<u64>,
}

/// Apply the same forwarding and endpoint transformations for sizing and transmission.
/// A fresh AEAD nonce changes the ciphertext but preserves its encoded length.
#[cfg(feature = "tcpcl")]
fn egress_image<'a>(
    store: &Store,
    frame: &'a [u8],
    now: u64,
    relay_node: Option<u64>,
) -> std::io::Result<EgressImage<'a>> {
    use std::{borrow::Cow, io};
    let wire = frame.get(16..).ok_or(io::ErrorKind::InvalidData)?;
    let transit = transit_destination(wire, relay_node);
    let aged = match transit {
        Some(destination) => Some(transit_wire(store, frame, now, destination)?),
        None => aged_tcpcl_wire(store, frame, now)?,
    };
    let subject = aged.map_or(Cow::Borrowed(wire), Cow::Owned);
    let admin = Bundle::decode_legacy_admin(&subject).is_ok();
    let custody = if admin {
        None
    } else {
        bpsec_bplib_rust::bpsec::custody_transfer(&subject).map_err(io::Error::other)?
    };
    Ok(EgressImage {
        subject,
        apply_bcb: !(admin || transit.is_some() && custody.is_some()),
        custody,
        transit,
    })
}
/// Select the first hop for this stored wire image. CGR considers the
/// remaining lifetime and encoded bundle length at scheduling and again before sending.
#[cfg(feature = "tcpcl")]
fn planned_contact(
    plan: &native_routes::Routes,
    store: &Store,
    frame: &[u8],
    now: u64,
    key: Option<&bpsec_crypto::KeyHandle>,
) -> Option<usize> {
    if plan.graph_root().is_none() {
        return plan.lookup(wire_destination(frame)?, now);
    }
    let relay = wire_destination(frame).filter(|d| plan.permits_transit(*d));
    // Sizing can rewrite a borrowed row, so budget this computation too.
    let _lease = Budget::node().ok()?.reserve(frame.len()).ok()?;
    let image = egress_image(store, frame, now, relay).ok()?;
    let len = if key.is_some() && image.apply_bcb {
        bpsec_bplib_rust::bpsec::protected_len_for_pair(&image.subject, endpoint_pair().ok()?)
            .ok()?
    } else {
        image.subject.len()
    };
    wire_dispatch(plan, store, frame, now, len).map(|route| route.contact)
}

/// Re-evaluate at the point of dispatch with the actual final BP wire length.
#[cfg(feature = "tcpcl")]
fn wire_dispatch(
    plan: &native_routes::Routes,
    store: &Store,
    frame: &[u8],
    now: u64,
    len: usize,
) -> Option<native_routes::Dispatch> {
    if plan.graph_root().is_none() {
        return plan.dispatch(wire_destination(frame)?, now);
    }
    let wire = frame.get(16..)?;
    let b = transit_metadata(wire)
        .or_else(|_| Bundle::decode_legacy_admin(wire))
        .ok()?;
    let age = current_bundle_age(store, frame, &b, now).ok()??;
    let deadline = now.saturating_add(b.lifetime_ms.checked_sub(age)?);
    plan.graph_next(b.destination.0, now, len, deadline, |id| {
        contact_open(1u32 << id)
    })
}

/// Direct-mapped hints only for large frames with absolute BP timestamps.
/// A collision or a restart just requires revalidating the frame. Clockless
/// frames depend on the receipt baseline and must always take the full path.
#[derive(Default)]
struct ExpiryScan {
    cursor: i64,
    deadlines: Vec<([u8; 32], u64)>,
}

impl ExpiryScan {
    const SLOTS: usize = 1024;

    // Read the current value without applying an update.
    fn current(&self, seq: i64, digest: &[u8; 32], now: u64) -> bool {
        self.deadlines
            .get(seq as usize % Self::SLOTS)
            .is_some_and(|(known, until)| *until != 0 && now <= *until && known == digest)
    }

    // Retain the latest state for subsequent calls.
    fn remember(&mut self, seq: i64, frame: &[u8], bundle: &Bundle<'_>) {
        if frame.len() < 65536 || bundle.creation_time_ms == 0 {
            return;
        }
        if self.deadlines.is_empty() {
            self.deadlines.resize(Self::SLOTS, ([0; 32], 0));
        }
        // Hash the actual read, since a row could change between the page
        // snapshot and reserved_frame. The hint never authorizes a send.
        self.deadlines[seq as usize % Self::SLOTS] = (
            bpsec_crypto::sha256(frame),
            bundle.creation_time_ms.saturating_add(bundle.lifetime_ms),
        );
    }
}

/// Inspect a bounded page at each maintenance cycle. The cursor advances across
/// unexpired frames and wraps after the last page. Limit memory to one wire image.
fn expire_unrouted(
    store: &Store,
    plan: &native_routes::Routes,
    now: u64,
    reporter: Option<u64>,
    scan: &mut ExpiryScan,
) -> std::io::Result<bool> {
    const PAGE: u32 = 32;
    let ids = store
        .pending_identities(scan.cursor, PAGE)
        .map_err(std::io::Error::other)?;
    let full = ids.len() == PAGE as usize;
    for (seq, digest) in ids {
        scan.cursor = seq;
        if digest.is_some_and(|d| scan.current(seq, &d, now)) {
            continue;
        }
        let Some(frame) = store
            .reserved_frame(Some(seq))
            .map_err(std::io::Error::other)?
        else {
            continue;
        };
        let Some(wire) = frame.get(16..) else {
            continue;
        };
        let Ok(bundle) = transit_metadata(wire).or_else(|_| Bundle::decode_legacy_admin(wire))
        else {
            continue;
        };
        if digest.is_some() {
            scan.remember(seq, &frame, &bundle);
        }
        if (plan.graph_root().is_some() || plan.lookup(bundle.destination.0, now).is_none())
            && !matches!(lifetime(store, &frame, &bundle, now)?, Lifetime::Current)
        {
            let retire_if_pending = || {
                #[cfg(all(
                    test,
                    feature = "ltp",
                    feature = "epp",
                    feature = "tcpcl",
                    feature = "stcp",
                    feature = "spp"
                ))]
                primary_checks::before_claim(&frame);
                if let Some(_claim) = DispatchClaim::take(&frame) {
                    if store.is_pending(&frame)? {
                        discard_expired(store, &frame, now, reporter, None)?;
                    }
                }
                Ok::<_, std::io::Error>(())
            };
            retire_if_pending()?;
        }
    }
    if !full {
        scan.cursor = 0;
    }
    Ok(full)
}

/// Release expired payload bytes and retain the replay record.
fn discard_expired(
    store: &Store,
    frame: &[u8],
    now_ms: u64,
    report_node: Option<u64>,
    inbound: Option<(u64, u64, &Store)>,
) -> std::io::Result<bool> {
    use bpsec_bplib_rust::{bpsec::requested_expiration_report, status::DeletionReportPolicy};
    use sha2::{Digest, Sha256};
    use std::io;

    let wire = &frame[16..];
    let Ok(bundle) = transit_metadata(wire).or_else(|_| Bundle::decode_legacy_admin(wire)) else {
        return Ok(false);
    };
    match lifetime(store, frame, &bundle, now_ms)? {
        Lifetime::Current => return Ok(false),
        Lifetime::MissingBaseline => {
            store.release_local(frame)?;
            if inbound.is_none() {
                events::SEND.notify();
            }
            return Ok(true);
        }
        Lifetime::Expired => {}
    }
    let mut reported = false;
    if let Some(node) = report_node.filter(|node| *node == bundle.report_to.map_or(0, |eid| eid.0))
    {
        let report_origin = || {
            let (reporter, sequence_store) = match inbound {
                Some((local, source, output))
                    if bundle.destination == Ipn(local, 1) && bundle.source == Ipn(source, 1) =>
                {
                    (local, output)
                }
                Some(_) => (0, store),
                None => {
                    let reporter = bpsec_bplib_rust::bpsec::custody_transfer(wire)
                        .ok()
                        .flatten()
                        .map_or(bundle.source.0, |transfer| transfer.admin.0);
                    (reporter, store)
                }
            };
            (reporter, sequence_store)
        };
        let (reporter, sequence_store) = report_origin();
        if reporter == 0 {
            store.release_local(frame)?;
            count_expired();
            return Ok(true);
        }
        let mut stage_expiry_report = || {
            let sequence = sequence_store
                .reserve_bundle_sequence()
                .map_err(io::Error::other)?;
            let policy = DeletionReportPolicy {
                sources: [bundle.source].into(),
                report_to_nodes: [node].into(),
            };
            if let Some(wire) =
                requested_expiration_report(wire, Ipn(reporter, 0), now_ms, sequence, &policy)
                    .map_err(io::Error::other)?
            {
                let mut report = Sha256::digest(&wire)[..16].to_vec();
                report.extend(wire);
                if inbound.is_some() {
                    store.stage_report_handoff(frame, &report)?;
                    events::HANDOFF.notify();
                } else {
                    store.replace_with_report(frame, &report)?;
                    events::SEND.notify();
                }
                reported = true;
            }
            Ok::<_, io::Error>(())
        };
        stage_expiry_report()?;
    }
    if !reported {
        store.release_local(frame)?;
        if inbound.is_none() {
            events::SEND.notify();
        }
    }
    count_expired();
    Ok(true)
}

/// Count one expired bundle in both the total and reason-specific counters.
fn count_expired() {
    let mut counters = COUNTERS.lock().unwrap_or_else(|error| error.into_inner());
    counters.deleted = counters.deleted.saturating_add(1);
    counters.expired = counters.expired.saturating_add(1);
}

/// Return the total deletions in the upper half and expirations in the lower half.
#[no_mangle]
pub extern "C" fn RustBpNode_Deletions() -> u64 {
    let counters = COUNTERS.lock().unwrap_or_else(|error| error.into_inner());
    (u64::from(counters.deleted) << 32) | u64::from(counters.expired)
}

#[path = "support/worker_events.rs"]
mod events;
#[path = "support/native_routes.rs"]
// The cFE ABI still exposes contact configuration when no CGR senders exist.
#[cfg_attr(not(feature = "tcpcl"), allow(dead_code))]
mod native_routes;
#[cfg(all(feature = "spp", feature = "epp"))]
#[path = "support/spp_contacts.rs"]
mod spp_contacts;

// Check for explicit selection of the Space Packet Protocol adapter.
fn spp_requested() -> bool {
    std::env::var_os("RUST_BPNODE_SPP_CONTACTS").is_some()
}

/// Return the provisioned contact mask, or zero on a configuration error.
#[no_mangle]
pub extern "C" fn RustBpNode_LoadRoutes() -> u32 {
    native_routes::load().unwrap_or_else(|e| {
        eprintln!("Rust BPNode routing table: {e}");
        0
    })
}

/// Enumerate configured destinations for the fixed-size mission HK packet.
/// Legacy mode uses its original destination supplied by the shim.
#[no_mangle]
pub extern "C" fn RustBpNode_ContactDestination(contact: u32, item: u32, legacy: u64) -> u64 {
    match native_routes::active() {
        Some(t) => t
            .contacts
            .get(contact as usize)
            .and_then(|c| c.destinations.get(item as usize))
            .copied()
            .unwrap_or(0),
        None if item == 0 => legacy,
        None => 0,
    }
}

const PRIMARY_CONTACT: u32 = 1;
const ALTERNATE_CONTACT: u32 = 2;
static OPEN_CONTACTS: AtomicU32 = AtomicU32::new(u32::MAX);

/// Apply the validated cFE contact table to future dispatch attempts.
#[no_mangle]
pub extern "C" fn RustBpNode_SetContacts(mask: u32) {
    if OPEN_CONTACTS.swap(mask, Ordering::AcqRel) != mask {
        events::SEND.notify();
    }
}

// Constrain transmission to an interval in the contact plan.
#[derive(Clone, Copy, PartialEq)]
struct ContactWindow {
    start: u64,
    end: u64,
}

impl ContactWindow {
    const UNRESTRICTED: Self = Self { start: 0, end: 0 };

    /// Use a half-open DTN interval. Only the unrestricted sentinel permits an unknown clock.
    fn permits(self, now: Option<u64>) -> bool {
        (self.start == 0 && self.end == 0)
            || now.is_some_and(|time| self.start <= time && time < self.end)
    }
}

static CONTACT_WINDOWS: Mutex<[ContactWindow; 2]> = Mutex::new([ContactWindow::UNRESTRICTED; 2]);

/// Apply both validated cFE windows together.
#[no_mangle]
pub extern "C" fn RustBpNode_SetSchedule(
    primary_start: u64,
    primary_end: u64,
    alternate_start: u64,
    alternate_end: u64,
) {
    let replacement = [
        ContactWindow {
            start: primary_start,
            end: primary_end,
        },
        ContactWindow {
            start: alternate_start,
            end: alternate_end,
        },
    ];
    let mut current = CONTACT_WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    if *current != replacement {
        *current = replacement;
        drop(current);
        events::SEND.notify();
    }
}

/// Expose the native lab DTN clock to the cFS schedule test.
#[no_mangle]
pub extern "C" fn RustBpNode_DtnNow() -> u64 {
    dtn_now_ms().unwrap_or(0)
}

/// Apply the command mask first and then the legacy schedule for the two legacy contacts.
fn contact_open(contact: u32) -> bool {
    if OPEN_CONTACTS.load(Ordering::Acquire) & contact == 0 {
        return false;
    }
    if contact > ALTERNATE_CONTACT {
        return true;
    } // The legacy schedule has two windows.
    let index = usize::from(contact == ALTERNATE_CONTACT);
    CONTACT_WINDOWS
        .lock()
        .unwrap_or_else(|error| error.into_inner())[index]
        .permits(dtn_now_ms())
}

static FORWARDED: AtomicU32 = AtomicU32::new(0);
/// A native app owns every worker it starts. On partial startup failure or
/// shutdown, signal every worker before joining any in-flight contact.
#[derive(Default)]
struct Workers {
    /// A protected LTP source keeps one admission connection per generation.
    #[cfg(any(feature = "ltp", feature = "epp"))]
    admission: Option<std::sync::Arc<Mutex<Option<Store>>>>,
    #[cfg(any(feature = "ltp", feature = "epp"))]
    dispatches: Option<std::sync::Arc<secure_epp::Dispatches>>,
    #[cfg(any(feature = "ltp", feature = "epp"))]
    relay_release: Option<std::sync::Arc<secure_epp::RelayRelease>>,
    /// Prevent a busy passive peer from extending shutdown with new admissions.
    #[cfg(feature = "tcpcl")]
    stopping: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<(Sender<()>, JoinHandle<()>)>,
    #[cfg(unix)]
    listener_shutdown: Option<std::os::unix::net::UnixStream>,
}

impl Workers {
    /// Register a named worker only after its thread starts successfully.
    fn start(
        &mut self,
        name: String,
        run: impl FnOnce(mpsc::Receiver<()>) + Send + 'static,
    ) -> std::io::Result<()> {
        #[cfg(all(
            test,
            feature = "stcp",
            feature = "tcpcl",
            feature = "ltp",
            feature = "epp",
            feature = "spp"
        ))]
        egress::graph_boundary::spawning(&name)?;
        #[cfg(all(
            test,
            feature = "ltp",
            feature = "epp",
            feature = "tcpcl",
            feature = "stcp",
            feature = "spp"
        ))]
        primary_checks::before_spawn(&name, self.threads.len())?;
        let (stop, receiver) = mpsc::channel();
        let handle = thread::Builder::new()
            .name(name)
            .spawn(move || run(receiver))?;
        self.threads.push((stop, handle));
        Ok(())
    }
}

impl Drop for Workers {
    /// Wake every worker before joining so shutdown cannot wait for a full pacing interval.
    fn drop(&mut self) {
        #[cfg(feature = "tcpcl")]
        self.stopping.store(true, Ordering::Release);
        for (stop, _) in &self.threads {
            let _ = stop.send(());
        }
        // Signal before waking, including partially started generations.
        #[cfg(unix)]
        drop(self.listener_shutdown.take());
        events::HANDOFF.notify();
        events::SEND.notify();
        for (_, handle) in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

static EGRESS: Mutex<Option<Workers>> = Mutex::new(None);

/// An omitted identity pair selects the existing Rust host custody protocol.
fn transport_compiled(tcpcl: bool) -> bool {
    // Never silently fall back to a different wire protocol.
    [cfg!(feature = "stcp"), cfg!(feature = "tcpcl")][usize::from(tcpcl)]
}

/// Resolve configured local and remote TCPCL identities.
fn tcpcl_identities() -> std::io::Result<Option<(String, String)>> {
    if let Some(t) = native_routes::active() {
        let local = std::env::var("RUST_BPNODE_TCPCL_LOCAL_EID").map_err(std::io::Error::other)?;
        tcpcl_admin_eid(&local)?;
        return Ok(Some((local, t.contacts[0].peer.clone())));
    }
    match (
        std::env::var("RUST_BPNODE_TCPCL_LOCAL_EID"),
        std::env::var("RUST_BPNODE_TCPCL_PEER_EID"),
    ) {
        (Ok(local), Ok(remote)) if !local.is_empty() && !remote.is_empty() => {
            Ok(Some((local, remote)))
        }
        (Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => Ok(None),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

/// Load an optional binary AES-256 key exactly once during worker initialization.
fn tcpcl_bcb_key(
    variable: &str,
    tcpcl_enabled: bool,
) -> std::io::Result<Option<bpsec_crypto::KeyHandle>> {
    use std::io;

    let Some(path) = std::env::var_os(variable) else {
        return Ok(None);
    };
    if !tcpcl_enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BCB requires TCPCL",
        ));
    }
    bpsec_crypto::SoftwareCryptoProvider::load(path, bpsec_crypto::Usage::Confidentiality)
        .map(Some)
        .map_err(io::Error::other)
}

/// Update the forwarding blocks of a zero-timestamp bundle from its durable receipt time.
#[cfg(feature = "tcpcl")]
fn aged_tcpcl_wire(store: &Store, frame: &[u8], now_ms: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io;

    let wire = frame.get(16..).ok_or(io::ErrorKind::InvalidData)?;
    if !Bundle::decode_legacy_lab(wire).is_ok_and(|bundle| bundle.creation_time_ms == 0) {
        return Ok(None);
    }
    let received = store
        .receipt_time_ms(frame)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing receipt time"))?;
    bpsec_bplib_rust::bpsec::prepare_forwarding(wire, now_ms.saturating_sub(received), now_ms)
        .map(Some)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Send the BPv7 wire bytes on an isolated TCPCLv4 session.
#[cfg(all(test, feature = "tcpcl"))]
fn forward_tcpcl(
    store: &Store,
    address: std::net::SocketAddr,
    local_node: &str,
    expected_peer: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
) -> std::io::Result<bool> {
    use std::io;

    let Some(frame) = store.reserved_frame(None).map_err(io::Error::other)? else {
        return Ok(false);
    };
    send_tcpcl_frame(store, &frame, address, local_node, expected_peer, key)?;
    Ok(true)
}

/// Read routing and lifetime metadata for plain or protected transit traffic.
fn transit_metadata(wire: &[u8]) -> Result<Bundle<'_>, &'static str> {
    Bundle::decode_legacy_lab(wire)
        .or_else(|_| bpsec_bplib_rust::bpsec::protected_custody_metadata(wire))
}

/// Match only the explicitly allowed transit destination.
#[cfg(feature = "tcpcl")]
fn transit_destination(wire: &[u8], configured: Option<u64>) -> Option<u64> {
    configured
        .filter(|node| transit_metadata(wire).is_ok_and(|bundle| bundle.destination.0 == *node))
}

/// Explicit transit permission is separate from next-hop provisioning. The
/// alternate may also be used solely for originating traffic or returning CCS.
fn relay_destinations() -> std::io::Result<[Option<u64>; 2]> {
    let primary = configured_node("RUST_BPNODE_RELAY_NODE")?;
    let secondary = configured_node("RUST_BPNODE_ALT_RELAY_NODE")?;
    if let Some(dest) = secondary {
        if primary.is_none()
            || primary == secondary
            || !alternate_peer()?
                .zip(tcpcl_identities()?)
                .is_some_and(|(route, (_, peer))| route.destination == dest && route.eid != peer)
        {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "alternate transit destination requires a matching alternate contact and distinct primary destination"));
        }
    }
    Ok([primary, secondary])
}

/// Match the final BP destination once, independently of the immediate TCPCL peer.
fn allowed_transit(wire: &[u8], allowed: [Option<u64>; 2]) -> Option<u64> {
    if allowed == [None, None] {
        return None;
    }
    let destination = transit_metadata(wire).ok()?.destination.0;
    allowed.contains(&Some(destination)).then_some(destination)
}

/// Resolve transit admission from the same startup snapshot used by the senders.
fn configured_transit(wire: &[u8]) -> std::io::Result<Option<u64>> {
    if let Some(t) = native_routes::active() {
        let dest = transit_metadata(wire).ok().map(|b| b.destination.0);
        return Ok(dest.filter(|d| t.permits_transit(*d)));
    }
    Ok(allowed_transit(wire, relay_destinations()?))
}

/// Check route-table or legacy configuration before enabling transit handling.
fn has_transit_routes() -> std::io::Result<bool> {
    if let Some(t) = native_routes::active() {
        return Ok(t.has_transit());
    }
    Ok(relay_destinations()?[0].is_some())
}

/// Verify that a separately queued custody reply reaches the expected upstream peer.
#[cfg(feature = "tcpcl")]
fn return_route(node: u64, peer: &str) -> std::io::Result<bool> {
    if let Some(t) = native_routes::active() {
        return Ok(t
            .contacts
            .iter()
            .any(|c| c.peer == peer && c.destinations.contains(&node)));
    }
    Ok(alternate_peer()?.is_some_and(|r| r.destination == node && r.eid == peer))
}

// Identify the custody state associated with this transfer.
#[derive(Copy, Clone)]
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
enum CustodyScope {
    Destination(u64),
    #[cfg(feature = "tcpcl")]
    RecordedOffers,
}

#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
impl From<u64> for CustodyScope {
    /// Restrict a legacy return path to its configured final destination.
    fn from(d: u64) -> Self {
        Self::Destination(d)
    }
}

/// Independent return sessions can deliver a delayed signal after a handover.
#[cfg(feature = "tcpcl")]
fn peer_scope(local: &str, peer: &str) -> std::io::Result<Option<CustodyScope>> {
    if let Some(t) = native_routes::active() {
        return Ok(t
            .contacts
            .iter()
            .any(|c| c.peer == peer)
            .then_some(CustodyScope::RecordedOffers));
    }
    Ok(peer_transit_destination(local, peer)?.map(CustodyScope::Destination))
}

/// Limit asynchronously received custody signals to the destination owned by
/// this contact. In-session confirmations also match the offers on that session.
#[cfg(feature = "tcpcl")]
fn peer_transit_destination(local: &str, peer: &str) -> std::io::Result<Option<u64>> {
    let Some((local_id, primary_peer)) = tcpcl_identities()? else {
        return Ok(None);
    };
    if local_id != local {
        return Ok(None);
    }
    let [primary, alternate] = relay_destinations()?;
    if let Some(route) = alternate_peer()? {
        if route.eid == peer {
            return Ok(alternate.or(primary.filter(|d| *d == route.destination)));
        }
        if primary == Some(route.destination) {
            return Ok(None);
        }
    }
    Ok(if primary_peer == peer { primary } else { None })
}

/// Prepare a plain transit bundle once per send attempt, preserving the queued wire.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn transit_wire(
    store: &Store,
    frame: &[u8],
    now: u64,
    destination: u64,
) -> std::io::Result<Vec<u8>> {
    use std::io;

    let received = store.receipt_time_ms(frame)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "missing transit receipt time")
    })?;
    let wire = &frame[16..];
    let residence = now.saturating_sub(received);
    let forwarded = match bpsec_bplib_rust::bpsec::custody_transfer(wire) {
        Ok(Some(_)) => bpsec_bplib_rust::bpsec::prepare_forwarding(wire, residence, now),
        _ => bpsec_bplib_rust::bpsec::prepare_plain_forwarding(wire, destination, residence, now),
    };
    forwarded.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Read a two-component IPN administrative EID for the configured custody contact.
fn tcpcl_admin_eid(value: &str) -> std::io::Result<Ipn> {
    Ipn::administrative_uri(value)
        .ok_or_else(|| std::io::Error::other("custody requires an IPN administrative EID"))
}

#[path = "support/legacy_profiles.rs"]
mod profile_compat;

/// Load an explicit local security policy, rejecting partial or conflicting profiles.
fn endpoint_pair() -> std::io::Result<bpsec_bplib_rust::bpsec::EndpointPair> {
    use std::io::{Error, ErrorKind};
    let src = configured_node("RUST_BPNODE_SOURCE_NODE")?;
    let dst = configured_node("RUST_BPNODE_DESTINATION_NODE")?;
    match (src, dst) {
        (None, None) => profile_compat::legacy_pair(),
        (Some(a), Some(b)) if !profile_compat::selected() => {
            let pair = bpsec_bplib_rust::bpsec::EndpointPair::nodes(
                u32::try_from(a).map_err(Error::other)?,
                u32::try_from(b).map_err(Error::other)?,
            )
            .map_err(Error::other)?;
            bpsec_bplib_rust::bpsec::pin_transit_policy(pair).map_err(Error::other)?;
            Ok(pair)
        }
        _ => Err(ErrorKind::InvalidInput.into()),
    }
}

/// Resolve the inbound peer override for either direction of TCPCL contact establishment.
fn inbound_identities() -> std::io::Result<Option<(String, String)>> {
    let mut ids = tcpcl_identities()?;
    match std::env::var("RUST_BPNODE_TCPCL_IN_PEER_EID") {
        Ok(peer) => {
            let (_, remote) = ids.as_mut().ok_or(std::io::ErrorKind::InvalidInput)?;
            if peer.is_empty() {
                return Err(std::io::ErrorKind::InvalidInput.into());
            }
            *remote = peer;
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(e) => return Err(std::io::Error::other(e)),
    }
    Ok(ids)
}

/// Additional explicitly trusted upstream session identities. Each still has to
/// pass TLS identity checks when TLS is enabled, and name itself in its custody block.
fn additional_ingress_peers() -> std::io::Result<Vec<String>> {
    match std::env::var("RUST_BPNODE_TCPCL_EXTRA_IN_PEER_EIDS") {
        Err(std::env::VarError::NotPresent) => Ok(Vec::new()),
        Err(e) => Err(std::io::Error::other(e)),
        Ok(list) => list
            .split(',')
            .map(|item| {
                let peer = item.trim();
                tcpcl_admin_eid(peer)?;
                Ok(peer.to_owned())
            })
            .collect(),
    }
}

/// Resolve the report receiver shared by inbound and outbound contacts.
#[cfg(feature = "tcpcl")]
fn inbound_archive(
    tcpcl: bool,
) -> std::io::Result<Option<bpsec_bplib_rust::report_archive::ReportArchive>> {
    let Some(node) = configured_node("RUST_BPNODE_REPORT_ARCHIVE_NODE")? else {
        return Ok(None);
    };
    if !tcpcl {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    bpsec_bplib_rust::report_archive::ReportArchive::from_environment(Ipn(node, 0))
}

/// Apply the normal ingress peer, key, archive and durable admission policy to
/// application data arriving on a connection opened by the egress worker.
#[cfg(feature = "tcpcl")]
fn admit_reverse_transfer(
    wire: &[u8],
    local: &str,
    peer: &str,
    reply: &mut Option<Vec<u8>>,
) -> std::io::Result<()> {
    use std::io;
    let identities = inbound_identities()?;
    let extras = additional_ingress_peers()?;
    if std::env::var_os("RUST_BPNODE_LISTEN").is_none()
        || !identities.is_some_and(|(configured, upstream)| {
            configured == local && (upstream == peer || extras.iter().any(|id| id == peer))
        })
    {
        return Err(io::Error::other("peer is not configured for data ingress"));
    }
    let key = tcpcl_bcb_key("RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE", true)?;
    let archive = inbound_archive(true)?;
    let inbox = Store::open(std::path::Path::new(INBOX)).map_err(io::Error::other)?;
    admit_tcpcl_wire(
        &inbox,
        wire,
        key.as_ref(),
        archive.as_ref(),
        local,
        peer,
        reply,
    )
}

// Startup checks passive overrides against the same legal defaults used when
// active settings are absent. Actual contacts inherit the configured values.
const DEFAULT_SESSION_BUNDLES: usize = 1;
const DEFAULT_TCPCL_TIMEOUT_MS: u32 = 1000;

/// Set the total TCPCL contact budget independently of bundle lifetime. Slow
/// links carrying full-size CCSDS bundles can use a longer mission-specific budget.
fn tcpcl_timeout() -> std::io::Result<Duration> {
    let delay =
        configured_node("RUST_BPNODE_TCPCL_TIMEOUT_MS")?.unwrap_or(DEFAULT_TCPCL_TIMEOUT_MS.into());
    let ms = u32::try_from(delay).map_err(std::io::Error::other)?;
    Ok(Duration::from_millis(ms.into()))
}

/// Load mission TLS credentials as a complete set. A missing file or a
/// peer without TLS fails a protected contact before any bundle is sent.
#[cfg(feature = "tcpcl")]
fn tcpcl_tls_context() -> std::io::Result<Option<bpsec_bplib_rust::tcpcl_tls::Credentials>> {
    use std::env::var_os;
    match (
        var_os("RUST_BPNODE_TCPCL_TLS_CA"),
        var_os("RUST_BPNODE_TCPCL_TLS_CERT"),
        var_os("RUST_BPNODE_TCPCL_TLS_KEY"),
    ) {
        (None, None, None) => Ok(None),
        (Some(ca), Some(cert), Some(key)) => {
            bpsec_bplib_rust::tcpcl_tls::credentials(ca.as_ref(), cert.as_ref(), key.as_ref())
                .map(Some)
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCPCL TLS requires CA, certificate chain and key",
        )),
    }
}

/// Resolve one optional legacy peer. An absent setting means strict CCSDS
/// for all contacts. The peer must be an exact IPN administrative endpoint.
fn legacy_ccs() -> std::io::Result<Option<Ipn>> {
    use std::env::{var, VarError::NotPresent};
    match (
        var("RUST_BPNODE_CCS_FORMAT"),
        var("RUST_BPNODE_LEGACY_CCS_PEER"),
    ) {
        (Err(NotPresent), Err(NotPresent)) => Ok(None),
        (Ok(mode), Err(NotPresent)) if mode == "ccsds" => Ok(None),
        (Ok(mode), Ok(peer)) if mode == "legacy" => tcpcl_admin_eid(&peer).map(Some),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

/// Build a custody reply using the configured peer wire profile.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn custody_reply(
    local: Ipn,
    transfer: bpsec_bplib_rust::custody::CustodyTransfer,
    destination: Ipn,
    now: u64,
    sequence: u64,
    accepted: bool,
) -> std::io::Result<Vec<u8>> {
    use bpsec_bplib_rust::custody::{encode_ccsds_signal, encode_legacy_signal};
    #[cfg(all(feature = "spp", feature = "epp"))]
    if spp_contacts::routed() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // The primary count is independent of the full custody sequence in the payload.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        return bpsec_bplib_rust::custody::encode_routed_ccsds_signal(
            local,
            transfer,
            destination,
            now,
            NEXT.fetch_add(1, Ordering::Relaxed),
            accepted,
        )
        .map_err(std::io::Error::other);
    }
    if legacy_ccs()? == Some(transfer.admin) {
        encode_legacy_signal(local, transfer, now, sequence, accepted)
    } else {
        encode_ccsds_signal(local, transfer, destination, now, sequence, accepted)
    }
    .map_err(std::io::Error::other)
}

/// Read the custody retry period in milliseconds. One second is the lab default.
fn custody_retry_ms() -> std::io::Result<u64> {
    let delay = configured_node("RUST_BPNODE_CUSTODY_RETRY_MS")?.unwrap_or(1000);
    if delay > u64::from(u32::MAX) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(delay)
}

/// Bound the number of offers on one native TCPCL contact. One preserves the
/// historical exchange with peers that close after every transfer.
fn tcpcl_session_bundles() -> std::io::Result<usize> {
    match configured_node("RUST_BPNODE_TCPCL_SESSION_BUNDLES")? {
        None => Ok(DEFAULT_SESSION_BUNDLES),
        Some(n @ 1..=32) => Ok(n as usize),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCPCL session bundle count must be 1 through 32",
        )),
    }
}

/// Bound active custody receipts independently of passive session limits.
/// The worker owns a single socket and observes its generation's stop flag.
#[cfg(feature = "tcpcl")]
#[derive(Clone)]
struct RollingWindow {
    slots: usize,
    lifetime: Duration,
    stopping: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "tcpcl")]
impl RollingWindow {
    /// An absent window preserves fixed sessions. Reject a lifetime alone.
    fn parse(
        slots: Option<u64>,
        ms: Option<u64>,
        stopping: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<Option<Self>> {
        match (slots, ms) {
            (None, None) => Ok(None),
            (Some(n @ 1..=4096), None | Some(1..=4_294_967_295)) => Ok(Some(Self {
                slots: n as usize,
                lifetime: Duration::from_millis(ms.unwrap_or(120000)),
                stopping,
            })),
            _ => Err(std::io::ErrorKind::InvalidInput.into()),
        }
    }
}

/// Peek between queue scans without consuming a partial TCPCL header.
/// DeadlineStream restores the exchange timeout before each actual read.
#[cfg(feature = "tcpcl")]
fn wait_duplex(socket: &std::net::TcpStream, remaining: Duration) -> std::io::Result<bool> {
    use std::io::ErrorKind;
    if remaining.is_zero() {
        return Ok(false);
    }
    socket.set_read_timeout(Some(remaining.min(Duration::from_millis(25))))?;
    match socket.peek(&mut [0u8]) {
        Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// One immutable snapshot per accepted connection. The count is a soft
/// boundary because duplex replies can finish additional inbound transfers.
#[cfg(feature = "tcpcl")]
#[derive(Debug, Clone, Copy)]
struct PassiveContact<'a> {
    count: usize,
    lifetime: Duration,
    exchange: Duration,
    stopping: Option<&'a std::sync::atomic::AtomicBool>,
}

/// Passive contacts may have a different lifetime and burst from active sends.
/// Preserve the historical shared limits unless the operator explicitly opts in.
#[cfg(feature = "tcpcl")]
fn ingress_limits() -> std::io::Result<PassiveContact<'static>> {
    configured_passive_limits(tcpcl_session_bundles()?, tcpcl_timeout()?)
}

/// Resolve any explicit passive limits, retaining the caller's exchange deadline.
#[cfg(feature = "tcpcl")]
fn configured_passive_limits(
    count: usize,
    timeout: Duration,
) -> std::io::Result<PassiveContact<'static>> {
    passive_limits(
        count,
        timeout,
        configured_node("RUST_BPNODE_TCPCL_INGRESS_BUNDLES")?,
        configured_node("RUST_BPNODE_TCPCL_INGRESS_TIMEOUT_MS")?,
    )
}

/// Keep a hard lifetime even on a busy link. Only a completed admission can
/// refresh the shorter exchange deadline, never partial bytes or keepalives.
#[cfg(feature = "tcpcl")]
fn passive_limits(
    default_count: usize,
    timeout: Duration,
    count: Option<u64>,
    ms: Option<u64>,
) -> std::io::Result<PassiveContact<'static>> {
    let count = count.unwrap_or(default_count as u64);
    let ms = ms.unwrap_or(timeout.as_millis() as u64);
    if !(1..=4096).contains(&count) || !(1..=u64::from(u32::MAX)).contains(&ms) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(PassiveContact {
        count: count as usize,
        lifetime: Duration::from_millis(ms),
        exchange: timeout,
        stopping: None,
    })
}

/// Measure completed and failed TCPCL operations on a monotonic clock when enabled.
#[cfg(feature = "tcpcl")]
fn trace_tcpcl<T>(
    phase: &str,
    operation: impl FnOnce() -> std::io::Result<T>,
) -> std::io::Result<T> {
    if std::env::var_os("RUST_BPNODE_TCPCL_TRACE").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return operation();
    }
    let start = Instant::now();
    let result = operation();
    eprintln!(
        "TCPCL_TIME {} {} {}",
        phase,
        match &result {
            Ok(_) => "ok",
            Err(e) if contact_deferred(e) => "deferred",
            Err(_) => "error",
        },
        start.elapsed().as_micros()
    );
    result
}

/// Test entry point for sending one frame on a newly opened connection.
#[cfg(all(test, feature = "tcpcl"))]
fn send_tcpcl_frame(
    store: &Store,
    frame: &[u8],
    address: std::net::SocketAddr,
    local_node: &str,
    expected_peer: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
) -> std::io::Result<()> {
    let timeout = tcpcl_timeout()?;
    let socket = std::net::TcpStream::connect_timeout(&address, timeout)?;
    send_connected_frame(
        store,
        frame,
        socket,
        timeout,
        local_node,
        expected_peer,
        key,
        1,
        None,
        PRIMARY_CONTACT,
        None,
        None,
    )
}

/// The fixed-size receipt needed to correlate an in-flight offer. Payloads
/// stay in SQLite until the peer accepts custody or the bundle expires.
#[cfg(feature = "tcpcl")]
struct CustodyOffer {
    // Later ACKs must never hide an earlier missing custody signal.
    started: Instant,
    // Drop route ownership with the live receipt in persistent mode.
    claim: Option<DispatchClaim>,
    id: [u8; 16],
    digest: [u8; 32],
    transfer: bpsec_bplib_rust::custody::CustodyTransfer,
    destination: Ipn,
    acknowledged: bool,
    accepted: bool,
}

#[cfg(feature = "tcpcl")]
impl CustodyOffer {
    /// Correlate a repeated offer with its disposition without logging application data.
    fn trace(&self, event: &str) {
        if std::env::var_os("RUST_BPNODE_TCPCL_TRACE").as_deref() == Some(std::ffi::OsStr::new("1"))
        {
            static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            eprintln!(
                "TCPCL_CUSTODY {} {:032x} {}",
                event,
                u128::from_be_bytes(self.id),
                START.get_or_init(Instant::now).elapsed().as_micros()
            );
        }
    }

    /// Keep the original residence-time and expiration rules for every offer in a batch.
    #[allow(clippy::too_many_arguments)] // Keep the existing transport call signature.
    // Register the custody offer before transmission so a reply cannot outrun durable state.
    fn arm(
        store: &Store,
        frame: &[u8],
        wire: &[u8],
        transfer: bpsec_bplib_rust::custody::CustodyTransfer,
        now: u64,
        peer: &str,
        writer_wait: Duration,
        protected: Option<&[u8]>,
    ) -> std::io::Result<Self> {
        use sha2::{Digest, Sha256};
        use std::io;
        let subject = transit_metadata(wire).map_err(io::Error::other)?;
        let expiry = if subject.creation_time_ms == 0 {
            let age = bpsec_bplib_rust::bpsec::bundle_age_ms(wire)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("missing Bundle Age"))?;
            now.saturating_add(subject.lifetime_ms.saturating_sub(age))
        } else {
            subject.creation_time_ms.saturating_add(subject.lifetime_ms)
        };
        let due = now
            .saturating_add(custody_retry_ms()?)
            .min(expiry.saturating_add(1));
        // A static route authorizes a destination, not every queued bundle.
        // Persist the same normalized administrative EID used by late CCS lookup
        // before exposing bytes. A crash between commit and send leaves a retry.
        let authorized_peer = format!("ipn:{}.0", tcpcl_admin_eid(peer)?.0);
        if !store.arm_transmission(
            frame,
            Some(&authorized_peer),
            now,
            due,
            writer_wait,
            protected,
        )? {
            return Err(io::Error::other("custody offer no longer eligible"));
        }
        Ok(Self {
            id: frame[..16].try_into().unwrap(),
            started: Instant::now(),
            claim: None,
            digest: Sha256::digest(frame).into(),
            transfer,
            destination: subject.destination,
            acknowledged: false,
            accepted: false,
        })
    }
}

/// Count a completed handoff exactly once, including successful members of a
/// batch whose remaining transfers subsequently fail.
fn count_forwarded() {
    let _ = FORWARDED.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(1))
    });
}

/// Release confirmed subjects and leave refusals in durable storage for retry.
#[cfg(feature = "tcpcl")]
fn apply_offer_signals(
    store: &Store,
    subjects: &mut Vec<CustodyOffer>,
    signals: &[bpsec_bplib_rust::custody::CustodySignal],
) -> std::io::Result<bool> {
    use bpsec_bplib_rust::custody::confirms_acceptance_at;
    let mut refused = false;
    // Every entry was offered on this authenticated/configured contact.
    // Only the signal's matching range and destination can release it.
    // Collect compact receipts only for an aggregate CCS. Keep the common
    // singleton allocation-free. Do not advance counters or forget any
    // outstanding offer until all matched releases have committed.
    let accepted = |subject: &CustodyOffer| {
        confirms_acceptance_at(signals, subject.transfer, Some(subject.destination))
    };
    let mut matches = subjects.iter().filter(|s| accepted(s));
    if let Some(first) = matches.next() {
        if let Some(second) = matches.next() {
            let mut batch = Vec::with_capacity(subjects.len());
            batch.push((first.id, first.digest));
            batch.push((second.id, second.digest));
            batch.extend(matches.map(|s| (s.id, s.digest)));
            store.release_custody_batch(&batch)?;
        } else {
            store.release_custody_digest(&first.id, &first.digest)?;
        }
    }
    let mut index = 0;
    while index < subjects.len() {
        let subject = &mut subjects[index];
        if accepted(subject) {
            subject.trace("accepted");
            if subject.acknowledged {
                subjects.swap_remove(index);
                count_forwarded();
            } else {
                subject.accepted = true;
                index += 1;
            }
        } else if signals
            .iter()
            .any(|s| !s.accepted && s.covers(subject.transfer, Some(subject.destination)))
        {
            subject.trace("refused");
            subjects.swap_remove(index);
            refused = true;
        } else {
            index += 1;
        }
    }
    Ok(refused)
}

/// A plan handover can wake two senders while a socket is still in flight.
struct DispatchClaim([u8; 16]);
static CLAIMS: Mutex<std::collections::BTreeSet<[u8; 16]>> =
    Mutex::new(std::collections::BTreeSet::new());
impl DispatchClaim {
    /// Skip a frame still owned by a sender from the previous contact window.
    #[cfg(feature = "tcpcl")]
    fn held(frame: &[u8]) -> bool {
        frame.get(..16).is_some_and(|id| {
            CLAIMS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(id)
        })
    }

    /// Claim the frame ID exclusively while this worker schedules or transmits it.
    fn take(frame: &[u8]) -> Option<Self> {
        let id = frame.get(..16)?.try_into().ok()?;
        // Never construct a losing guard. Its destructor would try to lock
        // CLAIMS again and remove the other sender's reservation.
        let inserted = CLAIMS.lock().unwrap_or_else(|e| e.into_inner()).insert(id);
        inserted.then(|| Self(id))
    }
}
impl Drop for DispatchClaim {
    /// Release the in-flight ID on every exit, including contact failure.
    fn drop(&mut self) {
        CLAIMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// A queue reservation may lose a race with another worker after scheduling.
/// Wait only outside SQLite and after the failed operation drops its leases.
/// Limit the wait to keep stop, expiry and contact changes responsive.
fn retry_queue_pressure(error: &std::io::Error) -> bool {
    let Some(rusqlite::Error::FromSqlConversionFailure(_, _, cause)) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rusqlite::Error>())
    else {
        return false;
    };
    cause
        .downcast_ref::<std::io::Error>()
        .is_some_and(|request| {
            Budget::node().is_ok_and(|b| b.retry_ready(request, Duration::from_millis(10)))
        })
}

/// A second frame is optional: finish receiving outstanding custody signals
/// when no more workspace is available instead of aborting the active batch.
#[cfg(feature = "tcpcl")]
fn burst_candidate(
    result: rusqlite::Result<Option<bpsec_bplib_rust::host_custody::QueuedFrame>>,
) -> std::io::Result<Option<bpsec_bplib_rust::host_custody::QueuedFrame>> {
    match result {
        Err(rusqlite::Error::FromSqlConversionFailure(_, _, ref e))
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) =>
        {
            Ok(None)
        }
        other => other.map_err(std::io::Error::other),
    }
}

/// Materialize the first BCB once. On retransmission recover its exact wire
/// representation across restarts, authenticating it under the current policy.
/// This never exports source key material to an intermediate relay.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn protected_source_image(
    store: &Store,
    frame: &[u8],
    subject: &[u8],
    key: &bpsec_crypto::KeyHandle,
    pin: bool,
) -> std::io::Result<Vec<u8>> {
    use bpsec_bplib_rust::bpsec::{protect_for_pair, validate_protected_retry};
    let pair = endpoint_pair()?;
    if pin {
        if let Some(wire) = store.protected_retry(frame)? {
            validate_protected_retry(key, subject, &wire, pair).map_err(std::io::Error::other)?;
            return Ok(wire);
        }
    }
    protect_for_pair(key, subject, pair).map_err(std::io::Error::other)
}

/// Only locally originated, unprotected stored subjects with local custody
/// qualify for a source batch. Every member must name the same endpoint,
/// including service. Endpoint protection is applied separately at transmit.
#[cfg(feature = "tcpcl")]
fn source_batch_destination(wire: &[u8], local: Ipn) -> Option<Ipn> {
    let (bundle, transfer) = Bundle::decode_local_with_custody(wire).ok()?;
    (bundle.source.0 == local.0 && transfer?.admin == local).then_some(bundle.destination)
}

/// Leave time for transport and never let one SQLite writer consume the
/// contact. On a quiet session, parallel routes can briefly serialize their
/// first offers. Once any reply is due, prioritize servicing that traffic.
#[cfg(feature = "tcpcl")]
fn offer_writer_wait(timeout: Duration, remaining: Duration, busy: bool) -> Duration {
    let cap = Duration::from_millis(if busy { 25 } else { 250 });
    (timeout / 10).min(remaining / 2).min(cap)
}

/// Fixed sessions share a single deadline. Leave at least half the budget
/// for a large transfer and its custody signal, even after a fast prefix.
/// Finish the prefix before arming more work on a fresh session.
#[cfg(feature = "tcpcl")]
fn defer_batch_member(len: usize, remaining: Duration, timeout: Duration) -> bool {
    len >= 65536 && remaining <= timeout / 2
}

/// Distinguish an unstarted transfer from a failed send on a live stream.
#[cfg(feature = "tcpcl")]
#[derive(Debug)]
struct ContactClosed;

#[cfg(feature = "tcpcl")]
impl std::fmt::Display for ContactClosed {
    // Format a diagnostic for the caller's output stream.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("contact closed before TCPCL transfer")
    }
}

#[cfg(feature = "tcpcl")]
impl std::error::Error for ContactClosed {}

// Classify deferral before the first byte so custody can be retried safely.
#[cfg(feature = "tcpcl")]
fn contact_deferred(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|cause| cause.is::<ContactClosed>())
}

/// Check immediately before handing the first XFER_SEGMENT header to TCPCL's
/// transport. After any bytes are accepted, finish the frame and its ACK even
/// if the contact closes. An interrupted first write must check again.
#[cfg(feature = "tcpcl")]
struct ContactWriter<'a> {
    stream: &'a mut dyn bpsec_bplib_rust::tcpcl_tls::Transport,
    may_start: Option<&'a dyn Fn() -> bool>,
}

#[cfg(feature = "tcpcl")]
impl std::io::Write for ContactWriter<'_> {
    // Write the supplied bytes to the active stream and report the number consumed.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.may_start.is_some_and(|check| !check()) {
            return Err(std::io::Error::other(ContactClosed));
        }
        let n = self.stream.write(bytes)?;
        if n != 0 {
            self.may_start = None;
        }
        Ok(n)
    }

    // Flush pending output and propagate the underlying I/O result.
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(feature = "tcpcl")]
impl std::io::Read for ContactWriter<'_> {
    // Read available bytes into the caller's buffer and report progress.
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(bytes)
    }
}

#[cfg(feature = "tcpcl")]
#[path = "support/transmission.rs"]
mod transmission;
#[cfg(feature = "tcpcl")]
use transmission::send_connected_frame;

/// Validate the source, destination, and lifetime before acting on a custody signal.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn current_custody_signals(
    wire: &[u8],
    downstream: Ipn,
    local: Ipn,
    now: u64,
) -> std::io::Result<Vec<bpsec_bplib_rust::custody::CustodySignal>> {
    use bpsec_bplib_rust::custody::{decode_ccs_bundle_for, CcsFormat};
    use std::io;
    let format = if legacy_ccs()? == Some(downstream) {
        CcsFormat::Legacy
    } else {
        CcsFormat::Ccsds
    };
    let signals =
        decode_ccs_bundle_for(wire, downstream, local, format).map_err(io::Error::other)?;
    let envelope = Bundle::decode_legacy_admin(wire).map_err(io::Error::other)?;
    let age = if envelope.creation_time_ms == 0 {
        bpsec_bplib_rust::custody::clockless_ccs_age(wire).map_err(io::Error::other)?
    } else {
        now.saturating_sub(envelope.creation_time_ms)
    };
    if age > envelope.lifetime_ms {
        return Err(io::Error::other(
            "invalid downstream custody signal lifetime",
        ));
    }
    Ok(signals)
}

/// Apply a late custody signal only to records offered to this peer. Static
/// routes also require their configured destination. Old queues without an
/// offer association remain retained until a retry records the peer or expiry.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn apply_transit_ccs(
    store: &Store,
    wire: &[u8],
    local: Ipn,
    downstream: Ipn,
    scope: impl Into<CustodyScope>,
    now: u64,
) -> std::io::Result<()> {
    let matches = transit_ccs_match(wire, local, downstream, scope.into(), now)?;
    store.release_matching_offers(&format!("ipn:{}.0", downstream.0), matches)
}

/// Validate the response before taking any volatile dispatch prefix. Use
/// the identical destination and sequence checks for both release paths.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn transit_ccs_match(
    wire: &[u8],
    local: Ipn,
    downstream: Ipn,
    scope: CustodyScope,
    now: u64,
) -> std::io::Result<impl Fn(&[u8]) -> bool> {
    use bpsec_bplib_rust::{bpsec::custody_transfer, custody::confirms_acceptance_at};
    let signals = current_custody_signals(wire, downstream, local, now)?;
    Ok(move |frame: &[u8]| {
        let wire = &frame[16..];
        let Ok(Some(transfer)) = custody_transfer(wire) else {
            return false;
        };
        if transfer.admin != local {
            return false;
        }
        let destination = transit_metadata(wire).ok().map(|b| b.destination);
        match scope {
            #[cfg(feature = "tcpcl")]
            CustodyScope::RecordedOffers => (),
            CustodyScope::Destination(node) => {
                if destination.map(|d| d.0) != Some(node) {
                    return false;
                }
            }
        }
        confirms_acceptance_at(&signals, transfer, destination)
    })
}

// Keep alternate contact addressing separate from the primary peer.
struct AlternatePeer {
    destination: u64,
    address: std::net::SocketAddr,
    eid: String,
}

/// Read an optional second TCPCL path. The primary path remains the default.
fn alternate_peer() -> std::io::Result<Option<AlternatePeer>> {
    use std::io;

    match (
        configured_node("RUST_BPNODE_ALT_NEXT_DESTINATION")?,
        std::env::var("RUST_BPNODE_ALT_PEER"),
        std::env::var("RUST_BPNODE_TCPCL_ALT_PEER_EID"),
    ) {
        (None, Err(std::env::VarError::NotPresent), Err(std::env::VarError::NotPresent)) => {
            Ok(None)
        }
        (Some(destination), Ok(address), Ok(eid)) if !eid.is_empty() => Ok(Some(AlternatePeer {
            destination,
            address: address.parse().map_err(io::Error::other)?,
            eid,
        })),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "incomplete alternate TCPCL route",
        )),
    }
}

/// Partition the queue by ultimate BP destination, including administrative reports.
#[cfg(feature = "tcpcl")]
fn uses_alternate(frame: &[u8], destination: u64) -> bool {
    wire_destination(frame) == Some(destination)
}

/// Decode the final node for application and administrative bundles.
#[cfg(feature = "tcpcl")]
fn wire_destination(frame: &[u8]) -> Option<u64> {
    frame.get(16..).and_then(|wire| {
        transit_metadata(wire)
            .or_else(|_| Bundle::decode_legacy_admin(wire))
            .ok()
            .map(|bundle| bundle.destination.0)
    })
}

/// Monotonic redial timer owned by a single outbound contact. Only TCP connect
/// failures arm it. Bundle expiration and custody retry timers run independently.
#[derive(Default)]
#[cfg(feature = "tcpcl")]
struct ContactRedial {
    delay: Duration,
    eligible_at: Option<Instant>,
}

#[cfg(feature = "tcpcl")]
impl ContactRedial {
    /// Permit a new dial when the last failure's quiet period has elapsed.
    fn ready(&self, now: Instant) -> bool {
        self.eligible_at.is_none_or(|deadline| now >= deadline)
    }

    /// Connect at most once per interval while the peer is unreachable. A
    /// successful connection makes the following bundle eligible immediately.
    fn connect(
        &mut self,
        address: std::net::SocketAddr,
        timeout: Duration,
    ) -> std::io::Result<Option<std::net::TcpStream>> {
        if !self.ready(Instant::now()) {
            return Ok(None);
        }
        match trace_tcpcl("dial", || {
            std::net::TcpStream::connect_timeout(&address, timeout)
        }) {
            Ok(socket) => {
                self.eligible_at = None;
                Ok(Some(socket))
            }
            Err(error) => {
                self.eligible_at = Some(Instant::now() + self.delay);
                Err(error)
            }
        }
    }
}

/// A graph sender advertises its availability after completing its previous batch.
#[cfg(feature = "tcpcl")]
struct DispatchSlot {
    ready: std::sync::Arc<std::sync::atomic::AtomicBool>,
    sender: mpsc::SyncSender<std::collections::VecDeque<i64>>,
}

/// Scan durable candidates only when a ready sender has an open first hop.
/// This gate does not constrain CGR path ranking or predict whether a frame fits.
/// Returns the number of candidates visited. Expiry runs independently during blackouts.
#[cfg(feature = "tcpcl")]
fn dispatch_graph(
    store: &Store,
    plan: &native_routes::Routes,
    now: u64,
    key: Option<&bpsec_crypto::KeyHandle>,
    slots: &[DispatchSlot],
    burst: usize,
) -> std::io::Result<usize> {
    let mut ready = plan.active_first_hops(now);
    for (id, slot) in slots.iter().enumerate() {
        let bit = 1u32 << id;
        if ready & bit != 0 && (!slot.ready.load(Ordering::Acquire) || !contact_open(bit)) {
            ready &= !bit;
        }
    }
    if ready == 0 {
        return Ok(0);
    }
    let budget = Budget::node()?;
    let mut deferred = None;
    let mut visited = 0;
    let mut batches = vec![std::collections::VecDeque::new(); slots.len()];
    store
        .visit_eligible_ref(now, |seq, frame| {
            visited += 1;
            if !DispatchClaim::held(frame) {
                // A saturated bulk sender must not block shorter traffic.
                // Skip costly wire sizing for rows we cannot currently copy.
                if !budget.outbound_ready(frame.len(), Duration::ZERO) {
                    deferred = Some(deferred.map_or(frame.len(), |n: usize| n.min(frame.len())));
                    return true;
                }
                if let Some(id) = planned_contact(plan, store, frame, now, key) {
                    let bit = 1u32 << id;
                    if ready & bit != 0 {
                        batches[id].push_back(seq);
                        if batches[id].len() == burst {
                            ready &= !bit;
                        }
                    }
                }
            }
            ready != 0
        })
        .map_err(std::io::Error::other)?;
    // Publish after releasing SQLite's read snapshot. Only row IDs cross the channel.
    for (slot, batch) in slots.iter().zip(batches) {
        if !batch.is_empty() {
            slot.ready.store(false, Ordering::Release);
            if slot.sender.try_send(batch).is_err() {
                slot.ready.store(true, Ordering::Release);
            }
        }
    }
    // A lease may have been released between the scan and this wait. Check
    // capacity under the allocator lock instead of relying on an edge alone.
    if deferred.is_some_and(|n| budget.outbound_ready(n, Duration::from_millis(10))) {
        events::SEND.notify();
    }
    Ok(visited)
}

/// Expire the selected frame or offer it on an open contact when a dial is due.
#[cfg(feature = "tcpcl")]
#[allow(clippy::too_many_arguments)] // Keep the existing transport call signature.
// Apply expiry, contact and redial checks before starting a TCPCL transfer.
fn forward_tcpcl_route(
    store: &Store,
    frame: Option<impl AsRef<[u8]>>,
    address: std::net::SocketAddr,
    local: &str,
    remote: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
    report_node: Option<u64>,
    contact: u32,
    redial: &mut ContactRedial,
    burst: usize,
    scheduled: Option<&mut std::collections::VecDeque<i64>>,
    rolling: Option<&RollingWindow>,
) -> std::io::Result<bool> {
    let Some(owned) = frame else { return Ok(false) };
    let frame = owned.as_ref();
    if let Some(now) = dtn_now_ms() {
        if discard_expired(store, frame, now, report_node, None)? {
            return Ok(false);
        }
    }
    if !contact_open(contact) {
        return Ok(false);
    }
    let timeout = tcpcl_timeout()?;
    let Some(socket) = redial.connect(address, timeout)? else {
        return Ok(false);
    };
    send_connected_frame(
        store,
        owned,
        socket,
        timeout,
        local,
        remote,
        key,
        burst,
        report_node,
        contact,
        scheduled,
        rolling,
    )?;
    Ok(true)
}

/// Encoded wire bits and acknowledged transfers since the previous report.
#[repr(C)]
pub struct TransferTotals {
    bits: u64,
    count: u64,
}

static EGRESS_TOTALS: Mutex<TransferTotals> = Mutex::new(TransferTotals { bits: 0, count: 0 });
static INGRESS_TOTALS: Mutex<TransferTotals> = Mutex::new(TransferTotals { bits: 0, count: 0 });

static REJECTED_INGRESS_TOTALS: Mutex<TransferTotals> =
    Mutex::new(TransferTotals { bits: 0, count: 0 });
static RECEIVED: AtomicU32 = AtomicU32::new(0);

/// Report accepted inbound bundles since the last bundle-counter reset.
#[no_mangle]
pub extern "C" fn RustBpNode_Received() -> u32 {
    RECEIVED.load(Ordering::Relaxed)
}

/// Read and reset the interval totals for complete transfers rejected on admission.
#[no_mangle]
pub extern "C" fn RustBpNode_TakeRejectedIngressTotals() -> TransferTotals {
    take_transfer_totals(&REJECTED_INGRESS_TOTALS)
}

/// Record the admission decision separately from the transport acknowledgment.
fn record_ingress(bytes: usize, accepted: bool) {
    account_ingress(
        bytes,
        accepted,
        &INGRESS_TOTALS,
        &REJECTED_INGRESS_TOTALS,
        &RECEIVED,
    );
}

/// Route one complete transfer to its interval counters and track accepted bundles.
fn account_ingress(
    bytes: usize,
    accepted: bool,
    ingress: &Mutex<TransferTotals>,
    rejected: &Mutex<TransferTotals>,
    received: &AtomicU32,
) {
    if accepted {
        count_transfer(ingress, bytes);
        let _ = received.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            Some(count.saturating_add(1))
        });
    } else {
        count_transfer(rejected, bytes);
    }
}

/// Take a consistent egress interval snapshot and clear it for the next report.
#[no_mangle]
pub extern "C" fn RustBpNode_TakeEgressTotals() -> TransferTotals {
    take_transfer_totals(&EGRESS_TOTALS)
}

/// Take a consistent ingress interval snapshot and clear it for the next report.
#[no_mangle]
pub extern "C" fn RustBpNode_TakeIngressTotals() -> TransferTotals {
    take_transfer_totals(&INGRESS_TOTALS)
}

/// Snapshot and zero both counters under the same lock.
fn take_transfer_totals(source: &Mutex<TransferTotals>) -> TransferTotals {
    let mut totals = source.lock().unwrap_or_else(|error| error.into_inner());
    std::mem::replace(&mut *totals, TransferTotals { bits: 0, count: 0 })
}

/// Add the actual encoded bundle length to the current reporting interval.
fn count_transfer(target: &Mutex<TransferTotals>, bytes: usize) {
    let mut totals = target.lock().unwrap_or_else(|error| error.into_inner());
    totals.bits = totals.bits.saturating_add((bytes as u64).saturating_mul(8));
    totals.count = totals.count.saturating_add(1);
}

/// Count successful STCP, LTP or EPP forwarding. Empty polls are normal.
#[cfg(any(feature = "stcp", feature = "ltp", feature = "epp"))]
fn note_forward(result: std::io::Result<bool>) {
    match result {
        Err(error) => eprintln!("Rust BPNode forward: {error}"),
        Ok(true) => {
            count_forwarded();
        }
        Ok(false) => {}
    }
}

/// Read the shared BPNode worker pacing setting at startup.
fn worker_sleep() -> Option<Duration> {
    match std::env::var("BPNODE_WORKER_SLEEP_MS") {
        Ok(value) => parse_worker_sleep(&value),
        Err(std::env::VarError::NotPresent) => Some(Duration::from_millis(1)),
        Err(_) => None,
    }
    .or_else(|| {
        eprintln!("BPNODE_WORKER_SLEEP_MS must be an unsigned 32-bit integer in milliseconds");
        None
    })
}

/// Parse decimal milliseconds in the same range as C OSAL pacing.
fn parse_worker_sleep(value: &str) -> Option<Duration> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let ms: u32 = value.parse().ok()?;
    Some(Duration::from_millis(u64::from(ms)))
}

/// Wait between worker iterations, waking immediately when shutdown is requested.
fn wait_for_worker_cycle(stop: &mpsc::Receiver<()>, mut delay: Duration) -> bool {
    const MAX_SLICE: Duration = Duration::from_millis(100);

    loop {
        let slice = delay.min(MAX_SLICE);
        if stop.recv_timeout(slice) != Err(RecvTimeoutError::Timeout) {
            return false;
        }
        delay -= slice;
        if delay.is_zero() {
            return true;
        }
    }
}

#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
#[path = "support/writer_queue.rs"]
mod writer_queue;

#[cfg(feature = "tcpcl")]
static TCPCL_INBOX: writer_queue::WriteQueue = writer_queue::WriteQueue::new();

/// Serialize only keyless TCPCL transit admission and inbox retirement.
/// Independent stores and other processes still rely on SQLite locking.
#[cfg(feature = "tcpcl")]
fn fair_tcpcl_inbox() -> std::io::Result<bool> {
    match std::env::var("RUST_BPNODE_TCPCL_FAIR_INBOX").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("0") => Ok(false),
        Ok("1") => Ok(true),
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}

/// Drain one handoff by default. A backlog can benefit from shared commits,
/// but longer writer occupancy can compete with receiving time-limited traffic.
/// Signal the senders only after a complete copy and retirement.
fn flush_native_handoffs(input: &Store, output: &Store) -> std::io::Result<bool> {
    flush_handoffs(input, output, cfg!(feature = "handoff-batching"))
}

/// Use the same batching policy on coordinated and independent handoffs.
fn flush_handoffs(input: &Store, output: &Store, batch: bool) -> std::io::Result<bool> {
    #[cfg(feature = "tcpcl")]
    if fair_tcpcl_inbox()? {
        let count = input.flush_coordinated_handoffs(
            output,
            batch,
            || Ok(()),
            || TCPCL_INBOX.enter(Duration::from_secs(10)),
        )?;
        return Ok(count != 0);
    }
    if batch {
        Ok(input.flush_ready_handoffs(output)? != 0)
    } else {
        input.try_flush_report_handoff(output)
    }
}

#[cfg(any(feature = "ltp", feature = "epp"))]
#[path = "support/native_packet.rs"]
mod native_packet;

#[cfg(any(feature = "ltp", feature = "epp"))]
#[path = "support/secure_epp.rs"]
mod secure_epp;

/// Identify explicit packet security even in builds that omit that CLA.
fn protected_packet() -> bool {
    ["RUST_BPNODE_EPP_ROLE", "RUST_BPNODE_LTP_ROLE"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
}

/// Keep route-table identities aligned with the protected packet profile.
#[no_mangle]
pub extern "C" fn RustBpNode_PacketRoute(local: u64, destination: u64) -> bool {
    if !protected_packet() {
        return true;
    }
    #[cfg(any(feature = "ltp", feature = "epp"))]
    {
        secure_epp::route_matches(local, destination)
    }
    #[cfg(not(any(feature = "ltp", feature = "epp")))]
    {
        let _ = (local, destination);
        false
    }
}

// Resolve the selected packet adapter's configuration at startup.
fn packet_settings(ltp_compiled: bool) -> Result<(bool, bool), ()> {
    let mut direct_security = false;
    let mut ltp_security = false;
    for (name, _) in std::env::vars_os() {
        let name = name.to_string_lossy();
        if name.starts_with("RUST_BPNODE_EPP_") {
            direct_security = true;
        }
        if let Some(suffix) = name.strip_prefix("RUST_BPNODE_LTP_") {
            if !ltp_compiled {
                return Err(());
            }
            match suffix {
                "ENGINE_ID"
                | "PEER_ID"
                | "PEER_IP"
                | "ONE_WAY_LIGHT_TIME_MS"
                | "PROCESSING_MARGIN_MS"
                | "CHECKPOINT_TIMEOUT_MS"
                | "REPORT_TIMEOUT_MS"
                | "MAX_RETRIES"
                | "MAX_SEGMENT_BYTES"
                | "MAX_ACTIVE_SESSIONS"
                | "SUSPEND_ON_CONTACT_LOSS" => (),
                "ROLE"
                | "TX_WINDOW"
                | "TX_BPS"
                | "REPLY_QUEUE"
                | "REPLY_BATCH"
                | "REPLY_WAIT_MS"
                | "HANDOFF_MS"
                | "RELEASE_WAIT_US"
                | "REFUSED_MS"
                | "BCB_KEY_FILE"
                | "RELAY_NODE"
                | "UPSTREAM_NODE"
                | "DOWNSTREAM_NODE"
                | "UPSTREAM_PEER_ID"
                | "UPSTREAM_LISTEN"
                | "UPSTREAM_PEER"
                | "UPSTREAM_BIB_KEY_FILE"
                | "DOWNSTREAM_BIB_KEY_FILE" => ltp_security = true,
                _ => return Err(()),
            }
        }
    }
    Ok((direct_security, ltp_security))
}
/// Only these transport settings are meaningful without a custody role.
/// An orphan key, misspelled role or missing feature must never select plaintext.
fn packet_mode() -> Result<bool, ()> {
    packet_mode_for(cfg!(feature = "epp"), cfg!(feature = "ltp"))
}

/// Validate all packet options against the available adapters before startup.
fn packet_mode_for(epp_compiled: bool, ltp_compiled: bool) -> Result<bool, ()> {
    if !valid_spp_mode(
        spp_requested(),
        cfg!(all(feature = "spp", feature = "epp")),
        std::env::var_os("RUST_BPNODE_EPP").is_some(),
        protected_packet(),
    ) {
        return Err(());
    }
    let epp = match std::env::var("RUST_BPNODE_EPP") {
        Ok(v) if v == "1" && epp_compiled => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err(()),
    };
    let (direct_security, ltp_security) = packet_settings(ltp_compiled)?;
    if direct_security || ltp_security {
        if (direct_security && ltp_security) || !protected_packet() {
            return Err(());
        }
        #[cfg(not(any(feature = "ltp", feature = "epp")))]
        return Err(());
        #[cfg(any(feature = "ltp", feature = "epp"))]
        secure_epp::validate().map_err(|e| eprintln!("BPNode packet security: {e}"))?;
    }
    Ok(epp || spp_requested())
}

/// Disallow a silent downgrade from TCPCL security or routing to plaintext UDP.
fn packet_allowed(tcpcl: bool, engine: Option<u64>) -> bool {
    packet_policy(tcpcl, engine, cfg!(feature = "ltp"))
}

/// An engine requires LTP. In either mode reject conflicting stream settings.
fn packet_policy(tcpcl: bool, engine: Option<u64>, ltp_compiled: bool) -> bool {
    (engine.is_none() || ltp_compiled)
        && !tcpcl
        && !transit_custody_enabled()
        && ![
            "RUST_BPNODE_TCPCL_TLS_CA",
            "RUST_BPNODE_TCPCL_TLS_CERT",
            "RUST_BPNODE_TCPCL_TLS_KEY",
            "RUST_BPNODE_REPORT_ARCHIVE_NODE",
            "RUST_BPNODE_ROUTING_TABLE",
        ]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
}

#[path = "support/egress.rs"]
mod egress;

/// Start one sender per provisioned contact plus the durable handoff worker.
#[no_mangle]
pub extern "C" fn RustBpNode_StartEgress() -> bool {
    egress::start()
}

/// Stop the worker and finish any in-flight exchange before cFE exits the app.
#[no_mangle]
pub extern "C" fn RustBpNode_StopEgress() {
    drop(EGRESS.lock().unwrap_or_else(|e| e.into_inner()).take());
    native_routes::clear();
}

/// Report the number of frames successfully acknowledged by the downstream peer.
#[no_mangle]
pub extern "C" fn RustBpNode_Forwarded() -> u32 {
    FORWARDED.load(Ordering::Relaxed)
}

use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    host_custody::Store,
};
const INBOX: &str = "rust-bpnode-in.db";
/// One delivery reader per ingress generation. Relay-only nodes never open it.
/// Keep the reader separate from the lifecycle lock so a software bus callback
/// can query or stop the node without blocking on its own delivery operation.
struct Ingress {
    _workers: Workers,
    delivery: std::sync::Arc<Mutex<Option<Store>>>,
}
static INGRESS: Mutex<Option<Ingress>> = Mutex::new(None);

/// Accept a supported BPv7 bundle and commit the exact wire bytes before the final ACK.
#[cfg(feature = "tcpcl")]
fn receive_tcpcl(
    store: &Store,
    socket: std::net::TcpStream,
    local_node: &str,
    expected_peer: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
    archive: Option<&bpsec_bplib_rust::report_archive::ReportArchive>,
    stopping: Option<&std::sync::atomic::AtomicBool>,
) -> std::io::Result<usize> {
    let limits = PassiveContact {
        stopping,
        ..ingress_limits()?
    };
    let mut accepted = 0usize;
    let started = Instant::now();
    let result = receive_tcpcl_with_limit(
        store,
        socket,
        local_node,
        expected_peer,
        key,
        archive,
        Budget::node()?.wire_limit(RustBpNode_TcpclBundleLimit()),
        limits,
        |size, ok| {
            accepted += usize::from(ok);
            record_ingress(size, ok);
        },
    );
    if std::env::var_os("RUST_BPNODE_TCPCL_TRACE").as_deref() == Some(std::ffi::OsStr::new("1")) {
        let reason = match &result {
            Ok(_) => "burst",
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                "deadline"
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => "eof",
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => "interrupted",
            Err(_) => "error",
        };
        eprintln!(
            "TCPCL_INGRESS {reason} {accepted} {}",
            started.elapsed().as_micros()
        );
    }
    result
}

// Determine which inbound roles the configuration enables.
#[cfg(feature = "tcpcl")]
fn ingress_roles(
    local_node: &str,
    expected_peer: &str,
    peer: &str,
) -> std::io::Result<(bool, Option<CustodyScope>)> {
    use std::io;
    let upstream = peer == expected_peer || additional_ingress_peers()?.iter().any(|id| id == peer);
    let downstream = if transit_custody_enabled() {
        peer_scope(local_node, peer)?
    } else {
        None
    };
    if !upstream && downstream.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected TCPCL peer identity",
        ));
    }
    Ok((upstream, downstream))
}
/// Validate the entire signal even with no local offers. Only SQLite BUSY
/// after rollback can request a transfer refusal on this negotiated session.
#[cfg(feature = "tcpcl")]
fn release_tcpcl_signal(
    wire: &[u8],
    local: Ipn,
    downstream: Ipn,
    scope: CustodyScope,
) -> std::io::Result<()> {
    use std::io;
    let now = dtn_now_ms().ok_or_else(|| io::Error::other("DTN wall clock unavailable"))?;
    let matches = transit_ccs_match(wire, local, downstream, scope, now)?;
    Store::release_tcpcl_offers(
        std::path::Path::new("rust-bpnode.db"),
        &format!("ipn:{}.0", downstream.0),
        matches,
    )
    .map_err(|error| {
        match error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<rusqlite::Error>())
            .and_then(rusqlite::Error::sqlite_error_code)
        {
            Some(rusqlite::ErrorCode::DatabaseBusy) => io::Error::new(
                io::ErrorKind::WouldBlock,
                bpsec_bplib_rust::tcpcl::StorageBusy,
            ),
            _ => error,
        }
    })
}

/// Admit successive transfers with one negotiated MRU snapshot and a single session deadline.
#[cfg(feature = "tcpcl")]
#[allow(clippy::too_many_arguments)] // Keep the existing transport call signature.
// Bound the size of incoming transfers before handing them to the node.
fn receive_tcpcl_with_limit(
    store: &Store,
    mut socket: std::net::TcpStream,
    local_node: &str,
    expected_peer: &str,
    key: Option<&bpsec_crypto::KeyHandle>,
    archive: Option<&bpsec_bplib_rust::report_archive::ReportArchive>,
    limit: u32,
    limits: PassiveContact<'_>,
    mut observe_admission: impl FnMut(usize, bool),
) -> std::io::Result<usize> {
    use bpsec_bplib_rust::tcpcl::{DuplexInbox, SessionInit};
    use std::io;

    let PassiveContact {
        count: max_transfers,
        lifetime: contact,
        exchange: timeout,
        stopping,
    } = limits;
    let stopping = || stopping.is_some_and(|flag| flag.load(Ordering::Acquire));
    let exchange_end = Mutex::new(Instant::now() + timeout);
    socket.set_nodelay(true)?;
    let socket = bpsec_bplib_rust::connection::DeadlineStream::new(&mut socket, contact)?;
    let socket = if contact > timeout {
        socket.with_exchange_deadline(&exchange_end)
    } else {
        socket
    };
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: u64::from(limit.min(65536)),
        transfer_mru: u64::from(limit),
        node_id: local_node.to_owned(),
    };
    let (mut socket, peer) = bpsec_bplib_rust::tcpcl_tls::negotiate(
        socket,
        false,
        &local,
        tcpcl_tls_context()?.as_ref(),
    )?;
    let (upstream, downstream) = ingress_roles(local_node, expected_peer, &peer.node_id)?;
    // This worker holds no outbound data permit. Briefly backpressure the
    // stream on a fresh transfer. The absolute socket deadline still applies.
    let mut duplex = DuplexInbox::with_ingress_wait(
        Budget::node()?,
        (timeout / 10).min(Duration::from_millis(25)),
    );
    let replies = std::cell::RefCell::new(std::collections::VecDeque::new());
    let received = std::cell::Cell::new(0usize);
    let bytes = std::cell::Cell::new(0usize);
    let mut commit = |wire: &[u8]| {
        let mut duplex_reply = None;
        if replies.borrow().len() >= 8 {
            return Err(io::Error::other("TCPCL reply queue full"));
        }
        // A dual-role peer may also send application data. Classify a CCS
        // before normal data admission and constrain it to that peer's route.
        let ccs_route = downstream.filter(|_| {
            !upstream
                || Bundle::decode_legacy_admin(wire)
                    .is_ok_and(|b| b.payload.starts_with(&[0x82, 13]))
        });
        let result = if let Some(scope) = ccs_route {
            release_tcpcl_signal(
                wire,
                tcpcl_admin_eid(local_node)?,
                tcpcl_admin_eid(&peer.node_id)?,
                scope,
            )
        } else {
            admit_tcpcl_wire(
                store,
                wire,
                key,
                archive,
                local_node,
                &peer.node_id,
                &mut duplex_reply,
            )
        };
        observe_admission(wire.len(), result.is_ok());
        result?;
        if contact > timeout && !stopping() {
            let mut end = exchange_end
                .lock()
                .map_err(|_| io::Error::other("exchange clock poisoned"))?;
            let now = Instant::now();
            if now < *end {
                *end = now + timeout;
            }
        }
        if let Some(reply) = duplex_reply {
            replies.borrow_mut().push_back(reply);
        }
        received.set(received.get().saturating_add(1));
        bytes.set(bytes.get().saturating_add(wire.len()));
        Ok(())
    };
    let mut id = 0;
    loop {
        // Keep the partial inbound transfer across reply ACKs. Completed data
        // goes through the same durable admission and peer checks in either direction.
        let reply = replies.borrow_mut().pop_front();
        if let Some(reply) = reply {
            id += 1;
            duplex.send_with_commit(&mut socket, &local, &peer, id, 4096, &reply, &mut commit)?;
        } else if stopping() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "ingress stopping",
            ));
        } else if received.get() >= max_transfers {
            return Ok(bytes.get());
        } else {
            duplex.receive_with_commit(&mut socket, &local, &mut commit)?;
        }
    }
}

// Check and stage a transit bundle without handing its payload to the local application.
#[cfg(feature = "tcpcl")]
fn admit_transit(
    store: &Store,
    wire: &[u8],
    destination: u64,
    local_node: &str,
    expected_peer: &str,
    duplex_reply: &mut Option<Vec<u8>>,
) -> std::io::Result<()> {
    use std::io;
    // All streams use the same inbox. Take a FIFO turn before reading
    // the validation clock, release before any socket ACK or reply.
    let _turn = fair_tcpcl_inbox()?
        .then(|| TCPCL_INBOX.enter(Duration::from_secs(10)))
        .transpose()?;
    let now = dtn_now_ms().ok_or_else(|| io::Error::other("DTN wall clock unavailable"))?;
    if transit_custody_enabled()
        && bpsec_bplib_rust::bpsec::custody_transfer(wire).is_ok_and(|value| value.is_some())
    {
        let stage_reply = || {
            let local = tcpcl_admin_eid(local_node)?;
            let upstream = tcpcl_admin_eid(expected_peer)?;
            let duplex = transit_duplex_ccs();
            if local.0 == destination
                || upstream.0 == destination
                || (!duplex && !return_route(upstream.0, expected_peer)?)
            {
                return Err(io::Error::other("invalid transit custody return route"));
            }
            let retry_key = tcpcl_bcb_key("RUST_BPNODE_TRANSIT_RETRY_BCB_KEY_FILE", true)?;
            stage_transit_custody(
                store,
                wire,
                local,
                upstream,
                now,
                duplex,
                retry_key.as_ref(),
            )
        };
        *duplex_reply = stage_reply()?;
        return Ok(());
    }
    bpsec_bplib_rust::bpsec::prepare_plain_forwarding(wire, destination, 0, now)
        .map_err(io::Error::other)?;
    store_incoming_wire(store, wire)
}
// Open the destination payload under local endpoint policy before application delivery.
#[cfg(feature = "tcpcl")]
fn delivery_plaintext<'a>(
    key: Option<&bpsec_crypto::KeyHandle>,
    wire: &'a [u8],
) -> std::io::Result<(
    std::borrow::Cow<'a, [u8]>,
    Option<bpsec_bplib_rust::custody::CustodyTransfer>,
)> {
    use std::io;
    if let Some(key) = key {
        let (opened, transfer) =
            bpsec_bplib_rust::bpsec::open_delivery_with_custody(key, wire, endpoint_pair()?)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        // The C lab source carries forwarding extensions. The local delivery
        // queue retains the verified application bundle without hop state.
        let bundle = Bundle::decode_legacy_lab(&opened)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let plaintext =
            if bundle.creation_time_ms == 0 || bundle.report_to.map_or(0, |eid| eid.0) != 0 {
                opened
            } else {
                bundle.encode_with_crc32c()
            };
        Ok((std::borrow::Cow::Owned(plaintext), transfer))
    } else {
        let (_, transfer) = Bundle::decode_local_with_custody(wire).map_err(io::Error::other)?;
        Ok((std::borrow::Cow::Borrowed(wire), transfer))
    }
}
// Validate local delivery settings before starting an endpoint.
#[cfg(feature = "tcpcl")]
fn check_local_delivery<'a>(wire: &'a [u8], local_node: &str) -> std::io::Result<Bundle<'a>> {
    use std::io;
    let bundle = decode_local_data(wire)?;
    if native_routes::active().is_some() && bundle.destination.0 != tcpcl_admin_eid(local_node)?.0 {
        return Err(io::Error::other(
            "nonlocal destination lacks transit permission",
        ));
    }
    if bundle.creation_time_ms == 0
        && bpsec_bplib_rust::bpsec::bundle_age_ms(wire)
            .map_err(io::Error::other)?
            .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero timestamp requires Bundle Age",
        ));
    }
    Ok(bundle)
}
/// Validate and commit a fully received TCPCL wire image before acknowledging it.
#[cfg(feature = "tcpcl")]
fn admit_tcpcl_wire(
    store: &Store,
    wire: &[u8],
    key: Option<&bpsec_crypto::KeyHandle>,
    archive: Option<&bpsec_bplib_rust::report_archive::ReportArchive>,
    local_node: &str,
    expected_peer: &str,
    duplex_reply: &mut Option<Vec<u8>>,
) -> std::io::Result<()> {
    use std::io;

    if let Some(archive) =
        archive.filter(|_| bpsec_bplib_rust::report_archive::is_administrative(wire))
    {
        archive.save(wire)?;
        return Ok(());
    }
    if key.is_none() {
        if let Some(destination) = configured_transit(wire)? {
            return admit_transit(
                store,
                wire,
                destination,
                local_node,
                expected_peer,
                duplex_reply,
            );
        }
    }
    // The relay parser does not support ION's replicated payload. Use
    // the endpoint decoder once, then authorize any custody request.
    let (data, custody) = delivery_plaintext(key, wire)?;
    let wire = data.as_ref();
    let local_ct = std::env::var_os("RUST_BPNODE_ACCEPT_LOCAL_CUSTODY").is_some_and(|v| v == "1");
    if custody.is_some() && (!local_ct || key.is_none()) {
        return Err(io::Error::other(
            "custodial delivery requires authorized local acceptance",
        ));
    }
    let bundle = check_local_delivery(wire, local_node)?;
    if let Some(transfer) = custody {
        let local = tcpcl_admin_eid(local_node)?.0;

        let accept_local = || {
            if bundle.destination != Ipn(local, 1)
                || transfer.admin.1 != 0
                || transfer.admin.0 == 0
                || expected_peer != format!("ipn:{}.0", transfer.admin.0)
                || (!transit_duplex_ccs() && !return_route(transfer.admin.0, expected_peer)?)
            {
                return Err(io::Error::other(
                    "custody endpoints do not match the local delivery and return route",
                ));
            }
            let now = dtn_now_ms().ok_or_else(|| io::Error::other("DTN wall clock unavailable"))?;
            let reply = transit_duplex_ccs().then_some(duplex_reply);
            stage_custody_reply(store, wire, Ipn(local, 0), transfer, now, reply)
        };
        return accept_local();
    }
    store_incoming_wire(store, wire)
}

/// Enable keyless custody only for explicitly provisioned trusted relay contacts.
fn transit_custody_enabled() -> bool {
    std::env::var_os("RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY").is_some_and(|value| value == "1")
}

/// Select the existing upstream TCPCL session as the custody return path.
fn transit_duplex_ccs() -> bool {
    std::env::var_os("RUST_BPNODE_TRANSIT_DUPLEX_CCS").is_some_and(|value| value == "1")
}

/// Preserve TCPCL admission limits while sharing the custody transaction with EPP.
#[cfg(feature = "tcpcl")]
fn stage_transit_custody(
    store: &Store,
    wire: &[u8],
    local: Ipn,
    upstream: Ipn,
    now: u64,
    duplex: bool,
    retry_key: Option<&bpsec_crypto::KeyHandle>,
) -> std::io::Result<Option<Vec<u8>>> {
    stage_bounded_transit(
        store,
        wire,
        local,
        upstream,
        now,
        duplex,
        retry_key,
        usize::MAX,
    )
}

/// Assign stable downstream custody and check the forwarded image before
/// committing a handoff. A packet-size failure rolls back the allocation
/// and must never cause the receiver to return an upstream acceptance.
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
#[allow(clippy::too_many_arguments)] // Keep the existing transport call signature.
// Stage relay work under the configured capacity limit before acknowledging admission.
fn stage_bounded_transit(
    store: &Store,
    wire: &[u8],
    local: Ipn,
    upstream: Ipn,
    now: u64,
    duplex: bool,
    retry_key: Option<&bpsec_crypto::KeyHandle>,
    max_wire: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    use bpsec_bplib_rust::{
        bpsec::{custody_transfer, prepare_forwarding, replace_custody, validate_reception},
        custody::CustodyTransfer,
    };
    use sha2::{Digest, Sha256};
    use std::io;

    validate_reception(wire).map_err(io::Error::other)?;
    let pair = endpoint_pair()?;
    let fingerprint = retry_key
        .map(|key| bpsec_bplib_rust::bpsec::transit_retry_fingerprint_for_pair(key, wire, pair))
        .transpose()
        .map_err(io::Error::other)?;
    let transfer = custody_transfer(wire)
        .map_err(io::Error::other)?
        .filter(|transfer| transfer.admin == upstream)
        .ok_or_else(|| io::Error::other("custody block does not name the upstream contact"))?;
    let mut hash = Sha256::new();
    hash.update(b"native-transit-custody");
    for value in [
        local.0,
        upstream.0,
        transfer.sequence_id,
        transfer.sequence_number,
    ] {
        hash.update(value.to_be_bytes());
    }
    if transfer.sequence_id == 0 {
        let dest = transit_metadata(wire)
            .map_err(io::Error::other)?
            .destination;
        hash.update(dest.0.to_be_bytes());
        hash.update(dest.1.to_be_bytes());
    }
    let identity = hash.finalize();
    let frame_id: [u8; 16] = identity[..16].try_into().expect("16-byte transit identity");
    let admin_sequence =
        u64::from_be_bytes(identity[16..24].try_into().expect("eight-byte sequence"));
    let staged = store.with_transit_sequence(
        &frame_id,
        admin_sequence,
        |sequence_id, sequence_number| {
            let (_, forwarded) = replace_custody(
                wire,
                CustodyTransfer {
                    admin: local,
                    sequence_id,
                    sequence_number,
                },
            )
            .map_err(io::Error::other)?;
            let mut frame = [frame_id.as_ref(), &forwarded].concat();
            if retry_key.is_none() {
                // Compare the candidate to the original frame, including all
                // ciphertext and block headers. Charge local residence once.
                store.restore_transit_age(&mut frame)?;
            }
            let received = store.receipt_time_ms(&frame)?.unwrap_or(now);
            if prepare_forwarding(&frame[frame_id.len()..], now.saturating_sub(received), now)
                .map_err(io::Error::other)?
                .len()
                > max_wire
            {
                return Err(io::Error::other("transit image exceeds contact limit"));
            }
            let reply = custody_reply(
                local,
                transfer,
                transit_metadata(wire)
                    .map_err(io::Error::other)?
                    .destination,
                now,
                admin_sequence,
                true,
            )?;
            if duplex {
                store.stage_transit_custody(&frame, None, &frame_id, now, fingerprint.as_ref())?;
                Ok(Some(reply))
            } else {
                store.stage_transit_custody(
                    &frame,
                    Some(&incoming_frame(&reply)),
                    &frame_id,
                    now,
                    fingerprint.as_ref(),
                )?;
                Ok(None)
            }
        },
    )?;
    events::HANDOFF.notify();
    Ok(staged)
}

/// Commit wire bytes with a stable replay identity before acknowledgment.
#[cfg(feature = "tcpcl")]
fn store_incoming_wire(store: &Store, wire: &[u8]) -> std::io::Result<()> {
    store.accept(&incoming_frame(wire))
}

/// Prefix the wire bytes with their stable local replay identity.
#[cfg(any(feature = "tcpcl", feature = "ltp", feature = "epp"))]
fn incoming_frame(wire: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(wire);
    [digest[..16].as_ref(), wire].concat()
}

/// Stage a durable disposition or return an acceptance over the validated
/// contact. For duplex delivery the sender retains its copy until it gets
/// the CCS. A repeated offer after disconnect regenerates the acceptance
/// without creating a second local queue entry (§4.3.6).
#[cfg(any(feature = "tcpcl", feature = "epp", feature = "ltp"))]
fn stage_custody_reply(
    store: &Store,
    wire: &[u8],
    local: Ipn,
    transfer: bpsec_bplib_rust::custody::CustodyTransfer,
    now: u64,
    duplex_reply: Option<&mut Option<Vec<u8>>>,
) -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    use std::io;

    let subject = incoming_frame(wire);
    let mut identity = Sha256::new();
    identity.update(&subject[..16]);
    for value in [
        local.0,
        transfer.admin.0,
        transfer.sequence_id,
        transfer.sequence_number,
    ] {
        identity.update(value.to_be_bytes());
    }
    let identity = identity.finalize();
    let sequence = u64::from_be_bytes(identity[..8].try_into().expect("eight-byte sequence"));
    let bundle = decode_local_data(wire)?;
    let delivery_age = || {
        let age = if bundle.creation_time_ms == 0 {
            bpsec_bplib_rust::bpsec::bundle_age_ms(wire)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("custody subject is missing Bundle Age"))?
                .saturating_add(now.saturating_sub(store.receipt_time_ms(&subject)?.unwrap_or(now)))
        } else {
            now.saturating_sub(bundle.creation_time_ms)
        };
        Ok::<_, io::Error>(age)
    };
    let age = delivery_age()?;
    let accepted = age <= bundle.lifetime_ms;
    let signal = custody_reply(local, transfer, bundle.destination, now, sequence, accepted)?;
    if let Some(reply) = duplex_reply {
        if !accepted {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expired custody offer",
            ));
        }
        // Publish no success before the SQLite transaction commits. A
        // failed admission closes this exchange without acknowledging it.
        if bundle.creation_time_ms == 0 && protected_packet() {
            // Packet peers may refresh Bundle Age and its CRC while the
            // protected subject remains unchanged across LTP sessions.
            store.accept_aged_delivery(wire, now)?;
        } else {
            store.accept(&subject)?;
        }
        *reply = Some(signal);
        return Ok(());
    }
    let custody_id = identity[..16].try_into().expect("16-byte custody identity");
    store.stage_custody_disposition(
        &subject,
        &incoming_frame(&signal),
        &custody_id,
        now,
        accepted,
    )?;
    events::HANDOFF.notify();
    if accepted {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot accept custody of an expired bundle",
        ))
    }
}

// Reject conflicting receiver options before starting workers.
fn ingress_settings_valid() -> bool {
    if let Err(error) = Budget::node() {
        eprintln!("BPNode: {error}");
        return false;
    }
    #[cfg(not(feature = "tcpcl"))]
    if [
        "RUST_BPNODE_TCPCL_TLS_CA",
        "RUST_BPNODE_TCPCL_TLS_CERT",
        "RUST_BPNODE_TCPCL_TLS_KEY",
        "RUST_BPNODE_REPORT_ARCHIVE_NODE",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        return false;
    }
    // Validate only passive overrides here. Shared bounds are checked once below
    // on every build, even when both overrides would hide an invalid shared value.
    // Never publish this preflight result as the actual contact configuration.
    #[cfg(feature = "tcpcl")]
    if tcpcl_tls_context().is_err()
        || configured_passive_limits(
            DEFAULT_SESSION_BUNDLES,
            Duration::from_millis(DEFAULT_TCPCL_TIMEOUT_MS.into()),
        )
        .is_err()
        || fair_tcpcl_inbox().is_err()
    {
        return false;
    }
    if tcpcl_session_bundles().is_err()
        || legacy_ccs().is_err()
        || tcpcl_timeout().is_err()
        || endpoint_pair().is_err()
    {
        return false;
    }
    true
}
// Keep validated receiver choices together for worker startup.
struct IngressPlan {
    pacing: Duration,
    #[cfg(any(feature = "ltp", feature = "epp"))]
    epp: bool,
    #[cfg(any(feature = "ltp", feature = "epp"))]
    ltp_peer: Option<u64>,
    #[cfg(any(feature = "tcpcl", feature = "stcp"))]
    tcpcl: Option<(String, String)>,
    #[cfg(feature = "tcpcl")]
    key: Option<std::sync::Arc<bpsec_crypto::KeyHandle>>,
    #[cfg(feature = "tcpcl")]
    archive: Option<bpsec_bplib_rust::report_archive::ReportArchive>,
}
// Build the receive plan from the configured node and transport roles.
fn ingress_plan(epp: bool, ltp_peer: Option<u64>, pacing: Duration) -> Option<IngressPlan> {
    let tcpcl = inbound_identities().ok()?;
    if ltp_peer.is_some() || epp {
        if !packet_allowed(tcpcl.is_some(), ltp_peer) {
            return None;
        }
    } else if !transport_compiled(tcpcl.is_some()) {
        return None;
    }
    let extra_peers = additional_ingress_peers().ok()?;
    if !extra_peers.is_empty() && tcpcl.is_none() {
        return None;
    }
    let key = tcpcl_bcb_key("RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE", tcpcl.is_some()).ok()?;
    let relay = has_transit_routes().ok()?;
    if !relay_ingress(relay, key.is_some(), tcpcl.is_some()) {
        return None;
    }
    Some(IngressPlan {
        pacing,
        #[cfg(any(feature = "ltp", feature = "epp"))]
        epp,
        #[cfg(any(feature = "ltp", feature = "epp"))]
        ltp_peer,
        #[cfg(feature = "tcpcl")]
        archive: inbound_archive(tcpcl.is_some()).ok()?,
        #[cfg(feature = "tcpcl")]
        key: key.map(std::sync::Arc::new),
        #[cfg(any(feature = "tcpcl", feature = "stcp"))]
        tcpcl,
    })
}
// Bind the configured inbound transport before publishing its worker.
#[cfg(any(feature = "tcpcl", feature = "stcp"))]
fn bind_ingress(
    address: std::net::SocketAddr,
) -> Option<(std::sync::Arc<std::net::TcpListener>, u64)> {
    let listener = match std::net::TcpListener::bind(address) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("BPNode ingress bind {address}: {error}");
            return None;
        }
    };
    // Port zero asks the kernel to allocate and retain an available
    // port. Advertise only the actual bound address, never a probe.
    if address.port() == 0 {
        let Ok(bound) = listener.local_addr() else {
            return None;
        };
        eprintln!("BPNode bound ingress {bound}");
    }
    let count = match configured_node("RUST_BPNODE_INGRESS_WORKERS") {
        Ok(None) => 4,
        Ok(Some(n @ 1..=32)) => n,
        _ => return None,
    };
    #[cfg(all(
        test,
        feature = "ltp",
        feature = "epp",
        feature = "tcpcl",
        feature = "stcp",
        feature = "spp"
    ))]
    let listener = primary_checks::Listener(listener);
    if listener.set_nonblocking(true).is_err() {
        return None;
    }
    #[cfg(all(
        test,
        feature = "ltp",
        feature = "epp",
        feature = "tcpcl",
        feature = "stcp",
        feature = "spp"
    ))]
    let listener = listener.0;
    let listener = std::sync::Arc::new(listener);
    Some((listener, count))
}
// Run the stream receiver for the selected inbound contact.
#[cfg(any(feature = "tcpcl", feature = "stcp"))]
fn stream_ingress(
    plan: IngressPlan,
    address: std::net::SocketAddr,
    worker: &mut Option<Ingress>,
) -> bool {
    let IngressPlan {
        pacing,
        tcpcl,
        #[cfg(feature = "tcpcl")]
        key,
        #[cfg(feature = "tcpcl")]
        archive,
        ..
    } = plan;
    let Some((listener, count)) = bind_ingress(address) else {
        return false;
    };
    #[cfg(unix)]
    let Ok((writer, shutdown)) = std::os::unix::net::UnixStream::pair() else {
        return false;
    };
    #[cfg(unix)]
    let shutdown = std::sync::Arc::new(shutdown);
    #[cfg(feature = "tcpcl")]
    let archive = std::sync::Arc::new(archive);
    let mut workers = Workers::default();
    #[cfg(unix)]
    {
        workers.listener_shutdown = Some(writer);
    }
    for index in 0..count {
        #[cfg(unix)]
        let shutdown = shutdown.clone();
        let store = match Store::open(std::path::Path::new(INBOX)) {
            Ok(store) => store,
            Err(error) => {
                eprintln!("BPNode ingress worker {index} inbox open: {error}");
                return false;
            }
        };
        let listener = listener.clone();
        #[cfg(feature = "tcpcl")]
        let archive = archive.clone();
        #[cfg(feature = "tcpcl")]
        let stopping = workers.stopping.clone();
        let tcpcl = tcpcl.clone();
        #[cfg(feature = "tcpcl")]
        let key = key.clone();
        if workers
            .start(format!("bpnode-ingress-{index}"), move |stop| {
                while wait_for_worker_cycle(&stop, pacing) {
                    #[cfg(unix)]
                    if !events::readable(&listener, &shutdown) {
                        break;
                    }
                    if let Ok((socket, _)) = listener.accept() {
                        // Winsock inherits nonblocking mode from the listener. Both
                        // transports expect blocking I/O with per-contact deadlines.
                        if let Err(error) = socket.set_nonblocking(false) {
                            eprintln!("Rust BPNode configure ingress: {error}");
                            continue;
                        }
                        let result: std::io::Result<()> = match &tcpcl {
                            #[cfg(feature = "tcpcl")]
                            Some((local, remote)) => receive_tcpcl(
                                &store,
                                socket,
                                local,
                                remote,
                                key.as_deref(),
                                archive.as_ref().as_ref(),
                                Some(&stopping),
                            )
                            .map(|_| ()),
                            #[cfg(feature = "stcp")]
                            None => store.receive_observed(
                                socket,
                                Duration::from_secs(1),
                                record_ingress,
                            ),
                            #[cfg(not(all(feature = "tcpcl", feature = "stcp")))]
                            _ => unreachable!("validated compiled CLA at startup"),
                        };
                        if let Err(error) = result {
                            eprintln!("Rust BPNode receive: {error}");
                        }
                    }
                }
            })
            .is_err()
        {
            return false;
        }
    }
    *worker = Some(Ingress {
        _workers: workers,
        delivery: Default::default(),
    });
    true
}
// Initialize the selected inbound path and report startup errors.
fn start_ingress(plan: IngressPlan, address: String) -> bool {
    let mut worker = INGRESS.lock().unwrap_or_else(|e| e.into_inner());
    if worker.is_some() {
        return false;
    }
    let Ok(address) = address.parse::<std::net::SocketAddr>() else {
        return false;
    };
    #[cfg(any(feature = "ltp", feature = "epp"))]
    if plan.ltp_peer.is_some() || plan.epp {
        let IngressPlan {
            pacing,
            ltp_peer,
            epp,
            ..
        } = plan;
        let std::net::SocketAddr::V4(local) = address else {
            return false;
        };
        if protected_packet() {
            return match secure_epp::receiver(pacing) {
                Ok(active) => {
                    *worker = Some(active);
                    true
                }
                Err(e) => {
                    eprintln!("BPNode packet ingress: {e}");
                    false
                }
            };
        }
        return match native_packet::receiver(local, ltp_peer, epp, pacing) {
            Ok(active) => {
                *worker = Some(active);
                true
            }
            Err(error) => {
                eprintln!("BPNode packet ingress: {error}");
                false
            }
        };
    }
    #[cfg(not(any(feature = "tcpcl", feature = "stcp")))]
    {
        false
    }
    #[cfg(any(feature = "tcpcl", feature = "stcp"))]
    stream_ingress(plan, address, &mut worker)
}
/// Share the listener across bounded workers, each with its own SQLite connection.
#[no_mangle]
pub extern "C" fn RustBpNode_StartIngress() -> bool {
    if !ingress_settings_valid() {
        return false;
    }
    let Some(pacing) = worker_sleep() else {
        return false;
    };
    let Ok(epp) = packet_mode() else {
        return false;
    };
    let Ok(ltp_peer) = configured_node("RUST_BPNODE_LTP_PEER_ID") else {
        return false;
    };
    let peer_set = ltp_peer.is_some();
    if peer_set != std::env::var_os("RUST_BPNODE_LTP_PEER_IP").is_some()
        || !packet_listener(
            peer_set,
            epp,
            std::env::var_os("RUST_BPNODE_LTP_ENGINE_ID").is_some(),
            std::env::var_os("RUST_BPNODE_LISTEN").is_some(),
        )
    {
        return false;
    }
    let address = match std::env::var("RUST_BPNODE_LISTEN") {
        Ok(address) => address,
        Err(std::env::VarError::NotPresent) => return true,
        Err(_) => return false,
    };
    ingress_plan(epp, ltp_peer, pacing).is_some_and(|plan| start_ingress(plan, address))
}

/// Join all receivers before the cFE module is unloaded.
#[no_mangle]
pub extern "C" fn RustBpNode_StopIngress() {
    drop(INGRESS.lock().unwrap_or_else(|e| e.into_inner()).take());
}

/// Accept the ordinary profile and zero-timestamp lab bundles carrying extensions.
fn decode_local_data(wire: &[u8]) -> std::io::Result<Bundle<'_>> {
    let (bundle, custody) = Bundle::decode_local_with_custody(wire)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if custody.is_some() {
        return Err(std::io::Error::other(
            "local delivery requires completed custody processing",
        ));
    }
    Ok(bundle)
}

/// Deliver one queued bundle on the cFE application task and release it on success.
/// The callback returns -1 for a permanently invalid ADU, 0 for retry, and the positive published byte count for delivery.
#[no_mangle]
pub extern "C" fn RustBpNode_Deliver(
    node: u64,
    publish: extern "C" fn(*const u8, usize) -> i32,
) -> i32 {
    let reader = INGRESS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|active| active.delivery.clone());
    let Some(reader) = reader else {
        return 0;
    };
    poll_delivery(&reader, std::path::Path::new(INBOX), node, publish)
}

/// Serialize application delivery without blocking concurrent ingress. A
/// reentrant poll leaves the current ADU to its original publisher. Discard
/// a failed connection so the next poll can recover as it did before reuse.
fn poll_delivery(
    reader: &Mutex<Option<Store>>,
    path: &std::path::Path,
    node: u64,
    publish: extern "C" fn(*const u8, usize) -> i32,
) -> i32 {
    let Ok(mut slot) = reader.try_lock() else {
        return 0;
    };
    if slot.is_none() {
        let Ok(store) = Store::open(path) else {
            return -1;
        };
        *slot = Some(store);
    }
    let result = deliver_one(slot.as_ref().unwrap(), node, publish);
    if result < 0 {
        *slot = None;
    }
    result
}

/// Read one committed ADU. No SQLite statement or transaction spans publish.
fn deliver_one(store: &Store, node: u64, publish: extern "C" fn(*const u8, usize) -> i32) -> i32 {
    let frame = match store.reserved_frame(None) {
        Ok(Some(frame)) => frame,
        Ok(None) => return 0,
        Err(_) => return -1,
    };
    if let Some(now) = dtn_now_ms() {
        let inbound_policy = configured_node("RUST_BPNODE_IN_EXPIRATION_SOURCE_NODE")
            .ok()
            .flatten()
            .zip(expiration_report_node().ok().flatten());
        let output;
        let (report_node, inbound) = if let Some((source, collector)) = inbound_policy {
            let Ok(opened) = Store::open(std::path::Path::new("rust-bpnode.db")) else {
                return -1;
            };
            output = opened;
            (Some(collector), Some((node, source, &output)))
        } else {
            (None, None)
        };
        match discard_expired(store, &frame, now, report_node, inbound) {
            Ok(true) => return 0,
            Ok(false) => {}
            Err(_) => return -1,
        }
    }
    if configured_transit(&frame[16..])
        .ok()
        .flatten()
        .is_some_and(|destination| destination != node)
    {
        return if store.stage_transit_handoff(&frame).is_ok() {
            events::HANDOFF.notify();
            0
        } else {
            -1
        };
    }
    let result = match decode_local_data(&frame[16..]) {
        Ok(bundle) if bundle.destination == Ipn(node, 1) => {
            publish(bundle.payload.as_ptr(), bundle.payload.len())
        }
        _ => -1,
    };
    if result != 0 {
        #[cfg(feature = "ltp")]
        let released = secure_epp::destination_write(|| store.release_local(&frame));
        #[cfg(not(feature = "ltp"))]
        let released = store.release_local(&frame);
        if released.is_err() {
            return -1;
        }
    }
    result
}

// Accept incoming traffic for forwarding through the configured relay.
fn relay_ingress(relay: bool, endpoint_key: bool, tcpcl: bool) -> bool {
    !relay || (!endpoint_key && tcpcl)
}

// Open the managed packet receiver with the selected settings.
fn packet_listener(peer: bool, epp: bool, engine: bool, listening: bool) -> bool {
    !(peer || (epp && !engine)) || listening
}

// Check that packet settings select a supported SPP configuration.
fn valid_spp_mode(spp: bool, compiled: bool, direct: bool, protected: bool) -> bool {
    !spp || (compiled && !direct && protected)
}

#[cfg(all(test, feature = "tcpcl"))]
mod tests {
    use super::*;

    /// The TCPCL reader and handoff worker must use the same turn. The
    /// outbox copy commits before inbox retirement, even with another turn held.
    #[test]
    fn tcpcl_transit_and_retirement_share_fifo() {
        if std::env::var_os("BPNODE_FIFO_TEST_CHILD").is_none() {
            assert!(std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::tcpcl_transit_and_retirement_share_fifo"])
                .env("BPNODE_FIFO_TEST_CHILD", "1")
                .env("RUST_BPNODE_TCPCL_FAIR_INBOX", "1")
                .env("RUST_BPNODE_RELAY_NODE", "50")
                .env("RUST_BPNODE_ACCEPT_TRANSIT_CUSTODY", "0")
                .env_remove("RUST_BPNODE_INDEPENDENT")
                .status()
                .unwrap()
                .success());
            return;
        }
        let wait_for_worker = || {
            let limit = Instant::now() + Duration::from_secs(3);
            while TCPCL_INBOX.depth() != 2 {
                assert!(Instant::now() < limit, "worker bypassed the inbox queue");
                thread::yield_now();
            }
        };
        let hold = TCPCL_INBOX.enter(Duration::ZERO).unwrap();
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"fair transit",
        }
        .encode_with_crc32c();
        let reader = thread::spawn(move || {
            let inbox = Store::open(":memory:".as_ref()).unwrap();
            admit_tcpcl_wire(&inbox, &wire, None, None, "ipn:20.0", "ipn:10.0", &mut None).unwrap();
            let frame = inbox.oldest().unwrap().unwrap();
            inbox.stage_transit_handoff(&frame).unwrap();
            (inbox, frame)
        });
        wait_for_worker();
        drop(hold);
        let (inbox, frame) = reader.join().unwrap();
        let hold = TCPCL_INBOX.enter(Duration::ZERO).unwrap();
        let worker = thread::spawn(move || {
            let output = Store::open(":memory:".as_ref()).unwrap();
            assert!(flush_native_handoffs(&inbox, &output).unwrap());
            assert!(output.is_pending(&frame).unwrap());
            assert!(!flush_native_handoffs(&inbox, &output).unwrap());
        });
        wait_for_worker();
        drop(hold);
        worker.join().unwrap();
        assert_eq!(TCPCL_INBOX.depth(), 0);
    }

    /// Both builds deliver the same two items and report an empty pass once
    /// drained. Only the opt-in worker is allowed to coalesce them.
    #[test]
    fn native_handoff_batching_follows_build_selection() {
        let input = Store::open(":memory:".as_ref()).unwrap();
        let output = Store::open(":memory:".as_ref()).unwrap();
        let frames = [[1; 40], [2; 40]];
        for frame in &frames {
            input.accept(frame).unwrap();
            input.stage_transit_handoff(frame).unwrap();
        }
        assert!(flush_native_handoffs(&input, &output).unwrap());
        assert!(output.is_pending(&frames[0]).unwrap());
        let batched = cfg!(feature = "handoff-batching");
        assert_eq!(output.is_pending(&frames[1]).unwrap(), batched);
        assert_eq!(flush_native_handoffs(&input, &output).unwrap(), !batched);
        assert!(output.is_pending(&frames[1]).unwrap());
        assert!(!flush_native_handoffs(&input, &output).unwrap());
    }

    /// A cached empty poll must see later WAL commits. Backpressure, a busy
    /// publisher and an ingress restart must not drop or duplicate the ADU.
    #[test]
    fn delivery_reader_sees_concurrent_commits_and_retries_after_restart() {
        /// Simulate a busy consumer that accepted no bytes.
        extern "C" fn retry(_: *const u8, _: usize) -> i32 {
            0
        }
        /// Simulate a consumer that took the complete ADU.
        extern "C" fn accept(_: *const u8, len: usize) -> i32 {
            len as i32
        }
        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "bpnode-poll-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let writer = Store::open(&path).unwrap();
        let reader = Mutex::new(None);
        assert_eq!(poll_delivery(&reader, &path, 50, accept), 0);
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 180_000,
            payload: b"abc",
        }
        .encode_with_crc32c();
        let frame = incoming_frame(&wire);
        writer.accept(&frame).unwrap();
        {
            let slot = reader.lock().unwrap();
            assert!(slot.is_some());
            assert_eq!(poll_delivery(&reader, &path, 50, accept), 0);
        }
        assert_eq!(poll_delivery(&reader, &path, 50, retry), 0);
        assert!(writer.is_pending(&frame).unwrap());
        drop(reader);
        let restarted = Mutex::new(None);
        assert_eq!(poll_delivery(&restarted, &path, 50, accept), 3);
        assert_eq!(poll_delivery(&restarted, &path, 50, accept), 0);
        assert!(!writer.is_pending(&frame).unwrap());
        drop(restarted);
        drop(writer);
        std::fs::remove_file(path).unwrap();
    }

    /// A failed primary dial defers only that contact. Reaching its deadline
    /// permits a connection and restores immediate eligibility for new traffic.
    #[test]
    fn independent_redial_deadlines_and_recovery() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut primary = ContactRedial {
            delay: Duration::from_secs(10),
            eligible_at: None,
        };
        // Port zero cannot be a listening peer.
        let offline = "127.0.0.1:0".parse().unwrap();
        assert!(primary.connect(offline, Duration::from_secs(1)).is_err());
        let due = primary.eligible_at.unwrap();
        assert!(!primary.ready(due - Duration::from_nanos(1)));
        assert!(primary.ready(due));
        assert!(primary
            .connect(address, Duration::from_secs(1))
            .unwrap()
            .is_none());
        let mut alternate = ContactRedial::default();
        assert!(alternate
            .connect(address, Duration::from_secs(1))
            .unwrap()
            .is_some());
        primary.eligible_at = Some(Instant::now());
        assert!(primary
            .connect(address, Duration::from_secs(1))
            .unwrap()
            .is_some());
        assert!(primary.eligible_at.is_none());
    }

    /// A lost TCPCL acknowledgment and a restart must leave one recoverable CCS.
    #[test]
    fn local_custody_reply_survives_restart_and_duplicate_admission() {
        use bpsec_bplib_rust::custody::{decode_ccs_bundle, CustodyTransfer};

        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "bpnode-custody-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let local = Ipn(50, 0);
        let upstream = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 7,
            sequence_number: 19,
        };
        let now = dtn_now_ms().unwrap();
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 1,
            lifetime_ms: 180_000,
            payload: b"local custody",
        }
        .encode_with_crc32c();
        // The duplex path must regenerate a lost CCS even after delivery
        // without resurrecting the released application frame.
        {
            let store = Store::open(std::path::Path::new(":memory:")).unwrap();
            let mut reply = None;
            stage_custody_reply(&store, &wire, local, upstream, now, Some(&mut reply)).unwrap();
            let first = reply.take().unwrap();
            assert!(decode_ccs_bundle(&first, local, upstream.admin).unwrap()[0].accepted);
            store.release_local(&incoming_frame(&wire)).unwrap();
            stage_custody_reply(&store, &wire, local, upstream, now + 1, Some(&mut reply)).unwrap();
            assert!(reply.take().is_some() && store.oldest().unwrap().is_none());
            assert!(stage_custody_reply(
                &store,
                &wire,
                local,
                upstream,
                now + 180_001,
                Some(&mut reply)
            )
            .is_err());
            assert!(reply.is_none());
        }
        {
            let store = Store::open(&path).unwrap();
            stage_custody_reply(&store, &wire, local, upstream, now, None).unwrap();
        }
        {
            let store = Store::open(&path).unwrap();
            stage_custody_reply(&store, &wire, local, upstream, now, None).unwrap();
            assert_eq!(store.oldest().unwrap().unwrap(), incoming_frame(&wire));
            let outbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            store.flush_report_handoff(&outbox).unwrap();
            let reply = outbox.oldest().unwrap().unwrap();
            let signals = decode_ccs_bundle(&reply[16..], local, upstream.admin).unwrap();
            assert_eq!(signals.len(), 1);
            assert!(signals[0].accepted);
            assert_eq!(signals[0].sequence_id, 7);
            assert_eq!(signals[0].ranges, [19..=19]);
            outbox.release_local(&reply).unwrap();
            store.flush_report_handoff(&outbox).unwrap();
            assert!(outbox.oldest().unwrap().is_none());
            store.release_local(&incoming_frame(&wire)).unwrap();

            // Even a retry one millisecond after the first signal was sent
            // must receive a fresh acceptance without re-delivery.
            let expiration = now + 1;
            stage_custody_reply(&store, &wire, local, upstream, expiration, None).unwrap();
            store.flush_report_handoff(&outbox).unwrap();
            let retry = outbox.oldest().unwrap().unwrap();
            assert_ne!(retry, reply);
            assert_eq!(
                decode_ccs_bundle(&retry[16..], local, upstream.admin).unwrap(),
                signals
            );
            outbox.release_local(&retry).unwrap();

            stage_custody_reply(&store, &wire, local, upstream, expiration + 1, None).unwrap();
            store.flush_report_handoff(&outbox).unwrap();
            let refreshed = outbox.oldest().unwrap().unwrap();
            assert_ne!(&refreshed[..16], &reply[..16]);
            assert_eq!(
                Bundle::decode_legacy_admin(&refreshed[16..])
                    .unwrap()
                    .creation_time_ms,
                expiration + 1
            );
            assert_eq!(
                decode_ccs_bundle(&refreshed[16..], local, upstream.admin).unwrap(),
                signals
            );
            assert!(store.oldest().unwrap().is_none());
            outbox.release_local(&refreshed).unwrap();
            assert!(
                stage_custody_reply(&store, &wire, local, upstream, now + 180_001, None).is_err()
            );
            store.flush_report_handoff(&outbox).unwrap();
            assert!(outbox.oldest().unwrap().is_none());
        }
        std::fs::remove_file(path).unwrap();
    }

    /// Drive production custody admission over TCPCL with isolated startup configuration.
    #[test]
    fn tcpcl_local_custody_acceptance_and_refusal() {
        use bpsec_bplib_rust::{
            bpsec::protect,
            custody::{decode_ccs_bundle, CustodyTransfer},
            tcpcl::{handshake, send_bundle, SessionInit},
        };
        use std::net::{TcpListener, TcpStream};
        use std::path::Path;

        // Re-execute this test so deployment environment changes cannot affect other tests.
        if std::env::var_os("BPNODE_CUSTODY_TEST_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::tcpcl_local_custody_acceptance_and_refusal",
                ])
                .env("BPNODE_CUSTODY_TEST_CHILD", "1")
                .env("RUST_BPNODE_ACCEPT_LOCAL_CUSTODY", "1")
                .env("RUST_BPNODE_ALT_NEXT_DESTINATION", "10")
                .env("RUST_BPNODE_ALT_PEER", "127.0.0.1:1")
                .env("RUST_BPNODE_TCPCL_ALT_PEER_EID", "ipn:10.0")
                .env_remove("RUST_BPNODE_RELAY_NODE")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let now = dtn_now_ms().unwrap();
        for (sequence, upstream, created, signing_key, disposition) in [
            (1, Ipn(10, 0), now, &key, Some(true)),
            (2, Ipn(10, 0), now - 90_000, &key, Some(false)),
            (3, Ipn(11, 0), now, &key, None),
            (
                4,
                Ipn(10, 0),
                now,
                &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
                None,
            ),
        ] {
            let request = CustodyTransfer {
                admin: upstream,
                sequence_id: 7,
                sequence_number: sequence,
            };
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: created,
                sequence,
                lifetime_ms: 60_000,
                payload: b"authenticated custody request",
            };
            let wire = protect(signing_key, &bundle.encode_with_custody_crc32c(request)).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let accepted = disposition == Some(true);
            let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
            let receiver = thread::spawn(move || {
                let inbox = Store::open(Path::new(":memory:")).unwrap();
                let (socket, _) = listener.accept().unwrap();
                assert_eq!(
                    receive_tcpcl(
                        &inbox,
                        socket,
                        "ipn:50.0",
                        "ipn:10.0",
                        Some(&key),
                        None,
                        None
                    )
                    .is_ok(),
                    accepted
                );
                assert_eq!(inbox.oldest().unwrap().is_some(), accepted);
                let outbox = Store::open(Path::new(":memory:")).unwrap();
                inbox.flush_report_handoff(&outbox).unwrap();
                let reply = outbox.oldest().unwrap();
                if let Some(accepted) = disposition {
                    let frame = reply.unwrap();
                    let signals = decode_ccs_bundle(&frame[16..], Ipn(50, 0), upstream).unwrap();
                    assert_eq!(signals.len(), 1);
                    assert_eq!(signals[0].accepted, accepted);
                    assert_eq!(signals[0].sequence_id, request.sequence_id);
                    assert_eq!(signals[0].ranges, [sequence..=sequence]);
                } else {
                    assert!(reply.is_none());
                }
            });
            let mut socket = TcpStream::connect(address).unwrap();
            let timeout = Duration::from_secs(2);
            socket.set_read_timeout(Some(timeout)).unwrap();
            socket.set_write_timeout(Some(timeout)).unwrap();
            let peer = handshake(
                &mut socket,
                true,
                &SessionInit {
                    keepalive_seconds: 0,
                    segment_mru: 4096,
                    transfer_mru: 65_536,
                    node_id: "ipn:10.0".into(),
                },
            )
            .unwrap();
            assert_eq!(
                send_bundle(&mut socket, &peer, 1, 4096, &wire).is_ok(),
                accepted
            );
            receiver.join().unwrap();
        }
    }

    /// Retry native CCS egress over a separate TCPCL session after a peer mismatch and a lost final ACK.
    #[test]
    fn native_custody_return_retries_until_tcpcl_ack() {
        use bpsec_bplib_rust::{
            custody::{decode_ccs_bundle, CustodyTransfer},
            tcpcl::{handshake, receive_bundle_with_commit, SessionInit},
        };
        use std::io::{self, Read};
        use std::net::TcpListener;
        use std::path::Path;

        let local = Ipn(50, 0);
        let upstream = Ipn(10, 0);
        let transfer = CustodyTransfer {
            admin: upstream,
            sequence_id: 7,
            sequence_number: 19,
        };
        let now = dtn_now_ms().unwrap();
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"return route fixture",
        }
        .encode_with_crc32c();
        let inbox = Store::open(Path::new(":memory:")).unwrap();
        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "bpnode-custody-egress-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let outbox = Store::open(&path).unwrap();
        stage_custody_reply(&inbox, &wire, local, transfer, now, None).unwrap();
        inbox.flush_report_handoff(&outbox).unwrap();
        let frame = outbox.oldest().unwrap().unwrap();
        assert!(uses_alternate(&frame, upstream.0));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected = frame[16..].to_vec();
        let receiver = thread::spawn(move || {
            let mut session = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 65536,
                node_id: "ipn:10.0".into(),
            };
            for (node_id, ack) in [("ipn:11.0", false), ("ipn:10.0", false), ("ipn:10.0", true)] {
                session.node_id = node_id.into();
                let (mut socket, _) = listener.accept().unwrap();
                let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                    &mut socket,
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(
                    handshake(&mut socket, false, &session).unwrap().node_id,
                    "ipn:50.0"
                );
                if node_id != "ipn:10.0" {
                    let mut prefix = [0; 1];
                    assert_eq!(socket.read(&mut prefix).unwrap(), 0);
                    continue;
                }
                let result = receive_bundle_with_commit(&mut socket, &session, 65536, |wire| {
                    // Administrative CCS stays readable even with an outbound BCB key configured.
                    assert_eq!(wire, expected);
                    let signals = decode_ccs_bundle(wire, local, upstream).unwrap();
                    assert!(signals[0].accepted);
                    assert_eq!(signals[0].sequence_id, transfer.sequence_id);
                    assert_eq!(signals[0].ranges, [19..=19]);
                    if ack {
                        Ok(())
                    } else {
                        Err(io::Error::other("withhold final ACK"))
                    }
                });
                assert_eq!(result.is_ok(), ack);
            }
        });

        for mismatch in [true, false] {
            let error = send_tcpcl_frame(
                &outbox,
                &frame,
                address,
                "ipn:50.0",
                "ipn:10.0",
                Some(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1),
            )
            .unwrap_err();
            if mismatch {
                assert_eq!(error.to_string(), "unexpected TCPCL peer identity");
            }
            assert_eq!(outbox.oldest().unwrap().as_deref(), Some(frame.as_slice()));
        }
        drop(outbox);
        let outbox = Store::open(&path).unwrap();
        let recovered = outbox.oldest().unwrap().unwrap();
        assert_eq!(recovered, frame);
        send_tcpcl_frame(
            &outbox,
            &recovered,
            address,
            "ipn:50.0",
            "ipn:10.0",
            Some(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1),
        )
        .unwrap();
        assert!(outbox.oldest().unwrap().is_none());
        receiver.join().unwrap();
        drop(outbox);
        assert!(Store::open(&path).unwrap().oldest().unwrap().is_none());
        std::fs::remove_file(path).unwrap();
    }

    /// Expired requests stage one durable refusal and never enter local delivery.
    #[test]
    fn expired_local_custody_stages_one_refusal_without_admission() {
        use bpsec_bplib_rust::custody::{decode_ccs_bundle, CustodyTransfer};

        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "bpnode-refusal-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let local = Ipn(50, 0);
        let peer = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 8,
            sequence_number: 20,
        };
        let wire = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 100,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"expired",
        }
        .encode_with_crc32c();

        for now in [111, 112] {
            let inbox = Store::open(&path).unwrap();
            let error = stage_custody_reply(&inbox, &wire, local, peer, now, None).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(inbox.oldest().unwrap().is_none());
            assert!(inbox
                .receipt_time_ms(&incoming_frame(&wire))
                .unwrap()
                .is_none());
        }
        {
            let inbox = Store::open(&path).unwrap();
            let outbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            inbox.flush_report_handoff(&outbox).unwrap();
            let frame = outbox.oldest().unwrap().unwrap();
            let signals = decode_ccs_bundle(&frame[16..], local, peer.admin).unwrap();
            assert_eq!(signals.len(), 1);
            assert!(!signals[0].accepted);
            assert_eq!(signals[0].sequence_id, 8);
            assert_eq!(signals[0].ranges, [20..=20]);
            outbox.release_local(&frame).unwrap();
            inbox.flush_report_handoff(&outbox).unwrap();
            assert!(outbox.oldest().unwrap().is_none());
        }
        std::fs::remove_file(path).unwrap();
    }

    /// Check parsing at the supported pacing limits and reject invalid configuration.
    #[test]
    fn worker_sleep_config_accepts_only_supported_milliseconds() {
        for (value, ms) in [
            ("0", 0),
            ("001", 1),
            ("250", 250),
            ("4294967295", u64::from(u32::MAX)),
        ] {
            assert_eq!(parse_worker_sleep(value), Some(Duration::from_millis(ms)));
        }
        for value in ["", "-1", "+1", "1.5", " 1", "4294967296"] {
            assert_eq!(parse_worker_sleep(value), None);
        }
    }

    /// Require prompt worker termination even with the largest configured delay.
    #[test]
    fn worker_shutdown_interrupts_maximum_sleep() {
        let (stop, receiver) = mpsc::channel();
        let (ready, started) = mpsc::channel();
        let (finished, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            ready.send(()).unwrap();
            let delay = parse_worker_sleep("4294967295").unwrap();
            finished
                .send(wait_for_worker_cycle(&receiver, delay))
                .unwrap();
        });

        started.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_millis(20)),
            Err(RecvTimeoutError::Timeout)
        );
        stop.send(()).unwrap();
        assert!(!result.recv_timeout(Duration::from_secs(1)).unwrap());
        worker.join().unwrap();
    }

    /// Verify a continuously polling worker still observes shutdown.
    #[test]
    fn zero_worker_sleep_still_checks_for_shutdown() {
        let (stop, receiver) = mpsc::channel();
        assert!(wait_for_worker_cycle(&receiver, Duration::ZERO));
        stop.send(()).unwrap();
        assert!(!wait_for_worker_cycle(&receiver, Duration::ZERO));
    }

    /// Check calendar-to-DTN clock conversion against known epoch offsets.
    #[test]
    fn correlates_valid_clocks_to_the_dtn_epoch() {
        assert_eq!(RustBpNode_Correlation(true, 5000, 2000, 2000, 1, 0), 3000);
        assert_eq!(
            RustBpNode_Correlation(true, 0, 0, 1999, 365, 0),
            -86_400_000
        );
        assert_eq!(
            RustBpNode_Correlation(true, 0, 0, 2000, 366, 0),
            365 * 86_400_000
        );
        assert_eq!(RustBpNode_Correlation(true, 9000, 0, 1900, 366, 0), 0);
        assert_eq!(RustBpNode_Correlation(false, 5000, 2000, 2000, 1, 0), 0);
    }

    /// Check inheritance, both independent overrides and rejection of out-of-range settings.
    #[test]
    fn passive_limits_inherit_and_validate_independently() {
        let second = Duration::from_secs(1);
        let limits = passive_limits(8, second, None, None).unwrap();
        assert_eq!(
            (limits.count, limits.exchange, limits.lifetime),
            (8, second, second)
        );
        let limits = passive_limits(8, second, Some(4096), Some(u32::MAX.into())).unwrap();
        assert_eq!(limits.count, 4096);
        assert_eq!(limits.lifetime.as_millis(), u128::from(u32::MAX));
        assert_eq!(limits.exchange, second);
        for bad in [0, 4097, u64::MAX] {
            assert!(passive_limits(8, second, Some(bad), None).is_err());
        }
        for bad in [0, u64::from(u32::MAX) + 1] {
            assert!(passive_limits(8, second, None, Some(bad)).is_err());
        }
    }

    /// Two segmented transfers span the original exchange budget. A completed
    /// first admission buys the second its own budget. Shutdown then prevents
    /// waiting for another bundle even though the peer keeps its socket open.
    #[test]
    fn passive_contact_renews_after_commit_and_stops_between_transfers() {
        use bpsec_bplib_rust::tcpcl::{handshake, send_bundle, SessionInit};
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = thread::spawn(move || {
            let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            let (socket, _) = listener.accept().unwrap();
            let stop = std::sync::atomic::AtomicBool::new(false);
            let limits = PassiveContact {
                stopping: Some(&stop),
                ..passive_limits(1, Duration::from_millis(1000), Some(256), Some(5000)).unwrap()
            };
            let mut commits = 0;
            let result = receive_tcpcl_with_limit(
                &inbox,
                socket,
                "ipn:43.0",
                "ipn:42.0",
                None,
                None,
                4096,
                limits,
                |_, accepted| {
                    assert!(accepted);
                    commits += 1;
                    if commits == 2 {
                        stop.store(true, Ordering::Release);
                    }
                },
            );
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
            assert_eq!(commits, 2);
            assert_eq!(inbox.pending_sequences(0, 3).unwrap().len(), 2);
        });
        let mut peer = TcpStream::connect(address).unwrap();
        peer.set_nodelay(true).unwrap();
        let mut stream =
            bpsec_bplib_rust::connection::DeadlineStream::new(&mut peer, Duration::from_secs(5))
                .unwrap();
        let remote = handshake(
            &mut stream,
            true,
            &SessionInit {
                keepalive_seconds: 0,
                segment_mru: 64,
                transfer_mru: 4096,
                node_id: "ipn:42.0".into(),
            },
        )
        .unwrap();
        for sequence in 1..=2 {
            thread::sleep(Duration::from_millis(600));
            let wire = Bundle {
                destination: Ipn(43, 1),
                source: Ipn(42, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: dtn_now_ms().unwrap(),
                sequence,
                lifetime_ms: 60000,
                payload: b"contact",
            }
            .encode_with_crc32c();
            send_bundle(&mut stream, &remote, sequence, 16, &wire).unwrap();
        }
        receiver.join().unwrap();
    }

    /// A partially received contact header must release the sole ingress worker
    /// even while the peer continues to make progress between socket reads.
    #[test]
    fn tcpcl_ingress_bounds_total_contact_time() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};

        let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut peer = TcpStream::connect(address).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let sender = thread::spawn(move || {
            for byte in b"dtn!" {
                if peer.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(450));
            }
        });
        let error =
            receive_tcpcl(&inbox, socket, "ipn:43.0", "ipn:42.0", None, None, None).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        sender.join().unwrap();
        assert!(inbox.oldest().unwrap().is_none());
    }

    /// SQLite stores a wall-clock deadline. A monotonic sleep can finish
    /// early against a slewing wall clock, so recheck the actual predicate.
    /// A stopped or regressing test clock must fail within a finite interval.
    fn wait_until_retry(due: u64) {
        let start = Instant::now();
        loop {
            let remaining = due.saturating_sub(dtn_now_ms().unwrap());
            if remaining == 0 {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "retry clock stalled"
            );
            thread::sleep(Duration::from_millis(remaining.min(100)));
        }
    }

    /// A keyless relay that durably accepts a protected bundle but loses its
    /// reply must see identical bytes after a source restart. TCPCL ACK alone
    /// leaves both the source frame and the stable ciphertext pending.
    #[test]
    fn protected_source_restarts_after_lost_keyless_acceptance() {
        use bpsec_bplib_rust::{
            custody::CustodyTransfer,
            tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
        };
        use std::net::TcpListener;
        if std::env::var_os("BPNODE_SOURCE_RETRY_CHILD").is_none() {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            for (name, _) in std::env::vars_os() {
                if name.to_string_lossy().starts_with("RUST_BPNODE_") {
                    cmd.env_remove(name);
                }
            }
            let output = cmd
                .args([
                    "--exact",
                    "tests::protected_source_restarts_after_lost_keyless_acceptance",
                ])
                .env("BPNODE_SOURCE_RETRY_CHILD", "1")
                .env("RUST_BPNODE_CUSTODY_RETRY_MS", "1")
                .env("RUST_BPNODE_TCPCL_TIMEOUT_MS", "4000")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }
        let now = dtn_now_ms().unwrap();
        let source = Ipn(10, 0);
        let relay = Ipn(20, 0);
        let ct = CustodyTransfer {
            admin: source,
            sequence_id: 1,
            sequence_number: 27,
        };
        let mut subject = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 27,
            lifetime_ms: 60000,
            payload: b"restart after a lost signal",
        };
        let plain = subject.encode_with_custody_crc32c(ct);
        let frame = incoming_frame(&plain);
        let path = std::env::temp_dir().join(format!("bp-retry-{}-{now}.db", std::process::id()));
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let inbox = Store::open(":memory:".as_ref()).unwrap();
            let outbox = Store::open(":memory:".as_ref()).unwrap();
            let mut first = None;
            for attempt in 0..2 {
                let (mut tcp, _) = listener.accept().unwrap();
                let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                    &mut tcp,
                    Duration::from_secs(4),
                )
                .unwrap();
                let local = SessionInit {
                    node_id: "ipn:20.0".into(),
                    keepalive_seconds: 0,
                    segment_mru: 65536,
                    transfer_mru: 65536,
                };
                let peer = handshake(&mut socket, false, &local).unwrap();
                let (_, wire) = receive_bundle(&mut socket, &local, 65536).unwrap();
                let reply = stage_transit_custody(
                    &inbox,
                    &wire,
                    relay,
                    source,
                    dtn_now_ms().unwrap(),
                    true,
                    None,
                )
                .unwrap()
                .unwrap();
                if attempt == 0 {
                    first = Some(wire);
                    assert!(inbox.try_flush_report_handoff(&outbox).unwrap());
                    continue; // Drop the socket after transfer ACK, before sending CCS.
                }
                assert_eq!(Some(wire), first);
                assert!(!inbox.try_flush_report_handoff(&outbox).unwrap());
                send_bundle(&mut socket, &peer, 1, 65536, &reply).unwrap();
            }
            assert_eq!(outbox.pending_sequences(0, 2).unwrap().len(), 1);
        });
        let transmit =
            |db: &Store| send_tcpcl_frame(db, &frame, address, "ipn:10.0", "ipn:20.0", Some(&key));
        {
            let db = Store::open(&path).unwrap();
            db.accept(&frame).unwrap();
            assert!(transmit(&db).is_err());
            assert!(db.is_pending(&frame).unwrap());
            assert!(db.protected_retry(&frame).unwrap().is_some());
        }
        let reopened = Store::open(&path).unwrap();
        assert!(protected_source_image(
            &reopened,
            &frame,
            &plain,
            &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
            true
        )
        .is_err());
        let due = reopened.next_retry_after(0).unwrap().unwrap();
        subject.payload = b"changed";
        assert!(protected_source_image(
            &reopened,
            &frame,
            &subject.encode_with_custody_crc32c(ct),
            &key,
            true
        )
        .is_err());
        assert!(reopened
            .arm_transmission(&frame, None, due, due + 200, Duration::ZERO, None)
            .is_err());
        assert!(reopened
            .arm_transmission(
                &frame,
                None,
                due,
                due + 200,
                Duration::ZERO,
                Some(&[11; 40])
            )
            .is_err());
        assert_eq!(reopened.next_retry_after(0).unwrap(), Some(due));
        wait_until_retry(due);
        transmit(&reopened).unwrap();
        worker.join().unwrap();
        assert!(!reopened.is_pending(&frame).unwrap());
        assert!(reopened.protected_retry(&frame).unwrap().is_none());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    /// C uses a clockless primary block. A lost CCS must permit a later
    /// age without resetting the expiration clock or duplicating the handoff.
    #[test]
    fn native_clockless_retry_preserves_custody_and_expiry_after_restart() {
        use bpsec_bplib_rust::{
            bpsec::{bundle_age_ms, protect, update_forwarding_blocks},
            custody::{confirms_acceptance, decode_ccs_bundle, CustodyTransfer},
        };
        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "native-clockless-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let now = dtn_now_ms().unwrap();
        let local = Ipn(40, 0);
        let ct = CustodyTransfer {
            admin: Ipn(30, 0),
            sequence_id: 1,
            sequence_number: 7,
        };
        let data = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 0,
            sequence: 2,
            lifetime_ms: 60_000,
            payload: b"clockless",
        };
        let mut plain = data.encode_with_custody_crc32c(ct);
        let offset = plain.windows(3).position(|w| w == [0x86, 13, 2]).unwrap();
        // Bundle Age block 3, no flags or CRC, original age 13 ms.
        plain.splice(offset..offset, [0x85, 7, 3, 0, 0, 0x41, 13]);
        let original = protect(
            &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
            &plain,
        )
        .unwrap();
        let retry = update_forwarding_blocks(&original, 30_000).unwrap();
        let send = |inbox: &Store, wire: &[u8], at| {
            stage_transit_custody(inbox, wire, local, ct.admin, at, true, None)
        };
        let outbox = Store::open(":memory:".as_ref()).unwrap();
        let received;
        {
            let inbox = Store::open(&path).unwrap();
            assert!(send(&inbox, &original, now).unwrap().is_some());
            inbox.flush_report_handoff(&outbox).unwrap();
            let frame = outbox.oldest().unwrap().unwrap();
            received = inbox.receipt_time_ms(&frame).unwrap().unwrap();
            assert_eq!(bundle_age_ms(&frame[16..]), Ok(Some(13)));
            outbox.release_local(&frame).unwrap();
        }
        let inbox = Store::open(&path).unwrap();
        // A failed candidate must roll back its high-water mark.
        let mut changed = update_forwarding_blocks(&original, 40_000).unwrap();
        let last = changed.len() - 2;
        changed[last] ^= 1;
        assert!(send(&inbox, &changed, received + 30_000).is_err());
        assert!(stage_transit_custody(
            &inbox,
            &retry,
            local,
            Ipn(31, 0),
            received + 30_000,
            true,
            None
        )
        .is_err());
        let expired = update_forwarding_blocks(&original, 60_000).unwrap();
        assert!(send(&inbox, &expired, received + 30_000).is_err());
        // Adding 30 s residence to the already advanced 30.013 s would
        // erroneously expire this retry. Its original deadline is unchanged.
        let reply = send(&inbox, &retry, received + 30_000).unwrap().unwrap();
        assert!(confirms_acceptance(
            &decode_ccs_bundle(&reply, local, ct.admin).unwrap(),
            ct
        ));
        drop(inbox);
        let reopened = Store::open(&path).unwrap();
        assert!(send(&reopened, &original, received + 30_001).is_err());
        assert!(send(&reopened, &retry, received + 30_001)
            .unwrap()
            .is_some());
        assert!(send(&reopened, &retry, received + 59_988).is_err());
        assert!(!reopened.try_flush_report_handoff(&outbox).unwrap());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    /// Losing the first reply and reopening the store must not assign custody twice.
    #[test]
    fn native_transit_retries_with_a_fresh_bcb_iv_after_restart() {
        use bpsec_bplib_rust::{
            bpsec::{custody_transfer, protect},
            custody::{confirms_acceptance, decode_ccs_bundle, CustodyTransfer},
        };

        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "native-fresh-iv-retry-{:032x}.db",
            u128::from_be_bytes(suffix)
        ));
        let local = Ipn(40, 0);
        let upstream = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 3,
            sequence_number: 5,
        };
        let now = dtn_now_ms().unwrap();
        let mut bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"original protected payload",
        };
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let plaintext = bundle.encode_with_custody_crc32c(upstream);
        let original = protect(&key, &plaintext).unwrap();
        let retry = protect(&key, &plaintext).unwrap();
        assert_ne!(retry, original);
        {
            let inbox = Store::open(&path).unwrap();
            let lost_reply = stage_transit_custody(
                &inbox,
                &original,
                local,
                upstream.admin,
                now,
                true,
                Some(&key),
            )
            .unwrap();
            assert!(lost_reply.is_some());
        }
        let inbox = Store::open(&path).unwrap();
        assert!(
            stage_transit_custody(&inbox, &retry, local, upstream.admin, now + 1, true, None,)
                .is_err()
        );
        let response = stage_transit_custody(
            &inbox,
            &retry,
            local,
            upstream.admin,
            now + 1,
            true,
            Some(&key),
        )
        .unwrap()
        .unwrap();
        let signals = decode_ccs_bundle(&response, local, upstream.admin).unwrap();
        assert!(confirms_acceptance(&signals, upstream));

        bundle.payload = b"different protected payload";
        let conflict = protect(&key, &bundle.encode_with_custody_crc32c(upstream)).unwrap();
        assert!(stage_transit_custody(
            &inbox,
            &conflict,
            local,
            upstream.admin,
            now + 2,
            true,
            Some(&key),
        )
        .is_err());
        assert!(stage_transit_custody(
            &inbox,
            &retry,
            local,
            upstream.admin,
            now + 60_001,
            true,
            Some(&key),
        )
        .is_err());

        let outbox = Store::open(std::path::Path::new(":memory:")).unwrap();
        inbox.flush_report_handoff(&outbox).unwrap();
        let frame = outbox.oldest().unwrap().unwrap();
        let assigned = custody_transfer(&frame[16..]).unwrap().unwrap();
        let (_, expected) = bpsec_bplib_rust::bpsec::replace_custody(&original, assigned).unwrap();
        assert_eq!(&frame[16..], expected);
        assert_eq!(
            inbox.receipt_time_ms(&frame).unwrap(),
            outbox.receipt_time_ms(&frame).unwrap()
        );
        outbox.release_local(&frame).unwrap();
        inbox.flush_report_handoff(&outbox).unwrap();
        assert!(outbox.oldest().unwrap().is_none());
        drop(inbox);
        std::fs::remove_file(path).unwrap();
    }

    /// Persist native protected transit ownership and reconcile a separate downstream CCS.
    #[test]
    fn native_transit_custody_handoff_and_separate_acceptance_survive_restart() {
        use bpsec_bplib_rust::{
            bpsec::{custody_transfer, protect, unprotect},
            custody::{decode_ccs_bundle, encode_acceptance, encode_refusal, CustodyTransfer},
        };

        let mut suffix = [0; 16];
        bpsec_crypto::random(&mut suffix).unwrap();
        let root = std::env::temp_dir().join(format!(
            "native-transit-{:032x}",
            u128::from_be_bytes(suffix)
        ));
        std::fs::create_dir(&root).unwrap();
        let local = Ipn(20, 0);
        let downstream = Ipn(50, 0);
        let upstream = CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 7,
            sequence_number: 19,
        };
        let now = dtn_now_ms().unwrap();
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 1,
            lifetime_ms: 120_000,
            payload: b"protected native transit",
        };
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let wire = protect(&key, &bundle.encode_with_custody_crc32c(upstream)).unwrap();
        {
            let inbox = Store::open(&root.join("in.db")).unwrap();
            stage_transit_custody(&inbox, &wire, local, upstream.admin, now, false, None).unwrap();
            assert!(inbox.oldest().unwrap().is_none());
        }
        let assigned;
        {
            let inbox = Store::open(&root.join("in.db")).unwrap();
            let outbox = Store::open(&root.join("out.db")).unwrap();
            stage_transit_custody(&inbox, &wire, local, upstream.admin, now + 1, false, None)
                .unwrap();
            inbox.flush_report_handoff(&outbox).unwrap();
            let reply = outbox.oldest().unwrap().unwrap();
            let signals = decode_ccs_bundle(&reply[16..], local, upstream.admin).unwrap();
            assert!(bpsec_bplib_rust::custody::confirms_acceptance(
                &signals, upstream
            ));
            outbox.release_local(&reply).unwrap();
            inbox.flush_report_handoff(&outbox).unwrap();
            let forwarded = outbox.oldest().unwrap().unwrap();
            assert_eq!(transit_destination(&forwarded[16..], Some(50)), Some(50));
            assigned = custody_transfer(&forwarded[16..]).unwrap().unwrap();
            assert_eq!(assigned.admin, local);
            let plaintext = unprotect(&key, &forwarded[16..]).unwrap();
            assert_eq!(Bundle::decode_legacy_lab(&plaintext).unwrap(), bundle);
            inbox.flush_report_handoff(&outbox).unwrap();
        }
        {
            let outbox = Store::open(&root.join("out.db")).unwrap();
            // A matching range from the configured static next hop cannot
            // release a queued bundle before that peer was offered custody.
            let acceptance = encode_acceptance(downstream, assigned, now, 3).unwrap();
            let queued = outbox.oldest().unwrap().unwrap();
            apply_transit_ccs(&outbox, &acceptance, local, downstream, 50, now).unwrap();
            assert_eq!(outbox.oldest().unwrap().as_ref(), Some(&queued));
            assert!(outbox
                .arm_peer_offer(&queued, "ipn:51.0", now, now + 1)
                .unwrap());
            apply_transit_ccs(&outbox, &acceptance, local, downstream, 50, now).unwrap();
            assert_eq!(outbox.oldest().unwrap().as_ref(), Some(&queued));
            CustodyOffer::arm(
                &outbox,
                &queued,
                &queued[16..],
                assigned,
                now + 2,
                "ipn:0.50.0",
                std::time::Duration::from_secs(1),
                None,
            )
            .unwrap();
            drop(outbox);
            let outbox = Store::open(&root.join("out.db")).unwrap();
            let refusal = encode_refusal(downstream, assigned, now, 1).unwrap();
            apply_transit_ccs(&outbox, &refusal, local, downstream, 50, now).unwrap();
            assert!(outbox.oldest().unwrap().is_some());
            let wrong_peer = encode_acceptance(Ipn(51, 0), assigned, now, 2).unwrap();
            assert!(apply_transit_ccs(&outbox, &wrong_peer, local, downstream, 50, now).is_err());
            assert!(outbox.oldest().unwrap().is_some());
            apply_transit_ccs(&outbox, &acceptance, local, downstream, 50, now).unwrap();
            apply_transit_ccs(&outbox, &acceptance, local, downstream, 50, now).unwrap();
            assert!(outbox.oldest().unwrap().is_none());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Exercise the egress worker's normal data-ingress policy in a private
    /// directory. A peer waits for durable receipt before sending the outbound ACK.
    #[test]
    fn inbound_data_commits_while_outbound_ack_is_pending() {
        use bpsec_bplib_rust::tcpcl::{
            handshake, receive_bundle_with_commit, send_bundle, SessionInit,
        };
        use std::{net::TcpListener, path::Path};
        if std::env::var_os("BPNODE_DUPLEX_TEST").is_none() {
            let root = std::env::temp_dir().join(format!("bpnode-duplex-{}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::inbound_data_commits_while_outbound_ack_is_pending",
                ])
                .current_dir(&root)
                .env("BPNODE_DUPLEX_TEST", "1")
                .env("RUST_BPNODE_LISTEN", "127.0.0.1:0")
                .env("RUST_BPNODE_TCPCL_LOCAL_EID", "ipn:50.0")
                .env("RUST_BPNODE_TCPCL_PEER_EID", "ipn:10.0")
                .env("RUST_BPNODE_TCPCL_IN_BCB_KEY_FILE", "aes")
                .status()
                .unwrap();
            std::fs::remove_dir_all(root).unwrap();
            assert!(status.success());
            return;
        }
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        std::fs::write("aes", [6; 32]).unwrap();
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"reverse application data",
        };
        let incoming =
            bpsec_bplib_rust::bpsec::protect(&key, &bundle.encode_with_crc32c()).unwrap();
        let original = Bundle {
            source: Ipn(50, 1),
            destination: Ipn(10, 1),
            payload: b"original outbound transfer",
            ..bundle
        }
        .encode_with_crc32c();
        let frame = incoming_frame(&original);
        let store = Store::open(Path::new(":memory:")).unwrap();
        store.accept(&frame).unwrap();
        // Native ingress has opened the inbox before the contact starts.
        // Keep an independent connection for the peer's durability check.
        // Schema creation must not consume the timed exchange's I/O budget.
        let observer = Store::open(Path::new(INBOX)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let local = SessionInit {
                    node_id: "ipn:10.0".into(),
                    keepalive_seconds: 0,
                    segment_mru: 256,
                    transfer_mru: 17000,
                };
                let remote = handshake(&mut socket, false, &local).unwrap();
                let mut reverse = socket.try_clone().unwrap();
                let (_, actual) = receive_bundle_with_commit(&mut socket, &local, 17000, |_| {
                    send_bundle(&mut reverse, &remote, 7, 64, &incoming)?;
                    let durable = observer.oldest().unwrap().unwrap();
                    assert_eq!(Bundle::decode(&durable[16..]).unwrap(), bundle);
                    Ok(())
                })
                .unwrap();
                assert_eq!(actual, original);
            });
            send_tcpcl_frame(&store, &frame, address, "ipn:50.0", "ipn:10.0", None).unwrap();
            peer.join().unwrap();
        });
        assert!(store.oldest().unwrap().is_none());
    }

    /// A second dispatch of one subject must return immediately without
    /// removing the original owner's reservation. Isolate a possible lock
    /// regression so a test timeout cannot leave other dispatch tests stuck.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn duplicate_dispatch_preserves_owner() {
        const CHILD: &str = "BPNODE_DUPLICATE_DISPATCH_TEST";
        if std::env::var_os(CHILD).is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::duplicate_dispatch_preserves_owner"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(4);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("duplicate dispatch blocked");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let result = child.wait_with_output().unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
            return;
        }
        let frame = [0xac; 17];
        let owner = DispatchClaim::take(&frame).unwrap();
        assert!(DispatchClaim::take(&frame).is_none());
        assert!(DispatchClaim::held(&frame));
        drop(owner);
        assert!(DispatchClaim::take(&frame).is_some());
    }

    /// One destination-scoped range accepts two offers. A conflicting
    /// refusal wins and another destination keeps its independent subject.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn aggregate_release_respects_scope_and_conflicting_refusals() {
        use bpsec_bplib_rust::custody::{CustodySignal, CustodyTransfer};
        use sha2::{Digest, Sha256};
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let frames = [[1; 64], [2; 64], [3; 64], [4; 64]];
        let mut subjects = Vec::new();
        for f in &frames {
            store.accept(f).unwrap();
            assert!(store.arm_peer_offer(f, "ipn:41.0", 10, 20).unwrap());
            subjects.push(CustodyOffer {
                started: Instant::now(),
                claim: None,
                id: f[..16].try_into().unwrap(),
                digest: Sha256::digest(f).into(),
                destination: Ipn(if f[0] == 4 { 51 } else { 50 }, 1),
                transfer: CustodyTransfer {
                    sequence_id: 0,
                    sequence_number: f[0].into(),
                    admin: Ipn(30, 0),
                },
                acknowledged: false,
                accepted: false,
            });
        }
        let signal = |accepted, range| CustodySignal {
            sequence_id: 0,
            destination: Some(Ipn(50, 1)),
            accepted,
            ranges: vec![range],
        };
        let signals = [signal(true, 1..=4), signal(false, 2..=2)];
        assert!(apply_offer_signals(&store, &mut subjects, &signals).unwrap());
        assert_eq!(subjects.len(), 3);
        for f in &frames {
            let retained = matches!(f[0], 2 | 4);
            assert_eq!(store.is_pending(f).unwrap(), retained);
            assert_eq!(
                subjects.iter().any(|s| s.id[0] == f[0] && s.accepted),
                !retained
            );
        }
    }

    /// Validate both configuration boundaries and the fixed-mode default.
    #[test]
    fn rolling_window_bounds() {
        let parse = |n, ms| RollingWindow::parse(n, ms, Default::default());
        assert!(parse(None, None).unwrap().is_none());
        assert_eq!(
            parse(Some(1), None).unwrap().unwrap().lifetime,
            Duration::from_secs(120)
        );
        assert_eq!(
            parse(Some(4096), Some(u32::MAX as u64))
                .unwrap()
                .unwrap()
                .slots,
            4096
        );
        for (slots, ms) in [
            (None, Some(1)),
            (Some(0), None),
            (Some(4097), None),
            (Some(1), Some(0)),
            (Some(2), Some(1 + u32::MAX as u64)),
        ] {
            assert!(parse(slots, ms).is_err());
        }
    }

    std::thread_local! {
        // TCP13 runs the relay on the test thread. Other contacts cannot
        // satisfy this one-shot observation or be delayed by it.
        static BUSY_WRITER: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const {
            std::cell::Cell::new(None)
        };
    }

    /// Rendezvous only after the real durable offer has returned WouldBlock.
    pub(super) fn observe_busy_writer() {
        if let Some(observe) = BUSY_WRITER.take() {
            observe();
        }
    }

    /// Pin the writer across the first transfer ACK. A rolling relay must retry
    /// the second durable admission before the peer accepts the first offer.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn rolling_relay_survives_a_busy_writer() {
        use bpsec_bplib_rust::{
            custody::{encode_acceptance, CustodyTransfer},
            tcpcl::{
                handshake, receive_bundle, receive_bundle_with_commit, send_bundle, SessionInit,
            },
        };
        use std::net::{TcpListener, TcpStream};

        if std::env::var_os("BPNODE_WRITER_CHILD").is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::rolling_relay_survives_a_busy_writer",
                    "--nocapture",
                ])
                .env("BPNODE_WRITER_CHILD", "1")
                .env("RUST_BPNODE_RELAY_NODE", "43")
                .env("RUST_BPNODE_TCPCL_TRACE", "1")
                .output()
                .unwrap();
            let trace = String::from_utf8_lossy(&result.stderr);
            assert!(
                result.status.success() && trace.contains("TCPCL_TIME arm error"),
                "{result:?}"
            );
            assert_eq!(trace.matches("TCPCL_TIME arm ok").count(), 2);
            assert_eq!(trace.matches("TCPCL_TIME egress_negotiate ok").count(), 1);
            return;
        }
        let now = dtn_now_ms().unwrap();
        let path = std::env::temp_dir().join(format!("arm-{}-{now}.db", std::process::id()));
        let db = path.clone();
        let store = Store::open(&path).unwrap();
        let transfer = |n| CustodyTransfer {
            admin: Ipn(42, 0),
            sequence_id: 7,
            sequence_number: n,
        };
        let frames = [0, 1].map(|n| {
            let wire = Bundle {
                source: Ipn(41, 1),
                destination: Ipn(43, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: now,
                sequence: n,
                lifetime_ms: 60000,
                payload: b"writer contention",
            }
            .encode_with_custody_crc32c(transfer(n));
            let frame = incoming_frame(&wire);
            store.accept(&frame).unwrap();
            frame
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // A fixed hold can finish before the sender is scheduled. Keep the
        // lock through the first failed arm and finish rollback before retry.
        let (blocked, saw_block) = std::sync::mpsc::channel();
        let (released, saw_release) = std::sync::mpsc::channel();
        BUSY_WRITER.set(Some(Box::new(move || {
            blocked.send(()).unwrap();
            saw_release.recv_timeout(Duration::from_secs(2)).unwrap();
        })));
        let peer = thread::spawn(move || {
            let lock = rusqlite::Connection::open(db).unwrap();
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let local = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 65536,
                transfer_mru: 65536,
                node_id: "ipn:43.0".into(),
            };
            let remote = handshake(&mut socket, false, &local).unwrap();
            let (id, _) = receive_bundle_with_commit(&mut socket, &local, 65536, |_| {
                lock.execute_batch("BEGIN IMMEDIATE")
                    .map_err(std::io::Error::other)
            })
            .unwrap();
            assert_eq!(id, 1);
            saw_block.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(
                lock.query_row("SELECT count(*) FROM custody_retry", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                1
            );
            lock.execute_batch("ROLLBACK").unwrap();
            released.send(()).unwrap();
            let (id, wire) = receive_bundle(&mut socket, &local, 65536).unwrap();
            assert_eq!(id, 2);
            assert_eq!(
                bpsec_bplib_rust::bpsec::custody_transfer(&wire).unwrap(),
                Some(transfer(1))
            );
            assert_eq!(
                lock.query_row("SELECT count(*) FROM custody_retry", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                2
            );
            for n in 0..2 {
                let ccs = encode_acceptance(Ipn(43, 0), transfer(n), now, n + 1).unwrap();
                send_bundle(&mut socket, &remote, n + 1, 4096, &ccs).unwrap();
            }
            socket.shutdown(std::net::Shutdown::Write).unwrap();
        });
        let policy = RollingWindow::parse(Some(2), None, Default::default()).unwrap();
        let result = send_connected_frame(
            &store,
            &frames[0],
            TcpStream::connect(addr).unwrap(),
            Duration::from_secs(3),
            "ipn:42.0",
            "ipn:43.0",
            None,
            1,
            None,
            PRIMARY_CONTACT,
            None,
            policy.as_ref(),
        );
        peer.join().unwrap();
        result.unwrap();
        assert!(frames.iter().all(|frame| !store.is_pending(frame).unwrap()));
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    /// Hold the first acceptance while returning later ones. An unrelated
    /// signal must not free a slot. Disconnect, refusal and stop must never
    /// release an unconfirmed subject or arm a subject not yet transmitted.
    #[test]
    fn rolling_refills_only_confirmed_slots_and_survives_loss() {
        use bpsec_bplib_rust::{
            custody::{encode_acceptance, encode_refusal, CustodyTransfer},
            tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
        };
        use std::{
            io::ErrorKind,
            net::{TcpListener, TcpStream},
            sync::{atomic::AtomicBool, Arc},
        };
        let now = dtn_now_ms().unwrap();
        let transfer = |n| CustodyTransfer {
            admin: Ipn(42, 0),
            sequence_id: 17,
            sequence_number: n,
        };
        for mode in ["complete", "lost", "refused", "stop", "deadline"] {
            let store = Store::open(":memory:".as_ref()).unwrap();
            let frames: Vec<_> = (0..4)
                .map(|n| {
                    let wire = Bundle {
                        source: Ipn(42, 1),
                        destination: Ipn(43, 1),
                        report_to: Some(Ipn(0, 0)),
                        creation_time_ms: now,
                        sequence: n,
                        lifetime_ms: 60_000,
                        payload: b"persistent custody",
                    }
                    .encode_with_custody_crc32c(transfer(n));
                    let frame = incoming_frame(&wire);
                    store.accept(&frame).unwrap();
                    frame
                })
                .collect();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stopping = Arc::new(AtomicBool::new(false));
            let stop = stopping.clone();
            let peer = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let probe = socket.try_clone().unwrap();
                let mut stream = bpsec_bplib_rust::connection::DeadlineStream::new(
                    &mut socket,
                    Duration::from_secs(4),
                )
                .unwrap();
                let local = SessionInit {
                    keepalive_seconds: 0,
                    segment_mru: 65536,
                    transfer_mru: 65536,
                    node_id: "ipn:43.0".into(),
                };
                let remote = handshake(&mut stream, false, &local).unwrap();
                let check = |stream: &mut bpsec_bplib_rust::connection::DeadlineStream<'_>, n| {
                    let (id, wire) = receive_bundle(stream, &local, 65536).unwrap();
                    assert_eq!(id, n + 1);
                    assert_eq!(
                        bpsec_bplib_rust::bpsec::custody_transfer(&wire).unwrap(),
                        Some(transfer(n))
                    );
                };
                let signal =
                    |stream: &mut bpsec_bplib_rust::connection::DeadlineStream<'_>, id, n| {
                        let ccs = encode_acceptance(Ipn(43, 0), transfer(n), now, id).unwrap();
                        send_bundle(stream, &remote, id, 4096, &ccs).unwrap();
                    };
                check(&mut stream, 0);
                check(&mut stream, 1);
                signal(&mut stream, 1, 99);
                assert!(!wait_duplex(&probe, Duration::from_millis(25)).unwrap());
                signal(&mut stream, 2, 1);
                check(&mut stream, 2);
                match mode {
                    "complete" => {
                        signal(&mut stream, 3, 2);
                        check(&mut stream, 3);
                        signal(&mut stream, 4, 3);
                        signal(&mut stream, 5, 0);
                        // Finish this successful session with FIN. Dropping both
                        // handles immediately can reset the connection on Windows.
                        probe.shutdown(std::net::Shutdown::Write).unwrap();
                    }
                    "refused" => {
                        let ccs = encode_refusal(Ipn(43, 0), transfer(2), now, 3).unwrap();
                        send_bundle(&mut stream, &remote, 3, 4096, &ccs).unwrap();
                        signal(&mut stream, 4, 0);
                    }
                    "stop" | "deadline" => {
                        if mode == "stop" {
                            stop.store(true, Ordering::Release);
                        }
                        probe
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        assert_eq!(probe.peek(&mut [0]).unwrap(), 0);
                    }
                    _ => {} // Disconnect with subjects 0 and 2 unconfirmed.
                }
            });
            let life = if mode == "deadline" { 500 } else { 10_000 };
            let policy = RollingWindow::parse(Some(2), Some(life), stopping).unwrap();
            let result = send_connected_frame(
                &store,
                &frames[0],
                TcpStream::connect(addr).unwrap(),
                Duration::from_secs(3),
                "ipn:42.0",
                "ipn:43.0",
                None,
                1,
                None,
                PRIMARY_CONTACT,
                None,
                policy.as_ref(),
            );
            peer.join().unwrap();
            match mode {
                "complete" => result.unwrap(),
                "stop" => assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted),
                "deadline" => assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut),
                _ => assert!(result.is_err()),
            }
            for (n, frame) in frames.iter().enumerate() {
                let released = mode == "complete" || n == 1 || (mode == "refused" && n == 0);
                assert_eq!(store.is_pending(frame).unwrap(), !released, "{mode} {n}");
                assert_eq!(
                    store
                        .oldest_eligible(now, |x| x == frame)
                        .unwrap()
                        .is_some(),
                    mode != "complete" && n == 3,
                    "{mode} {n}"
                );
            }
        }
    }

    /// Delay the first transfer ACK until the second half of a fixed session.
    /// Finish the pending CCS without arming or exposing the next large subject.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn large_source_drains_ccs_before_next_session() {
        use bpsec_bplib_rust::{
            custody::{encode_acceptance, CustodyTransfer},
            tcpcl::{handshake, receive_bundle_with_commit, send_bundle, SessionInit},
        };
        use std::net::{TcpListener, TcpStream};
        if std::env::var_os("BPNODE_LARGE_BATCH_CHILD").is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::large_source_drains_ccs_before_next_session",
                ])
                .env("BPNODE_LARGE_BATCH_CHILD", "1")
                .env("RUST_BPNODE_MEMORY_BYTES", "8388608")
                .env_remove("RUST_BPNODE_RELAY_NODE")
                .output()
                .unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
            return;
        }
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let now = dtn_now_ms().unwrap();
        let transfer = |n| CustodyTransfer {
            admin: Ipn(42, 0),
            sequence_id: 7,
            sequence_number: n,
        };
        let payload = vec![23; 262144];
        for n in 1..=2 {
            let bundle = Bundle {
                source: Ipn(42, 1),
                destination: Ipn(43, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: now,
                sequence: n,
                lifetime_ms: 60000,
                payload: &payload,
            };
            store
                .accept(&incoming_frame(
                    &bundle.encode_with_custody_crc32c(transfer(n)),
                ))
                .unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            for n in 1..=2 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let local = SessionInit {
                    keepalive_seconds: 0,
                    segment_mru: 65536,
                    transfer_mru: 524288,
                    node_id: "ipn:43.0".into(),
                };
                let peer = handshake(&mut socket, false, &local).unwrap();
                let (_, wire) = receive_bundle_with_commit(&mut socket, &local, 524288, |_| {
                    if n == 1 {
                        thread::sleep(Duration::from_millis(1600));
                    }
                    Ok(())
                })
                .unwrap();
                assert_eq!(
                    bpsec_bplib_rust::bpsec::custody_transfer(&wire).unwrap(),
                    Some(transfer(n))
                );
                let accept = encode_acceptance(Ipn(43, 0), transfer(n), now, n).unwrap();
                send_bundle(&mut socket, &peer, 1, 64, &accept).unwrap();
            }
        });
        for remaining in [1, 0] {
            let mut ids = std::collections::VecDeque::from(store.pending_sequences(0, 2).unwrap());
            let first = store.reserved_send(ids.pop_front()).unwrap().unwrap();
            send_connected_frame(
                &store,
                first,
                TcpStream::connect(address).unwrap(),
                Duration::from_secs(3),
                "ipn:42.0",
                "ipn:43.0",
                None,
                32,
                None,
                PRIMARY_CONTACT,
                Some(&mut ids),
                None,
            )
            .unwrap();
            assert_eq!(store.pending_sequences(0, 2).unwrap().len(), remaining);
            assert_eq!(store.next_retry_after(now).unwrap(), None);
        }
        peer.join().unwrap();
    }

    /// A C-style peer can ACK three offers before sending any CCS. Release
    /// only the accepted subject when a refusal and disconnect interrupt the batch.
    #[test]
    fn interrupted_burst_preserves_unaccepted_subjects() {
        use bpsec_bplib_rust::{
            custody::{encode_acceptance, encode_refusal, CustodyTransfer},
            tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
        };
        use std::{net::TcpListener, path::Path};

        // Mission settings are process-wide. Isolate this route from other tests.
        if std::env::var_os("BPNODE_BURST_TEST_CHILD").is_none() {
            for mode in ["normal", "constrained", "source"] {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .args([
                        "--exact",
                        "tests::interrupted_burst_preserves_unaccepted_subjects",
                    ])
                    .env("BPNODE_BURST_TEST_CHILD", mode)
                    .env("RUST_BPNODE_RELAY_NODE", "43")
                    .env_remove("RUST_BPNODE_MEMORY_BYTES");
                if mode == "source" {
                    child.env_remove("RUST_BPNODE_RELAY_NODE");
                }
                if mode != "normal" {
                    child.env("RUST_BPNODE_MEMORY_BYTES", "65536");
                }
                let result = child.output().unwrap();
                assert!(
                    result.status.success()
                        && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                    "{mode}: {result:?}"
                );
            }
            return;
        }
        // Only one 8 KiB send fits. The next transfer must reuse that space
        // while previous subjects still await CCS on the same connection.
        let mode = std::env::var("BPNODE_BURST_TEST_CHILD").unwrap();
        let constrained = mode != "normal";
        let source = mode == "source";
        let store = Store::open(Path::new(":memory:")).unwrap();
        let now = dtn_now_ms().unwrap();
        let transfer = |n| CustodyTransfer {
            admin: Ipn(42, 0),
            sequence_id: 7,
            sequence_number: n,
        };
        let frames: Vec<_> = [0, 1, 2, 3, 4]
            .into_iter()
            .map(|n| {
                let wire = Bundle {
                    source: Ipn(if source { 42 } else { 41 }, 1),
                    destination: if source && n == 1 {
                        Ipn(43, 2)
                    } else {
                        Ipn(if n == 1 { 99 } else { 43 }, 1)
                    },
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: now,
                    sequence: n,
                    lifetime_ms: 60000,
                    payload: if constrained {
                        &[42; 8192]
                    } else {
                        b"bounded burst"
                    },
                }
                .encode_with_custody_crc32c(transfer(n));
                let frame = incoming_frame(&wire);
                store.accept(&frame).unwrap();
                frame
            })
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                &mut socket,
                Duration::from_secs(4),
            )
            .unwrap();
            let local = SessionInit {
                keepalive_seconds: 0,
                segment_mru: if constrained { 65536 } else { 64 },
                transfer_mru: 65536,
                node_id: "ipn:43.0".into(),
            };
            let peer = handshake(&mut socket, false, &local).unwrap();
            for (id, n) in [(1, 0), (2, 2), (3, 3)] {
                let (actual, wire) = receive_bundle(&mut socket, &local, 65536).unwrap();
                assert_eq!(actual, id);
                assert_eq!(
                    bpsec_bplib_rust::bpsec::custody_transfer(&wire).unwrap(),
                    Some(transfer(n))
                );
            }
            let accept = encode_acceptance(Ipn(43, 0), transfer(3), now, 1).unwrap();
            send_bundle(&mut socket, &peer, 1, 64, &accept).unwrap();
            let refuse = encode_refusal(Ipn(43, 0), transfer(2), now, 2).unwrap();
            send_bundle(&mut socket, &peer, 2, 64, &refuse).unwrap();
        });
        let socket = std::net::TcpStream::connect(address).unwrap();
        // Model one graph batch, including a different service on the
        // same node. That service must retain its original queue position.
        let mut ids = std::collections::VecDeque::from(store.pending_sequences(0, 10).unwrap());
        ids.pop_front();
        assert!(send_connected_frame(
            &store,
            store.reserved_send(None).unwrap().unwrap(),
            socket,
            Duration::from_secs(4),
            "ipn:42.0",
            "ipn:43.0",
            None,
            3,
            None,
            PRIMARY_CONTACT,
            source.then_some(&mut ids),
            None,
        )
        .is_err());
        peer.join().unwrap();
        let usage = Budget::node().unwrap().usage();
        assert_eq!(usage.denied, 0);
        assert_eq!(usage.current, 0);
        if constrained {
            assert!(usage.peak >= 8192 * 4);
        }
        for (index, frame) in frames.iter().enumerate() {
            assert_eq!(
                store
                    .oldest_matching(|saved| saved == frame)
                    .unwrap()
                    .is_some(),
                index != 3
            );
            assert_eq!(
                store
                    .oldest_eligible(now, |saved| saved == frame)
                    .unwrap()
                    .is_some(),
                matches!(index, 1 | 4)
            );
        }
        assert_eq!(RustBpNode_Forwarded(), 1);
    }

    /// A later invalid transfer on a reused ingress contact must not undo
    /// earlier admissions or receive a successful final segment ACK.
    #[test]
    fn ingress_keeps_committed_prefix_after_invalid_burst_member() {
        use bpsec_bplib_rust::tcpcl::{handshake, send_bundle, SessionInit};
        use std::{net::TcpListener, path::Path};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let wires = [1, 2].map(|sequence| {
            Bundle {
                destination: Ipn(43, 1),
                source: Ipn(42, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: dtn_now_ms().unwrap(),
                sequence,
                lifetime_ms: 60_000,
                payload: b"durably accepted",
            }
            .encode_with_crc32c()
        });
        thread::scope(|scope| {
            let peer = scope.spawn(|| {
                let mut socket = std::net::TcpStream::connect(address).unwrap();
                socket.set_nodelay(true).unwrap();
                let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                    &mut socket,
                    Duration::from_secs(2),
                )
                .unwrap();
                let local = SessionInit {
                    keepalive_seconds: 0,
                    segment_mru: 64,
                    transfer_mru: 4096,
                    node_id: "ipn:42.0".into(),
                };
                let remote = handshake(&mut socket, true, &local).unwrap();
                for (index, wire) in wires.iter().enumerate() {
                    send_bundle(&mut socket, &remote, index as u64 + 1, 16, wire).unwrap();
                }
                assert!(send_bundle(&mut socket, &remote, 3, 16, b"invalid").is_err());
            });
            let inbox = Store::open(Path::new(":memory:")).unwrap();
            let mut decisions = Vec::new();
            let (socket, _) = listener.accept().unwrap();
            assert!(receive_tcpcl_with_limit(
                &inbox,
                socket,
                "ipn:43.0",
                "ipn:42.0",
                None,
                None,
                4096,
                PassiveContact {
                    count: 3,
                    ..ingress_limits().unwrap()
                },
                |_, ok| decisions.push(ok)
            )
            .is_err());
            assert_eq!(decisions, [true, true, false]);
            for wire in &wires {
                let stored = inbox.oldest().unwrap().unwrap();
                assert_eq!(&stored[16..], wire);
                inbox.release_local(&stored).unwrap();
            }
            assert!(inbox.oldest().unwrap().is_none());
            peer.join().unwrap();
        });
    }

    /// First offers can survive a short concurrent commit while outstanding
    /// exchanges, short timeouts and expiring contacts keep their tighter bounds.
    #[test]
    fn sqlite_offer_wait_reserves_time_for_tcpcl() {
        let ms = Duration::from_millis;
        assert_eq!(offer_writer_wait(ms(30000), ms(1000), false), ms(250));
        assert_eq!(offer_writer_wait(ms(30000), ms(1000), true), ms(25));
        assert_eq!(offer_writer_wait(ms(100), ms(1000), false), ms(10));
        assert_eq!(offer_writer_wait(ms(30000), ms(8), false), ms(4));
        assert_eq!(offer_writer_wait(ms(30000), ms(0), true), ms(0));
    }

    /// Transport ACK, refusal, and unrelated acceptance leave custody with the sender.
    #[test]
    fn tcpcl_retains_custody_until_matching_downstream_acceptance() {
        use bpsec_bplib_rust::{
            custody::{encode_acceptance, encode_refusal, CustodyTransfer},
            tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
        };
        use std::net::TcpListener;
        use std::path::Path;

        let now = dtn_now_ms().unwrap();
        let transfer = CustodyTransfer {
            admin: Ipn(42, 0),
            sequence_id: 7,
            sequence_number: 9,
        };
        let wire = Bundle {
            source: Ipn(42, 1),
            destination: Ipn(43, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"retain until custody acceptance",
        }
        .encode_with_custody_crc32c(transfer);
        let frame = incoming_frame(&wire);
        let store = Store::open(Path::new(":memory:")).unwrap();
        store.accept(&frame).unwrap();
        assert_eq!(transit_wire(&store, &frame, now, 43).unwrap(), wire);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Keep the first connection open after the transport ACK. The sender
        // must end its own wait even when the peer never sends a disposition.
        let (timed_out, release) = mpsc::channel();
        let receiver = thread::spawn(move || {
            let admin = Ipn(43, 0);
            let mut replies = [
                None,
                Some(encode_refusal(admin, transfer, now, 1).unwrap()),
                Some(
                    encode_acceptance(
                        admin,
                        CustodyTransfer {
                            sequence_number: 10,
                            ..transfer
                        },
                        now,
                        2,
                    )
                    .unwrap(),
                ),
                Some(encode_acceptance(admin, transfer, now - 90_000, 3).unwrap()),
                Some(encode_acceptance(admin, transfer, now, 4).unwrap()),
            ];
            let local = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 65536,
                node_id: "ipn:43.0".into(),
            };
            for (index, reply) in replies.iter_mut().enumerate() {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reverse = socket.try_clone().unwrap();
                reverse
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                    &mut socket,
                    Duration::from_secs(2),
                )
                .unwrap();
                let peer = handshake(&mut socket, false, &local).unwrap();
                if index == 4 {
                    // Send the matching segmented CCS before acknowledging the
                    // subject. An ACK-only transmit worker deadlocks here.
                    let ccs = reply.take().unwrap();
                    let received = bpsec_bplib_rust::tcpcl::receive_bundle_with_commit(
                        &mut socket,
                        &local,
                        65536,
                        |_| send_bundle(&mut reverse, &peer, 2, 8, &ccs),
                    )
                    .unwrap();
                    assert_eq!(received.1, wire);
                    continue;
                }
                assert_eq!(receive_bundle(&mut socket, &local, 65536).unwrap().1, wire);
                if index == 0 {
                    release.recv_timeout(Duration::from_secs(4)).unwrap();
                }
                if let Some(reply) = reply.take() {
                    assert_eq!(
                        send_bundle(&mut socket, &peer, 2, 4096, &reply).is_ok(),
                        index != 3
                    );
                }
            }
        });
        for index in 0..4 {
            let error = send_tcpcl_frame(&store, &frame, address, "ipn:42.0", "ipn:43.0", None)
                .unwrap_err();
            assert_ne!(error.to_string(), "custody offer no longer eligible");
            if index == 0 {
                assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
                timed_out.send(()).unwrap();
            }
            assert_eq!(store.oldest().unwrap().as_deref(), Some(frame.as_slice()));
            // This test calls the sender directly. Reproduce the scheduler's
            // eligibility check instead of racing a still-armed offer. A
            // declined early attempt must never stand in for a peer refusal.
            let due = store.next_retry_after(0).unwrap().unwrap();
            assert!(store.oldest_eligible(due - 1, |_| true).unwrap().is_none());
            assert_eq!(
                store.oldest_eligible(due, |_| true).unwrap().as_deref(),
                Some(frame.as_slice())
            );
            wait_until_retry(due);
        }

        // Expiration works independently of any downstream signal.
        let expiry_store = Store::open(Path::new(":memory:")).unwrap();
        expiry_store.accept(&frame).unwrap();
        assert!(!discard_expired(&expiry_store, &frame, now + 60_000, None, None).unwrap());
        assert!(discard_expired(&expiry_store, &frame, now + 60_001, None, None).unwrap());
        assert!(expiry_store.oldest().unwrap().is_none());

        send_tcpcl_frame(&store, &frame, address, "ipn:42.0", "ipn:43.0", None).unwrap();
        assert!(store.oldest().unwrap().is_none());
        receiver.join().unwrap();
    }

    /// Prove ordinary TCPCL delivery retains the durable frame until the transfer ACK matches.
    #[test]
    fn tcpcl_releases_only_after_transfer_acknowledgment() {
        use bpsec_bplib_rust::tcpcl::{handshake, receive_bundle, SessionInit};
        use std::net::TcpListener;

        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let mut frame = vec![7; 16];
        let wire = Bundle {
            source: Ipn(42, 1),
            destination: Ipn(43, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 60_000,
            payload: &[3; 5000],
        }
        .encode_with_crc32c();
        frame.extend(&wire);
        store.accept(&frame).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let local = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 65536,
                node_id: "ipn:43.0".into(),
            };
            for acknowledge in [false, true] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                handshake(&mut socket, false, &local).unwrap();
                if acknowledge {
                    let (id, received) = receive_bundle(&mut socket, &local, 65536).unwrap();
                    assert_eq!(id, 1);
                    assert_eq!(received, wire);
                }
            }
        });
        assert!(forward_tcpcl(&store, address, "ipn:42.0", "ipn:43.0", None).is_err());
        assert_eq!(store.oldest().unwrap(), Some(frame));
        assert!(forward_tcpcl(&store, address, "ipn:42.0", "ipn:43.0", None).unwrap());
        assert!(store.oldest().unwrap().is_none());
        peer.join().unwrap();
    }

    /// Check successful durable ingress and rejection of malformed transfers on real sockets.
    #[test]
    fn tcpcl_receiver_commits_valid_bundles_and_rejects_invalid_wire() {
        use bpsec_bplib_rust::flight_ingress::admit;
        use std::net::TcpListener;

        let outbound = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            destination: Ipn(43, 1),
            source: Ipn(42, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1_000,
            sequence: 1,
            lifetime_ms: 300_000,
            payload: b"flight data",
        };
        let expected = bundle.encode_with_crc32c();
        let mut invalid = vec![5; 16];
        invalid.extend(b"invalid bundle");
        outbound.accept(&invalid).unwrap();
        admit(&outbound, &bundle).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = thread::spawn(move || {
            let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            let (socket, _) = listener.accept().unwrap();
            assert!(
                receive_tcpcl(&inbox, socket, "ipn:43.0", "ipn:42.0", None, None, None).is_err()
            );
            assert!(inbox.oldest().unwrap().is_none());
            let (socket, _) = listener.accept().unwrap();
            receive_tcpcl(&inbox, socket, "ipn:43.0", "ipn:42.0", None, None, None).unwrap();
            assert_eq!(&inbox.oldest().unwrap().unwrap()[16..], expected);
        });
        assert!(forward_tcpcl(&outbound, address, "ipn:42.0", "ipn:43.0", None).is_err());
        outbound.release_local(&invalid).unwrap();
        assert!(forward_tcpcl(&outbound, address, "ipn:42.0", "ipn:43.0", None).unwrap());
        receiver.join().unwrap();
    }

    /// Replay ION's real BCB wire image through TCPCL admission and delivery.
    /// A bad tag or wrong key must leave the inbox empty and withhold the ACK.
    #[test]
    fn tcpcl_ion_bcb_admission() {
        use bpsec_bplib_rust::tcpcl::{handshake, send_bundle, SessionInit};
        use std::net::{TcpListener, TcpStream};

        let wire = include_bytes!("../tests/fixtures/ion-bcb.cbor");
        let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = thread::spawn(move || {
            let inbox = Store::open(":memory:".as_ref()).unwrap();
            for attempt in 0..3 {
                let (socket, _) = listener.accept().unwrap();
                let selected = if attempt == 0 {
                    &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1
                } else {
                    &key
                };
                let result = receive_tcpcl(
                    &inbox,
                    socket,
                    "ipn:50.0",
                    "ipn:10.0",
                    Some(selected),
                    None,
                    None,
                );
                if attempt < 2 {
                    assert!(result.is_err());
                    assert!(inbox.oldest().unwrap().is_none());
                } else {
                    result.unwrap();
                    let frame = inbox.oldest().unwrap().unwrap();
                    let plain = decode_local_data(&frame[16..]).unwrap();
                    assert_eq!(plain.payload, (0..32).collect::<Vec<u8>>());
                    assert_eq!((plain.source, plain.destination), (Ipn(10, 1), Ipn(50, 1)));
                }
            }
        });
        let local = SessionInit {
            node_id: "ipn:10.0".into(),
            keepalive_seconds: 0,
            segment_mru: 65536,
            transfer_mru: 65536,
        };
        let mut outcomes = Vec::new();
        for attempt in 0..3 {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let peer = handshake(&mut socket, true, &local).unwrap();
            let mut frame = wire.to_vec();
            if attempt == 1 {
                frame[wire.len() - 2] ^= 1;
            }
            outcomes.push(send_bundle(&mut socket, &peer, 1, 4096, &frame).is_ok());
        }
        receiver.join().unwrap();
        assert_eq!(outcomes, [false, false, true]);
    }

    /// Exercise both sides of the native receive limit over TCPCL.
    #[test]
    fn tcpcl_receiver_enforces_advertised_bundle_limit() {
        use bpsec_bplib_rust::tcpcl::{handshake, send_bundle, SessionInit};
        use std::net::{TcpListener, TcpStream};

        let bundle = Bundle {
            destination: Ipn(43, 1),
            source: Ipn(42, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 300_000,
            payload: &[1; 200],
        };
        let exact = bundle.encode_with_crc32c();
        let limit = exact.len() as u32;
        let oversized = Bundle {
            payload: &[1; 201],
            ..bundle
        }
        .encode_with_crc32c();
        assert_eq!(oversized.len(), exact.len() + 1);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected = exact.clone();
        let receiver = thread::spawn(move || {
            let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            for accepted in [false, true] {
                let (socket, _) = listener.accept().unwrap();
                let mut observation = None;
                let result = receive_tcpcl_with_limit(
                    &inbox,
                    socket,
                    "ipn:43.0",
                    "ipn:42.0",
                    None,
                    None,
                    limit,
                    ingress_limits().unwrap(),
                    |bytes, admitted| observation = Some((bytes, admitted)),
                );
                assert_eq!(result.is_ok(), accepted);
                assert_eq!(observation, accepted.then_some((expected.len(), true)));
                let queued = inbox.oldest().unwrap();
                assert_eq!(
                    queued.as_deref().map(|frame| &frame[16..]),
                    accepted.then_some(expected.as_slice())
                );
            }
        });
        for (wire, accepted) in [(&oversized, false), (&exact, true)] {
            let mut socket = TcpStream::connect(address).unwrap();
            let mut socket = bpsec_bplib_rust::connection::DeadlineStream::new(
                &mut socket,
                Duration::from_secs(2),
            )
            .unwrap();
            let mut peer = handshake(
                &mut socket,
                true,
                &SessionInit {
                    keepalive_seconds: 0,
                    segment_mru: 4096,
                    transfer_mru: 65536,
                    node_id: "ipn:42.0".into(),
                },
            )
            .unwrap();
            assert_eq!(peer.transfer_mru, u64::from(limit));
            assert_eq!(peer.segment_mru, u64::from(limit));
            // Simulate a sender that exceeds the advertised transfer MRU.
            peer.transfer_mru += 1;
            assert_eq!(
                send_bundle(&mut socket, &peer, 1, 128, wire).is_ok(),
                accepted
            );
        }
        receiver.join().unwrap();
    }

    /// Check required encryption and replay identity when a retry uses a different IV.
    #[test]
    fn tcpcl_receiver_requires_configured_bcb_and_deduplicates_fresh_ivs() {
        use bpsec_bplib_rust::flight_ingress::admit;
        use std::net::TcpListener;

        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let outbound = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1_000,
            sequence: 1,
            lifetime_ms: 300_000,
            payload: b"authenticated flight data",
        };
        let expected = bundle.encode_with_crc32c();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = thread::spawn(move || {
            let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
            let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            let ingress = Mutex::new(TransferTotals { bits: 0, count: 0 });
            let rejected = Mutex::new(TransferTotals { bits: 0, count: 0 });
            let received = AtomicU32::new(0);
            for attempt in 0..4 {
                let (socket, _) = listener.accept().unwrap();
                let mut observation = None;
                let result = receive_tcpcl_with_limit(
                    &inbox,
                    socket,
                    "ipn:43.0",
                    "ipn:42.0",
                    Some(&key),
                    None,
                    RustBpNode_TcpclBundleLimit(),
                    ingress_limits().unwrap(),
                    |bytes, admitted| {
                        observation = Some((bytes, admitted));
                        account_ingress(bytes, admitted, &ingress, &rejected, &received);
                    },
                );
                let accepted = attempt >= 2;
                assert_eq!(result.is_ok(), accepted);
                let (bytes, admitted) = observation.expect("complete transfer reached admission");
                assert_eq!(admitted, accepted);
                if attempt == 0 {
                    assert_eq!(bytes, expected.len());
                } else {
                    assert!(bytes > expected.len());
                }
                let accepted_interval = take_transfer_totals(&ingress);
                let rejected_interval = take_transfer_totals(&rejected);
                assert_eq!(accepted_interval.count, u64::from(accepted));
                assert_eq!(rejected_interval.count, u64::from(!accepted));
                assert_eq!(
                    accepted_interval.bits,
                    if accepted { bytes as u64 * 8 } else { 0 }
                );
                assert_eq!(
                    rejected_interval.bits,
                    if accepted { 0 } else { bytes as u64 * 8 }
                );
                assert_eq!(
                    received.load(Ordering::Relaxed),
                    (attempt as u32).saturating_sub(1)
                );
                let idle = take_transfer_totals(&rejected);
                assert_eq!((idle.bits, idle.count), (0, 0));
                if attempt == 2 {
                    let frame = inbox.oldest().unwrap().unwrap();
                    assert_eq!(&frame[16..], expected);
                    inbox.release_local(&frame).unwrap();
                }
                assert!(inbox.oldest().unwrap().is_none());
            }
        });
        admit(&outbound, &bundle).unwrap();
        assert!(forward_tcpcl(&outbound, address, "ipn:42.0", "ipn:43.0", None).is_err());
        assert!(forward_tcpcl(
            &outbound,
            address,
            "ipn:42.0",
            "ipn:43.0",
            Some(&bpsec_crypto::SoftwareCryptoProvider::lab_vector())
        )
        .is_err());
        assert!(forward_tcpcl(&outbound, address, "ipn:42.0", "ipn:43.0", Some(&key)).unwrap());
        let replay = Store::open(std::path::Path::new(":memory:")).unwrap();
        admit(&replay, &bundle).unwrap();
        assert!(forward_tcpcl(&replay, address, "ipn:42.0", "ipn:43.0", Some(&key)).unwrap());
        receiver.join().unwrap();
    }

    /// Distinguish the exact lifetime boundary from the first expired instant.
    #[test]
    fn expiry_releases_payload_after_the_lifetime_boundary() {
        use bpsec_bplib_rust::flight_ingress::admit;

        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            destination: Ipn(43, 1),
            source: Ipn(42, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"expires",
        };
        admit(&store, &bundle).unwrap();
        let frame = store.oldest().unwrap().unwrap();
        assert!(!discard_expired(&store, &frame, 1010, None, None).unwrap());
        assert!(discard_expired(&store, &frame, 1011, None, None).unwrap());
        admit(&store, &bundle).unwrap();
        assert!(store.oldest().unwrap().is_none());
    }

    /// Resume a real TCPCL custody transfer from a crash snapshot produced by
    /// the old writer. Only the matching CCS can retire its persisted offer.
    #[test]
    #[ignore = "requires old writer WAL; use examples/check_sqlite_upgrade.sh"]
    fn old_wal_tcpcl() {
        use bpsec_bplib_rust::{
            custody::encode_acceptance,
            tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
        };
        let file = std::path::PathBuf::from(std::env::var_os("BP_TEST_UPGRADE_DIR").unwrap())
            .join("out.db");
        let store = Store::open(&file).unwrap();
        let expected = store
            .oldest_offered_match("ipn:70.0", |_| true)
            .unwrap()
            .unwrap();
        // The snapshot contains one offer. A warm build can reach this point
        // before the writer's retry deadline. Check eligibility before starting
        // the scoped peer so a missing frame cannot strand it in accept().
        let due = store
            .next_retry_after(0)
            .unwrap()
            .expect("missing WAL retry");
        wait_until_retry(due);
        let recovered = store
            .oldest_eligible(dtn_now_ms().unwrap(), |_| true)
            .unwrap();
        assert_eq!(recovered.as_ref(), Some(&expected));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::scope(|scope| {
            let frame = &expected;
            let db = &file;
            scope.spawn(move || {
                // A failed dial must also let the scoped thread join on unwind.
                let limit = Duration::from_secs(4);
                let started = Instant::now();
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(started.elapsed() < limit, "WAL peer received no connection");
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) => panic!("WAL peer accept failed: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(limit)).unwrap();
                socket.set_write_timeout(Some(limit)).unwrap();
                let local = SessionInit {
                    node_id: "ipn:70.0".into(),
                    keepalive_seconds: 0,
                    segment_mru: 4096,
                    transfer_mru: 17000,
                };
                let peer = handshake(&mut socket, false, &local).unwrap();
                assert_eq!(peer.node_id, "ipn:40.0");
                let (_, wire) = receive_bundle(&mut socket, &local, 17000).unwrap();
                assert_eq!(wire, frame[16..]);
                let observer = Store::open(db).unwrap();
                assert!(observer.is_pending(frame).unwrap());
                let ct = bpsec_bplib_rust::bpsec::custody_transfer(&wire)
                    .unwrap()
                    .unwrap();
                let mut other = ct;
                other.sequence_number += 1;
                for (id, subject) in [(1, other), (2, ct)] {
                    let signal =
                        encode_acceptance(Ipn(70, 0), subject, dtn_now_ms().unwrap(), id).unwrap();
                    send_bundle(&mut socket, &peer, id, 4096, &signal).unwrap();
                    if id == 1 {
                        assert!(observer.is_pending(frame).unwrap());
                    }
                }
            });
            assert!(forward_tcpcl_route(
                &store,
                recovered,
                addr,
                "ipn:40.0",
                "ipn:70.0",
                None,
                None,
                PRIMARY_CONTACT,
                &mut ContactRedial::default(),
                1,
                None,
                None
            )
            .unwrap());
        });
        assert!(store.oldest().unwrap().is_none());
        assert!(store
            .oldest_offered_match("ipn:70.0", |_| true)
            .unwrap()
            .is_none());
        let db = rusqlite::Connection::open(file).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM custody_retry", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    /// One missing byte of contact capacity must switch even the initial
    /// selection to another peer, before the transfer or custody offer starts.
    #[test]
    fn cgr_uses_protected_boundary_for_selection_and_dispatch() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        for size in [23, 24, 255, 256, 4096] {
            let data = vec![4; size];
            let b = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1000,
                sequence: 1,
                lifetime_ms: 30000,
                payload: &data,
            };
            let plain = b.encode_with_crc32c();
            let frame = incoming_frame(&plain);
            let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
            let encoded =
                bpsec_bplib_rust::bpsec::protect_for_pair(&key, &plain, endpoint_pair().unwrap())
                    .unwrap();
            assert_eq!(
                bpsec_bplib_rust::bpsec::protected_len_for_pair(&plain, endpoint_pair().unwrap())
                    .unwrap(),
                encoded.len()
            );
            for (capacity, chosen) in [(encoded.len() - 1, 1), (encoded.len(), 0)] {
                let graph=native_routes::Routes::parse(&format!("cgr 10\nipn:70.0 127.0.0.1:4570 send 50\nipn:71.0 127.0.0.1:4571 send 50\nlink 10 70 1000 {} 8000 0\nlink 70 50 0 30000 1000000 0\nlink 10 71 1000 30000 8000 100\nlink 71 50 0 30000 1000000 0",1000+capacity)).unwrap();
                assert_eq!(planned_contact(&graph, &store, &frame, 1000, None), Some(0));
                assert_eq!(
                    planned_contact(&graph, &store, &frame, 1000, Some(&key)),
                    Some(chosen)
                );
                assert_eq!(
                    wire_dispatch(&graph, &store, &frame, 1000, encoded.len())
                        .map(|route| route.contact),
                    Some(chosen)
                );
            }
        }
    }

    /// Multiple arrivals during a blackout must expire behind an older live
    /// prefix. Replay rows survive while outstanding retries and offers drain.
    #[test]
    fn outage_expiry_keeps_up_with_repeated_arrivals() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let plan =
            native_routes::Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4570 transit 50").unwrap();
        let make = |seq, lifetime| {
            incoming_frame(
                &Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: 100,
                    sequence: seq,
                    lifetime_ms: lifetime,
                    payload: b"outage",
                }
                .encode_with_crc32c(),
            )
        };
        for seq in 0..42 {
            store.accept(&make(seq, 5000)).unwrap();
        }
        let mut cursor = ExpiryScan::default();
        for batch in 0..12 {
            for n in 0..16 {
                let frame = make(42 + batch * 16 + n, 5);
                store.accept(&frame).unwrap();
                assert!(store.arm_peer_offer(&frame, "ipn:70.0", 101, 4000).unwrap());
            }
            expire_unrouted(&store, &plan, 200, None, &mut cursor).unwrap();
        }
        while expire_unrouted(&store, &plan, 200, None, &mut cursor).unwrap() {}
        while expire_unrouted(&store, &plan, 200, None, &mut cursor).unwrap() {}
        for seq in 42..234 {
            let frame = make(seq, 5);
            store.accept(&frame).unwrap();
            assert!(!store.is_pending(&frame).unwrap());
        }
        assert_eq!(store.pending_sequences(0, 300).unwrap().len(), 42);
        assert!(store
            .oldest_offered_match("ipn:70.0", |_| true)
            .unwrap()
            .is_none());
    }

    /// A reverse link, an unconfigured neighbor and a future first hop cannot
    /// justify reading queued bodies. Opening a provisioned link resumes service
    /// even when an onward contact is still in the future.
    #[test]
    fn graph_dispatch_waits_for_a_ready_open_first_hop() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let plan = native_routes::Routes::parse(
            "cgr 40\n\
             ipn:70.0 127.0.0.1:4570 send 50\n\
             ipn:71.0 127.0.0.1:4571 send 51\n\
             link 70 40 0 3000 10000000 0\n\
             link 40 99 0 3000 10000000 0\n\
             link 40 70 1000 1100 10000000 0\n\
             link 40 70 2000 2100 10000000 0\n\
             link 70 50 2200 3000 10000000 0",
        )
        .unwrap();
        for sequence in 0..3 {
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 900,
                sequence,
                lifetime_ms: 10000,
                payload: b"first hop",
            };
            store
                .accept(&incoming_frame(&bundle.encode_with_crc32c()))
                .unwrap();
        }
        let (a, selected) = mpsc::sync_channel(1);
        let (b, closed) = mpsc::sync_channel(1);
        let slots = [a, b].map(|sender| DispatchSlot {
            sender,
            ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        let visit = |now| dispatch_graph(&store, &plan, now, None, &slots, 1).unwrap();
        assert_eq!(visit(999), 0);
        assert_eq!(visit(1000), 1); // One filled sender ends the scan immediately.
        let ids = selected.try_recv().unwrap();
        assert_eq!(visit(1001), 0); // The only open sender is busy.
        slots[0].ready.store(true, Ordering::Release);
        assert_eq!(visit(1100), 0); // The plan uses an exclusive end.
        assert_eq!(visit(1999), 0);
        assert_eq!(visit(2000), 1);
        assert_eq!(selected.try_recv().unwrap(), ids);
        assert!(closed.try_recv().is_err());
        assert_eq!(store.pending_sequences(0, 10).unwrap().len(), 3);
    }

    /// A full outbound allowance must not hide short traffic later in the
    /// same SQLite snapshot. Re-evaluate the deferred row after permit release.
    #[test]
    fn graph_pressure_skips_bulk_without_losing_it() {
        if std::env::var_os("BPNODE_GRAPH_PRESSURE_CHILD").is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::graph_pressure_skips_bulk_without_losing_it",
                ])
                .env("BPNODE_GRAPH_PRESSURE_CHILD", "1")
                .env("RUST_BPNODE_MEMORY_BYTES", "65536")
                .output()
                .unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
            return;
        }
        let store = Store::open(":memory:".as_ref()).unwrap();
        let plan=native_routes::Routes::parse(
            "cgr 40\nipn:70.0 127.0.0.1:4570 send 50\nlink 40 70 0 50000 10000000 0\nlink 70 50 0 50000 10000000 0"
        ).unwrap();
        for sequence in 0..2 {
            let frame = incoming_frame(
                &Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: 900,
                    sequence,
                    lifetime_ms: 20000,
                    payload: if sequence == 0 { &[42; 8192] } else { b"short" },
                }
                .encode_with_crc32c(),
            );
            store.accept(&frame).unwrap();
        }
        let rows = store.pending_sequences(0, 2).unwrap();
        let (sender, rx) = mpsc::sync_channel(1);
        let slots = [DispatchSlot {
            sender,
            ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }];
        let pool = Budget::node().unwrap();
        let permit = pool.reserve_outbound(8192).unwrap();
        let select = || dispatch_graph(&store, &plan, 1000, None, &slots, 1).unwrap();
        assert_eq!(select(), 2);
        assert_eq!(rx.try_recv().unwrap()[0], rows[1]);
        assert_eq!(pool.usage().denied, 0);
        let failed = store.reserved_send(Some(rows[0])).err().unwrap();
        drop(permit);
        assert!(retry_queue_pressure(&std::io::Error::other(failed)));
        assert!(!retry_queue_pressure(
            &std::io::ErrorKind::WouldBlock.into()
        ));
        slots[0].ready.store(true, Ordering::Release);
        assert_eq!(select(), 1);
        assert_eq!(rx.try_recv().unwrap()[0], rows[0]);
        assert_eq!(store.pending_sequences(0, 2).unwrap(), rows);
        assert_eq!(pool.usage().current, 0);
    }

    /// Control both algorithms against the same SQLite backlog. Only one of four
    /// neighbors carries this traffic; three independent full scans are redundant.
    #[test]
    fn shared_selection_scans_one_backlog_for_four_contacts() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let mut text = "cgr 40\n".to_string();
        for i in 0..4 {
            text+=&format!("ipn:{}.0 127.0.0.1:{} send {}\nlink 40 {} 0 50000 10000000 0\nlink {} {} 0 50000 10000000 0\n",70+i,4570+i,50+i,70+i,70+i,50+i);
        }
        let plan = native_routes::Routes::parse(&text).unwrap();
        for seq in 0..128 {
            store
                .accept(&incoming_frame(
                    &Bundle {
                        source: Ipn(10, 1),
                        destination: Ipn(50, 1),
                        report_to: Some(Ipn(0, 0)),
                        creation_time_ms: 1000,
                        sequence: seq,
                        lifetime_ms: 20000,
                        payload: b"selection",
                    }
                    .encode_with_crc32c(),
                ))
                .unwrap();
        }
        let mut independent = 0;
        let start = Instant::now();
        for id in 0..4 {
            store
                .oldest_eligible(1000, |frame| {
                    independent += 1;
                    planned_contact(&plan, &store, frame, 1000, None) == Some(id)
                })
                .unwrap();
        }
        let control = start.elapsed();
        let mut receivers = Vec::new();
        let slots: Vec<_> = (0..4)
            .map(|_| {
                let (sender, rx) = mpsc::sync_channel(1);
                receivers.push(rx);
                DispatchSlot {
                    sender,
                    ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }
            })
            .collect();
        let start = Instant::now();
        let shared = dispatch_graph(&store, &plan, 1000, None, &slots, 1).unwrap();
        eprintln!(
            "selection control={independent} frames {control:?}, shared={shared} frames {:?}",
            start.elapsed()
        );
        assert_eq!((independent, shared), (385, 128));
        assert_eq!(
            store
                .pending_frame(receivers[0].try_recv().unwrap()[0])
                .unwrap(),
            store.oldest().unwrap()
        );
        assert!(receivers[1..].iter().all(|rx| rx.try_recv().is_err()));
    }

    /// A damaged digest must not strand the rest of an expiry page or prevent
    /// the same worker from moving an unrelated committed inbox handoff.
    #[test]
    fn malformed_digest_allows_expiry_and_handoff_progress() {
        let mut suffix = [0; 8];
        bpsec_crypto::random(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!("expiry-{}.db", u64::from_be_bytes(suffix)));
        let output = Store::open(&path).unwrap();
        let input = Store::open(":memory:".as_ref()).unwrap();
        let plan =
            native_routes::Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4570 transit 50").unwrap();
        let make = |sequence, lifetime_ms, payload: &[u8]| {
            incoming_frame(
                &Bundle {
                    source: Ipn(10, 1),
                    destination: Ipn(50, 1),
                    report_to: None,
                    creation_time_ms: 100,
                    sequence,
                    lifetime_ms,
                    payload,
                }
                .encode_with_crc32c(),
            )
        };
        let large = make(2, 10, &vec![42; 262144]);
        for seq in 1..=33 {
            if seq == 2 {
                output.accept(&large).unwrap();
            } else {
                output.accept(&make(seq, 1, b"expired")).unwrap();
            }
        }
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE records SET digest=zeroblob(31) WHERE sequence=2",
                []
            )
            .unwrap(),
            1
        );
        let handoff = make(34, 1000, b"handoff");
        input.accept(&handoff).unwrap();
        input.stage_transit_handoff(&handoff).unwrap();

        let mut scan = ExpiryScan::default();
        assert!(expire_unrouted(&output, &plan, 110, None, &mut scan).unwrap());
        assert_eq!(scan.cursor, 32);
        assert!(scan.deadlines.is_empty());
        assert_eq!(output.pending_sequences(0, 40).unwrap(), [2, 33]);
        assert!(flush_native_handoffs(&input, &output).unwrap());
        assert!(!expire_unrouted(&output, &plan, 110, None, &mut scan).unwrap());
        assert_eq!(scan.cursor, 0);
        assert_eq!(output.pending_sequences(0, 40).unwrap(), [2, 34]);

        // An expiry fallback must never repair or bypass the custody predicate.
        output
            .release_custody_digest(
                large[..16].try_into().unwrap(),
                &bpsec_crypto::sha256(&large),
            )
            .unwrap();
        assert!(output.is_pending(&large).unwrap());
        assert!(output.accept(&large).is_err());
        assert!(!expire_unrouted(&output, &plan, 111, None, &mut scan).unwrap());
        assert!(!output.is_pending(&large).unwrap());
        assert!(output.is_pending(&handoff).unwrap());
        let digest: Vec<u8> = db
            .query_row("SELECT digest FROM records WHERE sequence=2", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(digest, [0; 31]);
        drop(db);
        drop(output);
        std::fs::remove_file(path).unwrap();
    }

    /// Only an unchanged, clocked subject may skip the next payload read.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn large_expiry_hints_follow_digest_and_inclusive_lifetime() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let plan =
            native_routes::Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4570 transit 50").unwrap();
        let payload = vec![42; 262144];
        let mut bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: None,
            creation_time_ms: 100,
            sequence: 1,
            lifetime_ms: 10,
            payload: &payload,
        };
        let frame = incoming_frame(&bundle.encode_with_crc32c());
        store.accept(&frame).unwrap();
        let mut scan = ExpiryScan::default();
        expire_unrouted(&store, &plan, 101, None, &mut scan).unwrap();
        let (seq, digest) = store.pending_identities(0, 1).unwrap()[0];
        let digest = digest.unwrap();
        assert!(scan.current(seq, &digest, 110));
        assert!(!scan.current(seq, &[0; 32], 110));
        assert!(!scan.current(seq, &digest, 111));
        expire_unrouted(&store, &plan, 110, None, &mut scan).unwrap();
        assert!(store.is_pending(&frame).unwrap());
        expire_unrouted(&store, &plan, 111, None, &mut scan).unwrap();
        assert!(!store.is_pending(&frame).unwrap());
        bundle.creation_time_ms = 0;
        let mut fresh = ExpiryScan::default();
        fresh.remember(seq, &frame, &bundle);
        assert!(!fresh.current(seq, &digest, 1));
    }

    // [T065] Drain a fixed batch before the transfer deadline.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn large_fixed_batch_drains_before_deadline() {
        let timeout = Duration::from_secs(3);
        assert!(defer_batch_member(262144, timeout / 2, timeout));
        assert!(!defer_batch_member(
            262144,
            timeout / 2 + Duration::from_millis(1),
            timeout
        ));
        assert!(!defer_batch_member(8192, timeout / 2, timeout));
    }

    /// An expired subject cannot wait indefinitely for an unavailable route.
    #[test]
    fn expiry_continues_in_a_routing_gap() {
        use bpsec_bplib_rust::flight_ingress::admit;
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let plan =
            native_routes::Routes::parse("ipn:50.0 127.0.0.1:4556 transit 43 990 1009").unwrap();
        let bundle = Bundle {
            destination: Ipn(43, 1),
            source: Ipn(42, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"gap",
        };
        admit(&store, &bundle).unwrap();
        let mut scan = ExpiryScan::default();
        expire_unrouted(&store, &plan, 1010, None, &mut scan).unwrap();
        assert!(store.oldest().unwrap().is_some());
        expire_unrouted(&store, &plan, 1011, None, &mut scan).unwrap();
        assert!(store.oldest().unwrap().is_none());
    }

    /// Verify the authorized report and subject retirement commit as one durable change.
    #[test]
    fn expiry_atomically_replaces_an_authorized_subject_with_a_report() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(20, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"subject",
        };
        bpsec_bplib_rust::flight_ingress::admit(&store, &bundle).unwrap();
        let subject = store.oldest().unwrap().unwrap();
        assert!(discard_expired(&store, &subject, 1011, Some(20), None).unwrap());
        let report = store.oldest().unwrap().unwrap();
        let report = Bundle::decode_legacy_admin(&report[16..]).unwrap();
        assert_eq!(report.source, Ipn(10, 0));
        assert_eq!(report.destination, Ipn(20, 0));
        assert_eq!(report.creation_time_ms, 1011);
        assert!(!report.payload.is_empty());
    }

    /// Trace the generated expiration report over TCPCL into the receiving archive.
    #[test]
    fn expiration_report_reaches_archive_over_tcpcl() {
        use bpsec_bplib_rust::{flight_ingress::admit, report_archive::ReportArchive};
        use std::net::TcpListener;

        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let subject = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(20, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"subject",
        };
        admit(&store, &subject).unwrap();
        assert!(discard_expired(
            &store,
            &store.oldest().unwrap().unwrap(),
            1011,
            Some(20),
            None
        )
        .unwrap());
        let expected = store.oldest().unwrap().unwrap()[16..].to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut random = [0; 8];
        bpsec_crypto::random(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "bpnode-reports-{:016x}",
            u64::from_be_bytes(random)
        ));
        let archive = ReportArchive::open(&directory, Ipn(20, 0)).unwrap();
        let receiver = thread::spawn(move || {
            let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
            let (socket, _) = listener.accept().unwrap();
            receive_tcpcl(
                &inbox,
                socket,
                "ipn:20.0",
                "ipn:10.0",
                Some(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1),
                Some(&archive),
                None,
            )
            .unwrap();
            assert!(inbox.oldest().unwrap().is_none());
        });
        assert!(forward_tcpcl(&store, address, "ipn:10.0", "ipn:20.0", None).unwrap());
        receiver.join().unwrap();
        assert!(store.oldest().unwrap().is_none());
        let mut files = std::fs::read_dir(&directory).unwrap();
        let report = files.next().unwrap().unwrap().path();
        assert!(files.next().is_none());
        let decompressed = std::process::Command::new("gzip")
            .arg("-dc")
            .arg(&report)
            .output()
            .unwrap();
        assert!(decompressed.status.success());
        assert_eq!(decompressed.stdout, expected);
        std::fs::remove_file(report).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    /// Include persisted queue time in a clockless bundle’s age across restart.
    #[test]
    fn persisted_residence_contributes_to_zero_timestamp_expiration() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            source: Ipn(42, 1),
            destination: Ipn(43, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 0,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"age",
        };
        let base = bundle.encode_with_crc32c();
        // A type-7 block with number 2, CRC-16, and a CBOR age of 4 ms.
        let age = [0x86, 7, 2, 0, 1, 0x41, 4, 0x42, 0xc4, 0xbe];
        let payload_header = [0x86, 1, 1, 0, 2, 0x43];
        let index = base
            .windows(payload_header.len())
            .position(|bytes| bytes == payload_header)
            .unwrap();
        let mut frame = vec![4; 16];
        frame.extend(&base[..index]);
        frame.extend(age);
        frame.extend(&base[index..]);
        assert_eq!(
            bpsec_bplib_rust::bpsec::bundle_age_ms(&frame[16..]),
            Ok(Some(4))
        );
        store.accept(&frame).unwrap();
        let received = store.receipt_time_ms(&frame).unwrap().unwrap();
        store.accept(&frame).unwrap();
        assert_eq!(store.receipt_time_ms(&frame).unwrap(), Some(received));
        let forwarded = aged_tcpcl_wire(&store, &frame, received + 6)
            .unwrap()
            .unwrap();
        assert_eq!(
            bpsec_bplib_rust::bpsec::bundle_age_ms(&forwarded),
            Ok(Some(10))
        );
        assert_eq!(store.oldest().unwrap().as_deref(), Some(frame.as_slice()));
        assert!(aged_tcpcl_wire(&store, &frame, received + 7).is_err());
        assert!(!discard_expired(&store, &frame, received + 6, None, None).unwrap());
        assert!(discard_expired(&store, &frame, received + 7, None, None).unwrap());
        assert!(store.oldest().unwrap().is_none());
    }

    /// Check reporter identity and a single handoff for an expired inbound subject.
    #[test]
    fn inbound_expiration_reports_as_the_receiving_node_and_hands_off_once() {
        let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
        let output = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(20, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 10,
            payload: b"subject",
        };
        bpsec_bplib_rust::flight_ingress::admit(&inbox, &bundle).unwrap();
        let subject = inbox.oldest().unwrap().unwrap();
        assert!(
            discard_expired(&inbox, &subject, 1011, Some(20), Some((50, 10, &output))).unwrap()
        );
        assert!(inbox.oldest().unwrap().is_none());
        assert!(output.oldest().unwrap().is_none());
        inbox.flush_report_handoff(&output).unwrap();
        let report = output.oldest().unwrap().unwrap();
        let decoded = Bundle::decode_legacy_admin(&report[16..]).unwrap();
        assert_eq!(decoded.source, Ipn(50, 0));
        assert_eq!(decoded.destination, Ipn(20, 0));
        output.release_local(&report).unwrap();
        inbox.flush_report_handoff(&output).unwrap();
        assert!(output.oldest().unwrap().is_none());
    }

    /// Demonstrate independent alternate-route progress during primary peer failure.
    #[test]
    fn alternate_peer_drains_its_destination_while_primary_is_down() {
        use bpsec_bplib_rust::{
            flight_ingress::admit,
            tcpcl::{handshake, receive_bundle, SessionInit},
        };
        use std::net::TcpListener;

        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let mut bundle = Bundle {
            destination: Ipn(20, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"primary",
        };
        admit(&store, &bundle).unwrap();
        bundle.destination = Ipn(30, 1);
        bundle.sequence = 2;
        bundle.payload = b"alternate";
        admit(&store, &bundle).unwrap();

        let offline = TcpListener::bind("127.0.0.1:0").unwrap();
        let offline_address = offline.local_addr().unwrap();
        drop(offline);
        let primary = store
            .oldest_matching(|frame| !uses_alternate(frame, 30))
            .unwrap();
        assert!(forward_tcpcl_route(
            &store,
            primary,
            offline_address,
            "ipn:10.0",
            "ipn:20.0",
            None,
            None,
            PRIMARY_CONTACT,
            &mut ContactRedial::default(),
            1,
            None,
            None,
        )
        .is_err());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let local = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 65536,
                node_id: "ipn:30.0".into(),
            };
            handshake(&mut socket, false, &local).unwrap();
            let (_, wire) = receive_bundle(&mut socket, &local, 65536).unwrap();
            let bundle = Bundle::decode(&wire).unwrap();
            assert_eq!(bundle.destination, Ipn(30, 1));
            assert_eq!(bundle.payload, b"alternate");
        });
        let alternate = store
            .oldest_matching(|frame| uses_alternate(frame, 30))
            .unwrap();
        assert!(forward_tcpcl_route(
            &store,
            alternate,
            address,
            "ipn:10.0",
            "ipn:30.0",
            None,
            None,
            ALTERNATE_CONTACT,
            &mut ContactRedial::default(),
            1,
            None,
            None,
        )
        .unwrap());
        peer.join().unwrap();
        let remaining = store.oldest().unwrap().unwrap();
        assert_eq!(
            Bundle::decode(&remaining[16..]).unwrap().destination,
            Ipn(20, 1)
        );
        assert!(store
            .oldest_matching(|frame| uses_alternate(frame, 30))
            .unwrap()
            .is_none());
    }

    /// Reproduce the LUN3 race without sleeps. Search while the link is open,
    /// then advance the clock before TCPCL writes its first header.
    #[test]
    fn contact_start_rechecks_lun3_before_first_segment() {
        use bpsec_bplib_rust::tcpcl::{DuplexInbox, SessionInit};
        use std::io::Cursor;
        let plan = native_routes::Routes::parse(
            "cgr 12\nipn:22.0 127.0.0.1:4556 send 50\n\
             link 12 22 100 110 8000 0\nlink 12 22 120 150 8000 0\n\
             link 22 50 100 500 8000 0",
        )
        .unwrap();
        let wire = b"data";
        let route = plan.graph_next(50, 105, wire.len(), 500, |_| true).unwrap();
        assert_eq!(route.latest_start, 106);
        assert!(route.permits(105, Some(106)));
        let peer = SessionInit {
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 4096,
            node_id: "ipn:22.0".into(),
        };
        let mut duplex = DuplexInbox::with_budget(Budget::node().unwrap());
        // Insufficient capacity, exact close, a later opening, rollback and lost clock.
        for now in [Some(107), Some(110), Some(120), Some(104), None] {
            let mut sink = Cursor::new(Vec::new());
            let mut writer = ContactWriter {
                stream: &mut sink,
                may_start: Some(&|| route.permits(105, now)),
            };
            let error = duplex
                .send_with_commit(&mut writer, &peer, &peer, 1, 4096, wire, &mut |_| Ok(()))
                .unwrap_err();
            assert!(contact_deferred(&error));
            assert!(sink.into_inner().is_empty());
        }
    }

    /// A close after the first header must not truncate subsequent segments or ACKs.
    #[test]
    fn contact_start_allows_an_in_flight_transfer_to_finish() {
        use bpsec_bplib_rust::tcpcl::{receive_bundle, DuplexInbox, SessionInit};
        use std::net::{TcpListener, TcpStream};
        let plan = native_routes::Routes::parse("ipn:22.0 127.0.0.1:4556 send 50 100 110").unwrap();
        let route = plan.dispatch(50, 105).unwrap();
        assert!(!route.permits(105, Some(110)));
        let clock = std::cell::Cell::new(109);
        let peer = SessionInit {
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 4096,
            node_id: "ipn:22.0".into(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut remote, _) = listener.accept().unwrap();
        for stream in [&socket, &remote] {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        thread::scope(|scope| {
            let receiver = scope.spawn(|| receive_bundle(&mut remote, &peer, 4096).unwrap());
            let mut writer = ContactWriter {
                stream: &mut socket,
                may_start: Some(&|| route.permits(105, Some(clock.replace(110)))),
            };
            DuplexInbox::with_budget(Budget::node().unwrap())
                .send_with_commit(&mut writer, &peer, &peer, 1, 2, b"data", &mut |_| Ok(()))
                .unwrap();
            assert_eq!(clock.get(), 110);
            assert_eq!(receiver.join().unwrap(), (1, b"data".to_vec()));
        });
    }

    /// Close the operator gate during negotiation. The armed offer must stay
    /// retryable without sending a header or waiting for a nonexistent CCS.
    #[test]
    fn contact_start_deferral_preserves_custody() {
        use bpsec_bplib_rust::{
            custody::CustodyTransfer,
            tcpcl::{handshake, SessionInit},
        };
        use std::io::Read;
        use std::net::TcpListener;
        // Isolate the process-wide cFE contact mask from parallel tests.
        if std::env::var_os("BPNODE_CONTACT_TEST_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::contact_start_deferral_preserves_custody"])
                .env("BPNODE_CONTACT_TEST_CHILD", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let store = Store::open(":memory:".as_ref()).unwrap();
        let wire = Bundle {
            source: Ipn(12, 1),
            destination: Ipn(52, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 60_000,
            payload: b"LUN3",
        }
        .encode_with_custody_crc32c(CustodyTransfer {
            admin: Ipn(12, 0),
            sequence_id: 7,
            sequence_number: 9,
        });
        let frame = incoming_frame(&wire);
        store.accept(&frame).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            RustBpNode_SetContacts(0);
            let peer = SessionInit {
                keepalive_seconds: 0,
                segment_mru: 4096,
                transfer_mru: 4096,
                node_id: "ipn:22.0".into(),
            };
            handshake(&mut stream, false, &peer).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        });
        send_tcpcl_frame(&store, &frame, address, "ipn:12.0", "ipn:22.0", None).unwrap();
        receiver.join().unwrap();
        let due = store.next_retry_after(0).unwrap().unwrap();
        assert!(store.oldest_eligible(due - 1, |_| true).unwrap().is_none());
        assert_eq!(store.oldest_eligible(due, |_| true).unwrap(), Some(frame));
    }

    /// Check both edges of a scheduled contact with an exclusive closing instant.
    #[test]
    fn scheduled_contacts_open_at_start_and_close_at_end() {
        let window = ContactWindow {
            start: 100,
            end: 200,
        };
        assert!(!window.permits(None));
        assert!(!window.permits(Some(99)));
        assert!(window.permits(Some(100)));
        assert!(window.permits(Some(199)));
        assert!(!window.permits(Some(200)));
        assert!(ContactWindow::UNRESTRICTED.permits(None));
    }

    /// Verify forwarding retains authenticated bytes and the residence-time baseline.
    #[test]
    fn transit_handoff_keeps_the_wire_and_original_receipt_time() {
        let inbox = Store::open(std::path::Path::new(":memory:")).unwrap();
        let outbox = Store::open(std::path::Path::new(":memory:")).unwrap();
        let bundle = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"transit data",
        };
        let wire = bundle.encode_with_crc32c();
        assert_eq!(transit_destination(&wire, Some(50)), Some(50));
        assert_eq!(transit_destination(&wire, Some(51)), None);
        store_incoming_wire(&inbox, &wire).unwrap();
        let frame = inbox.oldest().unwrap().unwrap();
        let first_receipt = inbox.receipt_time_ms(&frame).unwrap();
        inbox.stage_transit_handoff(&frame).unwrap();
        assert!(inbox.oldest().unwrap().is_none());
        inbox.flush_report_handoff(&outbox).unwrap();
        assert_eq!(outbox.oldest().unwrap().as_deref(), Some(frame.as_slice()));
        assert_eq!(outbox.receipt_time_ms(&frame).unwrap(), first_receipt);
        let forwarded = transit_wire(&outbox, &frame, dtn_now_ms().unwrap(), 50).unwrap();
        assert_eq!(Bundle::decode(&forwarded).unwrap(), bundle);
        store_incoming_wire(&inbox, &wire).unwrap();
        assert!(inbox.oldest().unwrap().is_none());
    }

    /// Total and expiration deletions are independently resettable.
    #[test]
    fn deletion_counter_resets_are_independent() {
        let mut counters = Counters {
            deleted: 7,
            expired: 4,
            ..Counters::default()
        };
        reset_counter(&mut counters, 4);
        assert_eq!((counters.deleted, counters.expired), (0, 4));
        counters.deleted = 2;
        reset_counter(&mut counters, 5);
        assert_eq!((counters.deleted, counters.expired), (2, 0));
        assert_eq!((counters.accepted, counters.rejected), (2, 0));
    }

    /// Exercise command effects and verify reset restores the expected counters.
    #[test]
    fn commands_update_and_reset_state() {
        assert!(!RustBpNode_Dispatch(1));
        assert!(!RustBpNode_Dispatch(0));
        assert!(!RustBpNode_Dispatch(3));
        assert!(RustBpNode_Dispatch(2));
        {
            let counters = COUNTERS.lock().unwrap();
            assert_eq!((counters.accepted, counters.rejected), (1, 1));
        }
        assert!(!RustBpNode_Dispatch(1));
        let counters = COUNTERS.lock().unwrap();
        assert_eq!((counters.accepted, counters.rejected), (0, 0));
    }
}

#[cfg(all(test, feature = "tcpcl"))]
#[path = "support/concurrent_contacts.rs"]
mod concurrent_contacts;

#[cfg(all(test, feature = "tcpcl"))]
#[path = "support/constellation_host.rs"]
mod constellation_host;

/// Exercise real configuration parsing in an isolated process. An omitted
/// transport must not fall back to a different peer protocol or create queues.
#[cfg(all(
    test,
    not(all(feature = "tcpcl", feature = "stcp", feature = "ltp", feature = "epp"))
))]
#[test]
fn missing_cla_rejects_both_workers() {
    if std::env::var_os("BPNODE_MISSING_CLA_CHILD").is_some() {
        assert!(!RustBpNode_StartEgress());
        assert!(!RustBpNode_StartIngress());
        return;
    }
    let dir = std::env::temp_dir().join(format!("missing-cla-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.current_dir(&dir)
        .env_clear()
        // Keep the test probe's destination without inheriting contact settings.
        .envs(std::env::var_os("DECISION_FILE").map(|path| ("DECISION_FILE", path)))
        .args(["--exact", "missing_cla_rejects_both_workers"])
        .env("BPNODE_MISSING_CLA_CHILD", "1")
        .env("RUST_BPNODE_LISTEN", "127.0.0.1:0")
        .env("RUST_BPNODE_PEER", "127.0.0.1:1");
    // Preserve DLL lookup for the Windows child without inheriting BPNode settings.
    #[cfg(windows)]
    for name in ["PATH", "SystemRoot"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    #[cfg(not(feature = "epp"))]
    {
        cmd.env("RUST_BPNODE_EPP", "1");
        assert!(cmd.status().unwrap().success());
        cmd.env_remove("RUST_BPNODE_EPP");
    }
    // A complete, valid LTP configuration must not silently select the
    // default transports when the build omitted LTP. Check the original
    // missing TCPCL/STCP cases independently in their own subprocesses.
    if !cfg!(feature = "ltp") {
        cmd.env("RUST_BPNODE_LTP_ENGINE_ID", "2097153")
            .env("RUST_BPNODE_LTP_PEER_ID", "2097154")
            .env("RUST_BPNODE_LTP_PEER_IP", "127.0.0.1");
        assert!(cmd.status().unwrap().success());
        cmd.env_remove("RUST_BPNODE_LTP_ENGINE_ID")
            .env_remove("RUST_BPNODE_LTP_PEER_ID")
            .env_remove("RUST_BPNODE_LTP_PEER_IP");
    }
    if !cfg!(feature = "tcpcl") {
        cmd.env("RUST_BPNODE_TCPCL_LOCAL_EID", "ipn:10.0")
            .env("RUST_BPNODE_TCPCL_PEER_EID", "ipn:20.0");
        assert!(cmd.status().unwrap().success());
    } else if !cfg!(feature = "stcp") {
        assert!(cmd.status().unwrap().success());
    }
    std::fs::remove_dir(&dir).unwrap();
}

#[cfg(test)]
#[path = "../tests/support/decision.rs"]
mod decision;
// [OPS07] Check inbound relay permissions and packet listener and SPP settings.
#[test]
fn mcdc_cfs_bpnode_app_policy() {
    crate::decision::observe(
        "relay_ingress",
        |[relay, endpoint_key, tcpcl]| relay_ingress(relay, endpoint_key, tcpcl),
        &[0, 1, 2, 3, 5],
    );
    crate::decision::observe(
        "packet_listener",
        |[peer, epp, engine, listening]| packet_listener(peer, epp, engine, listening),
        &[0, 1, 2, 3, 5, 6, 7, 9, 11, 13, 15],
    );
    crate::decision::observe(
        "valid_spp_mode",
        |[spp, compiled, direct, protected]| valid_spp_mode(spp, compiled, direct, protected),
        &[0, 1, 2, 3, 4, 5, 6, 7, 13],
    );
}

// [T364] Check leap years and the day and millisecond bounds at epoch conversion.
#[test]
fn mission_epoch_rejects_invalid_calendar_boundaries() {
    assert_eq!(epoch_offset_ms(2000, 1, 0), Some(0));
    assert!(epoch_offset_ms(2000, 366, 86_399_999).is_some());
    assert!(epoch_offset_ms(2004, 366, 0).is_some());
    for (y, d, t) in [
        (1900, 366, 0),
        (2001, 366, 0),
        (0, 1, 0),
        (10000, 1, 0),
        (2000, 0, 0),
        (2000, 1, -1),
        (2000, 1, 86_400_000),
    ] {
        assert_eq!(epoch_offset_ms(y, d, t), None);
    }
}

#[cfg(all(
    test,
    feature = "ltp",
    feature = "epp",
    feature = "tcpcl",
    feature = "spp"
))]
mod assurance {
    use super::*;
    use std::{env, fs, process::Command};
    // Give each configuration its own process, singleton settings and private store.
    pub(super) fn cases(name: &str, rows: &[(&str, &str)], check: impl FnOnce(&str)) {
        const CASE: &str = "DTN_QUALIFY_SCENARIO";
        if let Ok(case) = env::var(CASE) {
            check(&case);
            return;
        }
        let dir = env::temp_dir().join(format!(
            "dtn-assurance-{}-{}",
            std::process::id(),
            name.replace("::", "-")
        ));
        fs::create_dir(&dir).unwrap();
        for (i, (label, fields)) in rows.iter().enumerate() {
            let sub = dir.join(i.to_string());
            fs::create_dir(&sub).unwrap();
            let mut command = Command::new(env::current_exe().unwrap());
            command
                .args(["--exact", name, "--nocapture"])
                .env(CASE, label)
                .current_dir(&sub);
            for (key, _) in env::vars_os() {
                if key.to_string_lossy().starts_with("RUST_BPNODE_")
                    || key.to_string_lossy().starts_with("BPNODE_")
                {
                    command.env_remove(key);
                }
            }
            for kv in fields.split_ascii_whitespace() {
                let (key, value) = kv.split_once('=').unwrap();
                command.env(format!("RUST_BPNODE_{key}"), value);
            }
            let out = command.output().unwrap();
            assert!(
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains("1 passed; 0 failed"),
                "{name} {label} {fields}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
    // [T643] Require the selected adapter and exercise both native handoff policies.
    #[test]
    fn packet_build_policy() {
        cases(
            "assurance::packet_build_policy",
            &[("ltp", "LTP_ENGINE_ID=3"), ("epp", "EPP=1"), ("queue", "")],
            |label| match label {
                "ltp" => {
                    assert!(packet_mode_for(true, false).is_err());
                    assert_eq!(packet_mode_for(true, true), Ok(false));
                    assert!(!packet_policy(false, Some(3), false));
                    assert!(packet_policy(false, Some(3), true));
                    assert!(packet_policy(false, None, false));
                }
                "epp" => {
                    assert!(packet_mode_for(false, true).is_err());
                    assert_eq!(packet_mode_for(true, true), Ok(true));
                }
                _ => {
                    let input = Store::open(":memory:".as_ref()).unwrap();
                    let output = Store::open(":memory:".as_ref()).unwrap();
                    for batch in [false, true] {
                        assert!(!flush_handoffs(&input, &output, batch).unwrap());
                    }
                    for frame in &[[1; 40], [2; 40]] {
                        input.accept(frame).unwrap();
                        input.stage_transit_handoff(frame).unwrap();
                    }
                    assert!(flush_handoffs(&input, &output, true).unwrap());
                    assert!(!flush_handoffs(&input, &output, true).unwrap());
                    assert_eq!(output.pending_sequences(0, 3).unwrap().len(), 2);
                }
            },
        );
    }

    // [T377] Check schedule replacement and return identity only after valid admission.
    #[test]
    fn mission_limits_and_admission() {
        cases(
            "assurance::mission_limits_and_admission",
            &[
                ("good", "ADU_LIFETIME_MS=3000"),
                ("bad", "ADU_LIFETIME_MS=0"),
                ("bad", "ADU_LIFETIME_MS=no"),
                ("good", "LTP_ENGINE_ID=10"),
                ("good", "SPP_CONTACTS=table"),
            ],
            |case| {
                assert_eq!(RustBpNode_ContactDestination(0, 0, 50), 50);
                assert_eq!(RustBpNode_ContactDestination(0, 1, 50), 0);
                RustBpNode_SetContacts(0);
                RustBpNode_SetContacts(0);
                assert!(!contact_open(1));
                RustBpNode_SetContacts(1);
                for _ in 0..2 {
                    RustBpNode_SetSchedule(0, 1, 2, 3);
                }
                assert!(!contact_open(1));
                RustBpNode_SetSchedule(0, 0, 0, 0);
                assert!(contact_open(1));
                assert!(!ContactWindow { start: 0, end: 1 }.permits(None));
                assert!(RustBpNode_SetTcpclBundleLimit(1024));
                for n in [0, TCPCL_BUNDLE_LIMIT + 1] {
                    assert!(!RustBpNode_SetTcpclBundleLimit(n));
                    assert_eq!(RustBpNode_TcpclBundleLimit(), 1024);
                }
                let mut id = BundleIdentity {
                    source_node: 0,
                    source_service: 0,
                    creation_time_ms: 0,
                    sequence: 0,
                };
                let adu = b"rover";
                // SAFETY: valid buffers for all nonempty input and a separate writable identity.
                unsafe {
                    assert!(!RustBpNode_Admit(adu.as_ptr(), 0, 10, 50));
                    assert!(!RustBpNode_Admit(std::ptr::null(), 0, 10, 50));
                    assert_eq!(
                        RustBpNode_AdmitWithIdentity(adu.as_ptr(), adu.len(), 10, 50, &mut id),
                        case == "good"
                    );
                }
                if case == "good" {
                    assert_eq!((id.source_node, id.source_service), (10, 1));
                    assert!(id.creation_time_ms > 0);
                    RustBpNode_CleanStorage();
                } else {
                    assert_eq!(id.source_node, 0);
                    assert!(!std::path::Path::new("rust-bpnode.db").exists());
                }
            },
        );
    }
    // [T378] Reject mismatched transports and incomplete listener and peer policies.
    #[test]
    fn incompatible_ingress_settings() {
        cases(
            "assurance::incompatible_ingress_settings",
            &[
                ("startup", "TCPCL_TLS_CA=unpaired"),
                ("startup", "TCPCL_INGRESS_BUNDLES=0"),
                ("startup", "TCPCL_FAIR_INBOX=2"),
                ("startup", "TCPCL_SESSION_BUNDLES=33"),
                ("startup", "TCPCL_TIMEOUT_MS=4294967296"),
                ("startup", "CCS_FORMAT=unknown"),
                ("startup", "LUNAR_PAIR=0"),
                ("startup", "LTP_PEER_ID=2"),
                ("startup", "LTP_PEER_IP=127.0.0.1"),
                ("startup", "LTP_PEER_ID=2 LTP_PEER_IP=127.0.0.1"),
                ("startup", "EPP=0"),
                ("startup", "SPP_CONTACTS=table EPP=1"),
                ("plan", "TCPCL_LOCAL_EID= TCPCL_PEER_EID=ipn:10.0"),
                ("plan", "TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID="),
                (
                    "plan",
                    "TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0 TCPCL_IN_PEER_EID=",
                ),
                ("plan", "TCPCL_EXTRA_IN_PEER_EIDS=ipn:40.0"),
                ("plan", "TCPCL_IN_BCB_KEY_FILE=unset"),
                ("plan", "RELAY_NODE=2"),
                ("packet", "ACCEPT_TRANSIT_CUSTODY=1"),
                ("packet", "ROUTING_TABLE=table"),
                ("packet", "TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
                ("archive", "REPORT_ARCHIVE_NODE=40"),
                ("retry", "CUSTODY_RETRY_MS=4294967296"),
                ("legacy", "CCS_FORMAT=legacy LEGACY_CCS_PEER=ipn:10.0"),
                ("strict", "CCS_FORMAT=ccsds"),
                ("reject", "CCS_FORMAT=ccsds LEGACY_CCS_PEER=ipn:10.0"),
            ],
            |case| match case {
                "startup" => assert!(!RustBpNode_StartIngress()),
                "plan" => assert!(ingress_plan(false, None, Duration::ZERO).is_none()),
                "packet" => assert!(ingress_plan(true, Some(2), Duration::ZERO).is_none()),
                "retry" => assert!(custody_retry_ms().is_err()),
                "archive" => assert!(inbound_archive(false).is_err()),
                "legacy" => {
                    let admin = Ipn(10, 0);
                    assert_eq!(legacy_ccs().unwrap(), Some(admin));
                    let transfer = bpsec_bplib_rust::custody::CustodyTransfer {
                        admin,
                        sequence_id: 1,
                        sequence_number: 1,
                    };
                    assert!(custody_reply(Ipn(20, 0), transfer, Ipn(50, 1), 1, 1, true).is_ok());
                }
                "strict" => assert_eq!(legacy_ccs().unwrap(), None),
                "reject" => assert!(legacy_ccs().is_err()),
                _ => unreachable!(),
            },
        );
    }
    // [T379] Restrict reverse admission and custody to configured peer and destination.
    #[test]
    fn custody_route_ownership() {
        let local = "ipn:20.0";
        let primary = "ipn:10.0";
        let alt = "ipn:30.0";
        cases("assurance::custody_route_ownership",&[
 ("bad","ALT_RELAY_NODE=50"),("bad","RELAY_NODE=50 ALT_RELAY_NODE=50"),("bad","RELAY_NODE=40 ALT_RELAY_NODE=50"),
 ("bad","RELAY_NODE=40 ALT_RELAY_NODE=50 ALT_NEXT_DESTINATION=60 ALT_PEER=127.0.0.1:1 TCPCL_ALT_PEER_EID=ipn:30.0 TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
 ("bad","RELAY_NODE=40 ALT_RELAY_NODE=50 ALT_NEXT_DESTINATION=50 ALT_PEER=127.0.0.1:1 TCPCL_ALT_PEER_EID=ipn:10.0 TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
 ("alt","RELAY_NODE=50 ALT_NEXT_DESTINATION=50 ALT_PEER=127.0.0.1:1 TCPCL_ALT_PEER_EID=ipn:30.0 TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
 ("deny","TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
 ("reverse","TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0 LISTEN=127.0.0.1:0 TCPCL_EXTRA_IN_PEER_EIDS=ipn:30.0,ipn:40.0"),
 ],|case|match case{
 "bad"=>assert!(relay_destinations().is_err()),
 "alt"=>{
 assert_eq!(peer_transit_destination(local,primary).unwrap(),None);
 assert_eq!(peer_transit_destination(local,alt).unwrap(),Some(50));
 assert_eq!(peer_transit_destination(primary,alt).unwrap(),None);
 assert!(!return_route(50,primary).unwrap());assert!(!return_route(30,alt).unwrap());
 assert!(return_route(50,alt).unwrap());
 }
 "deny"|"reverse"=>{
 for (node,peer) in [(primary,alt),(local,"ipn:90.0"),(local,primary),(local,alt)]{
 let mut reply=None;
 let err=admit_reverse_transfer(&[],node,peer,&mut reply).unwrap_err();
 assert_eq!(err.to_string()=="peer is not configured for data ingress",case=="deny"||node!=local||peer=="ipn:90.0");
 assert!(reply.is_none());
 }
 }
 _=>unreachable!()
 });
    }
}

// SPDX-License-Identifier: Apache-2.0
#[cfg(all(
    test,
    unix,
    feature = "ltp",
    feature = "epp",
    feature = "spp",
    feature = "tcpcl",
    feature = "stcp"
))]
mod recovery {
    use super::assurance::cases;
    use super::*;
    use bpsec_bplib_rust::{bpsec::protect, custody::CustodyTransfer};
    use std::{
        io::ErrorKind,
        net::{TcpListener, TcpStream},
        path::Path,
    };
    // Obtain the isolated database used for this test.
    fn db() -> Store {
        Store::open(Path::new(":memory:")).unwrap()
    }
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(20, 0)),
            creation_time_ms: 1000,
            sequence: 1,
            lifetime_ms: 100,
            payload: b"age",
        }
    }

    // [T394] Reject occupied or duplicate ingress then wake both workers and reuse the bound port across generations.
    #[test]
    fn ingress_shutdown_and_rebind() {
        cases(
            "recovery::ingress_shutdown_and_rebind",
            &[("listener", "INGRESS_WORKERS=2")],
            |_| {
                let plan = || ingress_plan(false, None, Duration::ZERO).unwrap();
                let held = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = held.local_addr().unwrap();
                assert!(!start_ingress(plan(), addr.to_string()));
                drop(held);
                for _ in 0..2 {
                    assert!(start_ingress(plan(), addr.to_string()));
                    assert!(!start_ingress(plan(), addr.to_string()));
                    let mut active = INGRESS.lock().unwrap().take().unwrap();
                    let workers = &mut active._workers;
                    assert_eq!(workers.threads.len(), 2);
                    // Close just the wakeup socket. Keep every stop sender alive until join.
                    // Even a late starter must leave through the readiness guard.
                    drop(workers.listener_shutdown.take().unwrap());
                    for (stop, handle) in workers.threads.drain(..) {
                        let (tx, rx) = mpsc::channel();
                        thread::spawn(move || tx.send(handle.join().is_ok()).unwrap());
                        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
                        assert!(stop.send(()).is_err());
                    }
                    drop(active);
                }
                assert!(start_ingress(plan(), addr.to_string()));
                RustBpNode_StopIngress();
                assert!(TcpListener::bind(addr).is_ok());
            },
        );
    }
    // [T395] Separate zero deadline from EOF and busy conversion from permanent database failure.
    #[test]
    fn contact_deadlines_and_busy_reader() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        assert!(!wait_duplex(&socket, Duration::ZERO).unwrap());
        drop(peer);
        assert_eq!(
            wait_duplex(&socket, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            ErrorKind::UnexpectedEof
        );
        let (tx, rx) = mpsc::channel();
        assert!(wait_for_worker_cycle(&rx, Duration::from_millis(101)));
        drop(tx);
        assert!(!wait_for_worker_cycle(&rx, Duration::ZERO));
        for kind in [ErrorKind::WouldBlock, ErrorKind::InvalidData] {
            let err = rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                Box::new(std::io::Error::from(kind)),
            );
            match kind {
                ErrorKind::WouldBlock => assert!(burst_candidate(Err(err)).unwrap().is_none()),
                _ => assert!(burst_candidate(Err(err)).is_err()),
            }
        }
    }
    // [T397] Suppress expiration reporting for unauthorized source destination or reporting node.
    #[test]
    fn expiry_requires_authorized_inbound_pair() {
        cases(
            "recovery::expiry_requires_authorized_inbound_pair",
            &[("expire", "")],
            |_| {
                for (local, source, report) in [(51, 10, 20), (50, 11, 20), (50, 10, 21)] {
                    let store = db();
                    let output = db();
                    bpsec_bplib_rust::flight_ingress::admit(&store, &sample()).unwrap();
                    let frame = store.oldest().unwrap().unwrap();
                    assert!(discard_expired(
                        &store,
                        &frame,
                        1101,
                        Some(report),
                        Some((local, source, &output))
                    )
                    .unwrap());
                    assert!(!store.is_pending(&frame).unwrap());
                    assert!(output.oldest().unwrap().is_none());
                    assert!(store.oldest().unwrap().is_none());
                }
                let scan = ExpiryScan {
                    cursor: 0,
                    deadlines: vec![([0; 32], 0)],
                };
                assert!(!scan.current(0, &[0; 32], 0));
            },
        );
    }
    // [T398] Require protected local custody and a permitted return path before issuing a reply.
    #[test]
    fn local_acceptance_and_return_policy() {
        cases(
            "recovery::local_acceptance_and_return_policy",
            &[
                ("deny", "ACCEPT_LOCAL_CUSTODY=0"),
                ("no-route", "ACCEPT_LOCAL_CUSTODY=1 TRANSIT_DUPLEX_CCS=0"),
                ("duplex", "ACCEPT_LOCAL_CUSTODY=1 TRANSIT_DUPLEX_CCS=1"),
                ("transit", "ACCEPT_TRANSIT_CUSTODY=1"),
            ],
            |case| {
                let store = db();
                let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                let request = CustodyTransfer {
                    admin: Ipn(10, 0),
                    sequence_id: 7,
                    sequence_number: 1,
                };
                let mut b = sample();
                b.report_to = Some(Ipn(0, 0));
                b.creation_time_ms = dtn_now_ms().unwrap();
                b.lifetime_ms = 60000;
                let plain = b.encode_with_custody_crc32c(request);
                let protected = protect(&key, &plain).unwrap();
                assert_eq!(source_batch_destination(&plain, Ipn(11, 0)), None);
                assert_eq!(source_batch_destination(&plain, Ipn(10, 1)), None);
                let mut reply = None;
                if case == "transit" {
                    for dest in [10, 20, 50] {
                        assert!(admit_transit(
                            &store, &plain, dest, "ipn:20.0", "ipn:10.0", &mut reply
                        )
                        .is_err());
                    }
                    assert!(!packet_allowed(false, Some(1)));
                } else {
                    for (wire, keys, local) in [
                        (&plain, None, "ipn:50.0"),
                        (&protected, Some(&key), "ipn:51.0"),
                        (&protected, Some(&key), "ipn:50.0"),
                    ] {
                        let allowed = case == "duplex" && keys.is_some() && local == "ipn:50.0";
                        assert_eq!(
                            admit_tcpcl_wire(
                                &store, wire, keys, None, local, "ipn:10.0", &mut reply
                            )
                            .is_ok(),
                            allowed
                        );
                        assert_eq!(reply.is_some(), allowed);
                        assert_eq!(store.oldest().unwrap().is_some(), allowed);
                    }
                }
            },
        );
    }
    // [T396] Reject mismatched session and routing settings before listener startup.
    #[test]
    fn rejected_settings_precede_worker_start() {
        cases(
            "recovery::rejected_settings_precede_worker_start",
            &[
                ("invalid", "TCPCL_SESSION_BUNDLES=34"),
                ("invalid", "CCS_FORMAT=legacy"),
                ("invalid", "TCPCL_TIMEOUT_MS=4294967296"),
                ("archive", "REPORT_ARCHIVE_NODE=20"),
                (
                    "alternate",
                    "ALT_NEXT_DESTINATION=10 ALT_PEER=127.0.0.1:1 TCPCL_ALT_PEER_EID=",
                ),
                ("mode", "EPP=0"),
                ("tcpcl", ""),
            ],
            |case| match case {
                "invalid" => assert!(!ingress_settings_valid()),
                "archive" => assert!(inbound_archive(false).is_err()),
                "alternate" => assert!(alternate_peer().is_err()),
                "mode" => assert!(packet_mode().is_err()),
                _ => assert!(!packet_allowed(true, None)),
            },
        );
    }
    // [T399] Retain held and backpressured rows until a ready slot can receive the selection.
    #[test]
    fn stalled_dispatch_retains_ownership() {
        cases(
            "recovery::stalled_dispatch_retains_ownership",
            &[("graph", "")],
            |_| {
                let plan=native_routes::Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4570 send 50\nlink 40 70 1000 2000 10000000 0\nlink 70 50 2100 3000 10000000 0").unwrap();
                let store = db();
                let mut b = sample();
                b.lifetime_ms = 5000;
                let frame = incoming_frame(&b.encode_with_crc32c());
                store.accept(&frame).unwrap();
                let (sender, rx) = mpsc::sync_channel(1);
                let slots = [DispatchSlot {
                    sender,
                    ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }];
                let visit = || dispatch_graph(&store, &plan, 1000, None, &slots, 2).unwrap();
                let claim = DispatchClaim::take(&frame).unwrap();
                assert_eq!(visit(), 1);
                assert!(rx.try_recv().is_err());
                drop(claim);
                slots[0].sender.try_send(Default::default()).unwrap();
                assert_eq!(visit(), 1);
                assert!(slots[0].ready.load(Ordering::Acquire));
                assert!(rx.try_recv().unwrap().is_empty());
                assert_eq!(visit(), 1);
                assert_eq!(rx.try_recv().unwrap().len(), 1);
                assert!(store.is_pending(&frame).unwrap());
            },
        );
    }
}

#[cfg(all(
    test,
    unix,
    feature = "ltp",
    feature = "epp",
    feature = "spp",
    feature = "tcpcl",
    feature = "stcp"
))]
mod qualification {
    use super::*;
    use crate::assurance::cases;
    use bpsec_bplib_rust::custody::CustodyTransfer;
    use std::{
        fs,
        io::ErrorKind,
        net::{TcpListener, TcpStream},
        path::Path,
    };
    // Obtain the isolated database used for this test.
    fn db() -> Store {
        Store::open(Path::new(":memory:")).unwrap()
    }
    // Build a representative input for the surrounding protocol checks.
    fn sample() -> Bundle<'static> {
        Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: 2,
            lifetime_ms: 60000,
            payload: b"age",
        }
    }
    // Process one scheduled transfer on the active contact.
    fn transfer() -> CustodyTransfer {
        CustodyTransfer {
            admin: Ipn(10, 0),
            sequence_id: 7,
            sequence_number: 19,
        }
    }
    // Build a fixture with elapsed bundle lifetime.
    fn aged() -> Vec<u8> {
        let mut b = sample();
        b.creation_time_ms = 0;
        let mut wire = b.encode_with_crc32c();
        let index = wire
            .windows(6)
            .position(|s| s == [0x86, 1, 1, 0, 2, 0x43])
            .unwrap();
        wire.splice(index..index, [0x86, 7, 2, 0, 1, 0x41, 4, 0x42, 0xc4, 0xbe]);
        wire
    }
    // Make the prepared result visible to the consumer.
    extern "C" fn publish(_: *const u8, size: usize) -> i32 {
        size as i32
    }
    // [T423] Reopen after a failed release and retry the retained frame.
    #[test]
    fn failed_release_reopens_durable_reader() {
        cases(
            "qualification::failed_release_reopens_durable_reader",
            &[("rollback", "")],
            |_| {
                let path = Path::new(INBOX);
                let store = Store::open(path).unwrap();
                let reader = Mutex::new(None);
                let frame = incoming_frame(&sample().encode_with_crc32c());
                store.accept(&frame).unwrap();
                let admin = rusqlite::Connection::open(path).unwrap();
                admin.execute_batch("CREATE TRIGGER reject_release BEFORE UPDATE OF frame ON records WHEN NEW.frame IS NULL BEGIN SELECT RAISE(ABORT,'test release'); END;").unwrap();
                assert_eq!(poll_delivery(&reader, path, 50, publish), -1);
                assert!(reader.lock().unwrap().is_none());
                assert!(store.is_pending(&frame).unwrap());
                admin.execute_batch("DROP TRIGGER reject_release").unwrap();
                assert_eq!(poll_delivery(&reader, path, 50, publish), 3);
                assert_eq!(poll_delivery(&reader, path, 50, publish), 0);
                assert!(!store.is_pending(&frame).unwrap());
                let rejected = incoming_frame(
                    &Bundle {
                        sequence: 3,
                        ..sample()
                    }
                    .encode_with_crc32c(),
                );
                store.accept(&rejected).unwrap();
                assert_eq!(poll_delivery(&reader, path, 51, publish), -1);
                assert!(!store.is_pending(&rejected).unwrap());
            },
        );
    }
    // [T424] Count a failed storage command and recover on the next valid command.
    #[test]
    fn failed_compaction_counts_rejection() {
        cases(
            "qualification::failed_compaction_counts_rejection",
            &[("invalid", "")],
            |_| {
                fs::write("rust-bpnode.db", b"not a database").unwrap();
                RustBpNode_Dispatch(1);
                RustBpNode_CleanStorage();
                assert_eq!(COUNTERS.lock().unwrap().rejected, 1);
                fs::remove_file("rust-bpnode.db").unwrap();
                RustBpNode_CleanStorage();
                assert_eq!(COUNTERS.lock().unwrap().accepted, 1);
            },
        );
    }
    // [T425] Enforce destination ownership for transit and reverse routes on a loaded table.
    #[test]
    fn route_snapshot_limits_delivery_and_return() {
        cases(
            "qualification::route_snapshot_limits_delivery_and_return",
            &[("routes", "ROUTING_TABLE=routes")],
            |_| {
                fs::write(
                    "routes",
                    "ipn:70.0 127.0.0.1:39070 transit 50\nipn:71.0 127.0.0.1:39071 send 51",
                )
                .unwrap();
                assert_eq!(RustBpNode_LoadRoutes(), 3);
                assert!(return_route(50, "ipn:70.0").unwrap());
                assert!(!return_route(51, "ipn:70.0").unwrap());
                assert!(!return_route(50, "ipn:71.0").unwrap());
                let wire = sample().encode_with_crc32c();
                assert!(check_local_delivery(&wire, "ipn:50.0").is_ok());
                assert!(check_local_delivery(&wire, "ipn:40.0").is_err());
                let store = db();
                let frame = incoming_frame(&wire);
                store.accept(&frame).unwrap();
                assert_eq!(deliver_one(&store, 40, publish), 0);
                let local = db();
                local.accept(&frame).unwrap();
                assert_eq!(deliver_one(&local, 50, publish), 3);
                assert!(RustBpNode_PacketRoute(40, 50));
                let plan = native_routes::active().unwrap();
                let slots: Vec<_> = (0..2)
                    .map(|_| DispatchSlot {
                        sender: mpsc::sync_channel(1).0,
                        ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                    })
                    .collect();
                RustBpNode_SetContacts(0);
                assert_eq!(
                    dispatch_graph(&store, &plan, dtn_now_ms().unwrap(), None, &slots, 2).unwrap(),
                    0
                );
            },
        );
    }
    // [T426] Require age before clockless custody acceptance and suppress invalid receipts.
    #[test]
    fn clockless_delivery_and_missing_age() {
        cases(
            "qualification::clockless_delivery_and_missing_age",
            &[("packet", "LTP_ROLE=destination"), ("tcp", "")],
            |_| {
                let wire = aged();
                let mut b = sample();
                b.creation_time_ms = 0;
                let no_age = b.encode_with_crc32c();
                let store = db();
                let now = dtn_now_ms().unwrap();
                let local = Ipn(50, 0);
                let mut ack = None;
                assert!(check_local_delivery(&wire, "ipn:50.0").is_ok());
                assert!(check_local_delivery(&no_age, "ipn:50.0").is_err());
                assert!(stage_custody_reply(
                    &store,
                    &no_age,
                    local,
                    transfer(),
                    now,
                    Some(&mut ack)
                )
                .is_err());
                assert!(ack.is_none());
                stage_custody_reply(&store, &wire, local, transfer(), now, Some(&mut ack)).unwrap();
                assert!(ack.is_some());
                let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                let sealed = bpsec_bplib_rust::bpsec::protect(&key, &wire).unwrap();
                let (opened, _) = delivery_plaintext(Some(&key), &sealed).unwrap();
                assert_eq!(bpsec_bplib_rust::bpsec::bundle_age_ms(&opened), Ok(Some(4)));
                for inbound in [true, false] {
                    let store = db();
                    let frame = incoming_frame(&no_age);
                    store.accept(&frame).unwrap();
                    assert!(discard_expired(
                        &store,
                        &frame,
                        now,
                        None,
                        inbound.then_some((50, 10, &store))
                    )
                    .unwrap());
                    assert!(!store.is_pending(&frame).unwrap());
                }
            },
        );
    }
    // [T427] Match custody owner and destination before release and prevent concurrent rearming.
    #[test]
    fn exceptional_offer_and_signal_scope() {
        cases(
            "qualification::exceptional_offer_and_signal_scope",
            &[
                ("legacy", "CCS_FORMAT=legacy LEGACY_CCS_PEER=ipn:20.0"),
                ("current", ""),
            ],
            |case| {
                let ct = transfer();
                let local = ct.admin;
                let peer = Ipn(20, 0);
                let now = dtn_now_ms().unwrap();
                let b = sample();
                let wire = b.encode_with_custody_crc32c(ct);
                let frame = incoming_frame(&wire);
                assert!(decode_local_data(&wire).is_err());
                let ccs = if case == "legacy" {
                    bpsec_bplib_rust::custody::encode_legacy_signal(peer, ct, now, 11, true)
                        .unwrap()
                } else {
                    custody_reply(peer, ct, b.destination, now, 11, true).unwrap()
                };
                let matches =
                    transit_ccs_match(&ccs, local, peer, CustodyScope::Destination(50), now)
                        .unwrap();
                assert!(matches(&frame));
                let other = b.encode_with_custody_crc32c(CustodyTransfer {
                    admin: Ipn(30, 0),
                    ..ct
                });
                assert!(!matches(&incoming_frame(&other)));
                let mismatch = Bundle {
                    destination: Ipn(51, 1),
                    ..b
                }
                .encode_with_custody_crc32c(ct);
                assert!(!matches(&incoming_frame(&mismatch)));
                let store = db();
                let aged = aged();
                let original = incoming_frame(&aged);
                store.accept(&original).unwrap();
                let arm = || {
                    CustodyOffer::arm(
                        &store,
                        &original,
                        &aged,
                        ct,
                        now,
                        "ipn:20.0",
                        Duration::from_secs(1),
                        None,
                    )
                };
                assert!(arm().is_ok());
                assert!(arm().is_err());
                assert!(store.is_pending(&original).unwrap());
            },
        );
    }
    // [T428] Classify a stopped worker wrong peer EOF and timeout before admission.
    #[test]
    fn trace_distinguishes_shutdown_deadline_and_eof() {
        cases(
            "qualification::trace_distinguishes_shutdown_deadline_and_eof",
            &[("trace", "TCPCL_TRACE=1 TCPCL_TIMEOUT_MS=500")],
            |_| {
                use bpsec_bplib_rust::tcpcl::{handshake, SessionInit};
                let store = db();
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                for case in ["stop", "wrong", "eof", "deadline"] {
                    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let (socket, _) = listener.accept().unwrap();
                    let task = thread::spawn(move || match case {
                        "stop" | "wrong" => {
                            handshake(
                                &mut peer,
                                true,
                                &SessionInit {
                                    keepalive_seconds: 0,
                                    segment_mru: 64,
                                    transfer_mru: 4096,
                                    node_id: "ipn:10.0".into(),
                                },
                            )
                            .unwrap();
                        }
                        "deadline" => {
                            use std::io::Read;
                            let mut buf = [0; 64];
                            while let Ok(n) = peer.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    });
                    let stop = std::sync::atomic::AtomicBool::new(case == "stop");
                    let error = receive_tcpcl(
                        &store,
                        socket,
                        "ipn:20.0",
                        if case == "wrong" {
                            "ipn:11.0"
                        } else {
                            "ipn:10.0"
                        },
                        None,
                        None,
                        Some(&stop),
                    )
                    .unwrap_err();
                    match case {
                        "stop" => assert_eq!(error.kind(), ErrorKind::Interrupted),
                        "wrong" => assert_eq!(error.kind(), ErrorKind::InvalidData),
                        "eof" => assert_eq!(error.kind(), ErrorKind::UnexpectedEof),
                        _ => assert!(matches!(
                            error.kind(),
                            ErrorKind::TimedOut | ErrorKind::WouldBlock
                        )),
                    }
                    task.join().unwrap();
                    assert!(store.oldest().unwrap().is_none());
                }
            },
        );
    }

    // [T442] Keep the durable inbound record on handoff rollback then transfer once on reopen.
    #[test]
    fn transit_release_rollback_and_retry() {
        cases(
            "qualification::transit_release_rollback_and_retry",
            &[("relay", "RELAY_NODE=50")],
            |_| {
                let path = Path::new(INBOX);
                let store = Store::open(path).unwrap();
                let frame = incoming_frame(&sample().encode_with_crc32c());
                store.accept(&frame).unwrap();
                let dbconn = rusqlite::Connection::open(path).unwrap();
                dbconn.execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON report_handoff BEGIN SELECT RAISE(ABORT,'test'); END").unwrap();
                assert_eq!(deliver_one(&store, 20, publish), -1);
                assert!(store.is_pending(&frame).unwrap());
                drop(store);
                dbconn.execute_batch("DROP TRIGGER refuse").unwrap();
                let store = Store::open(path).unwrap();
                let out = db();
                assert_eq!(deliver_one(&store, 20, publish), 0);
                assert!(!store.is_pending(&frame).unwrap());
                assert!(store.try_flush_report_handoff(&out).unwrap());
                assert!(!store.try_flush_report_handoff(&out).unwrap());
                assert_eq!(out.oldest().unwrap().unwrap(), frame);
            },
        );
    }
    // [T443] Separate custody identities by destination when the sequence ID is zero.
    #[test]
    fn zero_sequence_is_scoped_by_destination() {
        let store = db();
        let out = db();
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let ct = CustodyTransfer {
            sequence_id: 0,
            ..transfer()
        };
        let mut b = sample();
        for i in [1, 2] {
            let pair = bpsec_bplib_rust::bpsec::LunarPair::new(i).unwrap();
            (b.source, b.destination) = pair.endpoints();
            let wire = bpsec_bplib_rust::bpsec::protect_for_pair(
                &key,
                &b.encode_with_custody_crc32c(ct),
                pair,
            )
            .unwrap();
            for _ in 0..2 {
                let reply = stage_transit_custody(
                    &store,
                    &wire,
                    Ipn(20, 0),
                    ct.admin,
                    b.creation_time_ms,
                    true,
                    None,
                )
                .unwrap();
                assert!(reply.is_some());
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        while store.try_flush_report_handoff(&out).unwrap() {
            let frame = out.oldest().unwrap().unwrap();
            ids.insert(frame[..16].to_vec());
            out.release_local(&frame).unwrap();
        }
        assert_eq!(ids.len(), 2);
    }
    // [T444] Require a return path for transit custody and preserve plain forwarding.
    #[test]
    fn transit_return_path_and_plain_forwarding() {
        cases(
            "qualification::transit_return_path_and_plain_forwarding",
            &[
                ("absent", "ACCEPT_TRANSIT_CUSTODY=1"),
                ("available", "ACCEPT_TRANSIT_CUSTODY=1 ROUTING_TABLE=routes"),
            ],
            |case| {
                let store = db();
                let b = sample();
                let mut reply = None;
                let wire = b.encode_with_crc32c();
                admit_transit(&store, &wire, 50, "ipn:20.0", "ipn:10.0", &mut reply).unwrap();
                assert!(reply.is_none());
                let frame = store.oldest().unwrap().unwrap();
                let image = egress_image(&store, &frame, dtn_now_ms().unwrap(), Some(50)).unwrap();
                assert!(image.apply_bcb && image.transit == Some(50));
                let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                let secured = bpsec_bplib_rust::bpsec::protect(
                    &key,
                    &b.encode_with_custody_crc32c(transfer()),
                )
                .unwrap();
                if case == "available" {
                    fs::write("routes", "ipn:10.0 127.0.0.1:39010 send 10").unwrap();
                    assert_eq!(RustBpNode_LoadRoutes(), 1);
                }
                let result =
                    admit_transit(&store, &secured, 50, "ipn:20.0", "ipn:10.0", &mut reply);
                assert_eq!(result.is_ok(), case == "available", "{result:?}");
                assert!(reply.is_none());
            },
        );
    }
    // [T445] Reject invalid session and timeout limits and expire only stale traffic before dialing.
    #[test]
    fn preflight_limits_and_closed_contact() {
        cases(
            "qualification::preflight_limits_and_closed_contact",
            &[
                ("session", "TCPCL_SESSION_BUNDLES=33"),
                ("timeout", "TCPCL_TIMEOUT_MS=4294967296"),
                ("closed", ""),
            ],
            |case| {
                assert_eq!(ingress_settings_valid(), case == "closed");
                if case != "closed" {
                    return;
                }
                RustBpNode_SetContacts(0);
                let store = db();
                for expired in [true, false] {
                    let mut b = sample();
                    if expired {
                        b.creation_time_ms -= 100000;
                    }
                    let frame = incoming_frame(&b.encode_with_crc32c());
                    store.accept(&frame).unwrap();
                    let result = forward_tcpcl_route(
                        &store,
                        Some(&frame),
                        "127.0.0.1:0".parse().unwrap(),
                        "ipn:10.0",
                        "ipn:50.0",
                        None,
                        None,
                        1,
                        &mut ContactRedial::default(),
                        1,
                        None,
                        None,
                    )
                    .unwrap();
                    assert!(!result);
                    assert_eq!(store.is_pending(&frame).unwrap(), !expired);
                }
            },
        );
    }
    // [T446] Retain the contact check until the first nonempty write.
    #[test]
    fn zero_length_write_preserves_contact_gate() {
        use std::io::Write;
        let mut stream = std::io::Cursor::new(Vec::new());
        let mut writer = ContactWriter {
            stream: &mut stream,
            may_start: Some(&|| true),
        };
        assert_eq!(writer.write(&[]).unwrap(), 0);
        assert!(writer.may_start.is_some());
        writer.write_all(b"data").unwrap();
        assert!(writer.may_start.is_none());
    }
    // [T447] Reject a clockless acknowledgment without its Bundle Age.
    #[test]
    fn clockless_ccs_requires_an_age() {
        // The checked vector from custody::tests::reads_bundle_age_from_a_clockless_custody_signal.
        // Removing the complete age block preserves both primary and payload CRCs.
        let mut wire = vec![
            159, 137, 7, 2, 1, 130, 2, 130, 24, 40, 0, 130, 2, 130, 24, 50, 0, 130, 2, 130, 0, 0,
            130, 0, 3, 25, 234, 96, 66, 220, 103, 134, 7, 2, 0, 1, 66, 24, 25, 66, 197, 137, 134,
            1, 1, 0, 1, 74, 130, 13, 161, 1, 129, 131, 7, 1, 129, 1, 66, 104, 137, 255,
        ];
        let check = |bytes: &[u8]| current_custody_signals(bytes, Ipn(50, 0), Ipn(40, 0), 100);
        assert_eq!(check(&wire).unwrap().len(), 1);
        wire.drain(31..42);
        assert!(Bundle::decode_legacy_admin(&wire).is_ok());
        assert!(check(&wire).is_err());
    }
    // [T448] Stop dispatch on withdrawal of a scheduled contact and resume on reopen.
    #[test]
    fn graph_sizing_and_contact_recheck() {
        cases(
            "qualification::graph_sizing_and_contact_recheck",
            &[("graph", "REPORT_ARCHIVE_NODE=40")],
            |_| {
                assert!(inbound_archive(false).is_err());
                let _archive = inbound_archive(true);
                let store = db();
                let now = dtn_now_ms().unwrap();
                let end = now + 120000;
                let graph=native_routes::Routes::parse(&format!("cgr 40\nipn:70.0 127.0.0.1:4000 transit 50\nlink 70 50 {now} {end} 100000 1\nlink 40 70 {now} {end} 100000 1")).unwrap();
                let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                let signed = bpsec_bplib_rust::bpsec::protect(
                    &key,
                    &sample().encode_with_custody_crc32c(transfer()),
                )
                .unwrap();
                let frame = incoming_frame(&signed);
                store.accept(&frame).unwrap();
                RustBpNode_SetContacts(1);
                assert_eq!(
                    planned_contact(&graph, &store, &frame, now, Some(&key)),
                    Some(0)
                );
                let (sender, rx) = mpsc::sync_channel(1);
                let slots = [DispatchSlot {
                    sender,
                    ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }];
                RustBpNode_SetContacts(0);
                assert_eq!(
                    dispatch_graph(&store, &graph, now, Some(&key), &slots, 1).unwrap(),
                    0
                );
                assert!(rx.try_recv().is_err());
                RustBpNode_SetContacts(1);
                assert_eq!(
                    dispatch_graph(&store, &graph, now, Some(&key), &slots, 1).unwrap(),
                    1
                );
                assert_eq!(rx.try_recv().unwrap().len(), 1);
            },
        );
    }
    // [T449] Surface hard reset to the TCPCL duplex worker.
    #[test]
    fn duplex_peer_reset_propagates() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let peer = listener.accept().unwrap().0;
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the socket remains open and the supplied length matches the live linger value.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    peer.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::from_ref(&linger).cast(),
                    std::mem::size_of_val(&linger) as _,
                )
            },
            0
        );
        drop(peer);
        assert_eq!(
            wait_duplex(&client, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionReset
        );
    }
    // [T460] Reject non-administrative or zero custodians before local storage or acknowledgment.
    #[test]
    fn local_delivery_requires_a_custodian_admin_endpoint() {
        cases(
            "qualification::local_delivery_requires_a_custodian_admin_endpoint",
            &[("admin", "ACCEPT_LOCAL_CUSTODY=1 TRANSIT_DUPLEX_CCS=1")],
            |_| {
                let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                for admin in [Ipn(10, 1), Ipn(0, 0)] {
                    let store = db();
                    let wire = sample().encode_with_custody_crc32c(CustodyTransfer {
                        admin,
                        ..transfer()
                    });
                    let protected = bpsec_bplib_rust::bpsec::protect(&key, &wire).unwrap();
                    let mut reply = None;
                    assert!(admit_tcpcl_wire(
                        &store,
                        &protected,
                        Some(&key),
                        None,
                        "ipn:50.0",
                        "ipn:10.0",
                        &mut reply
                    )
                    .is_err());
                    assert!(reply.is_none() && store.oldest().unwrap().is_none());
                }
            },
        );
    }

    // [T462] Route dual-role data and custody traffic and bound queued replies and expired exchanges.
    #[test]
    fn bounded_duplex_and_return_path() {
        use bpsec_bplib_rust::tcpcl::{handshake, send_bundle, SessionInit};
        use std::io::Write;
        const ROUTES: &str = "ACCEPT_TRANSIT_CUSTODY=1 ROUTING_TABLE=routes";
        cases(
            "qualification::bounded_duplex_and_return_path",
            &[
                ("data", ROUTES),
                ("signal", ROUTES),
                ("downstream", ROUTES),
                ("busy", ROUTES),
                ("late", ROUTES),
                ("full", "ACCEPT_LOCAL_CUSTODY=1 TRANSIT_DUPLEX_CCS=1"),
            ],
            |case| {
                let full = case == "full";
                let busy = case == "busy";
                let downstream = busy || case == "downstream";
                let signal = downstream || case == "signal";
                let expected = if downstream { "ipn:11.0" } else { "ipn:10.0" };
                if !full {
                    fs::write("routes", "ipn:10.0 127.0.0.1:39010 send 10").unwrap();
                    assert_eq!(RustBpNode_LoadRoutes(), 1);
                    let (up, down) = ingress_roles("ipn:50.0", expected, "ipn:10.0").unwrap();
                    assert!(down.is_some() && up != downstream);
                }
                let path = Path::new("rust-bpnode.db");
                let existed = path.exists();
                // Hold a real writer until we see refusal. The recorded offer must
                // survive and be released only after retry on the same session.
                let held = busy.then(|| {
                    let outbox = Store::open(path).unwrap();
                    let now = dtn_now_ms().unwrap();
                    let frame =
                        incoming_frame(&sample().encode_with_custody_crc32c(CustodyTransfer {
                            admin: Ipn(50, 0),
                            ..transfer()
                        }));
                    outbox.accept(&frame).unwrap();
                    assert!(outbox
                        .arm_peer_offer(&frame, "ipn:10.0", now, now + 1000)
                        .unwrap());
                    let lock = rusqlite::Connection::open(path).unwrap();
                    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
                    (outbox, frame, lock)
                });
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let stream = listener.accept().unwrap().0;
                peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                peer.set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                thread::scope(|scope| {
                    let worker = scope.spawn(move || {
                        let store = db();
                        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                        let limits = passive_limits(
                            if full { 10 } else { 1 },
                            Duration::from_millis(750),
                            None,
                            Some(5000),
                        )
                        .unwrap();
                        let mut admitted = 0;
                        let mut refused = 0;
                        // T462 records both ends even when the retry ACK never arrives.
                        // Sample the worker clock without logging inside admission.
                        let start = Instant::now();
                        let mut refusal_us = None;
                        let mut admission_us = None;
                        let result = receive_tcpcl_with_limit(
                            &store,
                            stream,
                            "ipn:50.0",
                            expected,
                            full.then_some(&key),
                            None,
                            4096,
                            limits,
                            |_, ok| {
                                if !ok {
                                    assert!(busy);
                                    refused += 1;
                                    refusal_us = Some(start.elapsed().as_micros());
                                    return;
                                }
                                admitted += 1;
                                admission_us = Some(start.elapsed().as_micros());
                                if case == "late" {
                                    thread::sleep(Duration::from_millis(800));
                                }
                            },
                        );
                        if busy {
                            let end_us = start.elapsed().as_micros();
                            eprintln!(
                                "retry refusal_us={refusal_us:?} admission_us={admission_us:?} end_us={end_us} receiver={result:?}"
                            );
                        }
                        assert_eq!(refused, usize::from(busy));
                        (
                            result,
                            admitted,
                            store.pending_sequences(0, 12).unwrap().len(),
                        )
                    });
                    let remote = handshake(
                        &mut peer,
                        true,
                        &SessionInit {
                            keepalive_seconds: 0,
                            segment_mru: 4096,
                            transfer_mru: 4096,
                            node_id: "ipn:10.0".into(),
                        },
                    )
                    .unwrap();
                    if full {
                        // Leave reply one unacknowledged. Eight more can queue.
                        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
                        for i in 1..=10u64 {
                            let b = Bundle {
                                sequence: i,
                                ..sample()
                            };
                            let raw = b.encode_with_custody_crc32c(CustodyTransfer {
                                sequence_number: i,
                                ..transfer()
                            });
                            let wire = bpsec_bplib_rust::bpsec::protect(&key, &raw).unwrap();
                            let mut packet = vec![1, 3];
                            packet.extend(i.to_be_bytes());
                            packet.extend([0u8; 4]);
                            packet.extend((wire.len() as u64).to_be_bytes());
                            packet.extend(wire);
                            peer.write_all(&packet).unwrap();
                        }
                        let (result, accepted, pending) = worker.join().unwrap();
                        assert_eq!(result.unwrap_err().to_string(), "TCPCL reply queue full");
                        assert_eq!((accepted, pending), (9, 9));
                    } else {
                        let wire = if signal {
                            custody_reply(
                                Ipn(10, 0),
                                CustodyTransfer {
                                    admin: Ipn(50, 0),
                                    ..transfer()
                                },
                                Ipn(50, 1),
                                dtn_now_ms().unwrap(),
                                1,
                                true,
                            )
                            .unwrap()
                        } else {
                            sample().encode_with_crc32c()
                        };
                        if signal {
                            // Wrong sender must fail even when no outbox exists.
                            assert!(release_tcpcl_signal(
                                &wire,
                                Ipn(50, 0),
                                Ipn(11, 0),
                                CustodyScope::RecordedOffers
                            )
                            .is_err());
                        }
                        if let Some((outbox, frame, lock)) = &held {
                            use std::io::Read;
                            let mut packet = vec![1, 3];
                            packet.extend(1u64.to_be_bytes());
                            packet.extend([0u8; 4]);
                            packet.extend((wire.len() as u64).to_be_bytes());
                            packet.extend(&wire);
                            peer.write_all(&packet).unwrap();
                            let mut refusal = [0; 10];
                            peer.read_exact(&mut refusal).unwrap();
                            assert_eq!(refusal, [3, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
                            assert!(outbox.is_pending(frame).unwrap());
                            lock.execute_batch("ROLLBACK").unwrap();
                        }
                        let sent =
                            send_bundle(&mut peer, &remote, 1 + u64::from(busy), 4096, &wire);
                        let (result, accepted, pending) = worker.join().unwrap();
                        assert_eq!((accepted, pending), (1, usize::from(!signal)));
                        if case == "late" {
                            assert!(sent.is_err());
                            assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
                        } else {
                            if let Some((_, frame, _)) = held {
                                // Keep the durable outcome observable on a lost ACK.
                                let pending =
                                    Store::open(path).unwrap().is_pending(&frame).unwrap();
                                eprintln!("retry pending={pending} sender={sent:?}");
                                assert!(!pending);
                            } else if signal {
                                assert_eq!(path.exists(), existed);
                            }
                            sent.unwrap();
                            assert_eq!(result.unwrap(), wire.len());
                        }
                    }
                });
            },
        );
    }
    // [T464] Start and join direct packet ingress without protected roles.
    #[test]
    fn plain_packet_ingress_lifecycle() {
        let local = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let fields = format!(
            "EPP=1 LISTEN={} PEER={}",
            local.local_addr().unwrap(),
            peer.local_addr().unwrap()
        );
        drop(local);
        cases(
            "qualification::plain_packet_ingress_lifecycle",
            &[("epp", &fields)],
            |_| {
                assert!(RustBpNode_StartIngress());
                RustBpNode_StopIngress();
            },
        );
    }

    // [T463] Defer graph dispatch under memory pressure and retry after release.
    #[test]
    fn graph_retry_after_reservation_release() {
        cases(
            "qualification::graph_retry_after_reservation_release",
            &[("release", "MEMORY_BYTES=65536")],
            |_| {
                let store = db();
                let now = dtn_now_ms().unwrap();
                let end = now + 120000;
                let graph=native_routes::Routes::parse(&format!("cgr 40\nipn:70.0 127.0.0.1:4000 transit 50\nlink 70 50 {now} {end} 100000 1\nlink 40 70 {now} {end} 100000 1")).unwrap();
                let frame = incoming_frame(&sample().encode_with_crc32c());
                store.accept(&frame).unwrap();
                RustBpNode_SetContacts(1);
                let (sender, rx) = mpsc::sync_channel(1);
                let slots = [DispatchSlot {
                    sender,
                    ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }];
                let budget = Budget::node().unwrap();
                let bulk = budget.reserve(14336).unwrap();
                let control = budget.reserve(2048).unwrap();
                let scan = || {
                    assert_eq!(
                        dispatch_graph(&store, &graph, now, None, &slots, 1).unwrap(),
                        1
                    )
                };
                scan();
                assert!(rx.try_recv().is_err());
                let waiter = thread::spawn(move || {
                    let start = Instant::now();
                    while budget.usage().waiting == 0 {
                        assert!(start.elapsed() < Duration::from_secs(3));
                        thread::yield_now();
                    }
                    drop(control);
                });
                for _ in 0..50 {
                    if budget.usage().current != 65536 {
                        break;
                    }
                    scan();
                }
                waiter.join().unwrap();
                drop(bulk);
                assert!(rx.try_recv().is_err());
                scan();
                assert_eq!(rx.try_recv().unwrap().len(), 1);
            },
        );
    }

    /// [T655] Vary exactly one shared setting per clean process, with both passive
    /// limits pinned. Invalid shared settings must still stop the public entry point.
    #[test]
    fn reject_each_shared_ingress_error() {
        cases(
            "qualification::reject_each_shared_ingress_error",
            &[
                ("valid", "TCPCL_INGRESS_BUNDLES=16 TCPCL_INGRESS_TIMEOUT_MS=2000"),
                ("count", "TCPCL_INGRESS_BUNDLES=16 TCPCL_INGRESS_TIMEOUT_MS=2000 TCPCL_SESSION_BUNDLES=33"),
                ("ccs", "TCPCL_INGRESS_BUNDLES=16 TCPCL_INGRESS_TIMEOUT_MS=2000 CCS_FORMAT=invalid"),
                ("timeout", "TCPCL_INGRESS_BUNDLES=16 TCPCL_INGRESS_TIMEOUT_MS=2000 TCPCL_TIMEOUT_MS=4294967296"),
                ("endpoint", "TCPCL_INGRESS_BUNDLES=16 TCPCL_INGRESS_TIMEOUT_MS=2000 SOURCE_NODE=1"),
            ],
            |case| {
                let errors = [
                    tcpcl_session_bundles().is_err(), legacy_ccs().is_err(),
                    tcpcl_timeout().is_err(), endpoint_pair().is_err(),
                ];
                assert_eq!(errors, ["count", "ccs", "timeout", "endpoint"].map(|name| name == case));
                assert_eq!(RustBpNode_StartIngress(), case == "valid");
                assert!(INGRESS.lock().unwrap().is_none());
            },
        );
    }

    /// [T656] Check actual inheritance and the independent active and passive bounds.
    #[test]
    fn validate_passive_overrides_and_inheritance() {
        cases(
            "qualification::validate_passive_overrides_and_inheritance",
            &[
                ("defaults", ""),
                ("inherited", "TCPCL_SESSION_BUNDLES=7 TCPCL_TIMEOUT_MS=321"),
                ("override", "TCPCL_SESSION_BUNDLES=7 TCPCL_TIMEOUT_MS=321 TCPCL_INGRESS_BUNDLES=4096 TCPCL_INGRESS_TIMEOUT_MS=4294967295"),
                ("count", "TCPCL_INGRESS_BUNDLES=4097"),
                ("time", "TCPCL_INGRESS_TIMEOUT_MS=4294967296"),
                ("zero", "TCPCL_INGRESS_BUNDLES=0"),
                ("bad", "TCPCL_INGRESS_TIMEOUT_MS=invalid"),
                ("active-zero", "TCPCL_SESSION_BUNDLES=0"),
                ("active-bad", "TCPCL_TIMEOUT_MS=invalid"),
            ],
            |case| {
                let expected = match case {
                    "defaults" => Some((1, 1000, 1000)),
                    "inherited" => Some((7, 321, 321)),
                    "override" => Some((4096, 321, u128::from(u32::MAX))),
                    _ => None,
                };
                assert_eq!(RustBpNode_StartIngress(), expected.is_some());
                assert_eq!(ingress_limits().ok().map(|p| (p.count, p.exchange.as_millis(), p.lifetime.as_millis())), expected);
                assert!(INGRESS.lock().unwrap().is_none());
            },
        );
    }

    /// [T657] Drive both stream choices in the dual-transport binary. A partial
    /// identity must fail before transport selection, never fall back to STCP.
    #[test]
    fn check_dual_transport_selection() {
        cases(
            "qualification::check_dual_transport_selection",
            &[
                ("stcp", ""),
                ("tcpcl", "TCPCL_LOCAL_EID=ipn:20.0 TCPCL_PEER_EID=ipn:10.0"),
                ("partial", "TCPCL_LOCAL_EID=ipn:20.0"),
            ],
            |case| {
                let plan = ingress_plan(false, None, Duration::ZERO);
                if case == "partial" {
                    assert!(plan.is_none());
                } else {
                    assert_eq!(plan.unwrap().tcpcl.is_some(), case == "tcpcl");
                }
            },
        );
    }

    // [T465] Accept the largest exchange bounds and reject oversized counts and timeouts.
    #[test]
    fn reject_excessive_exchange_limits() {
        cases(
            "qualification::reject_excessive_exchange_limits",
            &[
                (
                    "max",
                    "TCPCL_SESSION_BUNDLES=32 TCPCL_TIMEOUT_MS=4294967295",
                ),
                ("count", "TCPCL_SESSION_BUNDLES=33"),
                ("timeout", "TCPCL_TIMEOUT_MS=4294967296"),
            ],
            |case| assert_eq!(ingress_settings_valid(), case == "max"),
        );
    }
}

#[cfg(all(
    test,
    feature = "stcp",
    feature = "handoff-batching",
    not(any(feature = "ltp", feature = "tcpcl"))
))]
mod reduced {
    use super::*;
    // Verify STCP-only policy enforcement and the durable handoff.
    #[test]
    fn stcp_only_policy_and_handoff() {
        let Some(case) = std::env::var_os("DTN_REDUCED_CASE") else {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            for (k, _) in std::env::vars_os() {
                if k.to_string_lossy().starts_with("RUST_BPNODE_") {
                    cmd.env_remove(k);
                }
            }
            let output = cmd
                .args(["--exact", "reduced::stcp_only_policy_and_handoff"])
                .env("DTN_REDUCED_CASE", "base")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "{output:?}"
            );
            return;
        };
        match case.to_str().unwrap() {
            "base" => {
                assert!(ingress_settings_valid());
                assert!(ingress_plan(false, None, Duration::ZERO).is_some());
                assert!(packet_allowed(false, None));
                assert!(!packet_allowed(false, Some(2)));
                let input = Store::open(":memory:".as_ref()).unwrap();
                let output = Store::open(":memory:".as_ref()).unwrap();
                assert!(!flush_native_handoffs(&input, &output).unwrap());
                for frame in &[[1; 40], [2; 40]] {
                    input.accept(frame).unwrap();
                    input.stage_transit_handoff(frame).unwrap();
                }
                assert!(flush_native_handoffs(&input, &output).unwrap());
                assert!(!flush_native_handoffs(&input, &output).unwrap());
                assert_eq!(output.pending_sequences(0, 3).unwrap().len(), 2);
            }
            "tls" | "count" | "timeout" => assert!(!ingress_settings_valid()),
            "identity" => assert!(ingress_plan(false, None, Duration::ZERO).is_none()),
            _ => unreachable!(),
        }
    }
}

/// Check explicit policy selection in isolated deployment environments.
#[cfg(all(
    test,
    feature = "software",
    feature = "tcpcl",
    feature = "stcp",
    feature = "epp",
    feature = "ltp",
    feature = "spp"
))]
mod configured_pairs {
    use super::*;
    /// Reject partial, conflicting, aliased and oversized assignments before startup.
    #[test]
    fn endpoint_identity_is_local_policy() {
        assurance::cases(
            "configured_pairs::endpoint_identity_is_local_policy",
            &[
                ("valid", "SOURCE_NODE=101 DESTINATION_NODE=4021"),
                ("invalid", "SOURCE_NODE=101"),
                ("invalid", "DESTINATION_NODE=4021"),
                ("invalid", "SOURCE_NODE=101 DESTINATION_NODE=101"),
                ("invalid", "SOURCE_NODE=101 DESTINATION_NODE=4294967296"),
                ("invalid", "SOURCE_NODE=0 DESTINATION_NODE=4"),
                ("invalid", "SOURCE_NODE=1 DESTINATION_NODE=2 LUNAR_PAIR=1"),
                (
                    "invalid",
                    "SOURCE_NODE=1 DESTINATION_NODE=2 ROVER_FLOW=science LTP_ROLE=source",
                ),
            ],
            |mode| {
                if mode == "valid" {
                    assert_eq!(
                        endpoint_pair().unwrap().endpoints(),
                        (Ipn(101, 1), Ipn(4021, 1))
                    );
                } else {
                    assert!(endpoint_pair().is_err());
                }
            },
        );
    }
}

/// Single-use test controls. No hook, wrapper or fault setting exists in a flight build.
#[cfg(all(
    test,
    feature = "ltp",
    feature = "epp",
    feature = "tcpcl",
    feature = "stcp",
    feature = "spp"
))]
mod primary_checks {
    use super::*;
    use std::{cell::Cell, io, net::TcpListener, path::Path};

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Event {
        Release,
        Nonblocking,
        SecondWorker,
    }

    thread_local! {
        static NEXT: Cell<Option<Event>> = const { Cell::new(None) };
        static BOUND: Cell<Option<std::net::SocketAddr>> = const { Cell::new(None) };
    }

    /// Consume only the requested event on this test thread.
    fn take(event: Event) -> bool {
        NEXT.get() == Some(event) && NEXT.take().is_some()
    }

    /// Commit on a second connection during the real scan-to-claim interval.
    pub(super) fn before_claim(frame: &[u8]) {
        if take(Event::Release) {
            let other = Store::open(Path::new("expiry.db")).unwrap();
            assert!(other.is_pending(frame).unwrap());
            other.release_local_group(&[frame]).unwrap();
            assert!(!other.is_pending(frame).unwrap());
        }
    }

    /// Keep the actual bound socket and fail only the requested configuration call.
    pub(super) struct Listener(pub(super) TcpListener);
    impl Listener {
        /// Remember the kernel-assigned address to verify rollback without probing a free port.
        pub(super) fn set_nonblocking(&self, enabled: bool) -> io::Result<()> {
            BOUND.set(Some(self.0.local_addr()?));
            if take(Event::Nonblocking) {
                return Err(io::ErrorKind::Unsupported.into());
            }
            self.0.set_nonblocking(enabled)
        }
    }

    /// Refuse the second ingress worker only after its predecessor was registered.
    pub(super) fn before_spawn(name: &str, registered: usize) -> io::Result<()> {
        if name == "bpnode-ingress-1" && take(Event::SecondWorker) {
            assert_eq!(registered, 1);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    /// [T649] An existing retirement must not be counted again by expiry maintenance.
    #[test]
    fn retirement_between_scan_and_claim() {
        crate::assurance::cases(
            "primary_checks::retirement_between_scan_and_claim",
            &[("current", ""), ("retired", "")],
            |case| {
                let retired = case == "retired";
                let path = Path::new("expiry.db");
                let store = Store::open(path).unwrap();
                let plan =
                    native_routes::Routes::parse("ipn:50.0 127.0.0.1:4556 transit 43 990 1009")
                        .unwrap();
                let bundle = Bundle {
                    destination: Ipn(43, 1),
                    source: Ipn(42, 1),
                    report_to: Some(Ipn(0, 0)),
                    creation_time_ms: 1000,
                    sequence: 1,
                    lifetime_ms: 10,
                    payload: b"expiry",
                };
                bpsec_bplib_rust::flight_ingress::admit(&store, &bundle).unwrap();
                let frame = store.oldest().unwrap().unwrap();
                NEXT.set(retired.then_some(Event::Release));
                let mut scan = ExpiryScan::default();
                for _ in 0..2 {
                    assert!(!expire_unrouted(&store, &plan, 1011, None, &mut scan).unwrap());
                    assert_eq!(NEXT.get(), None);
                    assert_eq!(
                        RustBpNode_Deletions(),
                        if retired { 0 } else { (1 << 32) | 1 }
                    );
                    assert!(!DispatchClaim::held(&frame));
                }
                drop(store);
                let reopened = Store::open(path).unwrap();
                assert!(!reopened.is_pending(&frame).unwrap());
                assert!(reopened.oldest().unwrap().is_none());
            },
        );
    }

    /// [T650] Neither failed nonblocking setup nor partial startup may strand a listener.
    #[test]
    fn ingress_rollback_and_rebind() {
        crate::assurance::cases(
            "primary_checks::ingress_rollback_and_rebind",
            &[
                ("setup", "INGRESS_WORKERS=2"),
                ("second", "INGRESS_WORKERS=2"),
            ],
            |case| {
                let mut active = None;
                let plan = || ingress_plan(false, None, Duration::ZERO).unwrap();
                NEXT.set(Some(if case == "setup" {
                    Event::Nonblocking
                } else {
                    Event::SecondWorker
                }));
                assert!(!stream_ingress(
                    plan(),
                    "127.0.0.1:0".parse().unwrap(),
                    &mut active
                ));
                assert_eq!(NEXT.get(), None);
                assert!(active.is_none());
                let bound = BOUND.take().unwrap();
                assert_ne!(bound.port(), 0);
                assert!(stream_ingress(plan(), bound, &mut active));
                assert_eq!(BOUND.take(), Some(bound));
                let running = active.take().unwrap();
                assert_eq!(running._workers.threads.len(), 2);
                drop(running);
                TcpListener::bind(bound).unwrap();
            },
        );
    }
}
