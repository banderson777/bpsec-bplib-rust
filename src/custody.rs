//! CCSDS 734.6-O-1 §§3.3, 4.1–4.2 custody blocks and signals.
//! Direct triples require explicit legacy selection before inspecting the wire.

use crate::bundle::{decode_uint, encode_uint, expect, Bundle, Crc, Ipn};
use std::ops::RangeInclusive;

/// Hop-local custody metadata carried by a legacy bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyTransfer {
    /// Identifies the custody sequence at the offering custodian.
    pub sequence_id: u64,
    /// Number within that sequence, matched against signal ranges.
    pub sequence_number: u64,
    /// Administrative endpoint of the custodian requesting a disposition.
    pub admin: Ipn,
}

impl CustodyTransfer {
    /// Encodes the canonical custody block with its existing number and flags.
    pub(crate) fn encode(self, number: u64, flags: u64, crc: Crc) -> Vec<u8> {
        let mut data = vec![0x83];
        for value in [self.sequence_number, self.sequence_id] {
            encode_uint(&mut data, 0, value);
        }
        data.extend([0x82, 2, 0x82]);
        for value in [self.admin.0, self.admin.1] {
            encode_uint(&mut data, 0, value);
        }
        let mut block = vec![if crc == Crc::None { 0x85 } else { 0x86 }, 13];
        for value in [number, flags, crc as u64] {
            encode_uint(&mut block, 0, value);
        }
        encode_uint(&mut block, 0x40, data.len() as u64);
        block.extend(data);
        crc.append(&mut block, 0);
        block
    }

    /// Reads the three fields of a validated custody block.
    pub(crate) fn decode(mut data: &[u8]) -> Result<Self, &'static str> {
        expect(&mut data, &[0x83])?;
        let sequence_number = decode_uint(&mut data, 0)?;
        let sequence_id = decode_uint(&mut data, 0)?;
        let admin = crate::bundle::decode_ipn(&mut data)?;
        if !data.is_empty() {
            return Err("trailing custody block bytes");
        }
        Ok(Self {
            sequence_id,
            sequence_number,
            admin,
        })
    }
}

/// A custody disposition for an identified sequence set.
#[derive(Debug, PartialEq, Eq)]
pub struct CustodySignal {
    /// Destination that scopes sequence numbers when the CCS uses an EID identifier.
    pub destination: Option<Ipn>,
    /// The contact's custody sequence identifier.
    pub sequence_id: u64,
    /// Whether the peer accepted, rather than refused, the covered sequences.
    pub accepted: bool,
    /// Inclusive runs covered by the disposition. Gaps are omitted.
    pub ranges: Vec<RangeInclusive<u64>>,
}

/// Match an unambiguous acceptance to a locally assigned downstream transfer.
pub fn confirms_acceptance(signals: &[CustodySignal], transfer: CustodyTransfer) -> bool {
    confirms_acceptance_at(signals, transfer, None)
}

/// Resolve CCSDS destination-scoped sequences only when the stored subject
/// supplies that exact EID. A refusal covering the same transfer wins.
pub fn confirms_acceptance_at(
    signals: &[CustodySignal],
    transfer: CustodyTransfer,
    destination: Option<Ipn>,
) -> bool {
    let mut accepted = false;
    for signal in signals.iter().filter(|s| s.covers(transfer, destination)) {
        if !signal.accepted {
            return false;
        }
        accepted = true;
    }
    accepted
}

impl CustodySignal {
    /// Match the sequence authority and number without expanding a reported range.
    pub fn covers(&self, transfer: CustodyTransfer, destination: Option<Ipn>) -> bool {
        self.sequence_id == transfer.sequence_id
            && (if transfer.sequence_id == 0 {
                self.destination.is_some() && self.destination == destination
            } else {
                self.destination.is_none()
            })
            && self
                .ranges
                .iter()
                .any(|r| r.contains(&transfer.sequence_number))
    }
}

/// Lifetime of a generated legacy custody signal, in milliseconds.
pub const ACCEPTANCE_LIFETIME_MS: u64 = 60_000;

/// Creates a CCSDS CCS accepting one upstream bundle. Call only after the
/// relay has durably stored the protected bundle and forwarding metadata.
/// The caller supplies its administrative bundle timestamp and sequence.
pub fn encode_acceptance(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        admin_sequence,
        1,
        None,
        SignalProfile::Direct,
    )
}

/// Encode a durable acceptance for an IPN route through ION. Choose dtn:none
/// before signing so a transit node need not translate a null report-to EID.
/// As with encode_acceptance, call only after durable receipt.
pub fn encode_routed_acceptance(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        admin_sequence,
        1,
        None,
        SignalProfile::Routed,
    )
}

/// Creates a CCSDS CCS refusing one upstream bundle without accepting custody.
pub fn encode_refusal(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
) -> Result<Vec<u8>, &'static str> {
    // CBOR negative integer -1 denotes refusal in §4.2.3.
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        admin_sequence,
        0x20,
        None,
        SignalProfile::Direct,
    )
}

/// Emit a type-13 CCS using the CCSDS 734.6-O-1 sequence collection. A
/// zero BSID selects the original bundle destination as the sequence identifier.
pub fn encode_ccsds_signal(
    relay: Ipn,
    transfer: CustodyTransfer,
    destination: Ipn,
    creation_time_ms: u64,
    admin_sequence: u64,
    accepted: bool,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        admin_sequence,
        if accepted { 1 } else { 0x20 },
        Some(destination),
        SignalProfile::Direct,
    )
}

/// Encode for a transit node that canonicalizes the null report-to EID.
/// Choose dtn:none before computing the BIB. Use a 32-bit administrative
/// count to preserve the signed primary across ION serialization.
pub fn encode_routed_ccsds_signal(
    relay: Ipn,
    transfer: CustodyTransfer,
    destination: Ipn,
    creation_time_ms: u64,
    admin_sequence: u32,
    accepted: bool,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        u64::from(admin_sequence),
        if accepted { 1 } else { 0x20 },
        Some(destination),
        SignalProfile::Routed,
    )
}

/// Historical direct triple for an explicitly configured numeric-stream peer.
/// BSID zero cannot be represented safely by this compatibility profile.
pub fn encode_legacy_signal(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
    accepted: bool,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(
        relay,
        transfer,
        creation_time_ms,
        admin_sequence,
        if accepted { 1 } else { 0x20 },
        None,
        SignalProfile::Legacy,
    )
}

/// Select the CCS payload layout and null report-to form at the origin.
#[derive(Clone, Copy, Eq, PartialEq)]
enum SignalProfile {
    Direct,
    Routed,
    Legacy,
}

/// Encode one disposition. Select the format by policy, never by trial decoding.
fn encode_disposition(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
    disposition: u8,
    destination: Option<Ipn>,
    profile: SignalProfile,
) -> Result<Vec<u8>, &'static str> {
    if creation_time_ms == 0 {
        return Err("CCS encoder requires a nonzero creation timestamp");
    }
    let mut payload = vec![0x82, 13, 0xa1, disposition];
    if profile != SignalProfile::Legacy {
        payload.push(0x81);
    }
    payload.push(0x83);
    if transfer.sequence_id == 0 {
        let dest = destination
            .filter(|d| d.0 != 0)
            .ok_or("zero BSID requires a destination EID")?;
        payload.extend([0x82, 2, 0x82]);
        encode_uint(&mut payload, 0, dest.0);
        encode_uint(&mut payload, 0, dest.1);
    } else {
        encode_uint(&mut payload, 0, transfer.sequence_id);
    }
    encode_uint(&mut payload, 0, transfer.sequence_number);
    payload.extend([0x81, 1]);
    Ok(Bundle {
        destination: transfer.admin,
        source: relay,
        report_to: (profile != SignalProfile::Routed).then_some(Ipn(0, 0)),
        creation_time_ms,
        sequence: admin_sequence,
        lifetime_ms: ACCEPTANCE_LIFETIME_MS,
        payload: &payload,
    }
    .encode_admin())
}

/// Validates a CCSDS CCS bundle and decodes records addressed to this source.
/// CRCs detect corruption. The caller must establish trust in the ingress
/// contact independently, because endpoint fields are not authentication.
pub fn decode_ccs_bundle(
    wire: &[u8],
    expected_custodian: Ipn,
    local_admin: Ipn,
) -> Result<Vec<CustodySignal>, &'static str> {
    decode_ccs_bundle_for(wire, expected_custodian, local_admin, CcsFormat::Ccsds)
}

/// The receiving contact chooses its wire format before decoding a signal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CcsFormat {
    /// CCSDS 734.6-O-1 sequence collection, even for a single sequence.
    #[default]
    Ccsds,
    /// Pre-publication BPLib numeric triple. No automatic downgrade.
    Legacy,
}

/// Validate the envelope and require exactly the format selected for this peer.
pub fn decode_ccs_bundle_for(
    wire: &[u8],
    expected_custodian: Ipn,
    local_admin: Ipn,
    format: CcsFormat,
) -> Result<Vec<CustodySignal>, &'static str> {
    if wire.len() > 17_000 {
        return Err("CCS bundle exceeds lab limit");
    }
    let bundle = Bundle::decode_legacy_admin(wire)?;
    if bundle.source != expected_custodian
        || bundle.destination != local_admin
        || !matches!(bundle.report_to, None | Some(Ipn(0, 0)))
    {
        return Err("unexpected CCS endpoints");
    }
    decode_ccs_for(bundle.payload, format)
}

/// Read the age of a checked administrative bundle from a clockless sender.
pub fn clockless_ccs_age(wire: &[u8]) -> Result<u64, &'static str> {
    Bundle::decode_legacy_admin(wire)?;
    let (_, mut blocks, _) = crate::bib::split_signable_primary(wire)?;
    let crc = blocks.starts_with(&[0x86]);
    expect(&mut blocks, &[if crc { 0x86 } else { 0x85 }, 7, 2, 0])?;
    Crc::decode(&mut blocks, crc)?;
    signal_age_value(crate::bpsec::bytes(&mut blocks)?)
}

/// Consume exactly one age integer from the checked administrative block body.
fn signal_age_value(mut age_data: &[u8]) -> Result<u64, &'static str> {
    let age = decode_uint(&mut age_data, 0)?;
    if !age_data.is_empty() {
        return Err("invalid custody signal Bundle Age");
    }
    Ok(age)
}

/// Decode a published CCSDS administrative payload.
/// The caller must independently validate the containing bundle and peer
/// identity before acting on any disposition.
pub fn decode_ccs(wire: &[u8]) -> Result<Vec<CustodySignal>, &'static str> {
    decode_ccs_for(wire, CcsFormat::Ccsds)
}

/// Bound work by encoded size, reject conflicting intervals before exposing
/// any dispositions and never allocate proportional to a sequence span.
pub fn decode_ccs_for(
    mut wire: &[u8],
    format: CcsFormat,
) -> Result<Vec<CustodySignal>, &'static str> {
    if wire.len() > 17_000 {
        return Err("CCS payload exceeds lab limit");
    }
    expect(&mut wire, &[0x82, 13])?;
    let count = decode_uint(&mut wire, 0xa0)?;
    if !(1..=2).contains(&count) {
        return Err("invalid CCS collection count");
    }
    let mut signals = Vec::new();
    let mut dispositions = [false; 2];
    for _ in 0..count {
        let (accepted, legacy, items) = ccs_collection(&mut wire, format, &mut dispositions)?;
        for _ in 0..if legacy { 1 } else { items } {
            signals.push(ccs_signal(&mut wire, legacy, accepted)?);
        }
    }
    if !wire.is_empty() {
        return Err("trailing CCS bytes");
    }
    validate_disjoint(&signals)?;
    Ok(signals)
}

/// Combine only locally generated, committed single acceptances for one
/// administrative pair and one sequence authority. Retain the oldest timestamp.
/// This is an encoder, never an alternative to authenticating received CCS.
pub fn aggregate_acceptances<'a>(
    local: Ipn,
    upstream: Ipn,
    replies: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Vec<u8>, &'static str> {
    use sha2::{Digest, Sha256};
    let mut numbers = [0u64; 32];
    let mut count = 0;
    let mut scope = None;
    let mut created = u64::MAX;
    let mut hash = Sha256::new();
    hash.update(b"BPNode aggregate CCS v1");
    for wire in replies {
        if count == numbers.len() || wire.len() > 17_000 {
            return Err("oversize CCS collection");
        }
        let b = Bundle::decode_legacy_admin(wire)?;
        if !compatible_envelope(
            b.source == local,
            b.destination == upstream,
            b.report_to == Some(Ipn(0, 0)),
            b.creation_time_ms != 0,
            b.lifetime_ms == ACCEPTANCE_LIFETIME_MS,
        ) {
            return Err("incompatible CCS envelope");
        }
        let signals = decode_ccs(b.payload)?;
        let [signal] = signals.as_slice() else {
            return Err("expected one CCS sequence");
        };
        let [run] = signal.ranges.as_slice() else {
            return Err("expected one CCS range");
        };
        let key = (signal.sequence_id, signal.destination);
        if !signal.accepted || run.start() != run.end() || scope.is_some_and(|old| old != key) {
            return Err("incompatible CCS acceptance");
        }
        scope = Some(key);
        created = created.min(b.creation_time_ms);
        numbers[count] = *run.start();
        count += 1;
        hash.update((wire.len() as u64).to_be_bytes());
        hash.update(wire);
    }
    let (id, dest) = scope.ok_or("empty CCS collection")?;
    let payload = encode_acceptances(id, dest, &mut numbers[..count]);
    Ok(Bundle {
        source: local,
        destination: upstream,
        report_to: Some(Ipn(0, 0)),
        creation_time_ms: created,
        sequence: u64::from_be_bytes(hash.finalize()[..8].try_into().unwrap()),
        lifetime_ms: ACCEPTANCE_LIFETIME_MS,
        payload: &payload,
    }
    .encode_admin())
}

// Decode the disposition collection before applying any custody response.
fn ccs_collection(
    wire: &mut &[u8],
    format: CcsFormat,
    dispositions: &mut [bool; 2],
) -> Result<(bool, bool, u64), &'static str> {
    let accepted = match wire.first() {
        Some(1) => true,
        Some(0x20) => false,
        _ => return Err("invalid CCS disposition"),
    };
    if std::mem::replace(&mut dispositions[usize::from(accepted)], true) {
        return Err("duplicate CCS disposition");
    }
    *wire = &wire[1..];
    let items = decode_uint(wire, 0x80)?;
    // The published collection wraps each sequence in its own array.
    // A legacy C peer places the numeric three-field sequence directly here.
    let legacy = items == 3 && wire.first().is_some_and(|b| b >> 5 == 0);
    // §3.3.3 allows a periodic collection to contain zero sequences.
    if legacy != (format == CcsFormat::Legacy) {
        return Err("invalid CCS collection layout");
    }
    Ok((accepted, legacy, items))
}
// Parse one custody signal, retaining its scope and acceptance decision.
fn ccs_signal(
    wire: &mut &[u8],
    legacy: bool,
    accepted: bool,
) -> Result<CustodySignal, &'static str> {
    if !legacy {
        expect(wire, &[0x83])?;
    }
    let (sequence_id, destination) = if wire.first().is_some_and(|b| b >> 5 == 4) {
        (0, Some(crate::bundle::decode_ipn(wire)?))
    } else {
        (decode_uint(wire, 0)?, None)
    };
    if sequence_id == 0 && destination.is_none_or(|d| d.0 == 0) {
        return Err("zero BSID requires a destination EID");
    }
    let first = decode_uint(wire, 0)?;
    let single = wire.first().is_some_and(|b| b >> 5 == 0);
    let runs = if single { 1 } else { decode_uint(wire, 0x80)? };
    if !ccs_run_count(
        runs != 0,
        runs % 2 != 0,
        runs <= wire.len() as u64,
        legacy,
        runs <= 11,
    ) {
        return Err("invalid CCS range count");
    }
    let ranges = ccs_ranges(wire, first, runs, legacy)?;
    Ok(CustodySignal {
        sequence_id,
        destination,
        accepted,
        ranges,
    })
}
// Decode the bounded custody sequence ranges for one disposition.
fn ccs_ranges(
    wire: &mut &[u8],
    first: u64,
    runs: u64,
    legacy: bool,
) -> Result<Vec<std::ops::RangeInclusive<u64>>, &'static str> {
    let mut cursor = first;
    let mut ranges = Vec::new();
    for index in 0..runs {
        let len = decode_uint(wire, 0)?;
        if len == 0 || (legacy && len > 10_000 - (cursor - first)) {
            return Err("invalid CCS sequence span");
        }
        let end = cursor.checked_add(len - 1).ok_or("CCS sequence overflow")?;
        if index % 2 == 0 {
            ranges.push(cursor..=end);
        }
        if index + 1 < runs {
            cursor = end.checked_add(1).ok_or("CCS sequence overflow")?;
        }
    }
    Ok(ranges)
}
// Reject conflicting custody sequence ranges before applying a disposition.
fn validate_disjoint(signals: &[CustodySignal]) -> Result<(), &'static str> {
    // Compare included runs only. A gap in one disposition can carry the
    // other. Sort by authority so different IPN destinations never alias.
    let mut spans = Vec::new();
    for s in signals {
        let scope = (s.sequence_id, s.destination.map(|d| (d.0, d.1)));
        for run in &s.ranges {
            spans.push((scope, *run.start(), *run.end()));
        }
    }
    spans.sort_unstable();
    if spans
        .windows(2)
        .any(|w| w[0].0 == w[1].0 && w[0].2 >= w[1].1)
    {
        return Err("overlapping CCS sequence ranges");
    }
    Ok(())
}

// Count consecutive sequence runs for sizing the compressed response.
fn ccs_run_count(nonempty: bool, odd: bool, fits: bool, legacy: bool, bounded: bool) -> bool {
    nonempty && odd && fits && (!legacy || bounded)
}

// Require compatible administrative metadata before combining responses.
fn compatible_envelope(
    source: bool,
    destination: bool,
    silent: bool,
    dated: bool,
    lifetime: bool,
) -> bool {
    source && destination && silent && dated && lifetime
}

// Build a custody acceptance collection for compatible records.
fn encode_acceptances(id: u64, dest: Option<Ipn>, numbers: &mut [u64]) -> Vec<u8> {
    numbers.sort_unstable();
    let mut payload = vec![0x82, 13, 0xa1, 1, 0x81, 0x83];
    if let Some(d) = dest {
        payload.extend([0x82, 2, 0x82]);
        encode_uint(&mut payload, 0, d.0);
        encode_uint(&mut payload, 0, d.1);
    } else {
        encode_uint(&mut payload, 0, id);
    }
    let mut lengths = [0u64; 63];
    let mut index = 0;
    let mut prev = numbers[0];
    encode_uint(&mut payload, 0, prev);
    lengths[0] = 1;
    for &n in &numbers[1..] {
        let delta = n - prev;
        if delta == 0 {
            continue;
        }
        if delta > 1 {
            lengths[index + 1] = delta - 1;
            index += 2;
        }
        lengths[index] += 1;
        prev = n;
    }
    encode_uint(&mut payload, 0x80, (index + 1) as u64);
    for &length in &lengths[..=index] {
        encode_uint(&mut payload, 0, length);
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Never release holes, a refused sequence or another peer's subjects.
    #[test]
    fn aggregate_exact_scopes_and_extremes() {
        let local = Ipn(20, 0);
        let peer = Ipn(10, 0);
        let dest = Ipn(50, 1);
        let make = |id, n, d, ok| {
            encode_ccsds_signal(
                local,
                CustodyTransfer {
                    admin: peer,
                    sequence_id: id,
                    sequence_number: n,
                },
                d,
                123,
                42,
                ok,
            )
            .unwrap()
        };
        for id in [0, 7] {
            let blocks = [9, 4, 4, 5, 0, u64::MAX].map(|n| make(id, n, dest, true));
            let wire =
                aggregate_acceptances(local, peer, blocks.iter().map(Vec::as_slice)).unwrap();
            let decoded = decode_ccs_bundle(&wire, local, peer).unwrap();
            assert_eq!(
                decoded[0].ranges,
                vec![0..=0, 4..=5, 9..=9, u64::MAX..=u64::MAX]
            );
            assert_eq!(decoded[0].destination, (id == 0).then_some(dest));
            let many: Vec<_> = (0..32).map(|n| make(id, 2 * n, dest, true)).collect();
            let wire = aggregate_acceptances(local, peer, many.iter().map(Vec::as_slice)).unwrap();
            assert_eq!(
                decode_ccs_bundle(&wire, local, peer).unwrap()[0]
                    .ranges
                    .len(),
                32
            );
            assert!(aggregate_acceptances(local, peer, [blocks[0].as_slice(); 33]).is_err());
        }
        let first = make(0, 1, dest, true);
        for bad in [
            make(0, 2, Ipn(50, 2), true),
            make(9, 2, dest, true),
            make(0, 2, dest, false),
            vec![1],
        ] {
            assert!(
                aggregate_acceptances(local, peer, [first.as_slice(), bad.as_slice()]).is_err()
            );
        }
        assert!(aggregate_acceptances(local, Ipn(30, 0), [first.as_slice()]).is_err());
        assert!(aggregate_acceptances(local, peer, []).is_err());
    }

    /// Recover elapsed age from the extension when a CCS has no wall-clock timestamp.
    #[test]
    fn reads_bundle_age_from_a_clockless_custody_signal() {
        let bundle = Bundle {
            source: Ipn(50, 0),
            destination: Ipn(40, 0),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 0,
            sequence: 3,
            lifetime_ms: 60_000,
            payload: &[0x82, 13, 0xa1, 1, 0x81, 0x83, 7, 1, 0x81, 1],
        };
        let wire = bundle.encode_admin();
        assert!(clockless_ccs_age(&wire).is_err());

        let (primary, payload, _) = crate::bib::split_signable_primary(&wire).unwrap();
        let mut age = vec![0x86, 7, 2, 0, 1, 0x42, 0x18, 25];
        Crc::X25.append(&mut age, 0);
        let aged = [primary, &age, payload].concat();
        assert_eq!(clockless_ccs_age(&aged), Ok(25));
        let signals = decode_ccs_bundle(&aged, bundle.source, bundle.destination).unwrap();
        assert!(signals[0].accepted);
        assert_eq!(signals[0].ranges.len(), 1);
        assert_eq!(signals[0].ranges[0], 1..=1);
    }
}

// [DB21] Bound CCS ranges and require compatible acceptance envelopes.
#[test]
fn mcdc_custody_policy() {
    crate::decision::observe(
        "ccs_run_count",
        |[nonempty, odd, fits, legacy, bounded]| {
            ccs_run_count(nonempty, odd, fits, legacy, bounded)
        },
        &[28, 29, 31],
    );
    crate::decision::observe(
        "compatible_envelope",
        |[source, destination, silent, dated, lifetime]| {
            compatible_envelope(source, destination, silent, dated, lifetime)
        },
        &[31],
    );
}

// [T392] Encode positive and negative dispositions under explicit routed and legacy profiles.
#[test]
fn disposition_and_signal_boundaries() {
    let relay = Ipn(3, 0);
    let dest = Ipn(4, 1);
    let t = CustodyTransfer {
        admin: Ipn(2, 0),
        sequence_id: 3,
        sequence_number: 44,
    };
    for accepted in [true, false] {
        let legacy = encode_legacy_signal(relay, t, 1, 4, accepted).unwrap();
        assert_eq!(
            decode_ccs_bundle_for(&legacy, relay, t.admin, CcsFormat::Legacy).unwrap()[0].accepted,
            accepted
        );
        let routed = encode_routed_ccsds_signal(relay, t, dest, 1, 4, accepted).unwrap();
        assert_eq!(
            decode_ccs_bundle(&routed, relay, t.admin).unwrap()[0].accepted,
            accepted
        );
    }
    assert!(encode_ccsds_signal(relay, t, dest, 0, 4, true).is_err());
    assert!(encode_ccsds_signal(
        relay,
        CustodyTransfer {
            sequence_id: 0,
            ..t
        },
        Ipn(0, 0),
        1,
        4,
        true
    )
    .is_err());
    assert!(decode_ccs_bundle(&[0; 17001], relay, t.admin).is_err());
    for data in [
        &[0; 17001][..],
        &[0x82, 13, 0xa0],
        &[0x82, 13, 0xa3],
        &[0x82, 13, 0xa1, 1, 0x81, 0x83, 3, 1, 0x81, 0],
        &[0x82, 13, 0xa1, 1, 0x81, 0x83, 3, 1, 0x81, 1, 0],
    ] {
        assert!(decode_ccs(data).is_err());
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
    // [T479] Enforce custody scope and range limits.
    #[test]
    fn scope_and_range_constraints() {
        let mut block = vec![0x83, 2, 1, 0x82, 2, 0x82, 10, 0];
        let mut ct = CustodyTransfer::decode(&block).unwrap();
        block.push(0);
        assert!(CustodyTransfer::decode(&block).is_err());
        ct.sequence_id = 0;
        let mut signal = decode_ccs(&[0x82, 13, 0xa1, 1, 0x81, 0x83, 0x82, 2, 0x82, 10, 1, 2, 1])
            .unwrap()
            .remove(0);
        assert!(signal.covers(ct, Some(Ipn(10, 1))));
        signal.destination = None;
        assert!(!signal.covers(ct, None));
        let mut collection = vec![0x82, 13, 0xa1, 1, 0x83];
        for id in 1..=3 {
            collection.extend([0x83, id, 2, 1]);
        }
        assert_eq!(decode_ccs(&collection).unwrap().len(), 3);
        for wire in [&[0x83, 0x82, 2, 0x82, 0, 0, 1, 1][..], &[0x83, 1, 1, 0x80]] {
            assert!(ccs_signal(&mut { wire }, false, true).is_err());
        }
    }
    // [T478] Bound singleton and aggregate custody envelopes.
    #[test]
    fn aggregate_envelope_and_singleton_limits() {
        let local = Ipn(10, 0);
        let peer = Ipn(50, 0);
        let mut payload = [0x82, 13, 0xa1, 1, 0x81, 0x83, 1, 1, 1];
        // Construct a custody message from the selected fields.
        fn build(payload: &[u8]) -> Bundle<'_> {
            Bundle {
                source: Ipn(10, 0),
                destination: Ipn(50, 0),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1,
                lifetime_ms: ACCEPTANCE_LIFETIME_MS,
                sequence: 1,
                payload,
            }
        }
        let good = build(&payload).encode_admin();
        let aggregate = |wire: &[u8]| aggregate_acceptances(local, peer, [wire]);
        assert!(aggregate(&good).is_ok());
        assert!(aggregate(&vec![0; 17001]).is_err());
        for i in 0..4 {
            let mut b = build(&payload);
            match i {
                0 => b.source = Ipn(11, 0),
                1 => b.report_to = Some(Ipn(11, 0)),
                2 => b.creation_time_ms = 0,
                _ => b.lifetime_ms += 1,
            }
            let wire = b.encode_admin();
            assert!(aggregate(&wire).is_err());
            if i == 1 {
                assert!(decode_ccs_bundle_for(&wire, local, peer, CcsFormat::Ccsds).is_err());
            }
        }
        payload[8] = 2;
        assert!(aggregate(&build(&payload).encode_admin()).is_err());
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
    // [T589] Decode a CRC-free age block in a checked custody signal and reject trailing age data.
    #[test]
    fn clockless_signal_age_accepts_unchecksummed_block_only_with_exact_data() {
        let mut wire = Bundle {
            source: Ipn(50, 0),
            destination: Ipn(40, 0),
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 0,
            sequence: 3,
            lifetime_ms: 60000,
            payload: &[0x82, 13, 0xa1, 1, 0x81, 0x83, 7, 1, 0x81, 1],
        }
        .encode_admin();
        let at = crate::bib::split_signable_primary(&wire).unwrap().0.len();
        wire.splice(at..at, [0x85, 7, 2, 0, 0, 0x41, 13]);
        assert_eq!(clockless_ccs_age(&wire), Ok(13));
        assert!(decode_ccs_bundle(&wire, Ipn(50, 0), Ipn(40, 0)).unwrap()[0].accepted);
        // Administrative validation and the age reader independently reject trailing data.
        assert_eq!(signal_age_value(&[13]), Ok(13));
        assert_eq!(
            signal_age_value(&[13, 0]),
            Err("invalid custody signal Bundle Age")
        );
        wire.splice(at + 5..at + 7, [0x42, 13, 0]);
        assert_eq!(
            clockless_ccs_age(&wire),
            Err("trailing administrative extension data")
        );
    }
}
