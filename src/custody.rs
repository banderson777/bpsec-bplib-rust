//! Custody transfer blocks and compressed signals for the legacy BPLib lab.

use crate::bundle::{decode_uint, encode_uint, expect, Bundle, Crc, Ipn};
use std::ops::RangeInclusive;

/// Hop-local custody metadata carried by a legacy bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyTransfer {
    pub sequence_id: u64,
    pub sequence_number: u64,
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
        let mut block = vec![0x86, 13];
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
        expect(&mut data, &[0x82, 2, 0x82])?;
        let admin = Ipn(decode_uint(&mut data, 0)?, decode_uint(&mut data, 0)?);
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
    /// The contact's custody sequence identifier.
    pub sequence_id: u64,
    /// Whether the peer accepted, rather than refused, the covered sequences.
    pub accepted: bool,
    /// Inclusive runs covered by the disposition. Gaps are omitted.
    pub ranges: Vec<RangeInclusive<u64>>,
}

/// Match an unambiguous acceptance to a locally assigned downstream transfer.
pub fn confirms_acceptance(signals: &[CustodySignal], transfer: CustodyTransfer) -> bool {
    let mut accepted = false;
    for signal in signals.iter().filter(|signal| {
        signal.sequence_id == transfer.sequence_id
            && signal
                .ranges
                .iter()
                .any(|range| range.contains(&transfer.sequence_number))
    }) {
        if !signal.accepted {
            return false;
        }
        accepted = true;
    }
    accepted
}

/// Lifetime of a generated legacy custody signal, in milliseconds.
pub const ACCEPTANCE_LIFETIME_MS: u64 = 60_000;

/// Creates a legacy CCS accepting one upstream bundle. Call only after the
/// relay has durably stored the protected bundle and forwarding metadata.
/// The caller supplies its administrative bundle timestamp and sequence.
pub fn encode_acceptance(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
) -> Result<Vec<u8>, &'static str> {
    encode_disposition(relay, transfer, creation_time_ms, admin_sequence, 1)
}

/// Creates a legacy CCS refusing one upstream bundle without accepting custody.
pub fn encode_refusal(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
) -> Result<Vec<u8>, &'static str> {
    // CBOR negative integer -1 is the legacy BPLib refusal disposition.
    encode_disposition(relay, transfer, creation_time_ms, admin_sequence, 0x20)
}

/// Encode a single legacy custody disposition using the shared CCS layout.
fn encode_disposition(
    relay: Ipn,
    transfer: CustodyTransfer,
    creation_time_ms: u64,
    admin_sequence: u64,
    disposition: u8,
) -> Result<Vec<u8>, &'static str> {
    if creation_time_ms == 0 {
        return Err("CCS encoder requires a nonzero creation timestamp");
    }
    let mut payload = vec![0x82, 13, 0xa1, disposition, 0x83];
    encode_uint(&mut payload, 0, transfer.sequence_id);
    encode_uint(&mut payload, 0, transfer.sequence_number);
    payload.extend([0x81, 1]);
    Ok(Bundle {
        destination: transfer.admin,
        source: relay,
        report_to: Ipn(0, 0),
        creation_time_ms,
        sequence: admin_sequence,
        lifetime_ms: ACCEPTANCE_LIFETIME_MS,
        payload: &payload,
    }
    .encode_admin())
}

/// Validates a legacy CCS bundle and decodes records addressed to this source.
/// CRCs detect corruption. The caller must establish trust in the ingress
/// contact independently, because endpoint fields are not authentication.
pub fn decode_ccs_bundle(
    wire: &[u8],
    expected_custodian: Ipn,
    local_admin: Ipn,
) -> Result<Vec<CustodySignal>, &'static str> {
    if wire.len() > 17_000 {
        return Err("CCS bundle exceeds lab limit");
    }
    let bundle = Bundle::decode_legacy_admin(wire)?;
    if bundle.source != expected_custodian
        || bundle.destination != local_admin
        || bundle.report_to != Ipn(0, 0)
    {
        return Err("unexpected CCS endpoints");
    }
    decode_ccs(bundle.payload)
}

/// Read the age of a checked administrative bundle from a clockless sender.
pub fn clockless_ccs_age(wire: &[u8]) -> Result<u64, &'static str> {
    Bundle::decode_legacy_admin(wire)?;
    let (_, mut blocks, _) = crate::bib::split_signable_primary(wire)?;
    expect(&mut blocks, &[0x86, 7, 2, 0])?;
    Crc::decode(&mut blocks, true)?;
    let mut age_data = crate::bpsec::bytes(&mut blocks)?;
    let age = decode_uint(&mut age_data, 0)?;
    if !age_data.is_empty() {
        return Err("invalid custody signal Bundle Age");
    }
    Ok(age)
}

/// Decodes a legacy CCS administrative payload.
/// The caller must independently validate the containing bundle and peer
/// identity before acting on any disposition.
pub fn decode_ccs(mut wire: &[u8]) -> Result<Vec<CustodySignal>, &'static str> {
    expect(&mut wire, &[0x82, 13])?;
    let count = decode_uint(&mut wire, 0xa0)?;
    if !(1..=2).contains(&count) {
        return Err("invalid CCS collection count");
    }
    let mut signals = Vec::new();
    for _ in 0..count {
        let accepted = match wire.first() {
            Some(1) => true,
            Some(0x20) => false,
            _ => return Err("invalid CCS disposition"),
        };
        if signals
            .iter()
            .any(|signal: &CustodySignal| signal.accepted == accepted)
        {
            return Err("duplicate CCS disposition");
        }
        wire = &wire[1..];
        expect(&mut wire, &[0x83])?;
        let sequence_id = decode_uint(&mut wire, 0)?;
        let first = decode_uint(&mut wire, 0)?;
        let run_count = decode_uint(&mut wire, 0x80)?;
        if !(1..=11).contains(&run_count) {
            return Err("invalid CCS range count");
        }
        let mut span = 0_u64;
        let mut ranges = Vec::new();
        for index in 0..run_count {
            let length = decode_uint(&mut wire, 0)?;
            if length == 0 || length > 10_000 - span {
                return Err("invalid CCS sequence span");
            }
            let start = first.checked_add(span).ok_or("CCS sequence overflow")?;
            span += length;
            let end = first.checked_add(span - 1).ok_or("CCS sequence overflow")?;
            if index % 2 == 0 {
                ranges.push(start..=end);
            }
        }
        signals.push(CustodySignal {
            sequence_id,
            accepted,
            ranges,
        });
    }
    if !wire.is_empty() {
        return Err("trailing CCS bytes");
    }
    Ok(signals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bundle_age_from_a_clockless_custody_signal() {
        let bundle = Bundle {
            source: Ipn(50, 0),
            destination: Ipn(40, 0),
            report_to: Ipn(0, 0),
            creation_time_ms: 0,
            sequence: 3,
            lifetime_ms: 60_000,
            payload: &[0x82, 13, 0xa1, 1, 0x83, 7, 1, 0x81, 1],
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
        assert_eq!(signals[0].ranges, [1..=1]);
    }
}
