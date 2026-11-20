//! Compressed custody signal records used by the legacy BPLib lab.

use crate::bundle::{decode_uint, expect, Bundle, Ipn};
use std::ops::RangeInclusive;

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
