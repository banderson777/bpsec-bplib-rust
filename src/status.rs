//! BPv7 administrative status reports for the lab's two-component IPN profile.

use crate::bundle::{encode_uint, Bundle, Ipn};

/// Authorizes deletion reports by exact subject source EID and report-to node.
#[derive(Default)]
pub struct DeletionReportPolicy {
    /// Exact source endpoint identifiers from the subject bundle.
    pub sources: std::collections::BTreeSet<Ipn>,
    /// Authorized report-to node numbers, regardless of service number.
    pub report_to_nodes: std::collections::BTreeSet<u64>,
}

/// Identifies the nonfragmented bundle described by a deletion report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeletionSubject {
    pub source: Ipn,
    pub report_to: Ipn,
    pub creation_time_ms: u64,
    pub sequence: u64,
}

/// Encodes a type-1 administrative bundle with reason "Lifetime expired".
///
/// The caller supplies an administrative source endpoint, a unique creation
/// timestamp tuple for the report bundle, and its lifetime. Pass the deletion
/// time only if the subject requested status time. Generate a report only when
/// local reporting policy is enabled and the subject requested deletion reports.
pub fn encode_lifetime_expired(
    reporter: Ipn,
    subject: DeletionSubject,
    creation_time_ms: u64,
    sequence: u64,
    lifetime_ms: u64,
    deletion_time_ms: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    if reporter.0 == 0 || reporter.1 != 0 || subject.report_to.0 == 0 || subject.source.0 == 0 {
        return Err("deletion report requires a reporter and routable IPN endpoints");
    }
    if creation_time_ms == 0 {
        return Err("deletion report bundle requires a nonzero creation timestamp");
    }
    // Administrative record type 1, followed by the four report fields.
    // Only the fourth status assertion, deletion, is true.
    let mut payload = vec![0x82, 1, 0x84, 0x84, 0x81, 0xf4, 0x81, 0xf4, 0x81, 0xf4];
    if let Some(deletion_time_ms) = deletion_time_ms {
        payload.extend([0x82, 0xf5]);
        encode_uint(&mut payload, 0, deletion_time_ms);
    } else {
        payload.extend([0x81, 0xf5]);
    }
    payload.extend([1, 0x82, 2, 0x82]);
    encode_uint(&mut payload, 0, subject.source.0);
    encode_uint(&mut payload, 0, subject.source.1);
    payload.push(0x82);
    encode_uint(&mut payload, 0, subject.creation_time_ms);
    encode_uint(&mut payload, 0, subject.sequence);

    Ok(Bundle {
        destination: subject.report_to,
        source: reporter,
        report_to: reporter,
        creation_time_ms,
        sequence,
        lifetime_ms,
        payload: &payload,
    }
    .encode_admin())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks both RFC 9171 assertion forms against explicit CBOR bytes.
    #[test]
    fn encodes_lifetime_expired_with_optional_status_time() {
        let subject = DeletionSubject {
            source: Ipn(10, 0),
            report_to: Ipn(20, 3),
            creation_time_ms: 42,
            sequence: 5,
        };
        for (deletion_time, assertion) in [
            (None, &[0x81, 0xf5][..]),
            (Some(300), &[0x82, 0xf5, 0x19, 1, 44][..]),
        ] {
            let wire = encode_lifetime_expired(Ipn(30, 0), subject, 301, 9, 60_000, deletion_time)
                .unwrap();
            let bundle = Bundle::decode_legacy_admin(&wire).unwrap();
            let mut expected = vec![0x82, 1, 0x84, 0x84, 0x81, 0xf4, 0x81, 0xf4, 0x81, 0xf4];
            expected.extend(assertion);
            expected.extend([1, 0x82, 2, 0x82, 10, 0, 0x82, 0x18, 42, 5]);
            assert_eq!(bundle.payload, expected);
            assert_eq!(bundle.destination, subject.report_to);
            assert_eq!(bundle.source, Ipn(30, 0));
            assert_eq!((bundle.creation_time_ms, bundle.sequence), (301, 9));
        }
    }
}
