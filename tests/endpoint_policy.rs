// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "software")]
use bpsec_bplib_rust::{
    bpsec::{protect_for_pair, protected_len_for_pair, unprotect_for_pair, EndpointPair},
    bundle::{Bundle, Ipn},
    crypto::SoftwareCryptoProvider,
};
/// Check arbitrary service-1 EIDs, including multi-byte node numbers.
/// The same key cannot authorize the reverse direction or a different destination.
#[test]
fn endpoint_policy_binds_both_nodes() {
    let key = SoftwareCryptoProvider::relay_vectors().1;
    for (src, dst) in [(101, 4021), (65537, 29), (1, 2)] {
        let policy = EndpointPair::nodes(src, dst).unwrap();
        let (source, destination) = policy.endpoints();
        let msg = Bundle {
            source,
            destination,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 100,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"test",
        };
        let wire = msg.encode_with_block_crcs();
        let protected = protect_for_pair(&key, &wire, policy).unwrap();
        assert_eq!(
            protected.len(),
            protected_len_for_pair(&wire, policy).unwrap()
        );
        assert_eq!(
            Bundle::decode(&unprotect_for_pair(&key, &protected, policy).unwrap()).unwrap(),
            msg
        );
        for wrong in [
            EndpointPair::nodes(dst, src).unwrap(),
            EndpointPair::nodes(src, dst + 1).unwrap(),
        ] {
            assert!(protect_for_pair(&key, &wire, wrong).is_err());
            assert!(unprotect_for_pair(&key, &protected, wrong).is_err());
        }
    }
}

/// [T628] Reject a zero application node on either side, independently of self-routing.
#[test]
fn endpoint_policy_requires_nonzero_nodes() {
    for pair in [(0, 2), (1, 0), (2, 2)] {
        assert_eq!(
            EndpointPair::nodes(pair.0, pair.1).unwrap_err(),
            "expected distinct nonzero application nodes"
        );
    }
    assert_eq!(
        EndpointPair::nodes(1, 2).unwrap().endpoints(),
        (Ipn(1, 1), Ipn(2, 1))
    );
}

/// A keyless worker must retain both endpoint constraints throughout its lifetime.
#[test]
fn transit_pair_is_pinned_before_admission() {
    use bpsec_bplib_rust::bpsec::{pin_transit_policy, validate_reception};
    let policy = EndpointPair::nodes(101, 4021).unwrap();
    let key = SoftwareCryptoProvider::relay_vectors().1;
    let make = |dest| {
        let pair = EndpointPair::nodes(101, dest).unwrap();
        let (source, destination) = pair.endpoints();
        let plain = Bundle {
            source,
            destination,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 60000,
            payload: b"test",
        }
        .encode_with_custody(1, 1, Ipn(101, 0));
        protect_for_pair(&key, &plain, pair).unwrap()
    };
    let valid = make(4021);
    assert!(validate_reception(&valid).is_err());
    pin_transit_policy(policy).unwrap();
    pin_transit_policy(policy).unwrap();
    assert!(pin_transit_policy(EndpointPair::DEFAULT).is_err());
    validate_reception(&valid).unwrap();
    assert!(validate_reception(&make(4022)).is_err());
}
