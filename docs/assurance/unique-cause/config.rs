// SPDX-License-Identifier: Apache-2.0
/// The alternate destination must have its own contact and a distinct primary route.
#[test]
fn uc74_alternate() {
    let expected = std::env::var("UC_CASE").unwrap() == "distinct";
    assert_eq!(relay_destinations().is_ok(), expected);
}

/// Change the origin while preserving the local custody administrator.
#[test]
fn uc74_custody_origin() {
    let local = Ipn(10, 0);
    let transfer = bpsec_bplib_rust::custody::CustodyTransfer {
        sequence_id: 1, sequence_number: 1, admin: local,
    };
    for origin in [10, 11] {
        let b = Bundle {
            source: Ipn(origin, 1), destination: Ipn(50, 1), report_to: Some(Ipn(0, 0)),
            creation_time_ms: 1, lifetime_ms: 60000, sequence: 1, payload: b"x",
        };
        let wire = b.encode_with_custody_crc32c(transfer);
        assert_eq!(source_batch_destination(&wire, local), (origin == 10).then_some(b.destination));
    }
}

/// Legacy custody and timeout settings must be validated before ingress starts.
#[test]
fn uc74_ingress_policy() {
    assert_eq!(ingress_settings_valid(), std::env::var("UC_CASE").unwrap() == "valid");
}
