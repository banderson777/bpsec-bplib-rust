use bpsec_bplib_rust::custody::{decode_ccs, CustodySignal};

/// Preserve sparse dispositions without allocating an entry for each missing number.
#[test]
fn decodes_accepted_and_refused_ranges_without_expanding_gaps() {
    let wire = [
        0x82, 13, 0xa2, 1, 0x81, 0x83, 7, 10, 0x83, 2, 3, 1, 0x20, 0x81, 0x83, 7, 21, 0x81, 2,
    ];
    assert_eq!(
        decode_ccs(&wire).unwrap(),
        [
            CustodySignal {
                destination: None,
                sequence_id: 7,
                accepted: true,
                ranges: vec![10..=11, 15..=15]
            },
            CustodySignal {
                destination: None,
                sequence_id: 7,
                accepted: false,
                ranges: std::iter::once(21..=22).collect()
            },
        ]
    );
    for prefix in 0..wire.len() {
        assert!(decode_ccs(&wire[..prefix]).is_err());
    }
}

/// Reject conflicting dispositions and arithmetic overflow at range boundaries.
#[test]
fn rejects_duplicate_dispositions_and_range_overflow() {
    assert!(decode_ccs(&[0x82, 13, 0xa2, 1, 0x83, 7, 10, 0x81, 1, 1]).is_err());
    let mut overflow = vec![0x82, 13, 0xa1, 1, 0x81, 0x83, 7, 0x1b];
    overflow.extend(u64::MAX.to_be_bytes());
    overflow.extend([0x81, 2]);
    assert_eq!(decode_ccs(&overflow), Err("CCS sequence overflow"));
    assert_eq!(
        bpsec_bplib_rust::custody::decode_ccs_for(
            &[0x82, 13, 0xa1, 1, 0x83, 7, 0, 0x81, 0x19, 0x27, 0x11],
            bpsec_bplib_rust::custody::CcsFormat::Legacy
        ),
        Err("invalid CCS sequence span")
    );
}

/// Validate the administrative envelope before interpreting custody ranges.
#[test]
fn checks_the_administrative_flag_crc_and_endpoints_before_decoding() {
    use bpsec_bplib_rust::{bundle::Ipn, custody::decode_ccs_bundle};
    let wire = include_bytes!("fixtures/legacy-ccs-crc16.cbor");
    use bpsec_bplib_rust::custody::{decode_ccs_bundle_for, CcsFormat};
    assert!(decode_ccs_bundle(wire, Ipn(20, 0), Ipn(10, 0)).is_err());
    let signals = decode_ccs_bundle_for(wire, Ipn(20, 0), Ipn(10, 0), CcsFormat::Legacy).unwrap();
    assert_eq!(signals[0].sequence_id, 7);
    assert!(signals[0].accepted);
    assert!(signals[0].ranges[0].contains(&0));
    assert_eq!(
        decode_ccs_bundle(wire, Ipn(30, 0), Ipn(10, 0)),
        Err("unexpected CCS endpoints")
    );
    assert_eq!(
        decode_ccs_bundle(wire, Ipn(20, 0), Ipn(11, 0)),
        Err("unexpected CCS endpoints")
    );
    let mut changed = *wire;
    changed[3] = 4;
    assert_eq!(
        decode_ccs_bundle(&changed, Ipn(20, 0), Ipn(10, 0)),
        Err("unsupported primary flags")
    );
    let mut changed = *wire;
    changed[wire.len() - 5] ^= 1;
    assert_eq!(
        decode_ccs_bundle(&changed, Ipn(20, 0), Ipn(10, 0)),
        Err("invalid payload CRC-16")
    );
}

/// Check that inserting the custody sequence leaves the application data unchanged.
#[test]
fn custody_request_preserves_bundle_payload_and_encodes_contact_sequence() {
    use bpsec_bplib_rust::bundle::{Bundle, Ipn};
    let plain = include_bytes!("fixtures/bpv7-block-crc16.cbor");
    let bundle = Bundle::decode(plain).unwrap();
    let wire = bundle.encode_with_custody(7, 3, Ipn(10, 0));
    assert_eq!(Bundle::decode_legacy_lab(&wire).unwrap(), bundle);
    let expected = [0x86, 13, 2, 0, 1, 0x48, 0x83, 3, 7, 0x82, 2, 0x82, 10, 0];
    assert!(wire.windows(expected.len()).any(|part| part == expected));
}

#[cfg(feature = "software")]
/// Verify that a relay without endpoint keys can update hop metadata safely.
#[test]
fn keyless_relay_rewrites_hop_custody_without_breaking_endpoint_authentication() {
    use bpsec_bplib_rust::{
        bpsec::{protect, replace_custody, unprotect},
        bundle::{Bundle, Ipn},
        custody::CustodyTransfer,
    };
    let key = bpsec_crypto::SoftwareCryptoProvider::generate(bpsec_crypto::Usage::Confidentiality)
        .unwrap();
    let original =
        Bundle::decode_legacy_lab(include_bytes!("fixtures/legacy-bpnode-data.cbor")).unwrap();
    let plain = original.encode_with_custody(7, 3, Ipn(10, 0));
    let protected = protect(&key, &plain).unwrap();
    let next = CustodyTransfer {
        sequence_id: 99,
        sequence_number: 4,
        admin: Ipn(30, 0),
    };
    let (upstream, forwarded) = replace_custody(&protected, next).unwrap();
    assert_eq!(
        upstream,
        CustodyTransfer {
            sequence_id: 7,
            sequence_number: 3,
            admin: Ipn(10, 0)
        }
    );
    assert_eq!(replace_custody(&forwarded, next).unwrap().0, next);
    let recovered = unprotect(&key, &forwarded).unwrap();
    assert_eq!(recovered, original.encode_with_custody(99, 4, Ipn(30, 0)));
    assert!(replace_custody(&plain, next).is_err());
}

/// Check the upstream administrative address and checksum on an acceptance.
#[test]
fn encodes_a_crc_checked_acceptance_addressed_to_the_upstream_custodian() {
    use bpsec_bplib_rust::{
        bundle::Ipn,
        custody::{decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    };
    let upstream = CustodyTransfer {
        sequence_id: 99,
        sequence_number: 570,
        admin: Ipn(20, 0),
    };
    let relay = Ipn(30, 0);
    let wire = encode_acceptance(relay, upstream, 1234, 9).unwrap();
    let signals = decode_ccs_bundle(&wire, relay, upstream.admin).unwrap();
    assert_eq!(signals.len(), 1);
    assert!(signals[0].accepted);
    assert_eq!(signals[0].sequence_id, 99);
    assert_eq!(signals[0].ranges.len(), 1);
    assert_eq!(signals[0].ranges[0], 570..=570);
}

/// CCSDS 734.6-O-1 §§3.3 and 4.2 allow multiple differently scoped sequences.
#[test]
fn ccsds_collections_match_only_the_reported_destination_and_runs() {
    use bpsec_bplib_rust::{
        bundle::Ipn,
        custody::{
            confirms_acceptance_at, decode_ccs_bundle, encode_ccsds_signal, CustodyTransfer,
        },
    };
    let transfer = CustodyTransfer {
        sequence_id: 0,
        sequence_number: 5,
        admin: Ipn(10, 0),
    };
    let dest = Ipn(50, 1);
    let reporter = Ipn(20, 0);
    let encoded = encode_ccsds_signal(reporter, transfer, dest, 123, 0, true).unwrap();
    let parsed = decode_ccs_bundle(&encoded, reporter, transfer.admin).unwrap();
    assert!(confirms_acceptance_at(&parsed, transfer, Some(dest)));
    assert!(!confirms_acceptance_at(&parsed, transfer, Some(Ipn(51, 1))));
    // The old unwrapped numeric zero cannot distinguish two destinations.
    assert!(decode_ccs(&[0x82, 13, 0xa1, 1, 0x83, 0, 5, 1]).is_err());
    let payload = [
        0x82, 13, 0xa1, 1, 0x82, 0x83, 7, 5, 3, 0x83, 8, 10, 0x83, 2, 3, 1,
    ];
    let signals = decode_ccs(&payload).unwrap();
    assert_eq!(signals[0].ranges.len(), 1);
    assert_eq!(signals[0].ranges[0], 5..=7);
    assert_eq!(signals[1].ranges, [10..=11, 15..=15]);
    assert!(decode_ccs(&[0x82, 13, 0xa1, 1, 0x80]).unwrap().is_empty());
    assert!(decode_ccs(&[0x82, 13, 0xa1, 1, 0x81, 0x83, 0, 5, 1]).is_err());
    assert!(decode_ccs(&[0x82, 13, 0xa1, 1, 0x81, 0x83, 7, 5, 0x82, 1, 1]).is_err());
}

/// Authenticate the entire sparse aggregate and reject a wrong key or peer.
#[cfg(feature = "software")]
#[test]
fn signed_sparse_acceptances_preserve_holes_and_oldest_creation() {
    use bpsec_bplib_rust::{
        bib::{add_payload_bib_with_scope, verify_payload_bib_with_scope, IntegrityScope},
        bundle::{Bundle, Ipn},
        custody::{aggregate_acceptances, decode_ccs_bundle, encode_ccsds_signal, CustodyTransfer},
    };
    use bpsec_crypto::SoftwareCryptoProvider as Software;
    let local = Ipn(20, 0);
    let upstream = Ipn(10, 0);
    let make = |n| {
        encode_ccsds_signal(
            local,
            CustodyTransfer {
                admin: upstream,
                sequence_id: 1,
                sequence_number: n,
            },
            Ipn(50, 1),
            100 + n,
            n,
            true,
        )
        .unwrap()
    };
    let items = [4, 3, 1].map(make);
    let ccs = aggregate_acceptances(local, upstream, items.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(
        Bundle::decode_legacy_admin(&ccs).unwrap().creation_time_ms,
        101
    );
    let key = Software::full_scope_vector();
    let signed = add_payload_bib_with_scope(&ccs, &key, local, IntegrityScope::FULL).unwrap();
    let checked =
        verify_payload_bib_with_scope(&signed, &key, local, IntegrityScope::FULL).unwrap();
    let decoded = decode_ccs_bundle(&checked, local, upstream).unwrap();
    assert_eq!(decoded[0].ranges, vec![1..=1, 3..=4]);
    assert!(verify_payload_bib_with_scope(
        &signed,
        &Software::relay_vectors().0,
        local,
        IntegrityScope::FULL
    )
    .is_err());
    assert!(
        verify_payload_bib_with_scope(&signed, &key, Ipn(30, 0), IntegrityScope::FULL).is_err()
    );
    assert!(decode_ccs_bundle(&checked, local, Ipn(11, 0)).is_err());
}
