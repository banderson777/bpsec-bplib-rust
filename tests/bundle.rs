use bpsec_bplib_rust::bundle::{Bundle, Ipn};

/// Require a checksum on an unprotected primary block.
#[test]
fn default_encoder_checksums_the_unprotected_primary() {
    assert!(Bundle::decode(include_bytes!("fixtures/rfc9173-exA113.cbor")).is_err());
    let wire = include_bytes!("fixtures/bpv7-primary-crc16.cbor");
    let bundle = Bundle::decode(wire).unwrap();
    assert_eq!(bundle.destination, Ipn(1, 2));
    assert_eq!(bundle.source, Ipn(2, 1));
    assert_eq!(bundle.report_to, Some(Ipn(2, 1)));
    assert_eq!(bundle.creation_time_ms, 0);
    assert_eq!(bundle.sequence, 40);
    assert_eq!(bundle.lifetime_ms, 1_000_000);
    assert_eq!(bundle.payload.len(), 35);
    assert_eq!(bundle.encode(), *wire);
    for prefix in 0..wire.len() {
        assert!(Bundle::decode(&wire[..prefix]).is_err());
    }
    assert!(Bundle::decode(&[wire.as_slice(), &[0]].concat()).is_err());
}

/// Compare primary CRC bytes to the fixture and detect subsequent changes.
#[test]
fn primary_crc_matches_fixture_and_rejects_changed_primary_block() {
    let profile = include_bytes!("fixtures/bpv7-primary-crc16.cbor");
    let original = Bundle::decode(profile).unwrap();
    assert_eq!(original.encode_with_primary_crc(), *profile);
    assert_eq!(Bundle::decode(profile).unwrap(), original);
    let mut changed = *profile;
    changed[9] ^= 1;
    assert_eq!(Bundle::decode(&changed), Err("invalid primary CRC-16"));
}

/// Verify payload corruption is rejected even with the primary block intact.
#[test]
fn payload_crc_matches_fixture_and_rejects_corruption() {
    let fixture = include_bytes!("fixtures/bpv7-block-crc16.cbor");
    let bundle = Bundle::decode(fixture).unwrap();
    assert_eq!(bundle.encode_with_block_crcs(), *fixture);
    let mut corrupt = *fixture;
    corrupt[fixture.len() - 5] ^= 1;
    assert_eq!(Bundle::decode(&corrupt), Err("invalid payload CRC-16"));
    for length in 0..fixture.len() {
        assert!(Bundle::decode(&fixture[..length]).is_err());
    }
}

/// Check the return address pair and independent identity of a reply.
#[test]
fn legacy_payload_crc_is_optional_and_must_match_its_array_length() {
    let wire = include_bytes!("fixtures/bpv7-primary-crc16.cbor");
    let bundle = Bundle::decode_legacy_lab(wire).unwrap();
    assert_eq!(bundle.encode_with_primary_crc(), *wire);
    let header = wire
        .windows(5)
        .position(|part| part == [0x85, 1, 1, 0, 0])
        .unwrap();
    let mut invalid = *wire;
    invalid[header + 4] = 1;
    assert!(Bundle::decode_legacy_lab(&invalid).is_err());
    invalid = *wire;
    invalid[header] = 0x86;
    assert!(Bundle::decode_legacy_lab(&invalid).is_err());
    assert_eq!(Bundle::decode_legacy_lab(&bundle.encode()).unwrap(), bundle);
}

// [T240] Reverse the reply endpoints and use its own sequence.
#[test]
fn reply_fixture_reverses_endpoints_and_has_its_own_sequence() {
    let request = Bundle::decode(include_bytes!("fixtures/bpv7-block-crc16.cbor")).unwrap();
    let reply = Bundle::decode(include_bytes!("fixtures/bpv7-reply-crc16.cbor")).unwrap();
    assert_eq!(reply.source, request.destination);
    assert_eq!(reply.destination, request.source);
    assert_eq!(reply.report_to, Some(reply.source));
    assert_eq!(reply.sequence, request.sequence + 1);
    assert_eq!(reply.payload, request.payload);
}

/// Verify that the legacy extension layout remains decodable.
#[test]
fn validates_legacy_lab_bundle_with_extensions() {
    let wire = include_bytes!("fixtures/legacy-bpnode-data.cbor");
    assert!(Bundle::decode(wire).is_err());
    let bundle = Bundle::decode_legacy_lab(wire).unwrap();
    assert_eq!(bundle.source, Ipn(10, 1));
    assert_eq!(bundle.destination, Ipn(50, 1));
    assert!(bundle.payload.ends_with(b"legacy application payload\n"));
    let mut changed = *wire;
    changed[42] ^= 1;
    assert_eq!(
        Bundle::decode_legacy_lab(&changed),
        Err("invalid extension CRC-16")
    );
}
// [T237] Distinguish null endpoints from IPN zero and limit their use.
#[test]
fn null_endpoint_is_distinct_from_ipn_zero_and_only_allowed_for_reports() {
    let fixture = include_bytes!("fixtures/bpv7-primary-crc16.cbor");
    let original = Bundle::decode(fixture).unwrap();
    let null = Bundle {
        report_to: None,
        ..original
    };
    let mut wire = null.encode();
    let offset = wire
        .windows(3)
        .position(|bytes| bytes == [0x82, 1, 0])
        .unwrap();
    assert_eq!(Bundle::decode(&wire).unwrap(), null);
    let zero = Bundle {
        report_to: Some(Ipn(0, 0)),
        ..null
    };
    assert_eq!(Bundle::decode(&zero.encode()).unwrap(), zero);
    wire[offset + 2] = 1;
    assert!(Bundle::decode(&wire).is_err());
    for start in fixture
        .windows(3)
        .enumerate()
        .filter_map(|(i, bytes)| (bytes == [0x82, 2, 0x82]).then_some(i))
        .take(2)
    {
        let mut invalid = fixture.to_vec();
        invalid.splice(start..start + 5, [0x82, 1, 0]);
        assert!(Bundle::decode(&invalid).is_err());
    }
}
