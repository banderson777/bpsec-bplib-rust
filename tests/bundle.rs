use bpsec_bplib_rust::bundle::{Bundle, Ipn};

#[test]
fn matches_rfc9173_unprotected_bundle_before_security_is_added() {
    let wire = include_bytes!("fixtures/rfc9173-exA113.cbor");
    let bundle = Bundle::decode(wire).unwrap();
    assert_eq!(bundle.destination, Ipn(1, 2));
    assert_eq!(bundle.source, Ipn(2, 1));
    assert_eq!(bundle.report_to, Ipn(2, 1));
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

#[test]
fn primary_crc_matches_fixture_and_rejects_changed_primary_block() {
    let profile = include_bytes!("fixtures/bpv7-primary-crc16.cbor");
    let original = Bundle::decode(include_bytes!("fixtures/rfc9173-exA113.cbor")).unwrap();
    assert_eq!(original.encode_with_primary_crc(), *profile);
    assert_eq!(Bundle::decode(profile).unwrap(), original);
    let mut changed = *profile;
    changed[9] ^= 1;
    assert_eq!(Bundle::decode(&changed), Err("invalid primary CRC-16"));
}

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

#[test]
fn reply_fixture_reverses_endpoints_and_has_its_own_sequence() {
    let request = Bundle::decode(include_bytes!("fixtures/bpv7-block-crc16.cbor")).unwrap();
    let reply = Bundle::decode(include_bytes!("fixtures/bpv7-reply-crc16.cbor")).unwrap();
    assert_eq!(reply.source, request.destination);
    assert_eq!(reply.destination, request.source);
    assert_eq!(reply.report_to, reply.source);
    assert_eq!(reply.sequence, request.sequence + 1);
    assert_eq!(reply.payload, request.payload);
}
