use bpsec_bplib_rust::custody::{decode_ccs, CustodySignal};

#[test]
fn decodes_accepted_and_refused_ranges_without_expanding_gaps() {
    let wire = [
        0x82, 13, 0xa2, 1, 0x83, 7, 10, 0x83, 2, 3, 1, 0x20, 0x83, 7, 21, 0x81, 2,
    ];
    assert_eq!(
        decode_ccs(&wire).unwrap(),
        [
            CustodySignal {
                sequence_id: 7,
                accepted: true,
                ranges: vec![10..=11, 15..=15]
            },
            CustodySignal {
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

#[test]
fn rejects_duplicate_dispositions_and_range_overflow() {
    assert!(decode_ccs(&[0x82, 13, 0xa2, 1, 0x83, 7, 10, 0x81, 1, 1]).is_err());
    let mut overflow = vec![0x82, 13, 0xa1, 1, 0x83, 7, 0x1b];
    overflow.extend(u64::MAX.to_be_bytes());
    overflow.extend([0x81, 2]);
    assert_eq!(decode_ccs(&overflow), Err("CCS sequence overflow"));
    assert_eq!(
        decode_ccs(&[0x82, 13, 0xa1, 1, 0x83, 7, 0, 0x81, 0x19, 0x27, 0x11]),
        Err("invalid CCS sequence span")
    );
}

#[test]
fn checks_the_administrative_flag_crc_and_endpoints_before_decoding() {
    use bpsec_bplib_rust::{bundle::Ipn, custody::decode_ccs_bundle};
    let wire = include_bytes!("fixtures/legacy-ccs-crc16.cbor");
    let signals = decode_ccs_bundle(wire, Ipn(20, 0), Ipn(10, 0)).unwrap();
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
