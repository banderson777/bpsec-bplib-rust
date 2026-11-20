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
