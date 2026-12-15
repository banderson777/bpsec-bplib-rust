//! Fixed known answers generated outside both implementations. Regenerate
//! with the C integration repository's demo/bsl_reference_peer.py.
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    custody::{
        decode_ccs, decode_ccs_for, encode_ccsds_signal, encode_legacy_signal, CcsFormat,
        CustodyTransfer,
    },
    security_profile::Profile,
};

/// Decode the named immutable fixture independently of the bundle codec.
fn vector(name: &str) -> Vec<u8> {
    let hex = include_str!("fixtures/ccsds-vectors.txt")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(id, _)| *id == name)
        .unwrap()
        .1;
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Compare application bytes and primary fields, allowing local CRC restoration.
#[test]
fn independent_rfc9173_scope_seven_vectors() {
    let aes = std::array::from_fn(|i| i as u8);
    let mac = std::array::from_fn(|i| (i + 64) as u8);
    assert!(Profile::select(None, None).is_err());
    assert!(Profile::select(Some(&aes), Some(&mac)).is_err());
    let bib = Profile::select(None, Some(&mac)).unwrap();
    let bcb = Profile::select(Some(&aes), None).unwrap();
    let plain = vector("plain");
    let signed = vector("bib");
    let encrypted = vector("bcb");
    assert_eq!(bib.protect(&plain).unwrap(), signed);
    let combined =
        bpsec_bplib_rust::experimental_combined::seal(&plain, &mac, &aes, Ipn(10, 0)).unwrap();
    let appended = vector("bcb_appended");
    for (profile, good, wrong) in [
        (&bib, &signed, &encrypted),
        (&bcb, &encrypted, &signed),
        (&bcb, &appended, &signed),
    ] {
        let opened = profile.accept(good).unwrap();
        assert_eq!(
            Bundle::decode(&opened).unwrap(),
            Bundle::decode(&plain).unwrap()
        );
        for bad in [&plain, wrong, &combined] {
            assert!(profile.accept(bad).is_err());
        }
        for n in 0..good.len() {
            assert!(profile.accept(&good[..n]).is_err());
        }
        for i in [good.len() - 2, good.len() - 29] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(profile.accept(&bad).is_err());
        }
    }
    assert_ne!(bcb.protect(&plain).unwrap(), bcb.protect(&plain).unwrap());
}

/// Exercise both identifier alternatives, sparse dispositions, explicit
/// legacy peers, and rejection of a corrupted tail before any release.
#[test]
fn independent_ccsds_collections() {
    let relay = Ipn(20, 0);
    let mut ct = CustodyTransfer {
        admin: Ipn(10, 0),
        sequence_id: 7,
        sequence_number: 5,
    };
    for (id, name, accepted) in [(7, "accept", true), (0, "refuse", false)] {
        ct.sequence_id = id;
        let wire = encode_ccsds_signal(relay, ct, Ipn(50, 1), 1234, 1, accepted).unwrap();
        let expected = vector(name);
        assert_eq!(
            Bundle::decode_legacy_admin(&wire).unwrap().payload,
            expected
        );
        let records = decode_ccs(&expected).unwrap();
        assert!(records[0].covers(ct, Some(Ipn(50, 1))));
        assert_eq!(records[0].accepted, accepted);
        assert!(decode_ccs_for(&expected, CcsFormat::Legacy).is_err());
    }
    assert!(encode_legacy_signal(relay, ct, 1234, 1, true).is_err());
    ct.sequence_id = 7;
    let legacy = encode_legacy_signal(relay, ct, 1234, 1, true).unwrap();
    let direct = Bundle::decode_legacy_admin(&legacy).unwrap().payload;
    assert!(decode_ccs(direct).is_err());
    assert_eq!(decode_ccs_for(direct, CcsFormat::Legacy).unwrap().len(), 1);
    let sparse = vector("sparse");
    let records = decode_ccs(&sparse).unwrap();
    assert_eq!(records[0].ranges, [5..=5, 8..=8]);
    assert_eq!(records[1].ranges[0], 6..=7);
    for n in 0..sparse.len() {
        assert!(decode_ccs(&sparse[..n]).is_err());
    }
    assert!(decode_ccs(&[0x82, 13, 0xa2, 1, 0x80, 1, 0x80]).is_err());
}

/// A valid HDTN BIB must retain block number 3 in the MAC input. Verify
/// the hop CRC before consuming the extension and reject number collisions.
#[test]
fn hdtn_bib_after_previous_node_assignment() {
    let key = std::array::from_fn(|i| (i + 64) as u8);
    let profile = Profile::select(None, Some(&key)).unwrap();
    let signed = vector("hdtn_bib");
    assert_eq!(profile.accept(&signed).unwrap(), vector("plain"));
    let hop = signed
        .windows(4)
        .position(|w| w == [0x86, 6, 2, 16])
        .unwrap();
    let bib = signed.windows(3).position(|w| w == [0x85, 11, 3]).unwrap();
    for i in [bib + 2, hop + 2, hop + 10, hop + 14, signed.len() - 2] {
        let mut bad = signed.clone();
        bad[i] ^= 1;
        assert!(profile.accept(&bad).is_err());
    }
    for n in 0..signed.len() {
        assert!(profile.accept(&signed[..n]).is_err());
    }
}

/// RFC 9171 dtn:none is valid in the administrative report-to position.
/// It cannot substitute for the offer authority or local administrative EID.
#[test]
fn hdtn_null_report_to_preserves_ccs_authority() {
    use bpsec_bplib_rust::custody::decode_ccs_bundle;
    let mut wire = vector("hdtn_ccs");
    let (peer, local) = (Ipn(30, 0), Ipn(20, 0));
    let signals = decode_ccs_bundle(&wire, peer, local).unwrap();
    assert_eq!(signals, decode_ccs(&vector("accept")).unwrap());
    assert!(decode_ccs_bundle(&wire, local, peer).is_err());
    assert!(decode_ccs_bundle(&wire, Ipn(30, 1), local).is_err());
    assert!(Bundle::decode(&wire).is_err());
    let pos = wire.windows(3).position(|w| w == [0x82, 1, 0]).unwrap();
    wire[pos + 2] = 1;
    assert!(decode_ccs_bundle(&wire, peer, local).is_err());
}
