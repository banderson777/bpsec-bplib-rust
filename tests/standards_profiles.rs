//! Fixed known answers generated outside both implementations. Regenerate
//! with the C integration repository's demo/bsl_reference_peer.py.
#[cfg(feature = "software")]
use bpsec_bplib_rust::security_profile::Profile;
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    custody::{
        decode_ccs, decode_ccs_for, encode_ccsds_signal, encode_legacy_signal, CcsFormat,
        CustodyTransfer,
    },
};

/// Decode the named immutable fixture independently of the bundle codec.
fn vector(name: &str) -> Vec<u8> {
    let hex = include_str!("fixtures/ccsds-vectors.txt")
        .lines()
        .chain(include_str!("fixtures/gcm-iv.txt").lines())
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
#[cfg(feature = "software")]
#[test]
fn independent_rfc9173_scope_seven_vectors() {
    let aes = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let mac = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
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

/// Independent AES-GCM inputs from fixtures/generate_gcm_iv.py. Exercise
/// the full wire decoder, provider dispatch, authentication and delivery.
#[cfg(feature = "software")]
#[test]
fn gcm_iv_lengths_with_detached_and_appended_tags() {
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let profile = Profile::select(Some(&key), None).unwrap();
    let plain = vector("plain");
    for n in 8..=16 {
        for layout in ["detached", "appended"] {
            let name = format!("{layout}-{n}");
            let mut wire = vector(&name);
            let result = profile.accept(&wire);
            if cfg!(windows) && n != 12 {
                assert!(result.is_err(), "{name}");
                continue;
            }
            let opened = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                Bundle::decode(&opened).unwrap(),
                Bundle::decode(&plain).unwrap()
            );
            // Last byte before the break is ciphertext or the appended tag.
            let last = wire.len() - 2;
            wire[last] ^= 1;
            assert!(profile.accept(&wire).is_err(), "{name}");
        }
    }
}

// [SEC02] Authenticate both protected targets.
#[cfg(feature = "software")]
#[test]
fn combined_gcm_iv_lengths_authenticate_both_targets() {
    use bpsec_bplib_rust::experimental_combined;
    let aes = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let mac = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
    let mut wire = vector("combined-8-16");
    let open = |data: &[u8]| experimental_combined::open(data, &mac, &aes, Ipn(10, 0));
    if cfg!(windows) {
        assert!(open(&wire).is_err());
        return;
    }
    assert_eq!(open(&wire).unwrap(), vector("plain"));
    for iv in [&[0xb1; 8][..], &[0xb2; 16][..]] {
        let start = wire.windows(iv.len()).position(|w| w == iv).unwrap();
        let last = start + iv.len() - 1;
        wire[last] ^= 1;
        assert!(open(&wire).is_err());
        wire[last] ^= 1;
    }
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
#[cfg(feature = "software")]
#[test]
fn hdtn_bib_after_previous_node_assignment() {
    let key = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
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

// These captures come from ION 4.2.1-a.2, not the Rust encoder. The lab
// AES key and payload are bytes 0..31, the HMAC key is bytes 64..127.
#[cfg(feature = "software")]
const ION_BIB: &[u8] = include_bytes!("fixtures/ion-bib.cbor");
#[cfg(feature = "software")]
const ION_BCB: &[u8] = include_bytes!("fixtures/ion-bcb.cbor");
#[cfg(feature = "software")]
const RELAY_BIB: &[u8] = include_bytes!("fixtures/ion-relay-bib.cbor");

/// Locate a complete header in one of the immutable external captures.
#[cfg(feature = "software")]
fn offset(wire: &[u8], header: &[u8]) -> usize {
    wire.windows(header.len())
        .position(|w| w == header)
        .unwrap()
}

/// Check the genuine native replies and the C signature after ION forwarding.
/// No other security service, key, truncation or trailing input is valid.
#[cfg(feature = "software")]
#[test]
fn ion_native_and_transit_vectors() {
    let aes = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let mac = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
    let bib = Profile::Integrity(&mac);
    let bcb = Profile::Confidentiality(&aes);
    for (wire, profile, other, wrong) in [
        (
            ION_BIB,
            &bib,
            &bcb,
            Profile::Integrity(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0),
        ),
        (
            RELAY_BIB,
            &bib,
            &bcb,
            Profile::Integrity(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0),
        ),
        (
            ION_BCB,
            &bcb,
            &bib,
            Profile::Confidentiality(&bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1),
        ),
    ] {
        let opened = profile.accept(wire).unwrap();
        let plain = Bundle::decode_legacy_lab(&opened).unwrap();
        assert_eq!(plain.payload, (0..32).collect::<Vec<u8>>());
        assert_eq!((plain.source, plain.destination), (Ipn(10, 1), Ipn(50, 1)));
        assert!(profile.accept(&opened).is_err());
        assert!(other.accept(wire).is_err());
        assert!(wrong.accept(wire).is_err());
        for end in 0..wire.len() {
            assert!(profile.accept(&wire[..end]).is_err());
        }
        let mut bad = wire.to_vec();
        bad.push(0xff);
        assert!(profile.accept(&bad).is_err());
        let mut bad = wire.to_vec();
        bad[wire.len() - 2] ^= 1;
        assert!(profile.accept(&bad).is_err());
    }
}

/// The authenticated block number is not necessarily 2. Renumbering,
/// changing payload flags, weakening scope, or replacing the ASB source fails.
#[cfg(feature = "software")]
#[test]
fn ion_binds_headers_and_rejects_ambiguous_blocks() {
    let aes = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let mac = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
    for (wire, profile, kind, scope) in [
        (ION_BIB, Profile::Integrity(&mac), 11, 3),
        (ION_BCB, Profile::Confidentiality(&aes), 12, 4),
    ] {
        let previous = offset(wire, &[0x85, 6, 2, 16]);
        let qos = offset(wire, &[0x85, 0x18, 193, 3]);
        let age = offset(wire, &[0x85, 7, 4, 1]);
        let security = offset(wire, &[0x85, kind, 7]);
        let payload = offset(wire, &[0x85, 1, 1, 1, 0]);
        // Previous Node and the ASB both contain ipn:10.0. Only the
        // ASB security source is pinned to the configured verification key.
        let source = security + offset(&wire[security..payload], &[0x82, 2, 0x82, 10, 0]);
        let mut changed_source = wire.to_vec();
        changed_source[source + 3] ^= 1;
        assert!(matches!(
            profile.accept(&changed_source),
            Err("unexpected BIB security source" | "unexpected security source")
        ));
        let parameter = security + offset(&wire[security..payload], &[0x82, scope, 7]);
        for i in [
            4,
            previous - 1,
            previous + 3,
            qos - 1,
            qos + 3,
            age + 2,
            security + 2,
            security + 3,
            security + 8,
            parameter + 2,
            payload - 1,
            payload + 3,
            payload + 4,
        ] {
            let mut bad = wire.to_vec();
            bad[i] ^= 1;
            assert!(profile.accept(&bad).is_err(), "accepted edit at {i}");
        }
        // Collide with the age number or duplicate an entire operation.
        let mut bad = wire.to_vec();
        bad[security + 2] = 4;
        assert!(profile.accept(&bad).is_err());
        let mut bad = wire.to_vec();
        bad.splice(security..security, wire[security..payload].iter().copied());
        assert!(profile.accept(&bad).is_err());
    }
}

/// Mutable hop data may change in transit but must still be well-formed.
#[cfg(feature = "software")]
#[test]
fn ion_relay_requires_valid_previous_node_and_age() {
    let key = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
    let profile = Profile::Integrity(&key);
    let hop = offset(RELAY_BIB, &[0x85, 6, 3, 16]);
    let age = offset(RELAY_BIB, &[0x85, 7, 4, 1]);
    let mut forwarded = RELAY_BIB.to_vec();
    forwarded[age - 2] = 40;
    forwarded[age + 6] = 12;
    assert_eq!(profile.accept(&forwarded), profile.accept(RELAY_BIB));
    for (index, value) in [(hop + 2, 2), (age - 1, 1), (age + 2, 3), (age + 6, 0xff)] {
        let mut bad = forwarded.clone();
        bad[index] = value;
        assert!(profile.accept(&bad).is_err());
    }
    let mut duplicate = forwarded.clone();
    duplicate.splice(age..age, forwarded[hop..age].iter().copied());
    assert!(profile.accept(&duplicate).is_err());
}

/// Direct callers must get the same ION verification and source constraints
/// as the strict command-line profile.
#[cfg(feature = "software")]
#[test]
fn ion_bib_library_policy() {
    use bpsec_bplib_rust::bib::{verify_payload_bib_with_scope, IntegrityScope};
    let key = bpsec_crypto::SoftwareCryptoProvider::ion_vector();
    let verify = |source, scope| verify_payload_bib_with_scope(ION_BIB, &key, source, scope);
    let plain = verify(Ipn(10, 0), IntegrityScope::FULL).unwrap();
    assert_eq!(plain, Profile::Integrity(&key).accept(ION_BIB).unwrap());
    assert!(verify(Ipn(11, 0), IntegrityScope::FULL).is_err());
    assert!(verify(Ipn(10, 0), IntegrityScope::PAYLOAD_ONLY).is_err());
}
