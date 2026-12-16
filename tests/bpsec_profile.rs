#[cfg(feature = "software")]
use bpsec_bplib_rust::bpsec::unprotect_rfc9173;

#[cfg(feature = "software")]
/// Decode an external fixture to catch mistakes shared by the local encoder and decoder.
#[test]
fn decrypts_independently_encoded_crc_free_bcb_vector() {
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let encoded = include_bytes!("fixtures/rfc9173-lab-no-target-crc.cbor");
    let plain = include_bytes!("fixtures/legacy-bpnode-data.cbor");
    assert_eq!(unprotect_rfc9173(&key, encoded).unwrap(), *plain);
}

/// Exercise both creation-time and Bundle Age lifetime decisions.
#[test]
fn checks_lifetime_for_timestamped_and_age_based_bundles() {
    use bpsec_bplib_rust::{bpsec::prepare_forwarding, bundle::Bundle};
    let legacy = include_bytes!("fixtures/legacy-bpnode-data.cbor");
    let bundle = Bundle::decode_legacy_lab(legacy).unwrap();
    assert!(prepare_forwarding(legacy, 5, u64::MAX).is_ok());
    assert_eq!(
        prepare_forwarding(legacy, bundle.lifetime_ms, 1),
        Err("bundle lifetime expired")
    );
    let mut bundle = bundle;
    assert_eq!(
        prepare_forwarding(&bundle.encode_with_block_crcs(), 0, 1),
        Err("zero creation timestamp requires Bundle Age")
    );
    bundle.creation_time_ms = 1000;
    let wire = bundle.encode_with_block_crcs();
    assert!(prepare_forwarding(&wire, 0, 1000 + bundle.lifetime_ms).is_ok());
    assert_eq!(
        prepare_forwarding(&wire, 0, 1001 + bundle.lifetime_ms),
        Err("bundle lifetime expired")
    );
}

/// Independently encoded by the Python reference peer using the published
/// lab relay vectors. Verify the complete three-operation receive path.
#[cfg(feature = "software")]
#[test]
fn opens_independent_combined_bundle() {
    use bpsec_bplib_rust::{
        bundle::{Bundle, Ipn},
        experimental_combined,
    };
    let (bib, bcb) = bpsec_crypto::SoftwareCryptoProvider::relay_vectors();
    let wire = include_bytes!("fixtures/combined-peer.cbor");
    let plain = experimental_combined::open(wire, &bib, &bcb, Ipn(10, 0)).unwrap();
    let bundle = Bundle::decode(&plain).unwrap();
    assert_eq!(bundle.destination, Ipn(50, 1));
    assert_eq!(bundle.source, Ipn(10, 0));
    assert_eq!(bundle.payload, b"native cFE full-scope payload BIB");
    assert!(experimental_combined::open(wire, &bib, &bcb, Ipn(20, 0)).is_err());
}
