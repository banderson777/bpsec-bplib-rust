use bpsec_bplib_rust::bpsec::unprotect_rfc9173;

/// Decode an external fixture to catch mistakes shared by the local encoder and decoder.
#[test]
fn decrypts_independently_encoded_crc_free_bcb_vector() {
    let key = std::array::from_fn(|index| index as u8);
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
