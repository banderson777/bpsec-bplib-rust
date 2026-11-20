use bpsec_bplib_rust::bpsec::unprotect_rfc9173;

#[test]
fn decrypts_independently_encoded_crc_free_bcb_vector() {
    let key = std::array::from_fn(|index| index as u8);
    let encoded = include_bytes!("fixtures/rfc9173-lab-no-target-crc.cbor");
    let plain = include_bytes!("fixtures/legacy-bpnode-data.cbor");
    assert_eq!(unprotect_rfc9173(&key, encoded).unwrap(), *plain);
}
