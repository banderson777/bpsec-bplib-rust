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
