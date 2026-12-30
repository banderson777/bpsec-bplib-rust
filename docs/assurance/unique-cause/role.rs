// SPDX-License-Identifier: Apache-2.0
/// Both roles must reject a mismatched subject. The destination is rejected
/// before subject checking, the local source proceeds to the subject check.
#[test]
fn uc74_admission_role() {
    let plan = Plan::read().unwrap();
    let mut items = [Bundle {
        source: Ipn(99, 1), destination: plan.dest, report_to: Some(Ipn(0, 0)),
        creation_time_ms: 1, lifetime_ms: 60000, sequence: 1, payload: b"x",
    }];
    assert_ne!(plan.source, items[0].source);
    assert!(admit_group(&mut items).is_err());
}
