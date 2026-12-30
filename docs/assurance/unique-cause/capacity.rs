// SPDX-License-Identifier: Apache-2.0
/// A full half-share restricts a second bulk frame while control work can proceed.
#[test]
fn uc74_bulk_share() {
    let budget = Budget::new(65536).unwrap();
    let _first = budget.reserve_outbound(8192).unwrap();
    assert!(budget.outbound_ready(SMALL, Duration::ZERO));
    assert!(!budget.outbound_ready(SMALL+1, Duration::ZERO));
}
