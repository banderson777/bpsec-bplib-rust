// SPDX-License-Identifier: Apache-2.0
/// For the same large allocation only outbound work draws on the bulk limit.
#[test]
fn uc74_memory_direction() {
    let budget = Budget::new(8 * 1024 * 1024).unwrap();
    let local = budget.reserve(SMALL + 1).unwrap();
    let outbound = budget.reserve_outbound(SMALL + 1).unwrap();
    assert!(!local.outbound);
    assert!(outbound.outbound);
}
