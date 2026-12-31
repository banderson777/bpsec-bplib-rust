// SPDX-License-Identifier: Apache-2.0
// The handoff fixture uses an explicit DTN time, independent of host load.
static UC_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Evaluate only the copied pointer predicate. Never call the unsafe entry point.
#[test]
fn uc76_single_guard() {
    let bytes = [0u8; 1];
    let reject = |data: *const u8, len: usize| UC_SINGLE;
    assert!(!reject(bytes.as_ptr(), 1));
    assert!(reject(std::ptr::null(), 1));
    assert!(reject(bytes.as_ptr(), 0));
    assert!(reject(bytes.as_ptr(), 65537));
}
