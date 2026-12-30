// SPDX-License-Identifier: Apache-2.0
/// A single invalid setting must prevent the egress worker from starting.
#[test]
fn uc74_pacing() {
    assert_eq!(initial_pacing().is_some(), std::env::var("UC_CASE").unwrap() == "valid");
}
