// SPDX-License-Identifier: Apache-2.0
/// Hold the requested remote destination constant while switching application roles.
/// The harness runs each role in its own process with an immutable environment.
#[test]
fn uc74_endpoint_routing() {
    let p = Plan::read().unwrap();
    assert!(route_matches(p.local.0, p.dest.0));
    assert_eq!(route_matches(p.local.0, p.dest.0 + 1), p.role == Role::Destination);
    assert!(!route_matches(p.local.0 + 1, p.dest.0));
}
