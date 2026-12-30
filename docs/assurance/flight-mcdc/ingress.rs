// SPDX-License-Identifier: Apache-2.0
// Appended only to the isolated test copy after source instrumentation.
/// Check real transport selection before binding a socket or creating a queue.
#[test]
fn qualification_feature_boundary() {
    let case = std::env::var("DTN_BUILD_TEST").unwrap();
    let expected = matches!(case.as_str(), "base" | "identity" | "limits");
    assert_eq!(ingress_settings_valid(), expected);
    if expected {
        let uses_tcpcl = case == "identity";
        let compiled = if uses_tcpcl { cfg!(feature="tcpcl") } else { cfg!(feature="stcp") };
        let plan = ingress_plan(false, None, Duration::ZERO);
        assert_eq!(plan.is_some(), compiled);
    }
    assert!(!std::path::Path::new(INBOX).exists());
}
