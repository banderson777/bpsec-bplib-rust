// SPDX-License-Identifier: Apache-2.0
/// An empty configuration is legal only when PAUSE is explicitly disabled.
#[test]
fn uc74_pause_disabled() {
    let path = std::path::Path::new("pause-config");
    std::fs::write(path, "enabled=false\n").unwrap();
    assert!(Policy::load(path).unwrap().is_none());
    std::fs::write(path, "enabled=true\n").unwrap();
    assert!(Policy::load(path).is_err());
}
