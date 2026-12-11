//! Exercise distribution-specific CLI behavior in both Cargo feature builds.
use std::{fs, process::Command};

/// Reject a policy when the protocol was omitted, before opening a database
/// or accepting traffic. In a standard build, the same option reaches the
/// policy loader and an enabled=false host policy permits ordinary custody.
#[test]
fn host_policy_selection_matches_compiled_features() {
    let dir = std::env::temp_dir().join(format!("bpnode-feature-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let policy = dir.join("pause.conf");
    fs::write(&policy, "enabled=false\n").unwrap();
    let db = dir.join("host.db");
    // Invalid address ensures the enabled build cannot start a blocking server.
    let host = Command::new(env!("CARGO_BIN_EXE_custody_node"))
        .arg("run")
        .arg(&db)
        .args(["127.0.0.1:0", "bad-address"])
        .arg(&policy)
        .output()
        .unwrap();
    let lunar = Command::new(env!("CARGO_BIN_EXE_lunar_node"))
        .arg("run")
        .arg(&dir)
        .arg("0")
        .output()
        .unwrap();
    assert!(!host.status.success() && !lunar.status.success());
    assert!(!db.exists() && !dir.join("store.db").exists());
    let host_err = String::from_utf8_lossy(&host.stderr);
    let lunar_err = String::from_utf8_lossy(&lunar.stderr);
    if cfg!(feature = "pause") {
        assert!(host_err.contains("AddrParseError"), "{host_err}");
        assert!(lunar_err.contains("pause policy required"), "{lunar_err}");
    } else {
        for error in [host_err, lunar_err] {
            assert!(
                error.contains("requires the Cargo feature `pause`"),
                "{error}"
            );
        }
    }
    fs::remove_file(policy).unwrap();
    fs::remove_dir(dir).unwrap();
}
