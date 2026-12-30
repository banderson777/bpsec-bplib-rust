// SPDX-License-Identifier: Apache-2.0
//! BPK1 uses fixed relative filenames. Keep these operations in a dedicated
//! single-test binary so no other test shares its working directory.
#![cfg(all(unix, feature = "pq"))]
use bpsec_crypto::bpk1;
use std::{env, fs, os::unix::fs::DirBuilderExt, path::PathBuf, process::Command};

// Own the temporary files for one isolated integration test.
struct Lab {
    original: PathBuf,
    private: PathBuf,
}

impl Drop for Lab {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        env::set_current_dir(&self.original).unwrap();
        fs::remove_dir_all(&self.private).unwrap();
    }
}

// [SEC15] Retain authenticated endpoint keys through restore and reject a mismatched session.
#[test]
fn bpk1_restart_preserves_endpoint_keys_and_session_binding() {
    let original = env::current_dir().unwrap();
    let private = env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("bpsec-bpk1-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&private).unwrap();
    let lab = Lab { original, private };
    env::set_current_dir(&lab.private).unwrap();
    for (name, algorithm) in [("sign", "ML-DSA-65"), ("kem", "ML-KEM-768")] {
        let pem = format!("{name}.pem");
        assert!(Command::new("openssl")
            .args(["genpkey", "-algorithm", algorithm, "-out", &pem])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("openssl")
            .args([
                "pkey",
                "-in",
                &pem,
                "-pubout",
                "-out",
                &format!("{name}.pub")
            ])
            .status()
            .unwrap()
            .success());
    }
    let session = [1; 16];
    assert!(bpk1::restore(&session).unwrap().is_none());
    let source = bpk1::start(&session, 1234).unwrap();
    let (decrypt, verify) = bpk1::receive(&session, &source.packet).unwrap();
    let frame = source.keys.0.encrypt(b"header", b"science").unwrap();
    let packet = source.packet;
    drop(source.keys);
    let saved = bpk1::restore(&session).unwrap().unwrap();
    assert_eq!(saved.timestamp, 1234);
    assert_eq!(saved.packet, packet);
    let mac = saved.keys.1.mac(&packet).unwrap();
    verify.verify(&packet, &mac).unwrap();
    for handle in [&decrypt, &saved.keys.0] {
        assert_eq!(
            handle
                .decrypt(b"header", &frame.iv, &frame.ciphertext, &frame.tag)
                .unwrap(),
            b"science"
        );
    }
    assert!(bpk1::restore(&[2; 16]).is_err());
    assert!(bpk1::receive(&[2; 16], &packet).is_err());
    let (probe, expected) = bpk1::probe(&session, None).unwrap();
    assert!(bpk1::probe(&session, Some(&probe)).unwrap().1 == expected);
}
