#![cfg(unix)]
//! Exercise RFC 9174 TLS with ephemeral certificates issued by the OpenSSL CLI.
use bpsec_bplib_rust::{
    tcpcl::{receive_bundle, send_bundle, SessionInit},
    tcpcl_tls::{credentials, negotiate, negotiate_session},
};
use std::{
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Keep generated keys in a private disposable directory, including on failure.
struct TestKeys(PathBuf);
impl Drop for TestKeys {
    /// Clean up ephemeral credentials and certificates when the test finishes.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
/// Generate fixtures using a PKI implementation independent of the Rust codec.
fn openssl(dir: &Path, args: &[&str]) {
    let result = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// Require mutual trust and an identity binding even when the peer requests a downgrade.
#[test]
fn mutual_tls_binds_node_id_and_rejects_downgrade_or_wrong_trust_anchor() {
    let temp = Command::new("mktemp").arg("-d").output().unwrap();
    assert!(temp.status.success());
    let keys = TestKeys(PathBuf::from(
        std::str::from_utf8(&temp.stdout).unwrap().trim(),
    ));
    let dir = &keys.0;
    for ca in ["mission", "other"] {
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-x509",
                "-nodes",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-subj",
                "/CN=Test CA",
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-keyout",
                &format!("{ca}.key"),
                "-out",
                &format!("{ca}.crt"),
            ],
        );
    }
    for (name, eid) in [("source", "ipn:10.0"), ("dest", "ipn:0.50.0")] {
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-nodes",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-subj",
                &format!("/CN={name}"),
                "-keyout",
                &format!("{name}.key"),
                "-out",
                "leaf.csr",
            ],
        );
        fs::write(dir.join("leaf.ext"),format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth,serverAuth,1.3.6.1.5.5.7.3.35\nsubjectAltName=otherName:1.3.6.1.5.5.7.8.11;IA5:{eid}\n")).unwrap();
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-days",
                "1",
                "-in",
                "leaf.csr",
                "-CA",
                "mission.crt",
                "-CAkey",
                "mission.key",
                "-CAcreateserial",
                "-extfile",
                "leaf.ext",
                "-out",
                &format!("{name}.crt"),
            ],
        );
    }
    let config = |ca: &str, name: &str| {
        credentials(
            &dir.join(format!("{ca}.crt")),
            &dir.join(format!("{name}.crt")),
            &dir.join(format!("{name}.key")),
        )
        .unwrap()
    };
    let src = config("mission", "source");
    let dst = config("mission", "dest");
    let wrong = config("other", "source");
    let session = |id: &str| SessionInit {
        node_id: id.into(),
        keepalive_seconds: 0,
        segment_mru: 64,
        transfer_mru: 256,
    };
    for (sender, receiver, advertised, success) in [
        (Some(&src), Some(&dst), "ipn:50.0", true),
        (Some(&src), Some(&dst), "ipn:51.0", false),
        (Some(&wrong), Some(&dst), "ipn:50.0", false),
        (Some(&src), None, "ipn:50.0", false),
        (None, Some(&dst), "ipn:50.0", false),
    ] {
        let (a, b) = UnixStream::pair().unwrap();
        for socket in [&a, &b] {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        std::thread::scope(|s| {
            let serving = s.spawn(move || -> std::io::Result<Vec<u8>> {
                let local = session(advertised);
                let (mut io, peer) = negotiate_session(b, false, &local, receiver)?;
                assert_eq!(peer.node_id, "ipn:10.0");
                if success {
                    // One TLS write contains two keepalives. The second is already
                    // decrypted even when the TCP socket has no further bytes.
                    let mut first = [0];
                    io.stream().read_exact(&mut first)?;
                    assert_eq!(first, [4]);
                    assert!(io.buffered());
                }
                Ok(receive_bundle(&mut io.stream(), &local, 256)?.1)
            });
            let result =
                negotiate(a, true, &session("ipn:10.0"), sender).and_then(|(mut io, peer)| {
                    if success {
                        io.write_all(&[4, 4])?;
                    }
                    send_bundle(&mut io, &peer, 3, 3, b"secure transfer")
                });
            assert_eq!(result.is_ok(), success);
            let delivered = serving.join().unwrap();
            if success {
                assert_eq!(delivered.unwrap(), b"secure transfer");
            } else {
                assert!(delivered.is_err());
            }
        });
    }
}
