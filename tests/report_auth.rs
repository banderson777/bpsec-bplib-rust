//! Report-origin policy regression in an isolated test process.
use bpsec_bplib_rust::{
    bib::{add_payload_bib_with_scope, IntegrityScope},
    bundle::Ipn,
    report_archive::ReportArchive,
    status::{encode_lifetime_expired, DeletionSubject},
};
use std::fs;

/// Reject unsigned and misattributed observations before publishing any archive file.
#[test]
fn verifies_report_source_before_publication() {
    let mut random = [0; 8];
    bpsec_crypto::random(&mut random).unwrap();
    let root = std::env::temp_dir().join(format!("report-auth-{:x}", u64::from_be_bytes(random)));
    let keys = root.join("keys");
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join("30-0.key"), [5u8; 64]).unwrap();
    std::env::set_var("RUST_BPSEC_REPORT_KEYS", &keys);
    let endpoint = Ipn(50, 0);
    let archive = ReportArchive::open(&root.join("reports"), endpoint).unwrap();
    let reporter = Ipn(30, 0);
    let wire = encode_lifetime_expired(
        reporter,
        DeletionSubject {
            source: Ipn(10, 1),
            report_to: endpoint,
            creation_time_ms: 42,
            sequence: 7,
        },
        301,
        9,
        60000,
        Some(300),
    )
    .unwrap();
    assert!(archive.save(&wire).is_err());
    for (key, source, scope) in [
        (
            bpsec_crypto::SoftwareCryptoProvider::rfc9173_a1(),
            reporter,
            IntegrityScope::FULL,
        ),
        (
            bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0,
            Ipn(40, 0),
            IntegrityScope::FULL,
        ),
        (
            bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0,
            reporter,
            IntegrityScope::PAYLOAD_ONLY,
        ),
    ] {
        let signed = add_payload_bib_with_scope(&wire, &key, source, scope).unwrap();
        assert!(archive.save(&signed).is_err());
    }
    assert_eq!(fs::read_dir(root.join("reports")).unwrap().count(), 0);
    let signed = add_payload_bib_with_scope(
        &wire,
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0,
        reporter,
        IntegrityScope::FULL,
    )
    .unwrap();
    let (path, retry) = std::thread::scope(|scope| {
        let first = scope.spawn(|| archive.save(&signed).unwrap());
        let second = archive.save(&signed).unwrap();
        (first.join().unwrap(), second)
    });
    assert_eq!(path, retry);
    let reopened = ReportArchive::open(&root.join("reports"), endpoint).unwrap();
    assert_eq!(reopened.save(&signed).unwrap(), path);
    assert_eq!(fs::read_dir(root.join("reports")).unwrap().count(), 1);
    // A truncated publication must not turn a retried report into a successful ACK.
    fs::write(&path, []).unwrap();
    assert_eq!(
        reopened.save(&signed).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read_dir(root.join("reports")).unwrap().count(), 1);
    std::env::remove_var("RUST_BPSEC_REPORT_KEYS");
    fs::remove_dir_all(root).unwrap();
}
