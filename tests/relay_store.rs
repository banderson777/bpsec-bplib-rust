use bpsec_bplib_rust::{
    bpsec::{protect, unprotect},
    bundle::{Bundle, Ipn},
    custody::CustodyTransfer,
    relay_store::RelayStore,
};
use std::{fs, io, path::PathBuf};

// Own and clean up an isolated test store.
struct TestDirectory(PathBuf);

impl TestDirectory {
    /// Creates a unique scratch directory for a filesystem-backed store test.
    fn new() -> Self {
        let mut nonce = [0; 16];
        bpsec_crypto::SoftwareCryptoProvider::random(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "rust-relay-store-{:032x}",
            u128::from_be_bytes(nonce)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    /// Removes only this test's scratch directory.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Generates a protected frame with the upstream tuple used by the test.
fn protected() -> Vec<u8> {
    let source =
        Bundle::decode_legacy_lab(include_bytes!("fixtures/legacy-bpnode-data.cbor")).unwrap();
    protect(
        &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
        &source.encode_with_custody(7, 3, Ipn(20, 0)),
    )
    .unwrap()
}

const DOWNSTREAM: CustodyTransfer = CustodyTransfer {
    sequence_id: 99,
    sequence_number: 4,
    admin: Ipn(30, 0),
};

/// Pause thresholds count rewritten BP bytes, not file headers or temporary
/// files. A corrupt committed record must not result in a lower estimate.
#[cfg(feature = "pause")]
#[test]
fn pending_volume_validates_each_wire_image() {
    let temp = TestDirectory::new();
    let store = RelayStore::open(&temp.0).unwrap();
    assert_eq!(store.pending_wire_bytes().unwrap(), 0);
    let source =
        Bundle::decode_legacy_lab(include_bytes!("fixtures/legacy-bpnode-data.cbor")).unwrap();
    let mut total = 0;
    for n in [1, 24, 256] {
        let wire = protect(
            &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
            &source.encode_with_custody(7, n, Ipn(20, 0)),
        )
        .unwrap();
        let record = store
            .accept(
                &wire,
                CustodyTransfer {
                    sequence_number: n,
                    ..DOWNSTREAM
                },
            )
            .unwrap();
        total += record.wire.len() as u64;
    }
    std::fs::write(temp.0.join("ignored.tmp"), b"partial").unwrap();
    assert_eq!(store.pending_wire_bytes().unwrap(), total);
    std::fs::write(temp.0.join("20-0-7-24.pending"), b"bad").unwrap();
    assert!(store.pending_wire_bytes().is_err());
}

/// Reopen the store and distinguish an exact retransmission from changed bytes.
#[test]
fn recovers_persisted_forwarding_bytes_and_rejects_conflicting_retries() {
    let temp = TestDirectory::new();
    let path = temp.0.join("queue");
    let wire = protected();
    let store = RelayStore::open(&path).unwrap();
    let record = store.accept(&wire, DOWNSTREAM).unwrap();
    let staged_at = store.staged_at(&record).unwrap();
    drop(store);
    assert_eq!(record.upstream.sequence_id, 7);
    fs::write(path.join(".interrupted.tmp"), b"partial").unwrap();

    let recovered = RelayStore::open(&path).unwrap();
    assert_eq!(
        recovered.pending().unwrap().as_slice(),
        std::slice::from_ref(&record)
    );
    assert_eq!(recovered.staged_at(&record).unwrap(), staged_at);
    let retry = recovered.accept(&wire, DOWNSTREAM).unwrap();
    assert_eq!(recovered.staged_at(&retry).unwrap(), staged_at);
    let different = CustodyTransfer {
        sequence_number: 5,
        ..DOWNSTREAM
    };
    assert_eq!(
        recovered.accept(&wire, different).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(recovered.pending().unwrap(), [retry]);
    assert!(unprotect(
        &bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
        &record.wire
    )
    .is_ok());
}

/// Require durable persistence before the relay can promise custody.
#[test]
fn storage_failure_does_not_return_a_custody_record() {
    let temp = TestDirectory::new();
    let path = temp.0.join("queue");
    let store = RelayStore::open(&path).unwrap();
    let moved = temp.0.join("offline");
    fs::rename(&path, &moved).unwrap();
    fs::write(&path, b"volume unavailable").unwrap();
    assert!(store.accept(&protected(), DOWNSTREAM).is_err());
    assert!(RelayStore::open(&moved)
        .unwrap()
        .pending()
        .unwrap()
        .is_empty());
}

/// Check that a recovered acceptance suppresses duplicate upstream retries.
#[test]
fn acceptance_survives_restart_without_requeuing_upstream_retries() {
    use bpsec_bplib_rust::custody::CustodySignal;
    let temp = TestDirectory::new();
    let path = temp.0.join("queue");
    let wire = protected();
    let store = RelayStore::open(&path).unwrap();
    let record = store.accept(&wire, DOWNSTREAM).unwrap();
    let mut signal = CustodySignal {
        destination: None,
        sequence_id: DOWNSTREAM.sequence_id,
        accepted: false,
        ranges: std::iter::once(4..=4).collect(),
    };
    assert!(!store
        .acknowledge(&record, std::slice::from_ref(&signal))
        .unwrap());
    signal.accepted = true;
    signal.sequence_id += 1;
    assert!(!store
        .acknowledge(&record, std::slice::from_ref(&signal))
        .unwrap());
    signal.sequence_id = DOWNSTREAM.sequence_id;
    assert_eq!(store.pending().unwrap().len(), 1);
    assert!(store
        .acknowledge(&record, std::slice::from_ref(&signal))
        .unwrap());

    let restarted = RelayStore::open(&path).unwrap();
    assert_eq!(
        restarted.accepted_sequences().unwrap(),
        vec![DOWNSTREAM.sequence_number]
    );
    let accepted = path.join("20-0-7-3.accepted");
    // Recreate the crash window after linking acceptance but before cleanup.
    #[cfg(not(windows))]
    fs::hard_link(&accepted, path.join("20-0-7-3.pending")).unwrap();
    #[cfg(windows)]
    fs::copy(&accepted, path.join("20-0-7-3.pending")).unwrap();
    #[cfg(feature = "pause")]
    assert_eq!(restarted.pending_wire_bytes().unwrap(), 0);
    assert!(restarted.pending().unwrap().is_empty());
    assert_eq!(
        restarted.accepted().unwrap().as_slice(),
        std::slice::from_ref(&record)
    );
    assert_eq!(restarted.accept(&wire, DOWNSTREAM).unwrap(), record);
    assert!(restarted.acknowledge(&record, &[signal]).unwrap());
    assert!(!path.join("20-0-7-3.pending").exists());
}

/// Simulates interruption after publishing the terminal name. Recovery must
/// suppress forwarding even while the matching pending file still exists.
#[test]
fn expired_terminal_record_suppresses_interrupted_pending_cleanup() {
    let temp = TestDirectory::new();
    let path = temp.0.join("queue");
    let wire = protected();
    let store = RelayStore::open(&path).unwrap();
    let record = store.accept(&wire, DOWNSTREAM).unwrap();
    let pending = path.join("20-0-7-3.pending");
    #[cfg(not(windows))]
    fs::hard_link(&pending, pending.with_extension("expired")).unwrap();
    #[cfg(windows)]
    fs::copy(&pending, pending.with_extension("expired")).unwrap();
    drop(store);

    let reopened = RelayStore::open(&path).unwrap();
    #[cfg(feature = "pause")]
    assert_eq!(reopened.pending_wire_bytes().unwrap(), 0);
    assert!(reopened.pending().unwrap().is_empty());
    assert_eq!(reopened.expired().unwrap(), [record.downstream]);
    assert_eq!(
        fs::metadata(pending.with_extension("expired"))
            .unwrap()
            .len(),
        68
    );
    assert!(!pending.exists());
    assert_eq!(
        reopened.accept(&wire, DOWNSTREAM).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    reopened.expire(&record).unwrap();
    assert!(!pending.exists());
    assert_eq!(reopened.expired().unwrap(), [record.downstream]);
}

/// Reopen a queue containing a C-generated combined BIB/BCB bundle and
/// verify that rewriting custody and age preserves end-to-end authentication.
#[test]
fn restores_combined_c_bundle_and_releases_matched_custody() {
    use bpsec_bplib_rust::{bpsec, custody::CustodySignal, experimental_combined};
    let root = TestDirectory::new();
    let path = root.0.join("queue");
    let wire = include_bytes!("fixtures/combined-c-bpnode-custody.cbor");
    bpsec::validate_reception(wire).unwrap();
    let store = RelayStore::open(&path).unwrap();
    let record = store.accept(wire, DOWNSTREAM).unwrap();
    assert_eq!(record.upstream.admin, Ipn(20, 0));
    drop(store);

    let store = RelayStore::open(&path).unwrap();
    assert_eq!(
        store.pending().unwrap().as_slice(),
        std::slice::from_ref(&record)
    );
    let forwarded = bpsec::prepare_forwarding(&record.wire, 6, 1000).unwrap();
    let (plain, age) = experimental_combined::open_for_delivery(
        &forwarded,
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().0,
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
        Ipn(10, 0),
    )
    .unwrap();
    assert_eq!(age, Some(10));
    assert_eq!(
        Bundle::decode(&plain).unwrap().payload,
        b"combined custody restart fixture"
    );
    assert!(store
        .acknowledge(
            &record,
            &[CustodySignal {
                destination: None,
                accepted: true,
                sequence_id: DOWNSTREAM.sequence_id,
                ranges: std::iter::once(DOWNSTREAM.sequence_number..=DOWNSTREAM.sequence_number)
                    .collect(),
            }]
        )
        .unwrap());
    assert!(store.pending().unwrap().is_empty());
}

/// An exact upstream retry retains its old downstream identity across restart,
/// and downstream acceptance does not turn that retry into a new transfer.
#[test]
fn finds_original_assignment_for_pending_and_accepted_retries() {
    use bpsec_bplib_rust::custody::CustodySignal;
    let root = TestDirectory::new();
    let path = root.0.join("queue");
    let wire = protected();
    let candidate = CustodyTransfer {
        sequence_number: 5,
        ..DOWNSTREAM
    };
    let store = RelayStore::open(&path).unwrap();
    assert!(store.find_retry(&wire, candidate).unwrap().is_none());
    let record = store.accept(&wire, DOWNSTREAM).unwrap();
    drop(store);

    let store = RelayStore::open(&path).unwrap();
    assert_eq!(
        store.find_retry(&wire, candidate).unwrap(),
        Some((record, false))
    );
    let record = store.pending().unwrap().pop().unwrap();
    assert_eq!(
        store
            .find_retry(&protected(), candidate)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert!(store
        .acknowledge(
            &record,
            &[CustodySignal {
                destination: None,
                sequence_id: DOWNSTREAM.sequence_id,
                accepted: true,
                ranges: std::iter::once(4..=4).collect(),
            }]
        )
        .unwrap());
    assert_eq!(
        store.find_retry(&wire, candidate).unwrap(),
        Some((record, true))
    );
    assert!(store.pending().unwrap().is_empty());
}

/// A downstream refusal keeps the exact pending bundle recoverable until acceptance.
#[test]
fn downstream_refusal_preserves_custody_across_restart() {
    use bpsec_bplib_rust::custody::{decode_ccs_bundle, encode_acceptance, encode_refusal};

    let temp = TestDirectory::new();
    let path = temp.0.join("queue");
    let store = RelayStore::open(&path).unwrap();
    let record = store.accept(&protected(), DOWNSTREAM).unwrap();
    let peer = Ipn(40, 0);
    let refusal = encode_refusal(peer, DOWNSTREAM, 1234, 1).unwrap();
    let signals = decode_ccs_bundle(&refusal, peer, DOWNSTREAM.admin).unwrap();
    assert_eq!(signals.len(), 1);
    assert!(!signals[0].accepted);
    assert_eq!(signals[0].sequence_id, DOWNSTREAM.sequence_id);
    assert_eq!(signals[0].ranges.len(), 1);
    assert_eq!(signals[0].ranges[0], 4..=4);
    assert!(!store.acknowledge(&record, &signals).unwrap());

    // A single CCS can contain both dispositions, but overlapping claims
    // must not release a record that the same CCS also refuses.
    let contradictory = bpsec_bplib_rust::custody::decode_ccs(&[
        0x82, 13, 0xa2, 1, 0x81, 0x83, 0x18, 99, 4, 0x81, 1, 0x20, 0x81, 0x83, 0x18, 99, 3, 0x81, 2,
    ]);
    assert_eq!(contradictory, Err("overlapping CCS sequence ranges"));
    drop(store);

    let reopened = RelayStore::open(&path).unwrap();
    assert_eq!(
        reopened.pending().unwrap().as_slice(),
        std::slice::from_ref(&record)
    );
    let acceptance = encode_acceptance(peer, DOWNSTREAM, 1235, 2).unwrap();
    let signals = decode_ccs_bundle(&acceptance, peer, DOWNSTREAM.admin).unwrap();
    assert!(reopened.acknowledge(&record, &signals).unwrap());
    assert!(reopened.pending().unwrap().is_empty());
}

/// A full queue must honor duplicates while protecting persisted decisions.
#[test]
fn relay_limit_survives_restart_and_expiry() {
    let dir = TestDirectory::new();
    let open = || RelayStore::open_with_limit(&dir.0, std::num::NonZeroUsize::new(1)).unwrap();
    let a = protected();
    let source =
        Bundle::decode_legacy_lab(include_bytes!("fixtures/legacy-bpnode-data.cbor")).unwrap();
    let b = protect(
        &bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1,
        &source.encode_with_custody(7, 4, Ipn(20, 0)),
    )
    .unwrap();
    let record = open().accept(&a, DOWNSTREAM).unwrap();
    assert_eq!(open().accept(&a, DOWNSTREAM).unwrap(), record);
    assert!(open().accept(&b, DOWNSTREAM).is_err());
    open().expire(&record).unwrap();
    assert!(open().accept(&b, DOWNSTREAM).is_err());
    assert_eq!(open().expired().unwrap(), [DOWNSTREAM]);
}
// [T313] Publish without replacing an earlier commitment.
#[test]
fn publish_new_never_replaces_a_committed_record() {
    use bpsec_bplib_rust::relay_store::publish_new;
    let temp = TestDirectory::new();
    let staged = temp.0.join("staged");
    let final_path = temp.0.join("record");
    fs::write(&staged, b"original").unwrap();
    publish_new(&staged, &final_path).unwrap();
    assert!(!staged.exists());
    fs::write(&staged, b"conflict").unwrap();
    assert!(publish_new(&staged, &final_path).is_err());
    assert_eq!(fs::read(final_path).unwrap(), b"original");
    assert_eq!(fs::read(staged).unwrap(), b"conflict");
}
