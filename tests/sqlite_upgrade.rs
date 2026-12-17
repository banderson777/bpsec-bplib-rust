//! Cross-version WAL recovery fixture. Run examples/check_sqlite_upgrade.sh from Linux.
use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    custody::{confirms_acceptance_at, decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    host_custody::Store,
};
use std::{env, path::Path};

/// Exercise the storage APIs shared by the published writer and upgraded reader.
#[test]
#[ignore = "requires old writer and new reader; use examples/check_sqlite_upgrade.sh"]
fn existing_custody_database() {
    let dir = env::var_os("BP_TEST_UPGRADE_DIR").unwrap();
    let dir = Path::new(&dir);
    let out = Store::open(&dir.join("out.db")).unwrap();
    let input = Store::open(&dir.join("in.db")).unwrap();
    let transfer = CustodyTransfer {
        admin: Ipn(40, 0),
        sequence_id: 1,
        sequence_number: 7,
    };
    let writing = env::var("BP_TEST_UPGRADE_MODE").unwrap() == "write";
    let epoch_file = dir.join("fixture-clock");
    let base: u64 = if writing {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - 946_684_800_000;
        std::fs::write(&epoch_file, ms.to_string()).unwrap();
        ms
    } else {
        std::fs::read_to_string(epoch_file)
            .unwrap()
            .parse()
            .unwrap()
    };
    let bundle = Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        // This fixture is also compiled against the pre-upgrade writer.
        report_to: Ipn(0, 0).into(),
        creation_time_ms: base,
        sequence: 7,
        lifetime_ms: 3_600_000,
        payload: b"published writer",
    };
    let mut frame = vec![1; 16];
    frame.extend(bundle.encode_with_custody_crc32c(transfer));
    let staged = [2u8; 32];
    let replay = [3u8; 32];
    eprintln!(
        "SQLite {} {}",
        rusqlite::version(),
        env::var("BP_TEST_UPGRADE_MODE").unwrap()
    );
    if writing {
        out.accept(&frame).unwrap();
        assert!(out
            .arm_peer_offer(&frame, "ipn:70.0", base, base + 100)
            .unwrap());
        out.accept(&replay).unwrap();
        out.release_local(&replay).unwrap();
        input.accept(&staged).unwrap();
        input.stage_transit_handoff(&staged).unwrap();
        assert_eq!(out.reserve_bundle_sequence().unwrap(), 1);
        // Exit with both SQLite handles open and committed work in their WALs.
        std::process::exit(0);
    }
    assert_eq!(out.reserve_bundle_sequence().unwrap(), 2);
    assert!(out.oldest_eligible(base + 99, |_| true).unwrap().is_none());
    assert_eq!(
        out.oldest_eligible(base + 100, |_| true).unwrap(),
        Some(frame.clone())
    );
    assert!(out
        .oldest_offered_match("ipn:71.0", |_| true)
        .unwrap()
        .is_none());
    let offer = out
        .oldest_offered_match("ipn:70.0", |_| true)
        .unwrap()
        .unwrap();
    assert_eq!(offer, frame);
    let signal = encode_acceptance(Ipn(70, 0), transfer, base + 101, 9).unwrap();
    let reports = decode_ccs_bundle(&signal, Ipn(70, 0), Ipn(40, 0)).unwrap();
    assert!(confirms_acceptance_at(
        &reports,
        transfer,
        Some(bundle.destination)
    ));
    out.release_local(&offer).unwrap();
    input.flush_report_handoff(&out).unwrap();
    assert_eq!(out.oldest().unwrap().unwrap(), staged);
    out.release_local(&staged).unwrap();
    out.accept(&replay).unwrap();
    for name in ["in.db", "out.db"] {
        let c = rusqlite::Connection::open(dir.join(name)).unwrap();
        assert_eq!(
            c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        for sql in [
            "SELECT count(frame) FROM records",
            "SELECT count(*) FROM custody_offer_peers",
            "SELECT count(*) FROM custody_retry",
            "SELECT count(*) FROM report_handoff",
        ] {
            assert_eq!(c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        }
    }
}
