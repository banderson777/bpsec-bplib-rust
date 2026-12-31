// SPDX-License-Identifier: Apache-2.0
// The host clock remains available when the isolated case does not specify a time.
static UC_TIME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Use one fixed source and destination across expiry and custody checks.
fn uc_bundle(time: u64) -> Bundle<'static> {
    Bundle {
        source: Ipn(10, 1),
        destination: Ipn(50, 1),
        report_to: Some(Ipn(0, 0)),
        creation_time_ms: time,
        sequence: 1,
        lifetime_ms: 60000,
        payload: b"flight",
    }
}

/// Check clockless delivery and time-based retirement with and without a route.
#[test]
fn uc75_clock() {
    UC_TIME.store(70000, Ordering::Release);
    for stamp in [0, 69000] {
        let wire = uc_bundle(stamp).encode_with_crc32c();
        assert_eq!(check_local_delivery(&wire, "ipn:50.0").is_ok(), stamp != 0);
    }
    let route = "ipn:70.0 127.0.0.1:4570 send 50";
    let graph =
        format!("cgr 40\n{route}\nlink 40 70 0 90000 10000000 0\nlink 70 50 0 90000 10000000 0");
    for (config, retire) in [
        (route, false),
        ("ipn:70.0 127.0.0.1:4570 send 51", true),
        (&graph, true),
    ] {
        let plan = native_routes::Routes::parse(config).unwrap();
        for (stamp, expired) in [(9999, true), (10000, false)] {
            let store = Store::open(std::path::Path::new(":memory:")).unwrap();
            let f = incoming_frame(&uc_bundle(stamp).encode_with_crc32c());
            store.accept(&f).unwrap();
            expire_unrouted(&store, &plan, 70000, None, &mut ExpiryScan::default()).unwrap();
            assert_eq!(store.is_pending(&f).unwrap(), !(retire && expired));
        }
    }
}

/// Independently vary first-hop visibility, transmitter readiness and the command mask.
#[test]
fn uc75_contacts() {
    let plan=native_routes::Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4570 send 50\nlink 40 70 1000 2000 10000000 0\nlink 70 50 1000 3000 10000000 0").unwrap();
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let f = incoming_frame(&uc_bundle(900).encode_with_crc32c());
    store.accept(&f).unwrap();
    let (sender, rx) = mpsc::sync_channel(1);
    let slots = [DispatchSlot {
        sender,
        ready: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }];
    for (at, ready, mask, visits) in [
        (999, false, 1, 0),
        (1000, false, 1, 0),
        (1000, true, 0, 0),
        (1000, true, 1, 1),
    ] {
        UC_TIME.store(at, Ordering::Release);
        OPEN_CONTACTS.store(mask, Ordering::Release);
        slots[0].ready.store(ready, Ordering::Release);
        assert_eq!(
            dispatch_graph(&store, &plan, at, None, &slots, 1).unwrap(),
            visits
        );
        assert_eq!(rx.try_recv().is_ok(), visits == 1);
        assert!(store.is_pending(&f).unwrap());
    }
}

/// Reject custody loops and identity mismatches before authorizing the duplex response.
#[test]
fn uc75_custody() {
    use bpsec_bplib_rust::{bpsec::protect, custody::CustodyTransfer};
    let mode = std::env::var("UC_CASE").unwrap();
    UC_TIME.store(70000, Ordering::Release);
    let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
    let admin = if mode == "zero" { 0 } else { 10 };
    let plain = uc_bundle(69000).encode_with_custody_crc32c(CustodyTransfer {
        admin: Ipn(admin, 0),
        sequence_id: 7,
        sequence_number: 1,
    });
    let store = Store::open(std::path::Path::new(":memory:")).unwrap();
    let mut reply = None;
    if matches!(mode.as_str(), "local" | "other" | "zero") {
        let wire = protect(&key, &plain).unwrap();
        let peer = match mode.as_str() {
            "zero" => "ipn:0.0",
            "other" => "ipn:11.0",
            _ => "ipn:10.0",
        };
        let r = admit_tcpcl_wire(
            &store,
            &wire,
            Some(&key),
            None,
            "ipn:50.0",
            peer,
            &mut reply,
        );
        assert_eq!(r.is_ok(), mode == "local", "{r:?}");
        assert_eq!(reply.is_some(), mode == "local");
    } else {
        let local = if mode == "self" {
            "ipn:50.0"
        } else {
            "ipn:20.0"
        };
        let peer = if mode == "loop" {
            "ipn:50.0"
        } else {
            "ipn:10.0"
        };
        let wire = protect(&key, &plain).unwrap();
        let r = admit_transit(&store, &wire, 50, local, peer, &mut reply);
        if matches!(mode.as_str(), "self" | "loop") {
            assert!(r
                .unwrap_err()
                .to_string()
                .contains("invalid transit custody return route"));
            assert!(store.oldest().unwrap().is_none());
        } else if mode == "off" {
            assert!(r
                .unwrap_err()
                .to_string()
                .contains("requires the protected profile"));
            assert!(store.oldest().unwrap().is_none());
        } else {
            assert!(r.is_ok(), "{r:?}");
        }
        assert_eq!(reply.is_some(), mode == "transit");
    }
}

/// A downstream-only peer cannot inject ordinary data on the custody return contact.
#[test]
fn uc75_tcpcl() {
    use bpsec_bplib_rust::flight_ingress::admit;
    let mode = std::env::var("UC_CASE").unwrap();
    let out = Store::open(std::path::Path::new(":memory:")).unwrap();
    let bundle = uc_bundle(dtn_now_ms().unwrap());
    admit(&out, &bundle).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reject = mode == "downstream";
    let server = std::thread::spawn(move || {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let expected = if reject { "ipn:11.0" } else { "ipn:10.0" };
        let limits = passive_limits(
            1,
            Duration::from_secs(2),
            None,
            Some(if mode == "long" { 4000 } else { 2000 }),
        )
        .unwrap();
        let r = receive_tcpcl_with_limit(
            &store,
            socket,
            "ipn:50.0",
            expected,
            None,
            None,
            65536,
            limits,
            |_, _| {},
        );
        assert_eq!(r.is_err(), reject, "{r:?}");
        assert_eq!(store.oldest().unwrap().is_none(), reject);
    });
    let r = forward_tcpcl(&out, address, "ipn:10.0", "ipn:50.0", None);
    server.join().unwrap();
    assert_eq!(r.is_err(), reject, "{r:?}");
    assert_eq!(out.oldest().unwrap().is_some(), reject);
}
/// Exercise the public Rust setter directly, including a reversed window.
/// The malformed input is a robustness test outside validated cFE plans.
#[test]
fn uc75_window() {
    UC_TIME.store(70000, Ordering::Release);
    for (start, end, open) in [
        (0, 0, true),
        (1, 0, false),
        (70000, 70001, true),
        (69999, 70000, false),
    ] {
        RustBpNode_SetSchedule(start, end, 0, 0);
        assert_eq!(contact_open(PRIMARY_CONTACT), open);
    }
}
/// Advance the clock after one read only in the pre-staging blackout case.
static UC_STEP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
