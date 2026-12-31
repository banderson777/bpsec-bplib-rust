// SPDX-License-Identifier: Apache-2.0
// Exactly one complete worker turn per launch, including early continue paths.
static UC_TURNS: AtomicU32 = AtomicU32::new(0);

/// Join the actual owner after a bounded turn on an idle, bound loopback socket.
#[test]
fn uc75_induct() {
    let p = Plan::read().unwrap();
    let mask = env::var("UC_CASE")
        .unwrap()
        .chars()
        .last()
        .unwrap()
        .to_digit(10)
        .unwrap();
    UC_TIME.store(70000, Ordering::Release);
    OPEN_CONTACTS.store(mask, Ordering::Release);
    let rx = ltp::Receiver::bind(
        "127.0.0.1:0".parse().unwrap(),
        std::net::Ipv4Addr::LOCALHOST,
        1,
    )
    .unwrap();
    let path = (
        Inbound::Reliable(Box::new(rx)),
        bpsec_crypto::SoftwareCryptoProvider::lab_vector(),
        Store::open(Path::new(":memory:")).unwrap(),
    );
    let mut workers = Workers::default();
    start_induct(&mut workers, p, Duration::from_millis(1), None, Some(path)).unwrap();
    let (_stop, handle) = workers.threads.pop().unwrap();
    handle.join().unwrap();
    assert_eq!(UC_TURNS.load(Ordering::SeqCst), 2);
    assert_eq!(OPEN_CONTACTS.load(Ordering::Acquire), mask);
}

/// Hold both staged images constant. Change one revalidation input after launch one.
#[test]
fn uc75_burst() {
    let p = Plan::read().unwrap();
    let case = env::var("UC_CASE").unwrap();
    let now = 70000;
    UC_TIME.store(now, Ordering::Release);
    let store = Store::open(Path::new(":memory:")).unwrap();
    store.enable_ltp_staging().unwrap();
    let mut frames = Vec::new();
    for i in 1..=2 {
        let ct = CustodyTransfer {
            admin: if case == "admin" { Ipn(11, 0) } else { p.local },
            sequence_id: 1,
            sequence_number: i,
        };
        let b = Bundle {
            source: if case == "source" {
                Ipn(11, 1)
            } else {
                p.source
            },
            destination: p.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now - 1000,
            sequence: i,
            lifetime_ms: 60000,
            payload: b"flight",
        };
        let f = incoming_frame(&b.encode_with_custody_crc32c(ct));
        store.accept(&f).unwrap();
        frames.push(f);
    }
    let dispatched = Dispatches::default();
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let burst = SourceBurst {
        plan: &p,
        store: &store,
        dispatched: &dispatched,
        secret: &key,
        retry: 1000,
    };
    if case == "blackout" {
        RustBpNode_SetSchedule(now, now + 1, 0, 0);
        UC_STEP.store(true, Ordering::Release);
    }
    let mut sent = 0;
    let count = burst
        .send(now, 2, None, |_, entry| {
            assert_eq!(entry.0, frames[sent][..16]);
            dispatched.0.lock().unwrap().push(entry);
            sent += 1;
            if sent == 1 {
                match case.as_str() {
                    "retired" => {
                        store.release_local(&frames[1])?;
                    }
                    "closed" => OPEN_CONTACTS.store(0, Ordering::Release),
                    "due" => UC_TIME.store(now + 1000, Ordering::Release),
                    "before" => UC_TIME.store(now + 999, Ordering::Release),
                    _ => {}
                }
            }
            Ok(None)
        })
        .unwrap();
    assert_eq!(sent, count);
    assert_eq!(
        count,
        match case.as_str() {
            "admin" | "source" | "blackout" => 0,
            "before" => 2,
            _ => 1,
        }
    );
    if case == "blackout" {
        assert!(!contact_open(PRIMARY_CONTACT));
        assert!(store.protected_retry(&frames[0]).unwrap().is_none());
    }
    assert!(store.is_pending(&frames[0]).unwrap());
    assert_eq!(store.is_pending(&frames[1]).unwrap(), case != "retired");
}

/// Check release pairing eligibility with and without a relay handoff interval.
#[test]
fn uc75_handoff() {
    assert_eq!(release_wait_for(false, true).unwrap(), Duration::ZERO);
    assert_eq!(
        release_wait_for(true, true).unwrap(),
        Duration::from_micros(500)
    );
}

/// Test a fixed tick, inclusive expiry and the first expired tick after a writer wait.
#[test]
fn uc75_refresh() {
    let plan = Plan::read().unwrap();
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let now = 70000;
    for delta in [0, 1, 2] {
        UC_TIME.store(now + delta, Ordering::Release);
        let store = Store::open(Path::new(":memory:")).unwrap();
        let b = Bundle {
            source: plan.source,
            destination: plan.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now - 999,
            sequence: 1,
            lifetime_ms: 1000,
            payload: b"flight",
        };
        let f = incoming_frame(&b.encode_with_custody_crc32c(CustodyTransfer {
            admin: plan.local,
            sequence_id: 1,
            sequence_number: 1,
        }));
        store.accept(&f).unwrap();
        let mut sent = 0;
        let result = offer(
            &store,
            |_| {
                sent += 1;
                Ok(())
            },
            &plan,
            Some(&key),
            now,
            1000,
            None,
        )
        .unwrap();
        assert_eq!(result, delta <= 1);
        assert_eq!(sent, usize::from(delta <= 1));
        assert_eq!(store.is_pending(&f).unwrap(), delta <= 1);
    }
}
