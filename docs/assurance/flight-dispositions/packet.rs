// SPDX-License-Identifier: Apache-2.0
// Each process runs one case. Only the named fixture enables either hook.
static UC_CLOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static UC_HANDOFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Check the exact copied guards on safe scalar values without calling the FFI.
#[test]
fn uc76_array_guards() {
    let payload = [0u8; 1];
    let valid = SourceAdu {
        data: payload.as_ptr(),
        len: 1,
    };
    let reject = |records: *const SourceAdu, count: usize| UC_GROUP;
    let skip = |adu: &SourceAdu| UC_ADU;
    assert!(reliable());
    assert!(!reject(&valid, 1));
    assert!(reject(std::ptr::null(), 1));
    assert!(reject(&valid, 0));
    assert!(reject(&valid, 65));
    assert!(!skip(&valid));
    assert!(skip(&SourceAdu {
        data: std::ptr::null(),
        len: 1
    }));
    assert!(skip(&SourceAdu {
        data: payload.as_ptr(),
        len: 0
    }));
}

/// A non-relay has no positive handoff interval, even when waiting is supported.
#[test]
fn uc76_role() {
    assert_eq!(handoff_interval(false).unwrap(), Duration::ZERO);
    assert_eq!(release_wait_for(false, true).unwrap(), Duration::ZERO);
    let relay = handoff_interval(true).unwrap();
    assert_eq!(
        release_wait_for(true, true).unwrap().is_zero(),
        relay.is_zero()
    );
}

/// Repeat the real staging transaction on a fresh queue with identical frames,
/// wires, peer and deadlines. Do not modify the outduct when its contact is closed.
fn uc_stage(
    group: &[(&[u8], &[u8])],
    peer: &str,
    armed: u64,
    due: u64,
    left: Option<Duration>,
) -> Option<bool> {
    let wait = left.filter(|d| !d.is_zero())?;
    let copy = Store::open(Path::new(":memory:")).unwrap();
    copy.enable_ltp_staging().unwrap();
    for (f, _) in group {
        copy.accept(f).unwrap();
    }
    let staged = copy.stage_ltp(group, peer, armed, due, wait).unwrap();
    assert_eq!(group.len(), 2);
    for (f, w) in group {
        assert_eq!(copy.staged_ltp_pending(f, peer, w, due).unwrap(), staged);
    }
    Some(staged)
}

/// Close after image preparation but before staging. A blocked group retains
/// both frames with no pinned image. The open control transmits both in order.
#[test]
fn uc76_staging() {
    let closed = env::var("UC_CASE").unwrap() == "closed";
    let now = 70000;
    UC_NOW.store(now, Ordering::Release);
    UC_CLOSE.store(closed, Ordering::Release);
    let p = Plan::read().unwrap();
    let db = Store::open(Path::new(":memory:")).unwrap();
    db.enable_ltp_staging().unwrap();
    let mut frames = Vec::new();
    for i in 1..=2 {
        let b = Bundle {
            source: p.source,
            destination: p.dest,
            report_to: Some(Ipn(0, 0)),
            creation_time_ms: now - 1000,
            sequence: i,
            lifetime_ms: 60000,
            payload: b"staging",
        };
        let f = incoming_frame(&b.encode_with_custody_crc32c(CustodyTransfer {
            admin: p.local,
            sequence_id: 1,
            sequence_number: i,
        }));
        db.accept(&f).unwrap();
        assert!(db.protected_retry(&f).unwrap().is_none());
        frames.push(f);
    }
    let dispatched = Dispatches::default();
    let key = bpsec_crypto::SoftwareCryptoProvider::lab_vector();
    let burst = SourceBurst {
        plan: &p,
        store: &db,
        dispatched: &dispatched,
        secret: &key,
        retry: 1000,
    };
    let mut sent = 0;
    let count = burst
        .send(now, 2, None, |_, entry| {
            assert_eq!(entry.0, frames[sent][..16]);
            dispatched.0.lock().unwrap().push(entry);
            sent += 1;
            Ok(None)
        })
        .unwrap();
    assert_eq!(sent, count);
    assert_eq!(count, if closed { 0 } else { 2 });
    assert_eq!(contact_open(PRIMARY_CONTACT), !closed);
    for f in frames {
        assert!(db.is_pending(&f).unwrap());
        assert_eq!(db.protected_retry(&f).unwrap().is_some(), !closed);
    }
}

/// Recreate an earlier receive timestamp in a private, single-row test store.
fn uc_receipt(path: &str, frame: &[u8], received: u64) -> Store {
    let store = Store::open(Path::new(path)).unwrap();
    store.accept(frame).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    assert_eq!(
        db.execute("UPDATE receipt_times SET dtn_ms=?", [received])
            .unwrap(),
        1
    );
    assert_eq!(store.receipt_time_ms(frame).unwrap(), Some(received));
    store
}

/// Interleave a replay of a delayed handoff between image preparation and writer entry.
/// The store itself takes the minimum of the two original receipt timestamps.
fn uc_delayed_handoff(out: &Store, frame: &[u8]) {
    let inbox = Store::open(Path::new("inbox.db")).unwrap();
    assert_eq!(out.receipt_time_ms(frame).unwrap(), Some(70000));
    assert!(relay_handoff(&inbox, out, false).unwrap().0);
    assert_eq!(out.receipt_time_ms(frame).unwrap(), Some(68000));
    assert!(out.is_pending(frame).unwrap());
}

/// Evaluate expiry on an independent store using the original frame and recovered age.
fn uc_expiry(out: &Store, frame: &[u8], now: u64) -> Option<bool> {
    let received = out.receipt_time_ms(frame).unwrap().unwrap();
    let replica = uc_receipt("replica.db", frame, received);
    let expired = discard_expired(&replica, frame, now, None, None).unwrap();
    assert_eq!(replica.is_pending(frame).unwrap(), !expired);
    Some(expired)
}

/// Observe the elapsed-time decision when an older handoff changes the age baseline.
/// The callback only counts offers. No relay traffic leaves this isolated process.
#[test]
fn uc76_expiry() {
    let case = env::var("UC_CASE").unwrap();
    let delayed = case != "stable";
    let at = if case == "later" { 70001 } else { 70000 };
    UC_NOW.store(at, Ordering::Release);
    let plan = Plan::read().unwrap();
    let data = Bundle {
        source: plan.source,
        destination: plan.dest,
        report_to: Some(Ipn(0, 0)),
        creation_time_ms: 0,
        sequence: 2,
        lifetime_ms: 1000,
        payload: b"clockless",
    };
    let mut wire = data.encode_with_custody_crc32c(CustodyTransfer {
        admin: plan.local,
        sequence_id: 1,
        sequence_number: 1,
    });
    let pos = wire.windows(3).position(|w| w == [0x86, 13, 2]).unwrap();
    wire.splice(pos..pos, [0x85, 7, 3, 0, 0, 0x41, 13]);
    let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
    let protected = bpsec::protect(&key, &wire).unwrap();
    let frame = incoming_frame(&protected);
    let output = uc_receipt("outbox.db", &frame, 70000);
    if delayed {
        let inbox = uc_receipt("inbox.db", &frame, 68000);
        inbox.stage_transit_handoff(&frame).unwrap();
        UC_HANDOFF.store(true, Ordering::Release);
    }
    let mut sent = 0;
    let outcome = offer(
        &output,
        |_| {
            sent += 1;
            Ok(())
        },
        &plan,
        None,
        70000,
        1000,
        None,
    )
    .unwrap();
    assert_eq!(sent, usize::from(outcome));
    assert_eq!(output.is_pending(&frame).unwrap(), outcome);
    assert_eq!(
        output.receipt_time_ms(&frame).unwrap(),
        Some(if delayed { 68000 } else { 70000 })
    );
    let recovered = transit_metadata(&frame[16..]).unwrap();
    let expired = matches!(
        lifetime(&output, &frame, &recovered, at).unwrap(),
        Lifetime::Expired
    );
    assert_eq!(expired, delayed);
    // Record the pinned behavior explicitly. This characterizes the stale-age
    // window and is not an acceptance criterion for a future flight release.
    assert_eq!(outcome, case != "later");
    println!("age_case={case} expired={expired} offered={outcome}");
}
