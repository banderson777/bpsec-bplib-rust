//! Disk control for one queued transit hop, using the measured node's
//! storage settings. Calls stop before the outbox consumer begins.
//! The replay script substitutes the original single-row API for the baseline.
use bpsec_bplib_rust::host_custody::Store;
use std::{path::Path, time::Instant};

/// Create a unique fixed-size subject with a 16-byte store identity.
fn subject(id: u128) -> Vec<u8> {
    let mut frame = vec![42; 8320];
    frame[..16].copy_from_slice(&id.to_be_bytes());
    frame
}

/// Time only the inbox-to-outbox copy. Check FIFO order and content after
/// the timed region so a fast partial drain cannot count as a success.
#[test]
fn drain_backlog() {
    let root = std::env::var_os("HANDOFF_WORK").unwrap();
    let input = Store::open(&Path::new(&root).join("input.db")).unwrap();
    let output = Store::open(&Path::new(&root).join("output.db")).unwrap();
    const N: usize = 192;
    for i in 0..N {
        let frame = subject(i as u128);
        input.accept(&frame).unwrap();
        input.stage_transit_handoff(&frame).unwrap();
    }
    let mut batches = 0;
    let mut count = 0;
    let mut per_item = Vec::new();
    let started = Instant::now();
    while count < N {
        let call = Instant::now();
        let copied = input.flush_ready_handoffs(&output).unwrap();
        assert!(copied > 0);
        let elapsed = call.elapsed().as_micros();
        per_item.extend(std::iter::repeat_n(elapsed, copied));
        batches += 1;
        count += copied;
    }
    let us = started.elapsed().as_micros();
    assert_eq!(count, N);
    assert!(!input.try_flush_report_handoff(&output).unwrap());
    for i in 0..N {
        let frame = subject(i as u128);
        assert_eq!(output.oldest().unwrap().unwrap(), frame);
        assert_eq!(
            output.receipt_time_ms(&frame).unwrap(),
            input.receipt_time_ms(&frame).unwrap()
        );
        output.release_local(&frame).unwrap();
    }
    assert!(output.oldest().unwrap().is_none());
    per_item.sort_unstable();
    println!(
        "HANDOFF {N},{batches},{us},{}",
        per_item[(95 * N).div_ceil(100) - 1]
    );
}
