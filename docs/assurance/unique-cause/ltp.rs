// SPDX-License-Identifier: Apache-2.0
/// Field four is a claim count only for reports, never red data.
#[test]
fn uc74_report_field_selector() {
    for kind in [REPORT, RED] {
        let data = [1u8, 0, 0, 1, 0];
        let mut tail = data.as_slice();
        assert_eq!(content_size(kind, &mut tail), Some(0));
        assert!(tail.is_empty());
    }
}

/// An ordinary report has no prior half. A split report recognizes its own predecessor.
#[test]
fn uc74_report_predecessor() {
    let mut r = Receipt {
        checkpoint: 1, trigger: 0, extent: 0..1, serial: 9, packet: vec![],
        sent: Instant::now(), remaining: 1, awaiting: 1, second: None, final_cp: false,
    };
    assert!(!r.previous_part(8));
    r.second = Some(vec![1]);
    assert!(r.previous_part(8));
    assert!(!r.previous_part(7));
    let mut block = Block::new("127.0.0.1:31000".parse().unwrap(), 4);
    block.reply = Some(r);
    for (trigger, allowed) in [(0, true), (7, false), (8, true), (9, true)] {
        let incoming = RedData {kind: DATA, extent: 0..1, cp: 0, trigger, bytes: &[0]};
        assert_eq!(block.allows_new_segment(&incoming), allowed);
    }
}
