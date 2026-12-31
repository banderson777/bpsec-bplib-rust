// SPDX-License-Identifier: Apache-2.0
// Add only to a disposable copy of examples/support/egress.rs after instrumentation.
/// Compare one row below the batch limit with a full pass, before any worker can drain it.
#[test]
fn staged_handoff_pacing_boundary() {
    for count in [7_u8, 8] {
        let input = Store::open(":memory:".as_ref()).unwrap();
        let output = Store::open(":memory:".as_ref()).unwrap();
        for id in 1..=count {
            let frame = [id; 40];
            input.accept(&frame).unwrap();
            input.stage_transit_handoff(&frame).unwrap();
        }
        let (moved, limited) = secure_epp::relay_handoff(&input, &output, true).unwrap();
        assert!(moved);
        assert_eq!(limited, count == 8);
        let delay = handoff_delay(true, moved, limited, Duration::ZERO,
                                  Duration::from_secs(30), Instant::now());
        assert_eq!(delay.is_zero(), limited);
        assert_eq!(output.pending_sequences(0, 9).unwrap().len(), count as usize);
        assert_eq!(secure_epp::relay_handoff(&input, &output, true).unwrap(), (false, false));
    }
}
