// SPDX-License-Identifier: Apache-2.0
//! Work-conserving, non-preemptive arbitration for a managed LTP link.

/// The low three mask bits indicate waiting data, custody and control FIFOs.
/// Return their index, or 3 for idle. Count consecutive urgent (non-data)
/// and control dispatches separately per physical direction. Limit bypass
/// of data to eight packets and of custody by controls to four.
pub fn select(ready: u32, urgent: u32, controls: u32) -> u32 {
    match ready {
        m if m & 1 != 0 && urgent >= 8 => 0,
        m if m & 2 != 0 && controls >= 4 => 1,
        m if m & 4 != 0 => 2,
        m if m & 2 != 0 => 1,
        m if m & 1 != 0 => 0,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::select;

    // [LTP10] Bound priority bypass under sustained load.
    #[test]
    fn bound_bypass_under_saturation() {
        let (mut high, mut control) = (0, 0);
        let mut sequence = Vec::new();
        for _ in 0..9 {
            let class = select(7, high, control);
            sequence.push(class);
            high = if class == 0 { 0 } else { high + 1 };
            control = if class == 2 { control + 1 } else { 0 };
        }
        assert_eq!(sequence, [2, 2, 2, 2, 1, 2, 2, 2, 0]);
        assert_eq!(select(0, 8, 4), 3);
    }
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod flight_checks {
    use super::*;
    // [T488] Choose the highest ready class for every unsaturated queue mask.
    #[test]
    fn work_conserving_all_ready_masks() {
        for (ready, class) in [3, 0, 1, 1, 2, 2, 2, 2].into_iter().enumerate() {
            assert_eq!(select(ready as u32, 0, 0), class);
        }
    }
}
