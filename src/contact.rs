//! Byte-weighted shared contact for science, suit forwarding and commands.
//! A single owner calls select once for each serialized datagram. Delayed
//! packets do not hold the transmitter. Weights apply to both directions.

/// Virtual service debt in class order. Start each contact at zero.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct Service(pub [u64; 3]);

/// All datagram costs include IP and UDP overhead. A zero head is idle.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Heads(pub [u32; 3]);

/// Relative priorities plus a minimum command percentage under saturation.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub weights: [u32; 3],
    pub reserve: u32,
}

impl Service {
    /// Choose one nonempty queue and charge its actual byte cost. Unused
    /// capacity is immediately available to other queues. An idle class
    /// never banks credit and still pays debt from a recent transmission.
    pub fn select(&mut self, heads: Heads, policy: Policy) -> Result<Option<usize>, &'static str> {
        let w = policy.weights;
        if policy.reserve > 95
            || w.iter().any(|n| !(1..=100).contains(n))
            || heads.0.iter().any(|&n| n > 65535)
        {
            return Err("invalid shared contact");
        }
        let sum: u32 = w.iter().sum();
        let weight = |i: usize| {
            w[i] * (100 - policy.reserve) + if i == 2 { sum * policy.reserve } else { 0 }
        };
        let Some(i) = (0..3)
            .filter(|&j| heads.0[j] > 0)
            .min_by_key(|&j| (self.0[j], std::cmp::Reverse(weight(j))))
        else {
            return Ok(None);
        };
        let floor = self.0[i];
        for value in &mut self.0 {
            *value = value.saturating_sub(floor);
        }
        self.0[i] = (u64::from(heads.0[i]) << 32) / u64::from(weight(i));
        Ok(Some(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [OPS01] Respect weighted capacity and reserved bytes.
    #[test]
    fn weighted_bytes_reservation_and_borrowing() {
        let mut state = Service::default();
        let mut policy = Policy {
            weights: [1, 2, 1],
            reserve: 20,
        };
        let heads = Heads([1052, 532, 96]);
        let mut served = [0u64; 3];
        assert_eq!(state.select(Heads([0; 3]), policy), Ok(None));
        for _ in 0..50000 {
            let i = state.select(heads, policy).unwrap().unwrap();
            served[i] += u64::from(heads.0[i]);
        }
        assert!(served[1].abs_diff(2 * served[0]) < 4096);
        assert!(served[2].abs_diff(served[1]) < 4096);
        for _ in 0..128 {
            assert_eq!(state.select(Heads([0, 512, 0]), policy), Ok(Some(1)));
        }
        assert_eq!(state.select(Heads([1024, 0, 128]), policy), Ok(Some(2)));
        policy.reserve = 100;
        assert!(state.select(heads, policy).is_err());
    }
}

// [T360] Reject invalid dispatch without charging service debt.
#[test]
fn invalid_dispatch_preserves_service_debt() {
    let mut service = Service([4, 5, 6]);
    let policy = Policy {
        weights: [1, 100, 1],
        reserve: 95,
    };
    let h = Heads([65535, 0, 0]);
    for (heads, p) in [
        (
            h,
            Policy {
                reserve: 96,
                ..policy
            },
        ),
        (
            h,
            Policy {
                weights: [1, 0, 1],
                ..policy
            },
        ),
        (Heads([65536, 0, 0]), policy),
    ] {
        assert!(service.select(heads, p).is_err());
        assert_eq!(service.0, [4, 5, 6]);
    }
    assert_eq!(service.select(h, policy), Ok(Some(0)));
}
