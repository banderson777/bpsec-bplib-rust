// SPDX-License-Identifier: Apache-2.0
//! Unit-level unique-cause vectors. The production function receives every input,
//! including the values that Rust's short-circuit operators need not evaluate.
pub(super) fn observe(name: &str, decision: fn(bool, bool, bool, bool) -> bool, accepted: &[u8]) {
    for mask in 0u8..16 {
        let result = decision(mask & 8 != 0, mask & 4 != 0, mask & 2 != 0, mask & 1 != 0);
        assert_eq!(result, accepted.contains(&mask), "{name} {mask:04b}");
        println!("MCDC {name} {mask:04b} {}", u8::from(result));
    }
}
