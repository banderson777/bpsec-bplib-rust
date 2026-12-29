// SPDX-License-Identifier: Apache-2.0
//! Record each input in declaration order, most significant bit first.
pub(crate) fn observe<const N: usize>(
    name: &str,
    predicate: impl Fn([bool; N]) -> bool,
    expected: &[u8],
) {
    assert!((1..=7).contains(&N));
    for mask in 0u8..(1 << N) {
        let inputs = std::array::from_fn(|i| mask & (1 << (N - 1 - i)) != 0);
        let result = predicate(inputs);
        assert_eq!(result, expected.contains(&mask), "{name} {mask:0N$b}");
        println!("MCDC {name} {mask:0N$b} {}", u8::from(result));
    }
}
