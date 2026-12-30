// SPDX-License-Identifier: Apache-2.0
/// Hold the extension type constant. A reserved number fails before the body,
/// while a free number proceeds to reject the missing body.
#[test]
fn uc74_reserved_number() {
    let duplicate = "duplicate or invalid combined extension block number";
    for n in [1, 8] {
        let bytes = [0x86, 7, n];
        let mut data = bytes.as_slice();
        let err = skip_lab_extensions(&mut data, 3, None).unwrap_err();
        assert_eq!(err == duplicate, n == 1);
    }
}
