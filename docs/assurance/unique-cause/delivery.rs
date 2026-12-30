// SPDX-License-Identifier: Apache-2.0
/// A zero-item request fails before directory lookup. A valid unique ID advances
/// to the directory check. No publication can occur through the empty path.
#[test]
fn uc74_publication_cardinality() {
    let dir = Path::new("");
    let error = publish(dir, &[]).unwrap_err();
    assert_eq!(error.kind(), conflict().kind());
    assert_eq!(publish(dir, &[(7, b"a")]).unwrap_err().kind(), io::ErrorKind::NotFound);
}
