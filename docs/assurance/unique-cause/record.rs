// SPDX-License-Identifier: Apache-2.0
/// Hold the magic constant while crossing the minimum persisted length.
/// A record with an invalid body must still fail at the next validator.
#[test]
fn uc74_store_record_length() {
    let mut record = vec![0; HEADER];
    record[..4].copy_from_slice(b"RLY1");
    assert_eq!(decode_record(&record).err().unwrap().to_string(), "invalid relay record header or length");
    record.push(0);
    assert_ne!(decode_record(&record).err().unwrap().to_string(), "invalid relay record header or length");
}
