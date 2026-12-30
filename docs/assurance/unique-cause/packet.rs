// SPDX-License-Identifier: Apache-2.0
/// Change only the version bits of a complete, four-byte EPP header.
#[test]
fn uc74_packet_version() {
    let mut packet = [0xf2, 0, 0, 5, 42];
    assert_eq!(decapsulate(&packet, Protocol::Bundle).unwrap(), Some(&packet[4..]));
    packet[0] ^= 0x20;
    assert!(decapsulate(&packet, Protocol::Bundle).is_err());
}
