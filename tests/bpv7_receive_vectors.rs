//! Independent BPv7 wire vectors for the Rust lab decoder.
use bpsec_bplib_rust::bundle::{Bundle, Ipn};

// These CBOR fields are written directly from RFC 9171, without the Rust encoder.
// Primary is CRC-16/X-25. Its fields describe ipn:50.1 from ipn:10.1.
const PRIMARY: &[u8] = &[
    0x89, 7, 0, 1, 0x82, 2, 0x82, 0x18, 50, 1, 0x82, 2, 0x82, 10, 1, 0x82, 2, 0x82, 10, 1, 0x82, 1,
    0, 0x19, 0xea, 0x60, 0x42, 0xeb, 0x3b,
];
const PAYLOAD_WITH_CRC: &[u8] = &[
    0x86, 1, 1, 0, 2, 0x43, 68, 84, 78, 0x44, 0xe3, 0xfb, 0xb0, 0x98,
];
const PAYLOAD_WITHOUT_CRC: &[u8] = &[0x85, 1, 1, 0, 0, 0x43, 68, 84, 78];

/// Assemble the indefinite-length outer array around independently encoded blocks.
fn wire(payload: &[u8]) -> Vec<u8> {
    [&[0x9f][..], PRIMARY, payload, &[0xff]].concat()
}

/// Verify mixed primary/payload CRC types and exact payload delivery to the decoder.
#[test]
fn accepts_crc16_primary_and_crc32c_payload() {
    let wire = wire(PAYLOAD_WITH_CRC);
    let bundle = Bundle::decode_legacy_lab(&wire).unwrap();
    assert_eq!(bundle.destination, Ipn(50, 1));
    assert_eq!(bundle.source, Ipn(10, 1));
    assert_eq!(bundle.payload, b"DTN");
}

/// Record the current interoperability limit for a valid CRC-free canonical block.
#[test]
fn crc_free_payload_exposes_legacy_profile_limit() {
    let wire = wire(PAYLOAD_WITHOUT_CRC);
    assert_eq!(Bundle::decode(&wire).unwrap().payload, b"DTN");
    assert_eq!(
        Bundle::decode_legacy_lab(&wire).err().unwrap(),
        "legacy lab payload block requires a CRC"
    );
}

/// Packed and explicit allocator fields must decode to one routing identity.
#[test]
fn normalizes_ipn_allocator_encodings() {
    let packed = [0x82, 2, 0x82, 0x1b, 0, 0, 0, 7, 0, 0, 0, 50, 1];
    let explicit = [0x82, 2, 0x83, 7, 0x18, 50, 1];
    let overflow = [0x82, 2, 0x83, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0, 50, 1];
    let frame = |destination: &[u8], crc: [u8; 2]| {
        // Independent X-25 primary CRCs for the literal wire forms below.
        [
            &[0x9f, 0x89, 7, 0, 1][..],
            destination,
            &[0x82, 2, 0x82, 10, 1, 0x82, 2, 0x82, 10, 1, 0x82, 1, 0, 10],
            &[0x42],
            &crc,
            PAYLOAD_WITHOUT_CRC,
            &[0xff],
        ]
        .concat()
    };
    for (form, crc) in [(&packed[..], [125, 135]), (&explicit[..], [159, 220])] {
        let wire = frame(form, crc);
        let bundle = Bundle::decode(&wire).unwrap();
        assert_eq!(bundle.destination, Ipn::from_parts(7, 50, 1));
        assert_eq!(bundle.destination.parts(), (7, 50, 1));
    }
    assert!(Bundle::decode(&frame(&overflow, [0; 2])).is_err());
}
