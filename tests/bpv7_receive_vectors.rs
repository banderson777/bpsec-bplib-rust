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

/// RFC 9171 permits a CRC-free payload while retaining the primary CRC.
#[test]
fn accepts_crc_free_payload_in_both_data_decoders() {
    let wire = wire(PAYLOAD_WITHOUT_CRC);
    assert_eq!(Bundle::decode(&wire).unwrap().payload, b"DTN");
    assert_eq!(Bundle::decode_legacy_lab(&wire).unwrap().payload, b"DTN");
}

/// Distinct block numbers cannot hide duplicate singleton extension types.
#[test]
fn rejects_duplicate_singletons_at_reception_and_transit() {
    for (kind, data) in [
        (6, vec![0x82, 2, 0x82, 10, 0]),
        (7, vec![0]),
        (10, vec![0x82, 5, 1]),
        (13, vec![0x83, 1, 2, 0x82, 2, 0x82, 10, 0]),
    ] {
        let mut blocks = Vec::new();
        for number in [2, 3] {
            blocks.extend([0x85, kind, number, 0, 0, 0x40 + data.len() as u8]);
            blocks.extend(&data);
        }
        blocks.extend(PAYLOAD_WITHOUT_CRC);
        let frame = wire(&blocks);
        assert_eq!(
            Bundle::decode_legacy_lab(&frame),
            Err("duplicate singleton canonical block")
        );
        assert!(bpsec_bplib_rust::bpsec::prepare_forwarding(&frame, 0, 1).is_err());
    }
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

/// The delivery path must honor an unknown block's delete-bundle flag and
/// validate a custody request even when its extension CRC is absent.
#[test]
fn local_delivery_honors_unknown_block_action_and_validates_custody() {
    for (block, accept) in [
        (vec![0x85, 0x18, 192, 2, 0, 0, 0x41, 0], true),
        (vec![0x85, 0x18, 192, 2, 4, 0, 0x41, 0], false),
        (vec![0x85, 13, 2, 0, 0, 0x41, 0], false),
    ] {
        let w = [&[0x9f][..], PRIMARY, &block, PAYLOAD_WITH_CRC, &[0xff]].concat();
        assert_eq!(Bundle::decode_local_with_custody(&w).is_ok(), accept);
    }
}
