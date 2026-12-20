//! Use fixture producers that do not share the GPU implementation.
#![cfg(feature = "gpu-gcm")]

use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    experimental_combined::{open, seal},
};
use bpsec_crypto::SoftwareCryptoProvider as Software;

#[test]
#[ignore = "requires a trusted CUDA device"]
fn combined_c_and_python_fixtures_and_cpu_roundtrip() {
    let (bib, cpu) = Software::relay_vectors();
    let gpu = Software::enable_cuda_gcm(Software::relay_vectors().1, 0).unwrap();
    let source = Ipn(10, 0);
    for (wire, expected) in [
        (
            &include_bytes!("fixtures/combined-c-bpnode-custody.cbor")[..],
            &b"combined custody restart fixture"[..],
        ),
        (
            &include_bytes!("fixtures/combined-peer.cbor")[..],
            &b"native cFE full-scope payload BIB"[..],
        ),
    ] {
        let before = Software::cuda_gcm_launches(&gpu).unwrap();
        let plain = open(wire, &bib, &gpu, source).unwrap();
        assert_eq!(plain, open(wire, &bib, &cpu, source).unwrap());
        assert_eq!(Bundle::decode(&plain).unwrap().payload, expected);
        assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), before + 2);
        assert!(open(wire, &bib, &gpu, Ipn(20, 0)).is_err());
        assert!(open(wire, &Software::full_scope_vector(), &gpu, source).is_err());
        let mut tampered = wire.to_vec();
        tampered[wire.len() - 2] ^= 1;
        assert!(open(&tampered, &bib, &gpu, source).is_err());
    }
    let plain = Bundle {
        source,
        destination: Ipn(50, 1),
        report_to: Some(source),
        creation_time_ms: 1000,
        sequence: 42,
        lifetime_ms: 60000,
        payload: &[0x6a; 4136],
    }
    .encode_with_primary_crc();
    for (sender, receiver) in [(&cpu, &gpu), (&gpu, &cpu)] {
        let sealed = seal(&plain, &bib, sender, source).unwrap();
        assert_eq!(open(&sealed, &bib, receiver, source).unwrap(), plain);
    }
}
