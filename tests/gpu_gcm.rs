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

#[test]
#[ignore = "requires a trusted CUDA device"]
fn grouped_combined_preserves_order_and_rejects_tampering() {
    use bpsec_bplib_rust::experimental_combined::{open_cuda_batch, seal_cuda_batch};
    let (bib, cpu) = Software::relay_vectors();
    let gpu = Software::enable_cuda_gcm(Software::relay_vectors().1, 0).unwrap();
    let src = Ipn(10, 0);
    let fixtures = [
        &include_bytes!("fixtures/combined-c-bpnode-custody.cbor")[..],
        &include_bytes!("fixtures/combined-peer.cbor")[..],
    ];
    let plain = open_cuda_batch(&fixtures, &bib, &gpu, src).unwrap();
    assert_eq!(plain.len(), 2);
    for (wire, decoded) in fixtures.iter().zip(plain) {
        assert_eq!(open(wire, &bib, &cpu, src).unwrap(), decoded);
    }
    let inputs: Vec<_> = (0..16)
        .map(|i| {
            Bundle {
                source: src,
                destination: Ipn(50, 1),
                report_to: Some(src),
                creation_time_ms: 1000,
                sequence: i,
                lifetime_ms: 60000,
                payload: &vec![i as u8; 1 + i as usize * 512],
            }
            .encode_with_primary_crc()
        })
        .collect();
    let wires = inputs.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert!(seal_cuda_batch(&[wires[0]; 17], &bib, &gpu, src).is_err());
    let mut sealed = seal_cuda_batch(&wires, &bib, &gpu, src).unwrap();
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 2);
    for (wire, original) in sealed.iter().zip(&inputs) {
        assert_eq!(open(wire, &bib, &cpu, src).unwrap(), *original);
    }
    let group = sealed.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert_eq!(open_cuda_batch(&group, &bib, &gpu, src).unwrap(), inputs);
    assert!(open_cuda_batch(&group, &Software::full_scope_vector(), &gpu, src).is_err());
    assert!(open_cuda_batch(&group, &bib, &gpu, Ipn(20, 0)).is_err());
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 4);
    let pos = sealed[8].len() - 2;
    sealed[8][pos] ^= 1;
    let damaged = sealed.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert!(open_cuda_batch(&damaged, &bib, &gpu, src).is_err());
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 4);
}
