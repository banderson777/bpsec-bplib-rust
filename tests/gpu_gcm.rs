//! Use fixture producers that do not share the GPU implementation.
#![cfg(feature = "gpu-gcm")]

use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    experimental_combined::{open, seal},
};
use bpsec_crypto::SoftwareCryptoProvider as Software;

// Verify combined protection against the C and Python fixtures and the CPU round trip.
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

// Check that grouped protection preserves order and rejects tampering.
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

// Supplemental accelerator qualification.
#[cfg(feature = "gpu")]
#[test]
#[ignore = "requires a trusted CUDA device"]
fn accelerator_batch_limits_preserve_scalar_results() {
    use bpsec_bplib_rust::{bundle::batch::X25Batch, experimental_combined::seal_cuda_batch};
    use bpsec_crypto::CudaCiphertext;
    let (bib, cpu) = Software::relay_vectors();
    let gpu = Software::enable_cuda_gcm(Software::relay_vectors().1, 0).unwrap();
    assert!(Software::cuda_gcm_targets(&cpu).is_err());
    let src = Ipn(10, 0);
    let data = vec![0; 10 * 1024 * 1024 + 1];
    let small = b"x".as_slice();
    for inputs in [
        vec![],
        vec![small; 17],
        vec![data.as_slice()],
        vec![&data[..9 * 1024 * 1024]; 4],
    ] {
        assert_eq!(
            seal_cuda_batch(&inputs, &bib, &gpu, src).unwrap_err(),
            "invalid combined CUDA group"
        );
    }
    for n in [0, 33] {
        assert_eq!(
            Software::seal_cuda_batch(&gpu, &vec![(small, small); n]).err(),
            Some("invalid GCM target count")
        );
        let invalid: Vec<_> = (0..n)
            .map(|_| CudaCiphertext {
                aad: small,
                iv: &[0; 12],
                data: small,
                tag: &[0; 16],
            })
            .collect();
        assert_eq!(
            Software::open_cuda_batch(&gpu, &invalid).err(),
            Some("invalid GCM target count")
        );
    }
    assert_eq!(Software::cuda_gcm_targets(&gpu).unwrap(), 0);
    let packets = |n: usize, size: usize| {
        (0..n)
            .map(|i| Bundle {
                source: src,
                destination: Ipn(50, 1),
                report_to: Some(src),
                creation_time_ms: 10,
                sequence: i as u64,
                lifetime_ms: 60000,
                payload: &data[..size],
            })
            .collect::<Vec<_>>()
    };
    let mut codec = X25Batch::automatic();
    assert!(codec.decode_batch(&[]).unwrap().is_empty());
    assert!(codec.decode_batch(&vec![vec![]; 65537]).is_err());
    for (n, size) in [(65537, 4), (8192, 32), (2, 512), (4, 9 * 1024 * 1024)] {
        let entries = packets(n, size);
        let wires = codec.encode(&entries);
        assert!(!codec.used_cuda());
        assert_eq!(codec.decode_batch(&wires).unwrap(), entries);
        assert!(!codec.used_cuda());
    }
    let entries = packets(2, 1024 * 1024);
    let wires = codec.encode(&entries);
    assert!(codec.used_cuda());
    assert_eq!(codec.decode_batch(&wires).unwrap(), entries);
    assert!(codec.used_cuda());
}
