//! Explicit hardware checks. Run with --features gpu-gcm -- --ignored.
#![cfg(feature = "gpu-gcm")]
use bpsec_crypto::{SoftwareCryptoProvider as Software, Usage};

// Check that GCM matches OpenSSL and rejects before launch.
#[test]
#[ignore = "requires a trusted CUDA device"]
fn gcm_matches_openssl_and_rejects_before_launch() {
    let mut path = std::env::temp_dir();
    path.push(format!("bpsec-public-gcm-{}.key", std::process::id()));
    use std::io::Write;
    let mut file = std::fs::File::create_new(&path).unwrap();
    file.write_all(&[0; 32]).unwrap();
    drop(file);
    let zero = Software::load(&path, Usage::Confidentiality).unwrap();
    std::fs::remove_file(path).unwrap();
    let zero = Software::enable_cuda_gcm(zero, 0).unwrap();
    // AES-256-GCM, all-zero key and IV, one zero block, no AAD.
    let ct = [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d,
        0x18,
    ];
    let tag = [
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9,
        0x19,
    ];
    assert_eq!(zero.decrypt(&[], &[0; 12], &ct, &tag).unwrap(), vec![0; 16]);
    assert!(Software::enable_cuda_gcm(Software::relay_vectors().0, 0).is_err());
    let gpu = Software::enable_cuda_gcm(Software::lab_vector(), 0).unwrap();
    let cpu = Software::lab_vector();
    let mut launches = 0;
    for n in [
        0,
        1,
        15,
        16,
        17,
        31,
        32,
        33,
        2047,
        2048,
        2049,
        4136,
        8193,
        1 << 20,
    ] {
        let input: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let aad = &b"additional authenticated data"[..n % 27];
        let sent = gpu.encrypt(aad, &input).unwrap();
        assert_eq!(
            cpu.decrypt(aad, &sent.iv, &sent.ciphertext, &sent.tag)
                .unwrap(),
            input
        );
        let sent = cpu.encrypt(aad, &input).unwrap();
        assert_eq!(
            gpu.decrypt(aad, &sent.iv, &sent.ciphertext, &sent.tag)
                .unwrap(),
            input
        );
        if n != 0 {
            launches += 2;
        }
        assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), launches);
    }
    let s = cpu.encrypt(b"aad", b"secret").unwrap();
    let mut bad_iv = s.iv;
    bad_iv[0] ^= 1;
    let mut bad_tag = s.tag;
    bad_tag[15] ^= 1;
    let mut bad_ct = s.ciphertext.clone();
    bad_ct[0] ^= 1;
    for (aad, iv, ct, tag) in [
        (&b"bad"[..], &s.iv[..], &s.ciphertext, &s.tag[..]),
        (b"aad", &bad_iv, &s.ciphertext, &s.tag),
        (b"aad", &s.iv, &bad_ct, &s.tag),
        (b"aad", &s.iv, &s.ciphertext, &bad_tag),
        (b"aad", &s.iv[..11], &s.ciphertext, &s.tag),
        (b"aad", &s.iv, &s.ciphertext, &s.tag[..15]),
    ] {
        assert!(gpu.decrypt(aad, iv, ct, tag).is_err());
    }
    assert!(gpu.encrypt(&[], &vec![0; 32 * 1024 * 1024 + 1]).is_err());
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), launches);
    assert_eq!(
        gpu.decrypt(b"aad", &s.iv, &s.ciphertext, &s.tag).unwrap(),
        b"secret"
    );
}

/// Cover descriptor selection at both sides of a tile and across empty targets.
/// A failed group must not launch even for the valid prefix.
#[test]
#[ignore = "requires a trusted CUDA device"]
fn mixed_batch_matches_cpu_and_rejects_whole_group() {
    use bpsec_crypto::CudaCiphertext;
    let cpu = Software::lab_vector();
    let gpu = Software::enable_cuda_gcm(Software::lab_vector(), 0).unwrap();
    let lengths = [
        0,
        1,
        15,
        16,
        17,
        2047,
        2048,
        2049,
        0,
        4136,
        8193,
        65537,
        1 << 20,
        31,
        3,
        0,
    ];
    let messages: Vec<_> = lengths
        .iter()
        .cycle()
        .take(32)
        .enumerate()
        .map(|(i, &n)| (vec![i as u8; i + 1], vec![(37 * i) as u8; n]))
        .collect();
    let input: Vec<_> = messages
        .iter()
        .map(|(a, d)| (a.as_slice(), d.as_slice()))
        .collect();
    assert!(Software::seal_cuda_batch(&gpu, &[]).is_err());
    assert!(Software::seal_cuda_batch(&cpu, &input).is_err());
    assert!(Software::seal_cuda_batch(&gpu, &[input[1]; 33]).is_err());
    let large = vec![0; 1024 * 1024 + 1];
    let overflow = [(&[][..], large.as_slice()); 32];
    assert!(Software::seal_cuda_batch(&gpu, &overflow).is_err());
    let sealed = Software::seal_cuda_batch(&gpu, &input).unwrap();
    assert_eq!(sealed.len(), 32);
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 1);
    assert_eq!(Software::cuda_gcm_targets(&gpu).unwrap(), 26);
    for ((aad, plain), s) in input.iter().zip(&sealed) {
        assert_eq!(
            cpu.decrypt(aad, &s.iv, &s.ciphertext, &s.tag).unwrap(),
            *plain
        );
    }
    let from_cpu: Vec<_> = input
        .iter()
        .map(|(a, d)| cpu.encrypt(a, d).unwrap())
        .collect();
    let mut received: Vec<_> = from_cpu
        .iter()
        .zip(&input)
        .map(|(s, (aad, _))| CudaCiphertext {
            aad,
            iv: &s.iv,
            data: &s.ciphertext,
            tag: &s.tag,
        })
        .collect();
    for i in [0, 15, 18, 31] {
        received[i].tag = &from_cpu[(i + 1) % 32].tag;
        assert!(Software::open_cuda_batch(&gpu, &received).is_err());
        received[i].tag = &from_cpu[i].tag;
    }
    received[7].iv = &from_cpu[6].iv;
    assert_eq!(
        Software::open_cuda_batch(&gpu, &received).unwrap_err(),
        "repeated GCM IV"
    );
    received[7].iv = &from_cpu[7].iv;
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 1);
    let recovered = Software::open_cuda_batch(&gpu, &received).unwrap();
    assert_eq!(recovered.len(), 32);
    for (row, (_, plain)) in recovered.iter().zip(&messages) {
        assert_eq!(row, plain);
    }
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 2);
    assert_eq!(Software::cuda_gcm_targets(&gpu).unwrap(), 52);
    assert_eq!(
        Software::open_cuda_batch(&gpu, &received[..1]).unwrap(),
        vec![Vec::<u8>::new()]
    );
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 2);
}

// Check that two streams interoperate with OpenSSL and reject tampering.
#[test]
#[ignore = "requires a trusted CUDA device"]
fn two_streams_interoperate_with_openssl_and_reject_tampering() {
    use bpsec_crypto::CudaCiphertext;
    for n in [0, 3] {
        assert!(Software::enable_cuda_gcm_streams(Software::lab_vector(), 0, n).is_err());
    }
    let gpu = Software::enable_cuda_gcm_streams(Software::lab_vector(), 0, 2).unwrap();
    let cpu = Software::lab_vector();
    let bytes = vec![0x72; Software::CUDA_GCM_STREAM_MIN + 33];
    // An odd prefix makes the midpoint land inside a target whose origin
    // differs from the global byte alignment. Also cover a later target.
    let inputs: &[(&[u8], &[u8])] = &[
        (b"prefix", b"abc"),
        (b"empty", b""),
        (b"body", &bytes),
        (b"tail", b"last"),
    ];
    let sealed = Software::seal_cuda_batch(&gpu, inputs).unwrap();
    for ((aad, data), item) in inputs.iter().zip(&sealed) {
        assert!(
            cpu.decrypt(aad, &item.iv, &item.ciphertext, &item.tag)
                .unwrap()
                == *data
        );
    }
    let source: Vec<_> = inputs
        .iter()
        .map(|(aad, data)| cpu.encrypt(aad, data).unwrap())
        .collect();
    let mut incoming: Vec<_> = source
        .iter()
        .zip(inputs)
        .map(|(item, (aad, _))| CudaCiphertext {
            aad,
            iv: &item.iv,
            data: &item.ciphertext,
            tag: &item.tag,
        })
        .collect();
    let mut bad = source[3].tag;
    bad[15] ^= 1;
    incoming[3].tag = &bad;
    assert!(Software::open_cuda_batch(&gpu, &incoming).is_err());
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 2);
    incoming[3].tag = &source[3].tag;
    let opened = Software::open_cuda_batch(&gpu, &incoming).unwrap();
    assert_eq!(opened.len(), inputs.len());
    assert!(opened
        .iter()
        .zip(inputs)
        .all(|(data, (_, expected))| data == expected));
    assert_eq!(Software::cuda_gcm_launches(&gpu).unwrap(), 4);
    assert_eq!(Software::cuda_gcm_splits(&gpu).unwrap(), 2);
    assert_eq!(Software::cuda_gcm_targets(&gpu).unwrap(), 6);
}
