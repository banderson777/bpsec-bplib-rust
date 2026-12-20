//! Explicit hardware checks. Run with --features gpu-gcm -- --ignored.
#![cfg(feature = "gpu-gcm")]
use bpsec_crypto::{SoftwareCryptoProvider as Software, Usage};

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
