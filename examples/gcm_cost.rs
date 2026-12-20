//! Warm, synchronous AEAD wall time including RNG, transfers and cleanup.
//! Run with --release --no-default-features --features gpu-gcm.
use bpsec_crypto::{KeyHandle, SoftwareCryptoProvider as Software, Usage};
use std::{hint::black_box, time::Instant};

const AAD: [u8; 64] = [0x35; 64];

fn measure(handle: &KeyHandle, bytes: &[u8], iterations: u32) -> (f64, f64) {
    let warm = handle.encrypt(&AAD, bytes).unwrap();
    let open = || {
        handle
            .decrypt(&AAD, &warm.iv, &warm.ciphertext, &warm.tag)
            .unwrap()
    };
    assert_eq!(open(), bytes);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(handle.encrypt(&AAD, bytes).unwrap());
    }
    let seal_us = start.elapsed().as_secs_f64() * 1e6 / f64::from(iterations);
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(open());
    }
    let open_us = start.elapsed().as_secs_f64() * 1e6 / f64::from(iterations);
    (seal_us, open_us)
}

fn main() -> Result<(), &'static str> {
    let cpu = Software::generate(Usage::Confidentiality)?;
    let gpu = Software::enable_cuda_gcm(Software::generate(Usage::Confidentiality)?, 0)?;
    println!("bytes,trial,backend,iterations,seal_us,open_us");
    for (size, iterations) in [(96, 1000), (4136, 1000), (65536, 128), (1048576, 16)] {
        let bytes = vec![0xa5; size];
        for trial in 1..=6 {
            let mut order = [("cpu", &cpu), ("gpu", &gpu)];
            if trial % 2 == 0 {
                order.reverse();
            }
            for (name, handle) in order {
                let before = Software::cuda_gcm_launches(&gpu)?;
                let (seal, open) = measure(handle, &bytes, iterations);
                let expected = if name == "gpu" {
                    2 * u64::from(iterations + 1)
                } else {
                    0
                };
                assert_eq!(Software::cuda_gcm_launches(&gpu)? - before, expected);
                println!("{size},{trial},{name},{iterations},{seal:.3},{open:.3}");
            }
        }
    }
    Ok(())
}
