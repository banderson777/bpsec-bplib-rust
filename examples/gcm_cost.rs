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
    if std::env::args().nth(1).as_deref() == Some("--batch") {
        return batch_cost(&cpu, &gpu);
    }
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

/// Separate provider cost from STCP and custody. Each synthetic record
/// carries two independent targets and each trial accounts for 256 records.
fn batch_cost(cpu: &KeyHandle, gpu: &KeyHandle) -> Result<(), &'static str> {
    use bpsec_crypto::CudaCiphertext;
    let payload = [0xa5; 4136];
    let bib = [0x5a; 96];
    let mut cases = [
        ("cpu", 1usize),
        ("scalar", 1),
        ("batch", 1),
        ("batch", 4),
        ("batch", 8),
        ("batch", 16),
    ];
    println!("trial,backend,records_per_group,groups,seal_us_per_record,open_us_per_record");
    for trial in 1..=6 {
        for (arm, size) in cases {
            let key = if arm == "cpu" { cpu } else { gpu };
            let groups = 256 / size;
            let input = (0..size)
                .flat_map(|_| [(&AAD[..], &payload[..]), (&AAD[..], &bib[..])])
                .collect::<Vec<_>>();
            let seal = || {
                if arm == "batch" {
                    Software::seal_cuda_batch(key, &input)
                } else {
                    input.iter().map(|(a, d)| key.encrypt(a, d)).collect()
                }
            };
            let before = Software::cuda_gcm_launches(gpu)?;
            let targets = Software::cuda_gcm_targets(gpu)?;
            let warm = seal()?;
            let encrypted = warm
                .iter()
                .map(|t| CudaCiphertext {
                    aad: &AAD,
                    iv: &t.iv,
                    data: &t.ciphertext,
                    tag: &t.tag,
                })
                .collect::<Vec<_>>();
            let open = || {
                if arm == "batch" {
                    Software::open_cuda_batch(key, &encrypted)
                } else {
                    encrypted
                        .iter()
                        .map(|t| key.decrypt(t.aad, t.iv, t.data, t.tag))
                        .collect()
                }
            };
            assert_eq!(open()?, input.iter().map(|(_, d)| *d).collect::<Vec<_>>());
            let start = Instant::now();
            for _ in 0..groups {
                black_box(seal()?);
            }
            let tx = start.elapsed().as_secs_f64() * 1e6 / 256.0;
            let start = Instant::now();
            for _ in 0..groups {
                black_box(open()?);
            }
            let rx = start.elapsed().as_secs_f64() * 1e6 / 256.0;
            let calls = 2 * (groups + 1) as u64;
            let n = if arm == "cpu" { 0 } else { 2 * size as u64 };
            assert_eq!(Software::cuda_gcm_targets(gpu)? - targets, calls * n);
            assert_eq!(
                Software::cuda_gcm_launches(gpu)? - before,
                if arm == "batch" { calls } else { calls * n }
            );
            println!("{trial},{arm},{size},{groups},{tx:.3},{rx:.3}");
        }
        cases.rotate_left(1);
    }
    Ok(())
}
