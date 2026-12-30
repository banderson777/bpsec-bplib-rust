//! Warm, synchronous AEAD wall time including RNG, transfers and cleanup.
//! Run with --release --no-default-features --features gpu-gcm.
use bpsec_crypto::{KeyHandle, SoftwareCryptoProvider as Software, Usage};
use std::{hint::black_box, time::Instant};

const AAD: [u8; 64] = [0x35; 64];

// Time the selected operation over repeated inputs.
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

// Run the AES-GCM cost benchmark and report failure to the caller.
fn main() -> Result<(), &'static str> {
    let cpu = Software::generate(Usage::Confidentiality)?;
    let arg = std::env::args().nth(1);
    let dual = arg.as_deref() == Some("--stream-sweep");
    let gpu = Software::enable_cuda_gcm_streams(
        Software::generate(Usage::Confidentiality)?,
        0,
        if dual { 2 } else { 1 },
    )?;
    if dual || matches!(arg.as_deref(), Some("--batch" | "--segment-sweep")) {
        let header = "trial,backend,records_per_group,groups,seal_us_per_record,open_us_per_record";
        if arg.as_deref() == Some("--batch") {
            println!("{header}");
            return batch_cost(&cpu, &gpu, 4096, false);
        }
        println!("segment_bytes,{header}");
        for kib in [16, 64, 256, 1024] {
            batch_cost(&cpu, &gpu, kib * 1024, dual)?;
        }
        return Ok(());
    }
    println!("bytes,trial,backend,iterations,seal_us,open_us");
    let run_single = || {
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
        Ok::<_, &'static str>(())
    };
    run_single()?;
    Ok(())
}

/// Separate provider cost from STCP and custody. Each synthetic record
/// carries two independent targets. Rotate the order between trials.
fn batch_cost(
    cpu: &KeyHandle,
    gpu: &KeyHandle,
    segment: usize,
    dual: bool,
) -> Result<(), &'static str> {
    use bpsec_crypto::CudaCiphertext;
    let batch_cases = || {
        let payload = vec![0xa5; segment + 40];
        let sweep = segment != 4096;
        let records = if sweep {
            (8 * 1024 * 1024 / segment).max(32)
        } else {
            256
        };
        let bib = [0x5a; 96];
        let mut cases = vec![
            ("cpu", 1usize),
            ("scalar", 1),
            ("batch", 1),
            ("batch", 4),
            ("batch", 8),
            ("batch", 16),
        ];
        if sweep {
            cases.retain(|&(arm, size)| arm != "scalar" && size != 8);
        }
        Ok::<_, &'static str>((payload, sweep, records, bib, cases))
    };
    let (payload, sweep, records, bib, mut cases) = batch_cases()?;
    for trial in 1..=if sweep { 8 } else { 6 } {
        for &(arm, size) in &cases {
            let key = if arm == "cpu" { cpu } else { gpu };
            let groups = records / size;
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
            let splits = Software::cuda_gcm_splits(gpu)?;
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
            let measure_groups = || {
                let start = Instant::now();
                for _ in 0..groups {
                    black_box(seal()?);
                }
                let tx = start.elapsed().as_secs_f64() * 1e6 / records as f64;
                let start = Instant::now();
                for _ in 0..groups {
                    black_box(open()?);
                }
                let rx = start.elapsed().as_secs_f64() * 1e6 / records as f64;
                Ok::<_, &'static str>((tx, rx))
            };
            let (tx, rx) = measure_groups()?;
            let check_counters = || {
                let calls = 2 * (groups + 1) as u64;
                let n = if arm == "cpu" { 0 } else { 2 * size as u64 };
                let extra = if dual
                    && arm == "batch"
                    && size * (payload.len() + bib.len()) >= Software::CUDA_GCM_STREAM_MIN
                {
                    calls
                } else {
                    0
                };
                assert_eq!(Software::cuda_gcm_splits(gpu)? - splits, extra);
                assert_eq!(Software::cuda_gcm_targets(gpu)? - targets, calls * n);
                assert_eq!(
                    Software::cuda_gcm_launches(gpu)? - before,
                    if arm == "batch" {
                        calls + extra
                    } else {
                        calls * n
                    }
                );
                Ok::<_, &'static str>(())
            };
            check_counters()?;
            if sweep {
                print!("{segment},");
            }
            println!("{trial},{arm},{size},{groups},{tx:.3},{rx:.3}");
        }
        cases.rotate_left(1);
    }
    Ok(())
}
