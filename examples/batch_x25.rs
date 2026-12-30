//! Compare complete encoded BPv7 wires before timing warmed batches.
use bpsec_bplib_rust::bundle::{batch::X25Batch, Bundle, Ipn};
use std::{hint::black_box, time::Instant};

// Return the middle timing sample after ordering the observations.
fn median(mut run: impl FnMut() -> Vec<Vec<u8>>) -> f64 {
    let mut samples = [0.0; 9];
    for t in &mut samples {
        let start = Instant::now();
        black_box(run());
        *t = start.elapsed().as_secs_f64();
    }
    samples.sort_by(f64::total_cmp);
    samples[4]
}

/// Include encoding, host copies, kernel launch, synchronization and assembly.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let required = std::env::args().any(|arg| arg == "--require-gpu");
    let mut encoder = if required {
        X25Batch::cuda(0)?
    } else {
        X25Batch::automatic()
    };
    println!("payload_bytes,bundles,backend,cpu_MiB_s,batch_MiB_s");
    for (size, count) in [(64, 64), (8192, 128), (8192, 1024), (1048576, 16)] {
        let data: Vec<u8> = (0..size * count)
            .map(|i| (i ^ (i >> 9) ^ (i >> 16)) as u8)
            .collect();
        let bundles: Vec<_> = data
            .chunks(size)
            .enumerate()
            .map(|(i, payload)| Bundle {
                destination: Ipn(50, 1),
                source: Ipn(10, 1),
                report_to: Some(Ipn(10, 0)),
                sequence: i as u64,
                creation_time_ms: 850_000_000_000,
                lifetime_ms: 300_000,
                payload,
            })
            .collect();
        let cpu = || {
            bundles
                .iter()
                .map(Bundle::encode_with_block_crcs)
                .collect::<Vec<_>>()
        };
        let wires = encoder.encode(&bundles);
        if wires != cpu() {
            return Err("CPU and batch wires differ".into());
        }
        for (wire, expected) in wires.iter().zip(&bundles) {
            assert_eq!(&Bundle::decode(wire)?, expected);
        }
        let baseline = median(cpu);
        let elapsed = median(|| encoder.encode(&bundles));
        if required && size * count >= 256 * 1024 && !encoder.used_cuda() {
            return Err("CUDA execution required".into());
        }
        let mib = data.len() as f64 / 1_048_576.0;
        let backend = if encoder.used_cuda() { "cuda" } else { "cpu" };
        println!(
            "{size},{count},{backend},{:.2},{:.2}",
            mib / baseline,
            mib / elapsed
        );
    }
    Ok(())
}
