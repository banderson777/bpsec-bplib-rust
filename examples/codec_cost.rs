//! Release-mode timing probe. Compare medians on the same idle machine.
use bpsec_bplib_rust::bundle::{Bundle, Ipn};
use std::{hint::black_box, time::Instant};

/// Encode and validate roughly 16 MiB per sample, including both CRC checks.
fn measure(bundle: &Bundle<'_>, kind: &str, encode: impl Fn(&Bundle<'_>) -> Vec<u8>) {
    let count = (16 * 1024 * 1024 / bundle.payload.len()).max(8);
    let mut times = [0.0_f64; 5];
    for time in &mut times {
        let start = Instant::now();
        for _ in 0..count {
            let wire = encode(black_box(bundle));
            black_box(Bundle::decode(black_box(&wire)).unwrap());
        }
        *time = start.elapsed().as_secs_f64();
    }
    times.sort_by(f64::total_cmp);
    let mib = (count * bundle.payload.len()) as f64 / 1_048_576.0;
    println!("{kind},{},{:.2}", bundle.payload.len(), mib / times[2]);
}

/// Exercise short control, constellation data and large transfer cases.
fn main() {
    println!("crc,payload_bytes,round_trip_MiB_s");
    for size in [64, 8192, 1_048_576] {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 850_000_000_000,
            sequence: 1,
            lifetime_ms: 300_000,
            payload: &data,
        };
        measure(&bundle, "X25", |b| b.encode_with_block_crcs());
        measure(&bundle, "CRC32C", |b| b.encode_with_crc32c());
    }
}
