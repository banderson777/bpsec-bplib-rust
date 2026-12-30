//! Linux BPv7 worker driven by the integration repository's compare_x25.py.
//! Build once with default features and once with gpu. Reject CUDA fallback.
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("x25_node requires Linux");
}

// Run the X.25 test node and report failure to the caller.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    #[cfg(feature = "gpu")]
    use bpsec_bplib_rust::bundle::batch::X25Batch;
    use bpsec_bplib_rust::{
        bundle::{Bundle, Ipn},
        connection::StcpConnection,
    };
    use std::{
        error::Error,
        fs::{self, File},
        io::{self, Read, Seek, Write},
        net::TcpStream,
        os::fd::{FromRawFd, RawFd},
        time::Duration,
    };

    const BATCH: usize = 4 << 20;

    // Express the timing sample in nanoseconds.
    fn ns(clock: libc::clockid_t) -> u64 {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t is a live writable timespec and the return code is checked.
        assert_eq!(unsafe { libc::clock_gettime(clock, &mut t) }, 0);
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
    }

    /// Duplicate only sockets passed by the controller. The original closes at exit.
    fn link(fd: RawFd, size: usize) -> io::Result<StcpConnection> {
        assert!(fd >= 3);
        // SAFETY: dup returns a new descriptor on success, fully owned by stream.
        let copied = unsafe { libc::dup(fd) };
        if copied < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { TcpStream::from_raw_fd(copied) };
        stream.peer_addr()?;
        StcpConnection::new(stream, size + 256, Duration::from_secs(30))
    }

    // Build the bundle used for a link measurement.
    fn bundle(seq: usize, payload: &[u8]) -> Bundle<'_> {
        Bundle {
            destination: Ipn(5, 1),
            source: Ipn(1, 1),
            report_to: Some(Ipn(1, 0)),
            creation_time_ms: 850_000_000_000,
            sequence: seq as u64,
            lifetime_ms: 3_600_000,
            payload,
        }
    }

    /// Save one validated bundle during a scheduled egress closure on node three.
    fn hold(wire: &mut [u8]) -> io::Result<u64> {
        let deadline = ns(libc::CLOCK_MONOTONIC) + 250_000_000;
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open("held")?;
        fs::remove_file("held")?;
        file.write_all(wire)?;
        file.sync_data()?;
        file.rewind()?;
        std::thread::sleep(Duration::from_nanos(
            deadline.saturating_sub(ns(libc::CLOCK_MONOTONIC)),
        ));
        let reopened = ns(libc::CLOCK_MONOTONIC);
        file.read_exact(wire)?;
        Ok(reopened)
    }

    // Drive the selected protocol operation until completion or error.
    pub fn run() -> Result<(), Box<dyn Error>> {
        let open_links = || {
            let args: Vec<_> = std::env::args().collect();
            let node: usize = args[1].parse()?;
            let size: usize = args[2].parse()?;
            let count: usize = args[3].parse()?;
            let pause = args[6] == "1";
            assert!(
                (1..=5).contains(&node)
                    && (65536..=BATCH).contains(&size)
                    && BATCH.is_multiple_of(size)
            );
            let width = BATCH / size;
            assert!((2 * width..=65536).contains(&count) && count.is_multiple_of(2 * width));
            let rx = if node > 1 {
                Some(link(args[4].parse()?, size)?)
            } else {
                None
            };
            let tx = if node < 5 {
                Some(link(args[5].parse()?, size)?)
            } else {
                None
            };
            Ok::<_, Box<dyn Error>>((node, size, count, pause, width, rx, tx))
        };
        let (node, size, count, pause, width, mut rx, mut tx) = open_links()?;
        #[cfg(feature = "gpu")]
        let mut codec = X25Batch::cuda(0)?;
        #[cfg(feature = "gpu")]
        let mut launches = 0usize;
        #[cfg(not(feature = "gpu"))]
        let launches = 0usize;
        let mut payload: Vec<u8> = (0..BATCH).map(|i| (31 * i + 17) as u8).collect();
        let mut times = vec![0; count];
        // The controller supplies complete 4 MiB batches. Coalesce up to
        // 1 MiB on GPU receivers so small frames share a device launch.
        let group = if cfg!(feature = "gpu") {
            ((1 << 20) / size).max(1)
        } else {
            1
        };
        let mut frames = vec![Vec::new(); group];
        let (mut start_cpu, mut encode_ns, mut reopened) = (0, 0, 0);
        for base in (0..count + width).step_by(width) {
            if base == width {
                println!("READY");
                io::stdout().flush()?;
                let mut go = [0];
                io::stdin().read_exact(&mut go)?;
                assert_eq!(go, [b'\n']);
                start_cpu = ns(libc::CLOCK_PROCESS_CPUTIME_ID);
            }
            let start = ns(libc::CLOCK_MONOTONIC);
            if node == 1 {
                let mut send_batch = || {
                    let bundles: Vec<_> = payload
                        .chunks_exact_mut(size)
                        .enumerate()
                        .map(|(j, data)| {
                            data[..8].copy_from_slice(&((base + j) as u64).to_be_bytes());
                            bundle(base + j, data)
                        })
                        .collect();
                    #[cfg(feature = "gpu")]
                    let wires = {
                        let wires = codec.encode(&bundles);
                        assert!(codec.used_cuda(), "CUDA fallback invalidates the run");
                        launches += usize::from(base > 0);
                        wires
                    };
                    #[cfg(not(feature = "gpu"))]
                    let wires: Vec<_> =
                        bundles.iter().map(Bundle::encode_with_block_crcs).collect();
                    assert_eq!(wires.len(), width);
                    if base > 0 {
                        encode_ns += ns(libc::CLOCK_MONOTONIC) - start;
                    }
                    for (j, wire) in wires.iter().enumerate() {
                        if base > 0 {
                            times[base + j - width] = start;
                        }
                        tx.as_mut().unwrap().send(wire)?;
                    }
                    Ok::<_, Box<dyn Error>>(())
                };
                send_batch()?;
            } else {
                for first in (base..base + width).step_by(group) {
                    let mut receive_batch = || {
                        for frame in &mut frames {
                            rx.as_mut().unwrap().receive_into(frame)?;
                        }
                        #[cfg(feature = "gpu")]
                        let received = {
                            let decoded = codec.decode_batch(&frames)?;
                            assert!(
                                codec.used_cuda(),
                                "receive CUDA fallback invalidates the run"
                            );
                            launches += usize::from(base > 0);
                            decoded
                        };
                        #[cfg(not(feature = "gpu"))]
                        let received = [Bundle::decode(&frames[0])?];
                        assert_eq!(received.len(), group);
                        for (offset, decoded) in received.into_iter().enumerate() {
                            let seq = first + offset;
                            payload[..8].copy_from_slice(&(seq as u64).to_be_bytes());
                            if !frames[offset].starts_with(&[
                                0x9f, 0x89, 7, 0, 1, 0x82, 2, 0x82, 5, 1, 0x82, 2, 0x82, 1, 1,
                                0x82, 2, 0x82, 1, 0,
                            ]) || decoded != bundle(seq, &payload[..size])
                            {
                                return Err("unexpected BPv7 bundle".into());
                            }
                        }
                        Ok::<_, Box<dyn Error>>(())
                    };
                    receive_batch()?;
                    let mut forward_batch = || {
                        for (offset, frame) in frames.iter_mut().enumerate() {
                            let seq = first + offset;
                            if node == 3 && pause && seq == width + count / 2 {
                                reopened = hold(frame)?;
                            }
                            if base > 0 {
                                times[seq - width] = ns(libc::CLOCK_MONOTONIC);
                            }
                            if let Some(link) = tx.as_mut() {
                                link.send(frame)?;
                            }
                            if node == 5 && seq == 0 {
                                File::create_new("sample")?.write_all(frame)?;
                            }
                        }
                        Ok::<_, Box<dyn Error>>(())
                    };
                    forward_batch()?;
                }
            }
        }
        let cpu = ns(libc::CLOCK_PROCESS_CPUTIME_ID) - start_cpu;
        println!("{cpu} {encode_ns} {reopened} {launches}");
        for t in times {
            println!("{t}");
        }
        Ok(())
    }
}
