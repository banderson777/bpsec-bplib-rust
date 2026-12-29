//! Five-node host-side STCP trace and benchmark.

use bpsec_bplib_rust::connection::StcpConnection;
use std::error::Error;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

const NODES: usize = 5;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Build a bounded loopback STCP socket pair for one hop of the benchmark.
fn link(frame_size: usize) -> io::Result<(StcpConnection, StcpConnection)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let outgoing = TcpStream::connect(listener.local_addr()?)?;
    let (incoming, _) = listener.accept()?;
    Ok((
        StcpConnection::new(outgoing, frame_size, TIMEOUT)?,
        StcpConnection::new(incoming, frame_size, TIMEOUT)?,
    ))
}

/// Write one CSV observation using microseconds from the shared monotonic start.
fn event(start: Instant, id: u64, node: usize, phase: &str, bytes: usize) {
    println!(
        "{},{id},{node},{phase},{bytes}",
        start.elapsed().as_micros()
    );
}

/// Run a four-hop chain with configurable frame count and size and optional tracing.
fn main() -> Result<(), Box<dyn Error>> {
    let configuration = || {
        let mut args = std::env::args().skip(1);
        let count: u64 = args.next().as_deref().unwrap_or("1000").parse()?;
        let frame_size: usize = args.next().as_deref().unwrap_or("8192").parse()?;
        let mode = args.next();
        let trace = mode.as_deref() == Some("trace");
        if count == 0
            || !(8..=16 * 1024 * 1024).contains(&frame_size)
            || mode.as_deref().is_some_and(|value| value != "trace")
            || args.next().is_some()
        {
            return Err(
                "usage: stcp_chain [positive frame count] [frame bytes, 8–16777216] [trace]".into(),
            );
        }
        Ok::<_, Box<dyn std::error::Error>>((count, frame_size, trace))
    };
    let (count, frame_size, trace) = configuration()?;
    if trace {
        println!("elapsed_us,frame_id,node,event,frame_bytes");
    }

    let (mut source, mut incoming) = link(frame_size)?;
    let start = Instant::now();
    let mut workers = Vec::new();
    for node in 2..NODES {
        let (mut outgoing, next) = link(frame_size)?;
        let mut upstream = incoming;
        workers.push(thread::spawn(move || -> io::Result<()> {
            let mut frame = Vec::new();
            for id in 0..count {
                upstream.receive_into(&mut frame)?;
                check_id(&frame, id)?;
                if trace {
                    event(start, id, node, "received", frame.len());
                }
                outgoing.send(&frame)?;
                if trace {
                    event(start, id, node, "socket_write_complete", frame.len());
                }
            }
            Ok(())
        }));
        incoming = next;
    }
    let sink = thread::spawn(move || -> io::Result<Duration> {
        let mut frame = Vec::new();
        for id in 0..count {
            incoming.receive_into(&mut frame)?;
            check_id(&frame, id)?;
            if trace {
                event(start, id, NODES, "accepted_by_sink", frame.len());
            }
        }
        Ok(start.elapsed())
    });
    let mut frame = vec![0; frame_size];
    for id in 0..count {
        frame[..8].copy_from_slice(&id.to_be_bytes());
        if trace {
            event(start, id, 1, "send_started", frame.len());
        }
        source.send(&frame)?;
    }
    for worker in workers {
        worker.join().map_err(|_| "relay thread panicked")??;
    }
    let seconds = sink
        .join()
        .map_err(|_| "sink thread panicked")??
        .as_secs_f64();
    let mib = count as f64 * frame_size as f64 / (1024.0 * 1024.0);
    eprintln!(
        "Delivered {count} frames ({mib:.2} MiB) in {seconds:.3} s ({:.2} MiB/s)",
        mib / seconds
    );
    Ok(())
}

/// Check the sequence prefix before allowing a frame to advance to the next hop.
fn check_id(frame: &[u8], expected: u64) -> io::Result<()> {
    if frame.get(..8) != Some(expected.to_be_bytes().as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected test frame ID",
        ));
    }
    Ok(())
}
