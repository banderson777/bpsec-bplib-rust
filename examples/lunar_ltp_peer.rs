//! Loopback peer for the mixed lunar LTP transport regression. Each process
//! owns exactly one real sender or induct. The supervisor supplies link delay
//! and impairments. This executable does not read mission keys or databases.
use bpsec_bplib_rust::ltp::{self, Availability, Options, Receiver};
use std::{
    env,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

/// Deterministic maximum-sized block shared with the independent C harness.
fn payload() -> Vec<u8> {
    (0..ltp::MAX_BLOCK).map(|i| (i % 251) as u8).collect()
}

/// Arguments select sender port (zero for receiver), framing, one-way
/// delay, margin, retry count and an optional local contact blackout.
fn main() -> io::Result<()> {
    let args: Vec<u32> = env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let &[port, epp, owlt, margin, retries, gap] = args.as_slice() else {
        panic!("expected six link arguments")
    };
    let options = Options {
        one_way_ms: owlt,
        margin_ms: margin,
        max_retries: retries,
        segment_bytes: 1024,
        ..Options::default()
    };
    let local = Ipv4Addr::LOCALHOST;
    let address = SocketAddrV4::new(local, port.try_into().unwrap());
    let bytes = payload();
    let aggregate = env::var("BPNODE_LTP_CLIENT_SERVICE").as_deref() == Ok("4");
    if port != 0 && aggregate {
        let mut sender = ltp::Outduct::new(address, 123, epp == 1, options)?;
        return sender.transfer_bundles(&[&bytes[..24], &bytes[24..280]], || Availability::Open);
    }
    if port != 0 {
        let start = Instant::now();
        return ltp::transfer(address, 123, &bytes, epp == 1, options, || {
            let elapsed = start.elapsed().as_millis();
            if (50..50 + u128::from(gap)).contains(&elapsed) {
                Availability::Paused
            } else {
                Availability::Open
            }
        });
    }
    let mut rx = if epp == 1 {
        Receiver::bind_epp(address, local, 123)?
    } else {
        Receiver::bind(address, local, 123)?
    };
    rx.configure(options)?;
    println!("{}", rx.local_addr()?.port());
    io::stdout().flush()?;
    let start = Instant::now();
    let mut accepted = 0;
    while start.elapsed() < Duration::from_secs(40) {
        let elapsed = start.elapsed().as_millis();
        rx.set_available(!(50..50 + u128::from(gap)).contains(&elapsed));
        rx.poll(|block| {
            let expected = match (aggregate, accepted) {
                (false, 0) => &bytes[..],
                (true, 0) => &bytes[..24],
                (true, 1) => &bytes[24..280],
                _ => panic!("duplicate block admission"),
            };
            assert_eq!(block, expected);
            accepted += 1;
            println!("accepted");
            io::stdout().flush()
        })?;
        std::thread::sleep(Duration::from_millis(1));
    }
    Err(io::ErrorKind::TimedOut.into())
}
