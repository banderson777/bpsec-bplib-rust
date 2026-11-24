//! Run a durable host relay, sink, or enqueue a file at a source relay.
use bpsec_bplib_rust::host_custody::{Store, MAX_FRAME};
use std::{
    env,
    error::Error,
    fs::File,
    io::{self, Read},
    net::{SocketAddr, TcpListener},
    path::Path,
    thread,
    time::Duration,
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let timeout = Duration::from_secs(10);
    match args.as_slice() {
        [cmd, db, key, file] if cmd == "enqueue" => {
            if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("expected a 32-digit hexadecimal ID".into());
            }
            let mut frame = Vec::new();
            for pos in (0..32).step_by(2) {
                frame.push(u8::from_str_radix(&key[pos..pos + 2], 16)?);
            }
            File::open(file)?
                .take((MAX_FRAME - 16 + 1) as u64)
                .read_to_end(&mut frame)?;
            Store::open(Path::new(db))?.accept(&frame)?;
        }
        [cmd, db, listen, next] if cmd == "run" => {
            let addr: Option<SocketAddr> = if next == "sink" {
                None
            } else {
                Some(next.parse()?)
            };
            let store = Store::open(Path::new(db))?;
            let listener = TcpListener::bind(listen)?;
            if let Some(peer) = addr {
                let out = Store::open(Path::new(db))?;
                thread::spawn(move || loop {
                    // An independent worker keeps retrying even during continuous ingress.
                    match out.forward_one(peer, timeout) {
                        Ok(true) => continue,
                        Ok(false) => thread::sleep(Duration::from_millis(100)),
                        Err(err) => {
                            eprintln!("forward to {peer}: {err}; retrying");
                            thread::sleep(Duration::from_secs(1));
                        }
                    }
                });
            }
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        if let Err(err) = store.receive_one(stream, timeout) {
                            eprintln!("receive: {err}");
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
        }
        _ => {
            return Err(
                "usage: custody_node enqueue DB HEX_ID FILE | run DB LISTEN NEXT_ADDR_OR_sink"
                    .into(),
            )
        }
    }
    Ok(())
}
