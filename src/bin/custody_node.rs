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
        [cmd, db, listen, next, config @ ..] if cmd == "run" && config.len()<=1 => {
            let policy=config.first().map(|path|bpsec_bplib_rust::pause::Policy::load(Path::new(path))).transpose()?.flatten();
            let addr: Option<SocketAddr> = if next == "sink" {
                None
            } else {
                Some(next.parse()?)
            };
            let store = Store::open(Path::new(db))?;
            let listener = TcpListener::bind(listen)?;
            if let Some(peer) = addr {
                let out = Store::open(Path::new(db))?;
                let mut routes=vec![(peer,policy,(std::time::Instant::now(),Duration::ZERO))];
                if let Some(p)=policy {
                    if let Some((other,node))=p.alternate {
                        if other==peer || node==p.downstream {return Err("alternate must be a distinct peer".into())}
                        routes.push((other,Some(p.for_downstream(node)),(std::time::Instant::now(),Duration::ZERO)));
                    }
                }
                thread::spawn(move || loop {

                    if let Some((addr,profile,ready))=routes.iter_mut().find(|route|route.2.0.elapsed()>=route.2.1){
                        match out.forward_controlled(*addr,timeout,*profile){
                            Ok((true,delay))=>*ready=(std::time::Instant::now(),delay),
                            Ok((false,_))=>thread::sleep(Duration::from_millis(100)),
                            Err(err)=>{eprintln!("forward to {addr}: {err}"); *ready=(std::time::Instant::now(),Duration::from_secs(1));}
                        }
                    }else if let Some(deadline)=routes.iter().map(|r|r.2.1.saturating_sub(r.2.0.elapsed())).min(){
                        thread::sleep(deadline.min(Duration::from_secs(3600)));
                    }
                });
            }
            let mut window=std::time::Instant::now();
            let mut limiter = bpsec_bplib_rust::pause::PauseLimiter::default();
            let mut ingress=0;
            let mut sequence=0u64;
            for stream in listener.incoming() {
                match stream {
                    Ok(stream) => {
                        if window.elapsed()>=Duration::from_secs(1){window=std::time::Instant::now();ingress=0;}
                        sequence=sequence.wrapping_add(1);
                        if let Err(err) = store.receive_controlled(stream, timeout,policy,&mut ingress,sequence,&mut limiter) {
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
                "usage: custody_node enqueue DB HEX_ID FILE | run DB LISTEN NEXT_ADDR_OR_sink [PAUSE_CONFIG]"
                    .into(),
            )
        }
    }
    Ok(())
}
