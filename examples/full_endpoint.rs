use bpsec_bplib_rust::{
    bundle::{Bundle, Ipn},
    combined,
    connection::StcpConnection,
    host_custody::{Store, MAX_FRAME},
};
use std::{
    fs,
    net::TcpListener,
    path::Path,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let count: usize = args[3].parse()?;
    let key: [u8; 32] = fs::read("video.key")?.try_into().unwrap();
    let bib = fs::read("../../integrity.key")?;
    let db = Store::open(Path::new("store.db"))?;
    let timeout = Duration::from_secs(10);
    let sec = Ipn(10, 0);
    if args[1] == "source" {
        let peer = args[2].parse()?;
        thread::spawn(move || {
            let out = Store::open(Path::new("store.db")).unwrap();
            loop {
                match out.forward_one(peer, timeout) {
                    Ok(true) => continue,
                    Ok(false) => thread::sleep(Duration::from_millis(100)),
                    Err(e) => {
                        eprintln!("{e}");
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
        fs::write("ready", [])?;
        while !Path::new("input/release").exists() {
            thread::sleep(Duration::from_millis(5));
        }
        for i in 0..count {
            let path = format!("input/{i:08}.adu");
            while !Path::new(&path).exists() {
                thread::sleep(Duration::from_millis(5));
            }
            let data = fs::read(path)?;
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: sec,
                creation_time_ms: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64
                    - 946684800000,
                sequence: i as u64,
                lifetime_ms: 3600000,
                payload: &data,
            };
            let mut frame = data[4..12].to_vec();
            frame.extend_from_slice(&(i as u64).to_be_bytes());
            frame.extend(combined::seal(
                &bundle.encode_with_primary_crc(),
                &bib,
                &key,
                sec,
            )?);
            db.accept(&frame)?;
        }
        loop {
            thread::park();
        }
    }
    fs::create_dir_all("receipts")?;
    let listener = TcpListener::bind(&args[2])?;
    fs::write("ready", [])?;
    for stream in listener.incoming() {
        let mut link = StcpConnection::new(stream?, MAX_FRAME, timeout)?;
        let frame = link.receive()?;
        let plain = combined::open(&frame[16..], &bib, &key, sec)?;
        let bundle = Bundle::decode(&plain)?;
        let i = bundle.sequence as usize;
        assert!(
            i < count
                && frame[..8] == bundle.payload[4..12]
                && frame[8..16] == bundle.sequence.to_be_bytes()
        );
        db.accept(&frame)?;
        let data = bundle.payload;
        if i + 1 < count {
            assert_eq!(&data[..4], b"BPD1");
            assert_eq!(&data[20..24], &(i as u32).to_be_bytes());
            assert_eq!(data.len(), 4136);
            publish("receipts", &format!("{i:06}-00000.adu"), data)?;
            publish("output", &format!("ground-{i:06}.ts"), &data[40..])?;
        } else {
            assert_eq!(&data[..4], b"BPE1");
            for j in 0..i {
                let receipt = fs::read(format!("receipts/{j:06}-00000.adu"))?;
                assert_eq!(
                    fs::read(format!("output/ground-{j:06}.ts"))?,
                    &receipt[40..]
                );
            }
            publish("output", "complete", data)?;
        }
        // The peer can disappear after publication but before receiving the ACK.
        // Leave the durable record intact. On replay, accept checks its digest
        // and publish verifies the existing bytes before we acknowledge again.
        if let Err(error) = link.send(&[&b"ACK1"[..], &frame[..16]].concat()) {
            use std::io::ErrorKind::*;
            match error.kind() {
                BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected | TimedOut
                | WouldBlock => {
                    eprintln!("Custody ACK lost for sequence {i}: {error}");
                    continue;
                }
                _ => return Err(error.into()),
            }
        }
    }
    Ok(())
}

fn publish(dir: &str, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = Path::new(dir).join(name);
    if path.exists() {
        assert_eq!(fs::read(&path)?, bytes);
    } else {
        let tmp = Path::new(dir).join("partial");
        fs::write(&tmp, bytes)?;
        fs::File::open(&tmp)?.sync_all()?;
        fs::rename(tmp, path)?;
    }
    fs::File::open(dir)?.sync_all()
}
