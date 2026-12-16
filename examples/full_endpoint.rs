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
    let [_, role, address, count] = args.as_slice() else {
        return Err("usage: full_endpoint source|sink ADDRESS COUNT".into());
    };
    let count: usize = count.parse()?;
    if count == 0 || !matches!(role.as_str(), "source" | "sink") {
        return Err("expected source or sink and a positive record count".into());
    }
    use bpsec_crypto::{SoftwareCryptoProvider, Usage};
    let key = SoftwareCryptoProvider::load("video.key", Usage::Confidentiality)?;
    let bib = SoftwareCryptoProvider::load("../../integrity.key", Usage::Integrity)?;
    let db = Store::open(Path::new("store.db"))?;
    let timeout = Duration::from_secs(10);
    let sec = Ipn(10, 0);
    if role == "source" {
        let peer = address.parse()?;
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
            validate_record(&data, i, count)?;
            let bundle = Bundle {
                source: Ipn(10, 1),
                destination: Ipn(50, 1),
                report_to: Some(sec),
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
    fs::create_dir_all("output")?;
    let listener = TcpListener::bind(address)?;
    fs::write("ready", [])?;
    for stream in listener.incoming() {
        let mut link = StcpConnection::new(stream?, MAX_FRAME, timeout)?;
        let Ok(frame) = link.receive() else {
            continue;
        };
        let Some(wire) = frame.get(16..) else {
            continue;
        };
        let Ok(plain) = combined::open(wire, &bib, &key, sec) else {
            continue;
        };
        let Ok(bundle) = Bundle::decode(&plain) else {
            continue;
        };
        let Ok(i) = usize::try_from(bundle.sequence) else {
            continue;
        };
        let data = bundle.payload;
        if bundle.source != Ipn(10, 1)
            || bundle.destination != Ipn(50, 1)
            || validate_record(data, i, count).is_err()
            || frame[..8] != data[4..12]
            || frame[8..16] != bundle.sequence.to_be_bytes()
        {
            continue;
        }
        db.accept(&frame)?;
        if i + 1 < count {
            publish("receipts", &format!("{i:06}-00000.adu"), data)?;
            publish("output", &format!("ground-{i:06}.ts"), &data[40..])?;
        } else {
            for j in 0..i {
                let receipt = fs::read(format!("receipts/{j:06}-00000.adu"))?;
                if fs::read(format!("output/ground-{j:06}.ts"))?
                    != receipt.get(40..).ok_or("truncated receipt")?
                {
                    return Err("output differs from receipt".into());
                }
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

// Check the fixed-size lab record before deriving its custody ID or accepting it.
fn validate_record(data: &[u8], index: usize, count: usize) -> Result<(), &'static str> {
    if index >= count || data.len() < 40 {
        return Err("invalid record length or sequence");
    }
    let mut fields = data[20..40]
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_be_bytes);
    let [segment, part, parts, total, size] = std::array::from_fn(|_| fields.next().unwrap());
    if segment as usize != index
        || part != 0
        || size as usize != data.len() - 40
        || (total != 0 && total as usize != count - 1)
    {
        return Err("inconsistent record header");
    }
    if index + 1 == count {
        if !data.starts_with(b"BPE1") || parts != 0 || size != 0 || total as usize != index {
            return Err("expected end record");
        }
    } else if size != 4096 || parts != 1 || !data.starts_with(b"BPD1") {
        return Err("invalid segment record");
    }
    Ok(())
}

fn publish(dir: &str, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = Path::new(dir).join(name);
    if path.exists() {
        if fs::read(&path)? != bytes {
            return Err(std::io::Error::other("conflicting published record"));
        }
    } else {
        let tmp = Path::new(dir).join("partial");
        fs::write(&tmp, bytes)?;
        fs::File::open(&tmp)?.sync_all()?;
        bpsec_bplib_rust::relay_store::publish_new(&tmp, &path)?;
    }
    bpsec_bplib_rust::relay_store::sync_directory(Path::new(dir))
}

#[test]
fn validates_end_record_before_custody() {
    let mut end = [0; 40];
    end[..4].copy_from_slice(b"BPE1");
    end[23] = 1;
    end[35] = 1;
    assert!(validate_record(&end, 1, 2).is_ok());
    assert!(validate_record(&end[..39], 1, 2).is_err());
    end[35] = 2;
    assert!(validate_record(&end, 1, 2).is_err());
}
