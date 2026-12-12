//! Linux scenario host for the same Rust BPNode ingress, egress and ADU delivery
//! entry points used by the cFE shim. Each invocation owns one node's databases.
use super::*;
use bpsec_bplib_rust::custody::CustodyTransfer;
use std::{fs, io::Write, path::Path};

/// Publish the delivered plaintext for independent byte comparison by the supervisor.
extern "C" fn save_payload(data: *const u8, len: usize) -> i32 {
    // RustBpNode_Deliver borrows the complete ADU for the duration of this callback.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    if bytes.len() < 16 {
        return -1;
    }
    let source = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let seq = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    let name = format!("received/{source}-{seq}.bin");
    let result =
        fs::write("received/partial", bytes).and_then(|_| fs::rename("received/partial", name));
    if result.is_ok() {
        len as i32
    } else {
        0
    }
}

/// Submit a reproducible corpus through the source's real durable custody queue.
/// The native egress worker adds that source/MOC pair's endpoint protection.
fn feed(node: u64, count: u64, bytes: usize) {
    let store = Store::open(Path::new("rust-bpnode.db")).unwrap();
    for seq in 0..count {
        // Fixture data is generated only after reserving its working space.
        // The test producer can overlap egress on larger loads. Wait only
        // here, before creating a frame or opening a transaction. A worker
        // waiting for an ACK or holding another permit must never do this.
        let pool = Budget::node().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let _permit = loop {
            match pool.reserve(bytes + 256) {
                Ok(permit) => break permit,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("source {node} cannot admit payload {seq}: {e}"),
            }
        };
        let mut payload = node.to_be_bytes().to_vec();
        payload.extend(seq.to_be_bytes());
        payload.extend((16..bytes).map(|i| (node + seq + i as u64) as u8));
        let b = Bundle {
            source: Ipn(node, 1),
            destination: Ipn(node + 40, 1),
            creation_time_ms: dtn_now_ms().unwrap(),
            sequence: seq,
            report_to: Ipn(0, 0),
            lifetime_ms: 300000,
            payload: &payload,
        };
        let ct = CustodyTransfer {
            admin: Ipn(node, 0),
            sequence_id: 1,
            sequence_number: seq,
        };
        store
            .accept(&incoming_frame(&b.encode_with_custody_crc32c(ct)))
            .unwrap();
        events::SEND.notify();
    }
}

/// The Python supervisor supplies a private directory, Linux clock and contact
/// plan. Network transfers, routing, protection and custody all execute in Rust.
#[test]
#[ignore = "started separately per node by examples/constellation/scenario.py"]
fn run_node() {
    let var = |key| std::env::var(key).unwrap();
    let node = var("LAB_NODE").parse::<u64>().unwrap();
    let count = var("LAB_COUNT").parse().unwrap();
    let size = var("LAB_SIZE").parse().unwrap();
    assert!(RustBpNode_StartEgress() && RustBpNode_StartIngress());
    fs::create_dir("received").unwrap();
    let mut metrics = fs::File::create("transfers.csv").unwrap();
    writeln!(
        metrics,
        "dtn_ms,in_count,in_bytes,out_count,out_bytes,rejected"
    )
    .unwrap();
    fs::write("ready", []).unwrap();
    let mut fed = false;
    let mut sample = Instant::now();
    loop {
        if (10..14).contains(&node) && !fed && Path::new("go").exists() {
            feed(node, count, size);
            fed = true;
        }
        if (50..54).contains(&node) {
            while RustBpNode_Deliver(node, save_payload) > 0 {}
        }
        let stop = Path::new("stop").exists();
        if stop || sample.elapsed() >= Duration::from_millis(200) {
            let rx = RustBpNode_TakeIngressTotals();
            let tx = RustBpNode_TakeEgressTotals();
            let rejected = RustBpNode_TakeRejectedIngressTotals();
            writeln!(
                metrics,
                "{},{},{},{},{},{}",
                dtn_now_ms().unwrap(),
                rx.count,
                rx.bits / 8,
                tx.count,
                tx.bits / 8,
                rejected.count
            )
            .unwrap();
            sample = Instant::now();
        }
        if stop {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    RustBpNode_StopIngress();
    RustBpNode_StopEgress();
    let memory = Budget::node().unwrap().usage();
    assert_eq!(memory.current, 0, "transfer reservation leaked at shutdown");
    fs::write(
        "memory.csv",
        format!(
            "peak_bytes,current_bytes,denied\n{},{},{}\n",
            memory.peak, memory.current, memory.denied
        ),
    )
    .unwrap();
}
