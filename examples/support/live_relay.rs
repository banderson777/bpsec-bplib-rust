//! Native cFE task for a finite keyless relay test.

use bpsec_bplib_rust::{
    bundle::Ipn,
    connection::DeadlineStream,
    custody::{decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    relay_store::RelayStore,
    tcpcl::{handshake, receive_bundle, send_bundle, SessionInit},
};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WAIT: Duration = Duration::from_secs(15);
const NODE: Ipn = Ipn(30, 0);

/// Runs node 3 between the legacy node 2 and node 4 contacts.
/// This finite test uses one upstream custodian and one outstanding bundle.
pub fn run(directory: &Path, base: u16, count: usize) -> Result<(), Box<dyn std::error::Error>> {
    if !(1024..=65530).contains(&base) || count == 0 {
        return Err("invalid relay test configuration".into());
    }
    let store = RelayStore::open(directory)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, base + 3))?;
    listener.set_nonblocking(true)?;
    let local = SessionInit {
        keepalive_seconds: 0,
        segment_mru: 4096,
        transfer_mru: 17000,
        node_id: "ipn:30.0".into(),
    };

    let address = (Ipv4Addr::LOCALHOST, base + 4).into();
    let deadline = Instant::now() + WAIT;
    let mut downstream = loop {
        match TcpStream::connect_timeout(&address, Duration::from_secs(2)) {
            Ok(socket) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error.into()),
        }
    };
    let peer = handshake(
        &mut DeadlineStream::new(&mut downstream, WAIT)?,
        true,
        &local,
    )?;
    if peer.node_id != "ipn:40.0" {
        return Err("unexpected downstream relay identity".into());
    }
    writeln!(io::stdout(), "Rust relay downstream contact ready")?;

    let deadline = Instant::now() + WAIT;
    let mut upstream = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error.into()),
        }
    };
    upstream.set_nonblocking(false)?;
    let upstream_peer = handshake(
        &mut DeadlineStream::new(&mut upstream, WAIT)?,
        false,
        &local,
    )?;
    if upstream_peer.node_id != "ipn:20.0" {
        return Err("unexpected upstream relay identity".into());
    }

    for index in 0..count as u64 {
        let (_, wire) = receive_bundle(
            &mut DeadlineStream::new(&mut upstream, WAIT)?,
            &local,
            17000,
        )?;
        // The finite run receives one ordered upstream stream. Persist this
        // hop's assigned custody ID and ordinal along with the forwarded wire.
        let record = store
            .accept(
                &wire,
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: index,
                    admin: NODE,
                },
            )
            .map_err(|error| format!("relay store could not persist sequence {index}: {error}"))?;
        if record.upstream.admin != Ipn(20, 0) {
            return Err("unexpected upstream custodian".into());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .checked_sub(Duration::from_secs(946_684_800))
            .ok_or("host time precedes DTN epoch")?;
        let ccs = encode_acceptance(NODE, record.upstream, now.as_millis().try_into()?, index)?;
        send_bundle(
            &mut DeadlineStream::new(&mut upstream, WAIT)?,
            &upstream_peer,
            index + 1,
            4096,
            &ccs,
        )?;
        send_bundle(
            &mut DeadlineStream::new(&mut downstream, WAIT)?,
            &peer,
            index + 1,
            4096,
            &record.wire,
        )?;
        let (_, signal) = receive_bundle(
            &mut DeadlineStream::new(&mut downstream, WAIT)?,
            &local,
            17000,
        )?;
        let signals = decode_ccs_bundle(&signal, Ipn(40, 0), NODE)?;
        if !store.acknowledge(&record, &signals)? {
            return Err("downstream did not accept the pending relay bundle".into());
        }
        writeln!(
            io::stdout(),
            "Rust relay closed custody for sequence {index}"
        )?;
    }
    Ok(())
}
