//! Native cFE task for a finite keyless relay test.

use bpsec_bplib_rust::{
    bpsec::prepare_forwarding,
    bundle::Ipn,
    connection::DeadlineStream,
    custody::{decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    relay_store::{RelayRecord, RelayStore},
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
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, base + 3)).into())?;
    socket.listen(1)?;
    let listener: TcpListener = socket.into();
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

    let recovered = store.pending()?;
    let accepted = store.accepted()?;
    let mut assigned: Vec<_> = recovered
        .iter()
        .chain(&accepted)
        .map(|record| record.downstream.sequence_number)
        .collect();
    assigned.sort_unstable();
    if assigned.len() > count || assigned.iter().copied().ne(0..assigned.len() as u64) {
        return Err("relay store has inconsistent downstream sequence history".into());
    }
    let next_sequence = assigned.len() as u64;
    if !accepted.is_empty() {
        writeln!(
            io::stdout(),
            "Rust relay restored {next_sequence} assigned sequences"
        )?;
    }
    for record in &recovered {
        writeln!(
            io::stdout(),
            "Rust relay recovered pending sequence {}",
            record.downstream.sequence_number
        )?;
        forward(&store, record, &mut downstream, &local, &peer)?;
    }
    let gate = std::env::var_os("RUST_BPSEC_RELAY_GATE");
    for index in next_sequence..count as u64 {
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
        if index == 0 {
            if let Some(gate) = &gate {
                writeln!(
                    io::stdout(),
                    "Rust relay persisted sequence 0 and sent upstream acceptance"
                )?;
                wait_gate(Path::new(gate))?;
            }
        }
        forward(&store, &record, &mut downstream, &local, &peer)?;
    }
    Ok(())
}

/// Forwards the immutable stored bundle and commits a matched downstream CCS.
fn forward(
    store: &RelayStore,
    record: &RelayRecord,
    downstream: &mut TcpStream,
    local: &SessionInit,
    peer: &SessionInit,
) -> Result<(), Box<dyn std::error::Error>> {
    let index = record.downstream.sequence_number;
    let now = SystemTime::now();
    let residence_ms = now
        .duration_since(store.staged_at(record)?)?
        .as_millis()
        .try_into()?;
    let now_dtn_ms = now
        .duration_since(UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?
        .as_millis()
        .try_into()?;
    let forwarded = prepare_forwarding(&record.wire, residence_ms, now_dtn_ms)?;
    send_bundle(
        &mut DeadlineStream::new(downstream, WAIT)?,
        peer,
        index + 1,
        4096,
        &forwarded,
    )?;
    let (_, signal) = receive_bundle(&mut DeadlineStream::new(downstream, WAIT)?, local, 17000)?;
    let signals = decode_ccs_bundle(&signal, Ipn(40, 0), NODE)?;
    if !store.acknowledge(record, &signals)? {
        return Err("downstream did not accept the pending relay bundle".into());
    }
    writeln!(
        io::stdout(),
        "Rust relay closed custody for sequence {index}"
    )?;
    Ok(())
}

/// Pauses only the first forwarding operation under the test harness.
fn wait_gate(path: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(25);
    while !path.try_exists()? {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay restart gate expired",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}
