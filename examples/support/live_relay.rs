//! Native cFE task for a finite keyless relay test.

use bpsec_bplib_rust::{
    bpsec::{
        forwarding_destination, prepare_forwarding, prepare_plain_forwarding,
        requested_deletion_report, validate_reception, BLOCK_UNSUPPORTED, HOP_LIMIT_EXCEEDED,
        LIFETIME_EXPIRED,
    },
    bundle::{Bundle, Ipn},
    connection::DeadlineStream,
    custody::{decode_ccs_bundle, encode_acceptance, CustodyTransfer},
    relay_store::{RelayRecord, RelayStore},
    status::{DeletionReason, DeletionReportPolicy},
    tcpcl::{
        handshake, receive_bundle, receive_bundle_with_commit, send_bundle, DuplexInbox,
        SessionInit,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WAIT: Duration = Duration::from_secs(15);
const NODE: Ipn = Ipn(30, 0);

/// Static routes from report destination nodes to this relay's direct peers.
#[derive(Default)]
struct ReportRoutes(BTreeMap<u64, u64>);

impl ReportRoutes {
    /// Parses comma-separated destination=next-hop entries for IPN node numbers.
    /// Local, null, and directly connected destinations require no static entry.
    fn parse(configuration: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut routes = BTreeMap::new();
        if !configuration.trim().is_empty() {
            for route in configuration.split(',') {
                let (destination, next_hop) = route
                    .split_once('=')
                    .ok_or("expected destination=next-hop in RUST_BPSEC_REPORT_ROUTES")?;
                let destination = destination.trim().parse::<u64>()?;
                let next_hop = next_hop.trim().parse::<u64>()?;
                if matches!(destination, 0 | 20 | 30 | 40) || !matches!(next_hop, 20 | 40) {
                    return Err(
                        "invalid destination or next hop in RUST_BPSEC_REPORT_ROUTES".into(),
                    );
                }
                if routes.insert(destination, next_hop).is_some() {
                    return Err("duplicate destination in RUST_BPSEC_REPORT_ROUTES".into());
                }
            }
        }
        Ok(Self(routes))
    }

    /// Finds the direct contact or configured next hop for a destination node.
    fn next_hop(&self, destination: u64) -> Option<u64> {
        match destination {
            20 | 40 => Some(destination),
            _ => self.0.get(&destination).copied(),
        }
    }
}

/// Parses the independent generation allowlist. Unset or empty denies all nodes.
fn authorized_report_nodes(value: &str) -> Result<BTreeSet<u64>, Box<dyn std::error::Error>> {
    let mut nodes = BTreeSet::new();
    if !value.trim().is_empty() {
        for node in value.split(',') {
            let node = node.trim().parse()?;
            if node == 0 || !nodes.insert(node) {
                return Err("invalid or duplicate node in RUST_BPSEC_REPORT_TO_ALLOWLIST".into());
            }
        }
    }
    Ok(nodes)
}

/// Parses exact two-component IPN source EIDs for deletion report generation.
fn authorized_report_sources(value: &str) -> Result<BTreeSet<Ipn>, Box<dyn std::error::Error>> {
    let mut sources = BTreeSet::new();
    if !value.trim().is_empty() {
        for source in value.split(',').map(str::trim) {
            let eid = source
                .strip_prefix("ipn:")
                .ok_or("expected an ipn:node.service source EID")?;
            let (node, service) = eid
                .split_once('.')
                .ok_or("expected an ipn:node.service source EID")?;
            let node = node.parse()?;
            if node == 0 || !sources.insert(Ipn(node, service.parse()?)) {
                return Err(
                    "invalid or duplicate EID in RUST_BPSEC_REPORT_SOURCE_ALLOWLIST".into(),
                );
            }
        }
    }
    Ok(sources)
}

/// Converts a host timestamp to milliseconds from the DTN epoch.
fn dtn_time(now: SystemTime) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(now
        .duration_since(UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?
        .as_millis()
        .try_into()?)
}

/// Runs node 3 between the legacy node 2 and node 4 contacts.
/// This finite test uses one upstream custodian and one outstanding bundle.
pub fn run(directory: &Path, base: u16, count: usize) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(not(feature = "pause"))]
    if std::env::var_os("RUST_BPSEC_RELAY_PAUSE_CONFIG").is_some() {
        return Err("RUST_BPSEC_RELAY_PAUSE_CONFIG requires the Cargo feature `pause`".into());
    }
    if !(1024..=65530).contains(&base) || count == 0 {
        return Err("invalid relay test configuration".into());
    }
    let report_configuration = || {
        let routes = match std::env::var("RUST_BPSEC_REPORT_ROUTES") {
            Ok(value) => ReportRoutes::parse(&value)?,
            Err(std::env::VarError::NotPresent) => ReportRoutes::default(),
            Err(error) => return Err(error.into()),
        };
        let allowlist = match std::env::var("RUST_BPSEC_REPORT_TO_ALLOWLIST") {
            Ok(value) => authorized_report_nodes(&value)?,
            Err(std::env::VarError::NotPresent) => BTreeSet::new(),
            Err(error) => return Err(error.into()),
        };
        let sources = match std::env::var("RUST_BPSEC_REPORT_SOURCE_ALLOWLIST") {
            Ok(value) => authorized_report_sources(&value)?,
            Err(std::env::VarError::NotPresent) => BTreeSet::new(),
            Err(error) => return Err(error.into()),
        };
        let policy = DeletionReportPolicy {
            sources,
            report_to_nodes: allowlist,
        };
        Ok::<_, Box<dyn std::error::Error>>((routes, policy))
    };
    let (routes, policy) = report_configuration()?;
    let report_policy = std::env::var_os("RUST_BPSEC_DELETION_REPORTS")
        .is_some_and(|value| value == "1")
        .then_some(&policy);
    let relay_mode = || {
        let plain = match std::env::var("RUST_BPSEC_PLAIN_FORWARDING").as_deref() {
            Ok("1") => true,
            Ok("0") | Err(std::env::VarError::NotPresent) => false,
            _ => return Err("RUST_BPSEC_PLAIN_FORWARDING must be 0 or 1".into()),
        };
        let downstream_node = match std::env::var("RUST_BPSEC_PLAIN_NEXT_NODE").as_deref() {
            Ok("50") if plain => 50,
            Ok("40") | Err(std::env::VarError::NotPresent) => 40,
            _ => return Err("RUST_BPSEC_PLAIN_NEXT_NODE must be 40 or, in plain mode, 50".into()),
        };
        let store = if plain {
            None
        } else {
            Some(RelayStore::open(directory)?)
        };
        Ok::<_, Box<dyn std::error::Error>>((downstream_node, store))
    };
    let (downstream_node, store) = relay_mode()?;
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, base + 3)).into())?;
    socket.listen(1)?;
    let listener: TcpListener = socket.into();
    let gate = std::env::var_os("RUST_BPSEC_RELAY_GATE");
    let data_routes = std::env::var_os("RUST_BPSEC_DATA_ROUTES_FILE");
    run_contacts(
        store.as_ref(),
        &listener,
        ((Ipv4Addr::LOCALHOST, base + 4).into(), downstream_node),
        count,
        ContactPolicy {
            gate: gate.as_deref().map(Path::new),
            report_policy,
            routes: &routes,
            data_routes: data_routes.as_deref().map(Path::new),
        },
    )
}

// Keep the active connection to the next forwarding node.
struct DownstreamContact {
    address: SocketAddr,
    socket: TcpStream,
    peer: SessionInit,
}

impl DownstreamContact {
    // Open a connection to the configured downstream peer.
    fn connect(
        address: SocketAddr,
        local: &SessionInit,
    ) -> Result<Self, Box<dyn std::error::Error>> {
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
            local,
        )?;
        if peer.node_id != "ipn:40.0" {
            return Err("unexpected downstream relay identity".into());
        }
        Ok(Self {
            address,
            socket: downstream,
            peer,
        })
    }
}

// Specify contact availability and interruption behavior.
struct ContactPolicy<'a> {
    gate: Option<&'a Path>,
    report_policy: Option<&'a DeletionReportPolicy>,
    routes: &'a ReportRoutes,
    data_routes: Option<&'a Path>,
}

/// Runs the relay over a bound listener and its configured downstream address.
fn run_contacts(
    store: Option<&RelayStore>,
    listener: &TcpListener,
    downstream: (SocketAddr, u64),
    count: usize,
    policy: ContactPolicy<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let ContactPolicy {
        gate,
        report_policy,
        routes,
        data_routes,
    } = policy;
    let (downstream_address, downstream_node) = downstream;
    let downstream_contact = || {
        let resolve_destination = || {
            // A route may reach a destination in another allocator through the existing
            // lab contact. Session authentication still checks the next hop's own EID.
            let destination_node = if store.is_none() {
                let allocator = match std::env::var("RUST_BPSEC_PLAIN_DEST_ALLOCATOR") {
                    Ok(value) => value.parse::<u32>()?,
                    Err(std::env::VarError::NotPresent) => 0,
                    Err(error) => return Err(error.into()),
                };
                Ipn::from_parts(allocator, downstream_node.try_into()?, 0).0
            } else {
                downstream_node
            };
            Ok::<_, Box<dyn std::error::Error>>(destination_node)
        };
        let destination_node = resolve_destination()?;

        listener.set_nonblocking(true)?;
        let local = SessionInit {
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 17000,
            node_id: "ipn:30.0".into(),
        };

        let connect_downstream = || {
            let deadline = Instant::now() + WAIT;
            let mut downstream = loop {
                match TcpStream::connect_timeout(&downstream_address, Duration::from_secs(2)) {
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
            if peer.node_id != format!("ipn:{downstream_node}.0") {
                return Err("unexpected downstream relay identity".into());
            }
            writeln!(io::stdout(), "Rust relay downstream contact ready")?;
            Ok::<_, Box<dyn std::error::Error>>((downstream, peer))
        };
        let (downstream, peer) = connect_downstream()?;

        Ok::<_, Box<dyn std::error::Error>>((destination_node, local, downstream, peer))
    };
    let (destination_node, local, mut downstream, peer) = downstream_contact()?;

    let (mut upstream, mut upstream_peer) = accept_upstream(listener, &local, WAIT)?;
    let reopen_upstream =
        std::env::var_os("RUST_BPSEC_RELAY_RECONNECT").is_some_and(|value| value == "1");

    let Some(store) = store else {
        let mut forward_plain = || {
            for id in 1..=count as u64 {
                receive_bundle_with_commit(
                    &mut DeadlineStream::new(&mut upstream, WAIT)?,
                    &local,
                    17000,
                    |wire| {
                        let received = Instant::now();
                        let now = dtn_time(SystemTime::now())
                            .map_err(|error| io::Error::other(error.to_string()))?;
                        let residence = received.elapsed().as_millis() as u64;
                        let forwarded =
                            prepare_plain_forwarding(wire, destination_node, residence, now)
                                .map_err(|error| {
                                    io::Error::new(io::ErrorKind::InvalidData, error)
                                })?;
                        send_bundle(
                            &mut DeadlineStream::new(&mut downstream, WAIT)?,
                            &peer,
                            id,
                            4096,
                            &forwarded,
                        )
                    },
                )?;
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        forward_plain()?;
        return Ok(());
    };
    let mut downstream = DownstreamContact {
        address: downstream_address,
        socket: downstream,
        peer,
    };
    let mut recover_store = || {
        let recover_sequences = || {
            let recovered = store.pending()?;
            let accepted = store.accepted_sequences()?;
            let expired = store.expired()?;
            let mut assigned: Vec<_> = recovered
                .iter()
                .map(|record| record.downstream.sequence_number)
                .chain(accepted.iter().copied())
                .chain(expired.iter().map(|transfer| transfer.sequence_number))
                .collect();
            assigned.sort_unstable();
            if assigned.len() > count || assigned.iter().copied().ne(0..assigned.len() as u64) {
                return Err("relay store has inconsistent downstream sequence history".into());
            }
            let next_sequence = assigned.len() as u64;
            if !accepted.is_empty() || !expired.is_empty() {
                writeln!(
                    io::stdout(),
                    "Rust relay restored {next_sequence} assigned sequences"
                )?;
            }
            Ok::<_, Box<dyn std::error::Error>>((recovered, next_sequence))
        };
        let (recovered, next_sequence) = recover_sequences()?;

        let mut replay_pending = || {
            for record in &recovered {
                writeln!(
                    io::stdout(),
                    "Rust relay recovered pending sequence {}",
                    record.downstream.sequence_number
                )?;
                forward(
                    store,
                    record,
                    (&mut upstream, &upstream_peer),
                    &mut downstream,
                    &local,
                    report_policy,
                    data_routes,
                )?;
            }
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        replay_pending()?;

        Ok::<_, Box<dyn std::error::Error>>(next_sequence)
    };
    let next_sequence = recover_store()?;
    let mut next_index = next_sequence;
    let mut reconnects = 0;
    let mut inbox = DuplexInbox::default();
    #[cfg(feature = "pause")]
    let pause_policy = load_pause_policy()?;
    #[cfg(feature = "pause")]
    let (mut limiter, mut ingress_bytes, mut ingress_window) = (
        bpsec_bplib_rust::pause::PauseLimiter::default(),
        0u64,
        Instant::now(),
    );
    let mut remaining = count as u64 - next_sequence;
    let mut reply_id = next_sequence + 1;
    let process_receptions = || {
        while remaining != 0 {
            let receive_upstream = || {
                let (_, wire) = loop {
                    match inbox.receive(
                        &mut DeadlineStream::new(&mut upstream, WAIT)?,
                        &local,
                        17000,
                    ) {
                        Ok(bundle) => break bundle,
                        Err(error)
                            if reopen_upstream && reconnects < 3 && is_contact_loss(&error) =>
                        {
                            writeln!(
                                io::stdout(),
                                "Rust relay reopening upstream contact: {error}"
                            )?;
                            reconnects += 1;
                            drop(upstream);
                            inbox = DuplexInbox::default();
                            reply_id = 1;
                            (upstream, upstream_peer) =
                                accept_upstream(listener, &local, Duration::from_secs(45))?;
                        }
                        Err(error) => {
                            return Err(format!("upstream bundle reception failed: {error}").into())
                        }
                    }
                };
                Ok::<_, Box<dyn std::error::Error>>((wire, upstream))
            };
            let (wire, returned) = receive_upstream()?;
            upstream = returned;

            if let Err(error) = validate_reception(&wire) {
                writeln!(
                    io::stdout(),
                    "Rust relay discarded malformed reception: {error}"
                )?;
                remaining -= 1;
                continue;
            }
            let mut persist_reception = || {
                let candidate = CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: next_index,
                    admin: NODE,
                };
                let (record, accepted) = if let Some(found) =
                    store.find_retry(&wire, candidate).map_err(|error| {
                        format!(
                    "relay store could not check retry sequence {next_index} ({:?}): {error}",
                    error.kind()
                    )
                    })? {
                    found
                } else {
                    let record = store.accept(&wire, candidate).map_err(|error| {
                        format!("relay store could not persist sequence {next_index}: {error}")
                    })?;
                    next_index += 1;
                    remaining -= 1;
                    (record, false)
                };
                let index = record.downstream.sequence_number;
                if record.upstream.admin != Ipn(20, 0) {
                    return Err("unexpected upstream custodian".into());
                }
                Ok::<_, Box<dyn std::error::Error>>((record, accepted, index))
            };
            let (record, accepted, index) = persist_reception()?;

            let now = dtn_time(SystemTime::now())?;
            if !accepted {
                if let Err(error) = prepare_forwarding(&record.wire, 0, now) {
                    retire_unforwardable(store, &record, now, report_policy, error)?;
                    continue;
                }
            }
            let send_acceptance = || {
                let ccs = encode_acceptance(NODE, record.upstream, now, index)?;
                reply_id = reply_id.max(index + 1);
                loop {
                    match inbox.send_reply(
                        &mut DeadlineStream::new(&mut upstream, WAIT)?,
                        &local,
                        &upstream_peer,
                        17000,
                        reply_id,
                        &ccs,
                    ) {
                        Ok(()) => {
                            reply_id += 1;
                            break;
                        }
                        Err(error)
                            if reopen_upstream && reconnects < 3 && is_contact_loss(&error) =>
                        {
                            writeln!(
            io::stdout(),
                        "Rust relay reopening upstream contact to replay custody {index}: {error}"
        )?;
                            reconnects += 1;
                            drop(upstream);
                            inbox = DuplexInbox::default();
                            reply_id = 1;
                            (upstream, upstream_peer) =
                                accept_upstream(listener, &local, Duration::from_secs(45))?;
                        }
                        Err(error) => {
                            return Err(format!(
                                "upstream custody acknowledgment for {index} failed: {error}"
                            )
                            .into())
                        }
                    }
                }
                Ok::<_, Box<dyn std::error::Error>>(upstream)
            };
            upstream = send_acceptance()?;

            // A Pause is a separate TCPCL transfer after the ordinary custody signal.
            #[cfg(feature = "pause")]
            {
                let mut send_pause = || -> Result<(), Box<dyn std::error::Error>> {
                    if let Some(policy) = pause_policy.clone() {
                        let instant = Instant::now();
                        if instant.duration_since(ingress_window) >= Duration::from_secs(1) {
                            ingress_window = instant;
                            ingress_bytes = 0;
                        }
                        ingress_bytes = ingress_bytes.saturating_add(wire.len() as u64);
                        let stored = store.pending_wire_bytes()?;
                        let mut correlation = [0; 16];
                        correlation[..8]
                            .copy_from_slice(&record.upstream.sequence_id.to_be_bytes());
                        correlation[8..]
                            .copy_from_slice(&record.upstream.sequence_number.to_be_bytes());
                        if let Some(signal) = limiter.signal(
                            policy,
                            &correlation,
                            stored,
                            ingress_bytes,
                            reply_id,
                            instant,
                        )? {
                            let result = inbox.send_reply(
                                &mut DeadlineStream::new(&mut upstream, WAIT)?,
                                &local,
                                &upstream_peer,
                                17000,
                                reply_id,
                                &signal,
                            );
                            reply_id += 1;
                            if let Err(error) = result {
                                eprintln!("Rust relay Pause transfer failed: {error}");
                                let _ = upstream.shutdown(std::net::Shutdown::Both);
                            }
                        }
                    }
                    Ok(())
                };
                send_pause()?;
            }

            if accepted {
                continue;
            }
            let mut dispatch_record = || {
                if index == 0 {
                    if let Some(gate) = gate {
                        writeln!(
                            io::stdout(),
                            "Rust relay persisted sequence 0 and sent upstream acceptance"
                        )?;
                        wait_gate(gate)?;
                    }
                }
                forward(
                    store,
                    &record,
                    (&mut upstream, &upstream_peer),
                    &mut downstream,
                    &local,
                    report_policy,
                    data_routes,
                )?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            dispatch_record()?;

            // Bound retries without progress. A completed downstream custody
            // transfer gives the next bundle a fresh recovery budget.
            reconnects = 0;
        }
        Ok::<_, Box<dyn std::error::Error>>(upstream)
    };
    upstream = process_receptions()?;
    let mut drain_pending = || -> Result<(), Box<dyn std::error::Error>> {
        let deadline = Instant::now() + WAIT;
        loop {
            let pending = store.pending()?;
            dispatch_expiration_reports(
                store,
                (&mut upstream, &upstream_peer),
                (&mut downstream.socket, &downstream.peer),
                routes,
            )?;
            if pending.is_empty() {
                return Ok(());
            }
            let path = data_routes.ok_or("no configured data route; custody remains pending")?;
            if Instant::now() >= deadline {
                return Err("data route wait expired with custody pending".into());
            }
            std::thread::sleep(Duration::from_millis(100));
            for record in pending {
                forward(
                    store,
                    &record,
                    (&mut upstream, &upstream_peer),
                    &mut downstream,
                    &local,
                    report_policy,
                    Some(path),
                )?;
            }
        }
    };
    drain_pending()
}

/// Identify I/O failures that require a fresh upstream TCPCL session.
fn is_contact_loss(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::TimedOut
    )
}

/// Accept a fresh upstream lab contact within the requested recovery window.
fn accept_upstream(
    listener: &TcpListener,
    local: &SessionInit,
    timeout: Duration,
) -> Result<(TcpStream, SessionInit), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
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
        &mut DeadlineStream::new(&mut upstream, timeout)?,
        false,
        local,
    )?;
    if upstream_peer.node_id != "ipn:20.0" {
        return Err("unexpected upstream relay identity".into());
    }

    Ok((upstream, upstream_peer))
}

/// Offers queued reports to a direct destination or its next hop after the
/// finite custody exchange. A failed TCPCL transfer leaves the report queued.
fn dispatch_expiration_reports(
    store: &RelayStore,
    upstream: (&mut TcpStream, &SessionInit),
    downstream: (&mut TcpStream, &SessionInit),
    routes: &ReportRoutes,
) -> Result<(), Box<dyn std::error::Error>> {
    for (custody, wire) in store.pending_expiration_reports()? {
        let report = Bundle::decode_legacy_admin(&wire)?;
        let now = dtn_time(SystemTime::now())?;
        if now.saturating_sub(report.creation_time_ms) <= report.lifetime_ms {
            let (socket, peer) = match routes.next_hop(report.destination.0) {
                Some(20) => (&mut *upstream.0, upstream.1),
                Some(40) => (&mut *downstream.0, downstream.1),
                _ => continue,
            };
            // Bind the reporting EID and full payload to a reporter-specific key.
            let wire = if let Some(path) = std::env::var_os("RUST_BPSEC_REPORT_SIGNING_KEY") {
                let key = bpsec_crypto::SoftwareCryptoProvider::load(
                    path,
                    bpsec_crypto::Usage::Integrity,
                )?;
                bpsec_bplib_rust::bib::add_payload_bib_with_scope(
                    &wire,
                    &key,
                    report.source,
                    bpsec_bplib_rust::bib::IntegrityScope::FULL,
                )?
            } else {
                wire.clone()
            };
            send_bundle(
                &mut DeadlineStream::new(socket, WAIT)?,
                peer,
                report.sequence,
                4096,
                &wire,
            )?;
        }
        store.retire_expiration_report(custody, &wire)?;
    }
    Ok(())
}

/// Expires a stale record or forwards it and commits a matched downstream CCS.
fn forward(
    store: &RelayStore,
    record: &RelayRecord,
    upstream: (&mut TcpStream, &SessionInit),
    downstream: &mut DownstreamContact,
    local: &SessionInit,
    report_policy: Option<&DeletionReportPolicy>,
    data_routes: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let index = record.downstream.sequence_number;
    let staged_at = store.staged_at(record)?;
    let mut reconnected = false;
    loop {
        let now = SystemTime::now();
        // A wall-clock step or filesystem clock skew can put staging in the future.
        // In that case there is no positive local residence time to add.
        let residence_ms = now
            .duration_since(staged_at)
            .unwrap_or_default()
            .as_millis()
            .try_into()?;
        let now_dtn_ms = dtn_time(now)?;
        let forwarded = match prepare_forwarding(&record.wire, residence_ms, now_dtn_ms) {
            Ok(wire) => wire,
            Err(error) => {
                return retire_unforwardable(store, record, now_dtn_ms, report_policy, error)
            }
        };
        let resolve_hop = || {
            let destination = forwarding_destination(&forwarded)?;
            let next_hop = match data_routes {
                Some(path) => {
                    ReportRoutes::parse(&std::fs::read_to_string(path)?)?.next_hop(destination.0)
                }
                None => match destination.0 {
                    50 | 40 => Some(40),
                    20 => Some(20),
                    _ => None,
                },
            };
            Ok::<_, Box<dyn std::error::Error>>(next_hop)
        };
        let next_hop = resolve_hop()?;
        let (socket, peer, custodian) = match next_hop {
            Some(20) => (&mut *upstream.0, upstream.1, Ipn(20, 0)),
            Some(40) => (&mut downstream.socket, &downstream.peer, Ipn(40, 0)),
            _ => return Ok(()),
        };
        let signal = (|| -> io::Result<_> {
            send_bundle(
                &mut DeadlineStream::new(socket, WAIT)?,
                peer,
                index + 1,
                4096,
                &forwarded,
            )?;
            receive_bundle(&mut DeadlineStream::new(socket, WAIT)?, local, 17000)
        })();
        let (_, signal) = match signal {
            Ok(value) => value,
            Err(error)
                if !reconnected
                    && custodian == Ipn(40, 0)
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                    ) =>
            {
                // Release the old session even on timeout. A single-contact
                // peer may wait for EOF before accepting another handshake.
                let _ = downstream.socket.shutdown(std::net::Shutdown::Both);
                *downstream = DownstreamContact::connect(downstream.address, local)?;
                reconnected = true;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let verify_downstream_acceptance = || {
            let signals = decode_ccs_bundle(&signal, custodian, NODE)?;
            if !store.acknowledge(record, &signals)? {
                return Err("downstream did not accept the pending relay bundle".into());
            }
            writeln!(
                io::stdout(),
                "Rust relay closed custody for sequence {index}"
            )?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        verify_downstream_acceptance()?;
        return Ok(());
    }
}

/// Retires a bundle after a supported terminal decision and persists its report.
fn retire_unforwardable(
    store: &RelayStore,
    record: &RelayRecord,
    now: u64,
    report_policy: Option<&DeletionReportPolicy>,
    error: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    let reason = match error {
        LIFETIME_EXPIRED => DeletionReason::LifetimeExpired,
        HOP_LIMIT_EXCEEDED => DeletionReason::HopLimitExceeded,
        BLOCK_UNSUPPORTED => DeletionReason::BlockUnsupported,
        _ => DeletionReason::BlockUnintelligible,
    };
    let index = record.downstream.sequence_number;
    let report = if let Some(policy) = report_policy {
        // The high bit keeps the report creation tuple distinct from lab CCS.
        requested_deletion_report(&record.wire, NODE, now, index | (1 << 63), policy, reason)?
    } else {
        None
    };
    store.expire_with_report(record, report.as_deref())?;
    match reason {
        DeletionReason::LifetimeExpired => {
            writeln!(io::stdout(), "Rust relay expired sequence {index}")?
        }
        DeletionReason::HopLimitExceeded => writeln!(
            io::stdout(),
            "Rust relay deleted sequence {index}: hop limit exceeded"
        )?,
        DeletionReason::BlockUnsupported | DeletionReason::BlockUnintelligible => {
            writeln!(io::stdout(), "Rust relay deleted sequence {index}: {error}")?
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use bpsec_bplib_rust::bpsec::requested_expiration_report;
    use bpsec_bplib_rust::{
        bpsec::{protect, unprotect},
        bundle::Bundle,
    };
    use std::fs;

    // Keep temporary working storage local to this operation.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        /// Removes the scenario's isolated durable queue.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Supplies the negotiated limits used by the simulated neighbor.
    fn peer(node_id: &str) -> SessionInit {
        SessionInit {
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 17000,
            node_id: node_id.into(),
        }
    }

    /// Models node 20 forwarding an administrative bundle on a separate
    /// TCPCL contact to node 10, which hosts the report-to service.
    fn deliver_report_to_destination(next_hop: &SessionInit, report: &[u8]) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        let destination = peer("ipn:10.0");
        std::thread::scope(|scope| {
            let receiving = scope.spawn(|| {
                let mut stream = DeadlineStream::new(&mut receiver, WAIT).unwrap();
                assert_eq!(
                    handshake(&mut stream, false, &destination).unwrap(),
                    *next_hop
                );
                let (transfer_id, received) =
                    receive_bundle(&mut stream, &destination, 17000).unwrap();
                assert_eq!(transfer_id, 1);
                let bundle = Bundle::decode_legacy_admin(&received).unwrap();
                assert_eq!(bundle.destination, Ipn(10, 7));
                assert_eq!(bundle.source, NODE);
                assert_eq!(received, report);
            });
            let mut stream = DeadlineStream::new(&mut sender, WAIT).unwrap();
            let contact = handshake(&mut stream, true, next_hop).unwrap();
            assert_eq!(contact, destination);
            send_bundle(&mut stream, &contact, 1, 4096, report).unwrap();
            receiving.join().unwrap();
        });
    }

    /// Checks direct, static, and absent routes and rejects invalid configuration.
    #[test]
    fn report_routes_use_only_known_contacts() {
        let routes = ReportRoutes::parse("10=20, 50=40").unwrap();
        assert_eq!(routes.next_hop(20), Some(20));
        assert_eq!(routes.next_hop(40), Some(40));
        assert_eq!(routes.next_hop(10), Some(20));
        assert_eq!(routes.next_hop(50), Some(40));
        assert_eq!(routes.next_hop(60), None);
        for invalid in ["10", "10=30", "0=20", "20=40", "10=20,10=40"] {
            assert!(ReportRoutes::parse(invalid).is_err());
        }
    }

    /// Proves a transport ACK alone leaves custody pending and that reopening
    /// the store retries the same protected bundle without upstream replay.
    /// An older expired record is skipped and keeps its assigned ordinal.
    /// Its report is retried through a static next hop to the final endpoint.
    #[test]
    fn withdrawn_route_retains_custody_until_a_different_contact_accepts() {
        let mut nonce = [0; 16];
        bpsec_crypto::SoftwareCryptoProvider::random(&mut nonce).unwrap();
        let scratch = Scratch(
            std::env::temp_dir().join(format!("relay-route-{:x}", u128::from_be_bytes(nonce))),
        );
        let store = RelayStore::open(&scratch.0).unwrap();
        let routes = scratch.0.join("routes");
        let gate = scratch.0.join("gate");
        fs::write(&routes, "50=40").unwrap();
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: None,
            creation_time_ms: 1,
            sequence: 0,
            lifetime_ms: u64::MAX,
            payload: b"route change",
        };
        let key =
            bpsec_crypto::SoftwareCryptoProvider::generate(bpsec_crypto::Usage::Confidentiality)
                .unwrap();
        let protected = protect(&key, &bundle.encode_with_custody(1, 1, Ipn(20, 0))).unwrap();
        let incoming = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let outgoing = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = outgoing.local_addr().unwrap();
        std::thread::scope(|scope| {
            let relay = scope.spawn(|| {
                run_contacts(
                    Some(&store),
                    &incoming,
                    (address, 40),
                    1,
                    ContactPolicy {
                        gate: Some(&gate),
                        report_policy: None,
                        routes: &ReportRoutes::default(),
                        data_routes: Some(&routes),
                    },
                )
                .map_err(|e| e.to_string())
            });
            let (mut next, _) = outgoing.accept().unwrap();
            handshake(
                &mut DeadlineStream::new(&mut next, WAIT).unwrap(),
                false,
                &peer("ipn:40.0"),
            )
            .unwrap();
            let mut previous = TcpStream::connect(incoming.local_addr().unwrap()).unwrap();
            let upstream = peer("ipn:20.0");
            let mut source = DeadlineStream::new(&mut previous, WAIT).unwrap();
            let local = handshake(&mut source, true, &upstream).unwrap();
            send_bundle(&mut source, &local, 1, 4096, &protected).unwrap();
            let (_, acceptance) = receive_bundle(&mut source, &upstream, 17000).unwrap();
            assert!(decode_ccs_bundle(&acceptance, NODE, Ipn(20, 0)).unwrap()[0].accepted);
            fs::write(&routes, "").unwrap();
            fs::write(&gate, "").unwrap();
            next.set_read_timeout(Some(Duration::from_millis(400)))
                .unwrap();
            let error = next.peek(&mut [0]).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ));
            let pending = store.pending().unwrap();
            assert_eq!(pending.len(), 1);
            let replacement = scratch.0.join("replacement");
            fs::write(&replacement, "50=20").unwrap();
            fs::rename(replacement, &routes).unwrap();
            let (_, forwarded) = receive_bundle(&mut source, &upstream, 17000).unwrap();
            assert_eq!(
                Bundle::decode_legacy_lab(&unprotect(&key, &forwarded).unwrap()).unwrap(),
                bundle
            );
            let ccs = encode_acceptance(Ipn(20, 0), pending[0].downstream, 1, 0).unwrap();
            send_bundle(&mut source, &local, 2, 4096, &ccs).unwrap();
            relay.join().unwrap().unwrap();
            assert!(store.pending().unwrap().is_empty());
            assert_eq!(store.accepted().unwrap(), pending);
        });
    }

    /// Proves a transport ACK alone leaves custody pending and that reopening
    /// the store retries the same protected bundle without upstream replay.
    /// An older expired record is skipped and keeps its assigned ordinal.
    /// Its report is retried through a static next hop to the final endpoint.
    #[test]
    fn recovers_after_downstream_disconnect_before_custody_signal() {
        let mut nonce = [0; 16];
        bpsec_crypto::random(&mut nonce).unwrap();
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "bpsec-relay-recovery-{:032x}",
            u128::from_be_bytes(nonce)
        )));
        let key = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        let bundle = Bundle {
            destination: Ipn(50, 1),
            source: Ipn(10, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: 0,
            lifetime_ms: u64::MAX,
            payload: b"relay recovery",
        };
        let custodian = Ipn(20, 0);
        let wire = protect(&key, &bundle.encode_with_custody(7, 3, custodian)).unwrap();
        let stale = Bundle {
            report_to: Some(Ipn(10, 7)),
            sequence: 1,
            lifetime_ms: 1,
            ..bundle
        };
        let stale_transfer = CustodyTransfer {
            sequence_id: 7,
            sequence_number: 2,
            admin: custodian,
        };
        let stale_wire = protect(
            &key,
            &stale.encode_with_deletion_request(stale_transfer, true),
        )
        .unwrap();
        let mut saved_report = None;
        let routes = ReportRoutes::parse("10=20").unwrap();
        let allowed_policy = DeletionReportPolicy {
            sources: authorized_report_sources("ipn:10.1").unwrap(),
            report_to_nodes: authorized_report_nodes("10").unwrap(),
        };
        let denied_source = DeletionReportPolicy {
            sources: authorized_report_sources("ipn:10.2").unwrap(),
            report_to_nodes: allowed_policy.report_to_nodes.clone(),
        };
        let denied_destination = DeletionReportPolicy {
            sources: allowed_policy.sources.clone(),
            report_to_nodes: authorized_report_nodes("20").unwrap(),
        };
        for policy in [DeletionReportPolicy::default(), denied_destination] {
            assert!(
                requested_expiration_report(&stale_wire, NODE, 300, 1, &policy)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(authorized_report_sources("ipn:10.1,ipn:10.1").is_err());
        assert!(authorized_report_sources("ipn:10").is_err());
        assert!(authorized_report_nodes("0").is_err());
        assert!(authorized_report_nodes("10,10").is_err());
        // Expiration still retires the bundle when its exact source EID is denied.
        let store = RelayStore::open(&scratch.0).unwrap();
        let denied_queue = scratch.0.join("denied-source");
        let denied_store = RelayStore::open(&denied_queue).unwrap();
        let record = denied_store
            .accept(
                &stale_wire,
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: 0,
                    admin: NODE,
                },
            )
            .unwrap();
        retire_unforwardable(
            &denied_store,
            &record,
            300,
            Some(&denied_source),
            LIFETIME_EXPIRED,
        )
        .unwrap();
        assert!(denied_store.pending().unwrap().is_empty());
        assert!(denied_store
            .expiration_report(stale_transfer)
            .unwrap()
            .is_none());
        drop(store);
        let expired_transfer = CustodyTransfer {
            sequence_id: 30,
            sequence_number: 0,
            admin: NODE,
        };
        let upstream = peer("ipn:20.0");
        let downstream = peer("ipn:40.0");

        for attempt in 0..3 {
            let restarting = attempt != 0;
            let store = RelayStore::open(&scratch.0).unwrap();
            if attempt == 1 {
                // Simulate a clock step backward between staging and recovery.
                let pending_path = fs::read_dir(&scratch.0)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|path| path.extension().is_some_and(|ext| ext == "pending"))
                    .unwrap();
                fs::OpenOptions::new()
                    .write(true)
                    .open(pending_path)
                    .unwrap()
                    .set_times(
                        fs::FileTimes::new()
                            .set_modified(SystemTime::now() + Duration::from_secs(60)),
                    )
                    .unwrap();
            }
            let incoming = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let outgoing = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let upstream_address = incoming.local_addr().unwrap();
            let downstream_address = outgoing.local_addr().unwrap();
            std::thread::scope(|scope| {
                let relay = scope.spawn(|| {
                    run_contacts(
                        Some(&store),
                        &incoming,
                        (downstream_address, 40),
                        if attempt == 0 { 3 } else { 2 },
                        ContactPolicy {
                            gate: None,
                            report_policy: Some(&allowed_policy),
                            routes: &routes,
                            data_routes: None,
                        },
                    )
                    .map_err(|error| error.to_string())
                });
                let (mut socket, _) = outgoing.accept().unwrap();
                let mut receiver = DeadlineStream::new(&mut socket, WAIT).unwrap();
                handshake(&mut receiver, false, &downstream).unwrap();

                let mut source_socket = TcpStream::connect(upstream_address).unwrap();
                let mut source = DeadlineStream::new(&mut source_socket, WAIT).unwrap();
                let source_relay = handshake(&mut source, true, &upstream).unwrap();
                if !restarting {
                    let mut corrupt = wire.clone();
                    // A keyless relay verifies the primary CRC; ciphertext has no CRC.
                    corrupt[3] ^= 4;
                    send_bundle(&mut source, &source_relay, 1, 4096, &corrupt).unwrap();
                    send_bundle(&mut source, &source_relay, 2, 4096, &stale_wire).unwrap();
                    send_bundle(&mut source, &source_relay, 3, 4096, &wire).unwrap();
                    let (ccs_id, ccs) = receive_bundle(&mut source, &upstream, 17000).unwrap();
                    assert_eq!(ccs_id, 2);
                    let signals = decode_ccs_bundle(&ccs, NODE, Ipn(20, 0)).unwrap();
                    assert!(signals.iter().any(|signal| signal.accepted
                        && signal.sequence_id == 7
                        && signal.ranges.iter().any(|range| range.contains(&3))));
                }

                if attempt == 2 {
                    let (id, report) = receive_bundle(&mut source, &upstream, 17000).unwrap();
                    assert_eq!(id, 1 << 63);
                    assert_eq!(
                        Bundle::decode_legacy_admin(&report).unwrap().destination,
                        Ipn(10, 7)
                    );
                    assert_eq!(saved_report.as_deref(), Some(report.as_slice()));
                    deliver_report_to_destination(&upstream, &report);
                    relay.join().unwrap().unwrap();
                    assert!(store.expiration_report(stale_transfer).unwrap().is_none());
                    assert_eq!(store.expired().unwrap(), [expired_transfer]);
                    return;
                }

                let (id, forwarded) = match receive_bundle(&mut receiver, &downstream, 17000) {
                    Ok(bundle) => bundle,
                    Err(error) => panic!(
                        "downstream receive failed: {error}; relay: {:?}",
                        relay.join().unwrap()
                    ),
                };
                assert_eq!(id, 2);
                assert_eq!(store.expired().unwrap(), [expired_transfer]);
                let report = store.expiration_report(stale_transfer).unwrap().unwrap();
                if restarting {
                    assert_eq!(saved_report.as_deref(), Some(report.as_slice()));
                } else {
                    assert!(report.windows(3).any(|bytes| bytes == [0x82, 0xf5, 0x1b]));
                    saved_report = Some(report);
                }
                let pending = store.pending().unwrap();
                assert_eq!(pending.len(), 1);
                assert_eq!(pending[0].wire, forwarded);
                assert_eq!(
                    Bundle::decode_legacy_lab(&unprotect(&key, &forwarded).unwrap())
                        .unwrap()
                        .payload,
                    b"relay recovery"
                );
                if restarting {
                    // Lose the contact after the transport ACK and restore
                    // it without restarting node 3 or replaying upstream.
                    socket.shutdown(std::net::Shutdown::Both).unwrap();
                    let (mut restored, _) = outgoing.accept().unwrap();
                    let mut receiver = DeadlineStream::new(&mut restored, WAIT).unwrap();
                    let relay_peer = handshake(&mut receiver, false, &downstream).unwrap();
                    let (retry_id, retry) =
                        receive_bundle(&mut receiver, &downstream, 17000).unwrap();
                    assert_eq!(retry_id, id);
                    assert_eq!(retry, forwarded);
                    assert_eq!(store.pending().unwrap(), pending);
                    let ccs = encode_acceptance(Ipn(40, 0), pending[0].downstream, 1, 0).unwrap();
                    send_bundle(&mut receiver, &relay_peer, 1, 4096, &ccs).unwrap();
                    // Observe the report transfer without acknowledging it.
                    let mut first_byte = [0];
                    io::Read::read_exact(&mut source, &mut first_byte).unwrap();
                    assert_eq!(first_byte, [1]);
                    source_socket.shutdown(std::net::Shutdown::Both).unwrap();
                    assert!(relay.join().unwrap().is_err());
                    assert_eq!(
                        store.expiration_report(stale_transfer).unwrap(),
                        saved_report
                    );
                    assert!(store.pending().unwrap().is_empty());
                    assert_eq!(store.accepted().unwrap(), pending);
                } else {
                    socket.shutdown(std::net::Shutdown::Both).unwrap();
                    assert!(relay.join().unwrap().is_err());
                    assert_eq!(store.pending().unwrap(), pending);
                    assert!(store.accepted().unwrap().is_empty());
                }
            });
        }
    }
}

// Resolve the configured pause and resume behavior.
#[cfg(feature = "pause")]
fn load_pause_policy() -> Result<Option<bpsec_bplib_rust::pause::Policy>, Box<dyn std::error::Error>>
{
    let pause_policy = std::env::var_os("RUST_BPSEC_RELAY_PAUSE_CONFIG")
        .map(|path| bpsec_bplib_rust::pause::Policy::load(Path::new(&path)))
        .transpose()?
        .flatten();
    #[cfg(feature = "pause")]
    if pause_policy
        .as_ref()
        .is_some_and(|p| p.local != NODE.0 || p.upstream != 20)
    {
        return Err("Pause policy must match the local and upstream contact EIDs".into());
    }
    Ok(pause_policy)
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod mission_checks {
    use super::*;
    // [T531] Deny ambiguous or zero report authorities and distinguish source services.
    #[test]
    fn reporting_allowlists_are_explicit() {
        assert!(authorized_report_nodes("").unwrap().is_empty());
        assert_eq!(authorized_report_nodes("10,20").unwrap().len(), 2);
        assert!(authorized_report_sources(" ").unwrap().is_empty());
        assert_eq!(
            authorized_report_sources("ipn:10.1, ipn:10.2")
                .unwrap()
                .len(),
            2
        );
        for input in ["ipn:0.1", "ipn:10.1,ipn:10.1", "10.1", "ipn:10"] {
            assert!(authorized_report_sources(input).is_err());
        }
    }
    // Initialize local state before opening the contact.
    fn init(id: &str) -> SessionInit {
        SessionInit {
            node_id: id.into(),
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 17000,
        }
    }
    // [T532] Enforce TCPCL upstream identity and bounded acceptance.
    #[test]
    fn validate_contact_before_reopening() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let local = init("ipn:30.0");
        assert!(accept_upstream(&listener, &local, Duration::ZERO).is_err());
        for node in ["ipn:21.0", "ipn:20.0"] {
            let addr = listener.local_addr().unwrap();
            let worker = std::thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                handshake(
                    &mut DeadlineStream::new(&mut stream, Duration::from_secs(6)).unwrap(),
                    true,
                    &init(node),
                )
                .unwrap()
            });
            assert_eq!(
                accept_upstream(&listener, &local, Duration::from_secs(6)).is_ok(),
                node == "ipn:20.0"
            );
            assert_eq!(worker.join().unwrap().node_id, local.node_id);
        }
    }
    // [T530] Reject invalid port ranges and empty finite relay runs.
    #[test]
    fn invalid_finite_contact_parameters() {
        for (base, count) in [(1023, 1), (65531, 1), (31000, 0)] {
            assert!(run(Path::new("."), base, count).is_err());
        }
    }
}

// Supplemental dispatch qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod dispatch_checks {
    use super::*;
    use std::{fs, process::Command, thread};
    // Build the peer settings used for the local protocol exchange.
    pub(super) fn peer(node: u64) -> SessionInit {
        SessionInit {
            node_id: format!("ipn:{node}.0"),
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 17000,
        }
    }
    // Build the test input with the identities and sequence supplied by the caller.
    pub(super) fn fixture(node: u64, seq: u64) -> Vec<u8> {
        let b = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 0)),
            creation_time_ms: 1,
            sequence: seq,
            lifetime_ms: u64::MAX,
            payload: b"relay",
        };
        let k = bpsec_crypto::SoftwareCryptoProvider::relay_vectors().1;
        bpsec_bplib_rust::bpsec::protect(&k, &b.encode_with_custody(9, seq, Ipn(node, 0))).unwrap()
    }
    // Resolve the downstream contact for this forwarding step.
    pub(super) fn contact(socket: &mut TcpStream, active: bool, node: u64) -> SessionInit {
        handshake(
            &mut DeadlineStream::new(socket, Duration::from_secs(4)).unwrap(),
            active,
            &peer(node),
        )
        .unwrap()
    }
    // Set up the contact sequence for the test.
    fn scenario(mode: &str) {
        let root = Path::new("store");
        if mode.starts_with("config") {
            let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = reserved.local_addr().unwrap().port() - 3;
            let error = run(root, base, 1).unwrap_err();
            if mode == "config-mismatch" {
                assert!(error.to_string().contains("plain mode"));
            } else {
                assert_eq!(
                    error.downcast_ref::<io::Error>().unwrap().kind(),
                    io::ErrorKind::AddrInUse
                );
            }
            assert_eq!(root.exists(), mode == "config-store");
            return;
        }
        let store = RelayStore::open(root).unwrap();
        if mode == "gap" || mode == "excess" {
            for seq in if mode == "gap" { vec![1] } else { vec![0, 1] } {
                store
                    .accept(
                        &fixture(20, seq),
                        CustodyTransfer {
                            sequence_id: 30,
                            sequence_number: seq,
                            admin: NODE,
                        },
                    )
                    .unwrap();
            }
        }
        let rx = TcpListener::bind("127.0.0.1:0").unwrap();
        let tx = TcpListener::bind("127.0.0.1:0").unwrap();
        let input = rx.local_addr().unwrap();
        let output = tx.local_addr().unwrap();
        let policy = ReportRoutes::default();
        thread::scope(|scope| {
            let task = scope.spawn(|| {
                run_contacts(
                    (mode != "plain").then_some(&store),
                    &rx,
                    (output, 40),
                    1,
                    ContactPolicy {
                        gate: None,
                        report_policy: None,
                        routes: &policy,
                        data_routes: None,
                    },
                )
                .map_err(|e| e.to_string())
            });
            let mut sock = tx.accept().unwrap().0;
            let _remote = contact(&mut sock, false, if mode == "plain" { 41 } else { 40 });
            if mode == "plain" {
                assert!(task
                    .join()
                    .unwrap()
                    .unwrap_err()
                    .contains("unexpected downstream"));
                return;
            }
            let connect = || {
                let mut s = TcpStream::connect(input).unwrap();
                let dest = contact(&mut s, true, 20);
                (s, dest)
            };
            let (mut link, mut dest) = connect();
            if mode == "gap" || mode == "excess" {
                assert!(task
                    .join()
                    .unwrap()
                    .unwrap_err()
                    .contains("inconsistent downstream sequence history"));
                assert_eq!(
                    store.pending().unwrap().len(),
                    if mode == "gap" { 1 } else { 2 }
                );
                return;
            }
            if mode == "retry" || mode == "limit" {
                for _ in 0..3 {
                    drop(link);
                    (link, dest) = connect();
                }
            }
            if mode == "limit" || mode == "closed" {
                drop(link);
                assert!(task
                    .join()
                    .unwrap()
                    .unwrap_err()
                    .contains("upstream bundle reception failed"));
                assert!(store.pending().unwrap().is_empty());
                return;
            }
            let wire = if mode == "wrong" {
                fixture(21, 1)
            } else {
                vec![0]
            };
            send_bundle(
                &mut DeadlineStream::new(&mut link, WAIT).unwrap(),
                &dest,
                1,
                4096,
                &wire,
            )
            .unwrap();
            let result = task.join().unwrap();
            if mode == "wrong" {
                assert!(result
                    .unwrap_err()
                    .contains("unexpected upstream custodian"));
            } else {
                result.unwrap();
                assert!(store.pending().unwrap().is_empty());
            }
        });
    }
    // [T552] Enforce the upstream reconnect budget and reject inconsistent assignment histories or an unexpected custodian.
    #[test]
    fn bounded_reconnect_and_durable_history() {
        if let Ok(mode) = std::env::var("CONTACT_CHECK_CHILD") {
            scenario(&mode);
            return;
        }
        for mode in [
            "config-store",
            "config-plain",
            "config-mismatch",
            "plain",
            "excess",
            "gap",
            "wrong",
            "closed",
            "retry",
            "limit",
        ] {
            let dir =
                std::env::temp_dir().join(format!("relay-turn-{}-{mode}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            for (k, _) in std::env::vars_os() {
                if k.to_string_lossy().starts_with("RUST_BPSEC_") {
                    cmd.env_remove(k);
                }
            }
            let result = cmd
                .current_dir(&dir)
                .args(["bounded_reconnect_and_durable_history", "--nocapture"])
                .env("CONTACT_CHECK_CHILD", mode)
                .env(
                    "RUST_BPSEC_PLAIN_FORWARDING",
                    if mode == "config-plain" { "1" } else { "0" },
                )
                .env(
                    "RUST_BPSEC_PLAIN_NEXT_NODE",
                    if mode == "config-store" { "40" } else { "50" },
                )
                .env(
                    "RUST_BPSEC_DELETION_REPORTS",
                    if mode == "config-store" { "0" } else { "1" },
                )
                .env(
                    "RUST_BPSEC_RELAY_RECONNECT",
                    if mode == "closed" { "0" } else { "1" },
                )
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{mode}: {result:?}"
            );
        }
    }
    // [T553] Match both local and upstream PAUSE node numbers.
    #[cfg(feature = "pause")]
    #[test]
    fn require_local_and_upstream_pause_identity() {
        if let Ok(mode) = std::env::var("PAUSE_CHECK_CHILD") {
            assert_eq!(load_pause_policy().is_ok(), mode == "ok");
            return;
        }
        for (name, local, upstream) in [("ok", 30, 20), ("local", 31, 20), ("peer", 30, 21)] {
            let path =
                std::env::temp_dir().join(format!("relay-check-{}-{name}", std::process::id()));
            let mut f = fs::File::create_new(&path).unwrap();
            writeln!(f,"enabled=true\nlocal_node={local}\nupstream_node={upstream}\ndownstream_node=40\nstorage_bytes=10000\ningress_bytes_per_second=10000\nstorage_percent=75\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=10").unwrap();
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["require_local_and_upstream_pause_identity"])
                .env("PAUSE_CHECK_CHILD", name)
                .env("RUST_BPSEC_RELAY_PAUSE_CONFIG", &path)
                .output()
                .unwrap();
            fs::remove_file(path).unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{result:?}"
            );
        }
    }
    // [T554] Require the configured next hop on a new TCPCL session.
    #[test]
    fn verify_redial_peer_before_forwarding() {
        for node in [40, 41] {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();
            thread::scope(|s| {
                let worker = s.spawn(|| {
                    let mut socket = server.accept().unwrap().0;
                    contact(&mut socket, false, node);
                });
                assert_eq!(
                    DownstreamContact::connect(addr, &peer(30)).is_ok(),
                    node == 40
                );
                worker.join().unwrap();
            });
        }
    }
}

// Supplemental recovery qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod recovery_checks {
    use super::dispatch_checks::{contact, fixture, peer};
    use super::*;
    use std::{fs, io::Write, thread};
    // Open a loopback listener for the test exchange.
    fn listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }
    // [T582] Distinguish a bounded empty accept from an invalid listener.
    #[test]
    fn empty_accept_and_bad_listener_are_distinct() {
        let server = listener();
        server.set_nonblocking(true).unwrap();
        let result = |l: &TcpListener| {
            accept_upstream(l, &peer(30), Duration::from_millis(15))
                .err()
                .unwrap()
                .downcast::<io::Error>()
                .unwrap()
                .kind()
        };
        assert_eq!(result(&server), io::ErrorKind::WouldBlock);
        let bound =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let inactive = TcpListener::from(bound);
        assert_eq!(result(&inactive), io::ErrorKind::InvalidInput);
    }
    // Run the receiving side of the simulated contact.
    fn rx(socket: &mut TcpStream, node: u64) -> Vec<u8> {
        receive_bundle(
            &mut DeadlineStream::new(socket, Duration::from_secs(4)).unwrap(),
            &peer(node),
            17000,
        )
        .unwrap()
        .1
    }
    // Run the transmitting side of the simulated contact.
    fn tx(socket: &mut TcpStream, id: u64, wire: &[u8]) {
        send_bundle(
            &mut DeadlineStream::new(socket, Duration::from_secs(4)).unwrap(),
            &peer(30),
            id,
            4096,
            wire,
        )
        .unwrap();
    }
    // Run one configured contact case through completion.
    fn exercise(mode: &str) {
        let root = Path::new("store");
        let store = RelayStore::open(root).unwrap();
        let a = listener();
        let b = listener();
        let src = a.local_addr().unwrap();
        let dst = b.local_addr().unwrap();
        b.set_nonblocking(true).unwrap();
        let accept = || {
            let end = Instant::now() + Duration::from_secs(5);
            loop {
                match b.accept() {
                    Ok((mut tcp, _)) => {
                        tcp.set_nonblocking(false).unwrap();
                        contact(&mut tcp, false, 40);
                        return tcp;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < end => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("missing downstream connection: {e}"),
                }
            }
        };
        let connect = || {
            let mut tcp = TcpStream::connect(src).unwrap();
            contact(&mut tcp, true, 20);
            tcp
        };
        thread::scope(|scope| {
            let task = scope.spawn(|| {
                run_contacts(
                    Some(&store),
                    &a,
                    (dst, 40),
                    if mode == "replay" { 2 } else { 1 },
                    ContactPolicy {
                        gate: None,
                        report_policy: None,
                        routes: &ReportRoutes::default(),
                        data_routes: None,
                    },
                )
                .map_err(|e| e.to_string())
            });
            let mut down = accept();
            let mut up = connect();
            if mode == "invalid-input" {
                up.write_all(&[0xff; 16]).unwrap();
                assert!(task
                    .join()
                    .unwrap()
                    .unwrap_err()
                    .contains("upstream bundle reception failed"));
                assert!(store.pending().unwrap().is_empty());
                return;
            }
            if mode == "lost-limit" {
                for _ in 0..3 {
                    drop(up);
                    up = connect();
                }
            }
            let data = fixture(20, 1);
            tx(&mut up, 1, &data);
            if mode.starts_with("lost") || mode == "bad-reply" {
                if mode == "bad-reply" {
                    up.write_all(&[0xff; 16]).unwrap();
                } else {
                    drop(up);
                }
                if mode == "lost-reopen" {
                    up = connect();
                } else {
                    assert!(task
                        .join()
                        .unwrap()
                        .unwrap_err()
                        .contains("upstream custody acknowledgment"));
                    assert_eq!(store.pending().unwrap().len(), 1);
                    return;
                }
            }
            let acceptance = rx(&mut up, 20);
            assert!(!decode_ccs_bundle(&acceptance, NODE, Ipn(20, 0))
                .unwrap()
                .is_empty());
            let sent = rx(&mut down, 40);
            let mut ct = bpsec_bplib_rust::bpsec::custody_transfer(&sent)
                .unwrap()
                .unwrap();
            if mode == "redial" {
                drop(down);
                down = accept();
                assert_eq!(rx(&mut down, 40), sent);
                drop(down);
                assert!(task.join().unwrap().is_err());
                assert_eq!(store.pending().unwrap().len(), 1);
                return;
            }
            if mode == "bad-down" {
                down.write_all(&[0xff; 16]).unwrap();
                assert!(task.join().unwrap().is_err());
                assert_eq!(store.pending().unwrap().len(), 1);
                return;
            }
            if mode == "mismatch" {
                ct.sequence_number += 1;
            }
            tx(
                &mut down,
                1,
                &encode_acceptance(Ipn(40, 0), ct, 1, 1).unwrap(),
            );
            if mode == "mismatch" {
                assert!(task.join().unwrap().unwrap_err().contains("did not accept"));
                assert_eq!(store.pending().unwrap().len(), 1);
                return;
            }
            if mode == "replay" {
                thread::sleep(Duration::from_millis(1050));
                tx(&mut up, 2, &data);
                let duplicate = rx(&mut up, 20);
                assert_eq!(
                    decode_ccs_bundle(&duplicate, NODE, Ipn(20, 0)).unwrap(),
                    decode_ccs_bundle(&acceptance, NODE, Ipn(20, 0)).unwrap()
                );
                tx(&mut up, 3, &[0]);
            }
            task.join().unwrap().unwrap();
            assert_eq!(store.accepted_sequences().unwrap(), vec![0]);
            assert!(store.pending().unwrap().is_empty());
            down.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            assert_eq!(std::io::Read::read(&mut down, &mut [0]).unwrap(), 0);
        });
    }
    // [T583] Bound recovery after lost custody replies and reject malformed or mismatched signals without duplicate delivery.
    #[test]
    fn custody_replay_and_invalid_control_keep_the_correct_queue() {
        if let Ok(mode) = std::env::var("RELAY_ACK_CHECK") {
            exercise(&mode);
            return;
        }
        for mode in [
            "lost-closed",
            "lost-limit",
            "lost-reopen",
            "bad-reply",
            "invalid-input",
            "mismatch",
            "redial",
            "bad-down",
            "replay",
        ] {
            let dir =
                std::env::temp_dir().join(format!("ack-recovery-{}-{mode}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.current_dir(&dir)
                .arg("custody_replay_and_invalid_control_keep_the_correct_queue")
                .env("RELAY_ACK_CHECK", mode)
                .env(
                    "RUST_BPSEC_RELAY_RECONNECT",
                    if mode == "lost-closed" { "0" } else { "1" },
                )
                .env_remove("RUST_BPSEC_RELAY_PAUSE_CONFIG");
            if mode == "replay" {
                fs::write(dir.join("policy"),"enabled=true\nlocal_node=30\nupstream_node=20\ndownstream_node=40\nstorage_bytes=1000000\ningress_bytes_per_second=1000000\nstorage_percent=75\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=10").unwrap();
                cmd.env("RUST_BPSEC_RELAY_PAUSE_CONFIG", "policy");
            }
            let out = cmd.output().unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{mode}: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    // [T584] Retire an expired report on disk without waiting for a route.
    #[test]
    fn expired_reports_retire_without_network_delivery() {
        let dir = std::env::temp_dir().join(format!("old-report-{}", std::process::id()));
        let store = RelayStore::open(&dir).unwrap();
        let record = store
            .accept(
                &fixture(20, 1),
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: 0,
                    admin: NODE,
                },
            )
            .unwrap();
        let stale = Bundle {
            source: Ipn(10, 1),
            destination: Ipn(50, 1),
            report_to: Some(Ipn(10, 7)),
            creation_time_ms: 1,
            sequence: 1,
            lifetime_ms: 1,
            payload: b"science",
        };
        let wire = stale.encode_with_deletion_request(record.upstream, true);
        let report = requested_deletion_report(
            &wire,
            NODE,
            3,
            1,
            &DeletionReportPolicy {
                sources: authorized_report_sources("ipn:10.1").unwrap(),
                report_to_nodes: authorized_report_nodes("10").unwrap(),
            },
            DeletionReason::LifetimeExpired,
        )
        .unwrap()
        .unwrap();
        store.expire_with_report(&record, Some(&report)).unwrap();
        assert_eq!(store.pending_expiration_reports().unwrap().len(), 1);
        let l = listener();
        let mut a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut b = l.accept().unwrap().0;
        dispatch_expiration_reports(
            &store,
            (&mut a, &peer(20)),
            (&mut b, &peer(40)),
            &ReportRoutes::default(),
        )
        .unwrap();
        drop(store);
        assert!(RelayStore::open(&dir)
            .unwrap()
            .pending_expiration_reports()
            .unwrap()
            .is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
    // [T585] Preserve the queued wire across a failed reverse next hop and reopen.
    #[test]
    fn failed_next_hop_preserves_the_upstream_copy() {
        let root = std::env::temp_dir().join(format!("reverse-hop-{}", std::process::id()));
        let store = RelayStore::open(&root).unwrap();
        let record = store
            .accept(
                &fixture(20, 3),
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: 0,
                    admin: NODE,
                },
            )
            .unwrap();
        let path = root.join("policy");
        fs::write(&path, "50=20").unwrap();
        let l = listener();
        let mut s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut down = DownstreamContact {
            address: l.local_addr().unwrap(),
            socket: l.accept().unwrap().0,
            peer: peer(40),
        };
        s.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(forward(
            &store,
            &record,
            (&mut s, &peer(20)),
            &mut down,
            &peer(30),
            None,
            Some(&path)
        )
        .is_err());
        drop(store);
        assert_eq!(
            RelayStore::open(&root).unwrap().pending().unwrap()[0].wire,
            record.wire
        );
        fs::remove_dir_all(root).unwrap();
    }
    // [T586] Keep custody durable during refused initial and replacement connections.
    #[test]
    fn contact_deadlines_bound_startup_without_consuming_custody() {
        // Reserve a non-listening address throughout both retry loops. A late
        // service cannot accidentally turn the expected refusal into success.
        let guard =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        guard
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let unavailable = guard.local_addr().unwrap().as_socket().unwrap();
        let start = Instant::now();
        let dir = std::env::temp_dir().join(format!("refusal-{}", std::process::id()));
        let store = RelayStore::open(&dir).unwrap();
        let record = store
            .accept(
                &fixture(20, 1),
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: 0,
                    admin: NODE,
                },
            )
            .unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                let err = DownstreamContact::connect(unavailable, &peer(30))
                    .err()
                    .unwrap();
                assert_eq!(
                    err.downcast_ref::<io::Error>().unwrap().kind(),
                    io::ErrorKind::ConnectionRefused
                );
                assert!(start.elapsed() >= WAIT);
            });
            let err = run_contacts(
                Some(&store),
                &listener(),
                (unavailable, 40),
                1,
                ContactPolicy {
                    gate: None,
                    report_policy: None,
                    routes: &ReportRoutes::default(),
                    data_routes: None,
                },
            )
            .unwrap_err();
            assert_eq!(
                err.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::ConnectionRefused
            );
            assert!(start.elapsed() >= WAIT);
        });
        drop(store);
        assert_eq!(
            RelayStore::open(&dir).unwrap().pending().unwrap()[0].wire,
            record.wire
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

// Supplemental resilience qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod resilience_checks {
    use super::dispatch_checks::{contact, fixture, peer};
    use super::*;
    use std::{fs, thread};

    // [T599] Report non-refusal socket errors at both initial and repeated downstream connection.
    #[test]
    fn invalid_downstream_scope_is_not_retried() {
        // A link-local IPv6 address without an interface is rejected locally by Linux.
        let bad = "[fe80::1]:4556".parse().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let check = |e: Box<dyn std::error::Error>| {
            let code = e
                .downcast_ref::<io::Error>()
                .unwrap()
                .raw_os_error()
                .unwrap();
            assert!(
                matches!(
                    code,
                    libc::EINVAL | libc::EAFNOSUPPORT | libc::ENETUNREACH | libc::EADDRNOTAVAIL
                ),
                "{e}"
            );
        };
        check(DownstreamContact::connect(bad, &peer(30)).err().unwrap());
        check(
            run_contacts(
                None,
                &l,
                (bad, 40),
                1,
                ContactPolicy {
                    gate: None,
                    report_policy: None,
                    routes: &ReportRoutes::default(),
                    data_routes: None,
                },
            )
            .unwrap_err(),
        );
    }

    // [T600] Preserve pending custody across a real route wait deadline and report expiry of a missing restart gate.
    #[test]
    fn missing_route_and_closed_gate_preserve_pending_custody() {
        let root = std::env::temp_dir().join(format!("dtn-expiry-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let path = root.join("store");
        let routes = root.join("routes");
        fs::write(&routes, "").unwrap();
        let store = RelayStore::open(&path).unwrap();
        let wire = fixture(20, 1);
        let first = store
            .accept(
                &wire,
                CustodyTransfer {
                    sequence_id: 30,
                    sequence_number: 0,
                    admin: NODE,
                },
            )
            .unwrap();
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = b.local_addr().unwrap();
        thread::scope(|scope| {
            let gate = scope.spawn(|| wait_gate(&root.join("gate")));
            let run = scope.spawn(|| {
                run_contacts(
                    Some(&store),
                    &a,
                    (dst, 40),
                    1,
                    ContactPolicy {
                        gate: None,
                        report_policy: None,
                        routes: &ReportRoutes::default(),
                        data_routes: Some(&routes),
                    },
                )
                .map_err(|e| e.to_string())
            });
            let (mut down, _) = b.accept().unwrap();
            contact(&mut down, false, 40);
            let mut up = TcpStream::connect(a.local_addr().unwrap()).unwrap();
            contact(&mut up, true, 20);
            assert_eq!(
                run.join().unwrap().unwrap_err(),
                "data route wait expired with custody pending"
            );
            assert_eq!(
                gate.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        });
        drop(store);
        let recovered = RelayStore::open(&path).unwrap();
        assert_eq!(recovered.pending().unwrap(), vec![first]);
        assert!(recovered.accepted().unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }
}
