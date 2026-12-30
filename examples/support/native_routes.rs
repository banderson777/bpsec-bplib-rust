//! Startup forwarding table for native BPNode. Each unique TCPCL neighbor owns
//! one sender. A final IPN node has at most one eligible next hop at a time, across all services.
#[path = "contact_graph.rs"]
mod contact_graph;
use contact_graph::Graph;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, RwLock},
};

// Describe a peer and the state needed to use its contact.
#[derive(Debug)]
pub struct Contact {
    pub peer: String,
    pub address: SocketAddr,
    pub destinations: Vec<u64>,
}

/// A new transfer can start at or after start and strictly before end.
#[derive(Debug)]
struct Window {
    start: u64,
    end: u64,
    contact: usize,
}
// Identify the route target used for next-hop lookup.
#[derive(Debug, Default)]
struct Destination {
    transit: bool,
    windows: Vec<Window>,
}

// Hold the loaded destination and contact mappings.
#[derive(Debug, Default)]
pub struct Routes {
    pub contacts: Vec<Contact>,
    destinations: BTreeMap<u64, Destination>,
    graph: Option<Graph>,
    edges: Vec<u64>,
    neighbors: BTreeMap<u64, usize>,
}

/// The first hop and the last DTN millisecond when this transfer can start.
#[derive(Debug, PartialEq, Eq)]
pub struct Dispatch {
    pub contact: usize,
    pub latest_start: u64,
}

impl Dispatch {
    /// A clock step backwards or another opening for the same peer requires a new search.
    pub fn permits(&self, checked_at: u64, now: Option<u64>) -> bool {
        now.is_some_and(|time| (checked_at..=self.latest_start).contains(&time))
    }
}

/// Check the canonical spelling against the administrative identity returned by
/// the URI decoder. Reject node zero even when its decimal spelling matches.
fn check_peer_spelling(peer: &str, node: super::Ipn) -> Result<(), &'static str> {
    if node.0 == 0 || peer != format!("ipn:{}.0", node.0) {
        return Err("expected canonical administrative IPN EID");
    }
    Ok(())
}

impl Routes {
    /// First appearance assigns the contact ID. A neighbor can occur in several
    /// windows. Ambiguous simultaneous next hops for one destination fail startup.
    pub fn parse(text: &str) -> io::Result<Self> {
        let mut table = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let invalid = |message: &str| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("route line {}: {message}", index + 1),
                )
            };
            let fields: Vec<_> = line.split_whitespace().collect();
            let mut graph_entry = || -> io::Result<bool> {
                match fields.as_slice() {
                    ["cgr", root] if table.contacts.is_empty() && table.graph.is_none() => {
                        let root = root
                            .parse()
                            .ok()
                            .filter(|n| *n > 0)
                            .ok_or_else(|| invalid("invalid graph root"))?;
                        table.graph = Some(Graph::new(root));
                        return Ok(true);
                    }
                    ["link", rest @ ..] => {
                        table
                            .graph
                            .as_mut()
                            .ok_or_else(|| invalid("link requires a cgr header"))?
                            .add(rest)
                            .map_err(|e| invalid(&e.to_string()))?;
                        return Ok(true);
                    }
                    _ => {}
                }
                Ok(false)
            };
            if graph_entry()? {
                continue;
            }
            let parse_window = || {
                let (start, end) = match fields.as_slice() {
                    [_, _, _, _] => (0, u64::MAX),
                    [_, _, _, _, a, b] if table.graph.is_none() => (
                        a.parse().map_err(|_| invalid("invalid DTN start ms"))?,
                        b.parse().map_err(|_| invalid("invalid DTN end ms"))?,
                    ),
                    _ => {
                        return Err(invalid(
                            "expected peer-EID address policy destinations [start-ms end-ms]",
                        ))
                    }
                };
                if start >= end {
                    return Err(invalid("empty or reversed window"));
                }
                Ok::<_, io::Error>((start, end))
            };
            let (start, end) = parse_window()?;
            let parse_peer = || {
                let peer = fields[0];
                let node =
                    super::tcpcl_admin_eid(peer).map_err(|_| invalid("invalid next-hop EID"))?;
                check_peer_spelling(peer, node).map_err(invalid)?;
                let address: SocketAddr = fields[1]
                    .parse()
                    .map_err(|_| invalid("invalid TCPCL address"))?;
                if address.port() == 0 || address.ip().is_unspecified() {
                    return Err(invalid("unusable TCPCL address"));
                }
                let transit = match fields[2] {
                    "transit" => true,
                    "send" => false,
                    _ => return Err(invalid("policy must be transit or send")),
                };
                Ok::<_, io::Error>((peer, node, address, transit))
            };
            let (peer, node, address, transit) = parse_peer()?;
            let mut register_contact = || {
                let id = if let Some(i) = table
                    .contacts
                    .iter()
                    .position(|c| c.peer == peer || c.address == address)
                {
                    if table.contacts[i].peer != peer || table.contacts[i].address != address {
                        return Err(invalid("conflicting next-hop identity or address"));
                    }
                    i
                } else {
                    let i = table.contacts.len();
                    if i >= 32 {
                        return Err(invalid("at most 32 contacts supported"));
                    }
                    table.neighbors.insert(node.0, i);
                    table.contacts.push(Contact {
                        peer: peer.to_owned(),
                        address,
                        destinations: Vec::new(),
                    });
                    i
                };
                Ok::<_, io::Error>(id)
            };
            let id = register_contact()?;
            let mut add_destinations = || {
                for item in fields[3].split(',') {
                    let dest = item
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(|| invalid("expected positive destination node number"))?;
                    let route = table
                        .destinations
                        .entry(dest)
                        .or_insert_with(|| Destination {
                            transit,
                            windows: Vec::new(),
                        });
                    if route.transit != transit
                        || route.windows.iter().any(|w| {
                            (table.graph.is_none() || w.contact == id)
                                && start < w.end
                                && w.start < end
                        })
                    {
                        return Err(invalid("overlap or conflicting destination policy"));
                    }
                    route.windows.push(Window {
                        start,
                        end,
                        contact: id,
                    });
                    if !table.contacts[id].destinations.contains(&dest) {
                        table.contacts[id].destinations.push(dest);
                    }
                }
                Ok::<_, io::Error>(())
            };
            add_destinations()?;
        }
        if table.contacts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty routing table",
            ));
        }
        for d in table.destinations.values_mut() {
            d.windows.sort_by_key(|w| w.start);
        }
        table.edges = match &table.graph {
            Some(graph) => graph.boundaries().collect(),
            None => table
                .destinations
                .values()
                .flat_map(|d| d.windows.iter().flat_map(|w| [w.start, w.end]))
                .collect(),
        };
        table.edges.sort_unstable();
        table.edges.dedup();
        Ok(table)
    }

    /// Return the first strict future boundary, using the same immutable
    /// snapshot as the routing table. An edge at now is already effective.
    pub fn next_boundary(&self, now: u64) -> Option<u64> {
        self.edges
            .get(self.edges.partition_point(|edge| *edge <= now))
            .copied()
    }

    /// Select the active route using DTN-epoch milliseconds; gaps leave work queued.
    pub fn lookup(&self, destination: u64, now: u64) -> Option<usize> {
        self.dispatch(destination, now).map(|route| route.contact)
    }

    /// Static windows constrain the start only, with an exclusive upper bound.
    pub fn dispatch(&self, destination: u64, now: u64) -> Option<Dispatch> {
        let windows = &self.destinations.get(&destination)?.windows;
        let i = windows.partition_point(|w| w.start <= now).checked_sub(1)?;
        let window = &windows[i];
        (now < window.end).then_some(Dispatch {
            contact: window.contact,
            latest_start: window.end - 1,
        })
    }
    /// Graph mode uses the neighbor rows as an explicit first-hop allowlist per
    /// destination. Removing graph links can withdraw all paths without changing admission.
    pub fn graph_root(&self) -> Option<u64> {
        self.graph.as_ref().map(|g| g.root)
    }

    /// Map open first-hop windows to configured sender bits. Other links still
    /// participate in the full earliest-arrival search for each candidate.
    pub fn active_first_hops(&self, now: u64) -> u32 {
        self.graph
            .iter()
            .flat_map(|graph| graph.open_neighbors(now))
            .filter_map(|peer| self.neighbors.get(&peer))
            .fold(0, |mask, id| mask | (1u32 << id))
    }

    /// Choose a feasible authorized first hop using wire bytes, current time and expiry.
    pub fn graph_next(
        &self,
        dest: u64,
        now: u64,
        bytes: usize,
        deadline: u64,
        available: impl Fn(usize) -> bool,
    ) -> Option<Dispatch> {
        let permitted = &self.destinations.get(&dest)?.windows;
        self.graph
            .as_ref()?
            .next(dest, now, bytes, deadline, |node| {
                let id = *self.neighbors.get(&node)?;
                (permitted.iter().any(|w| w.contact == id) && available(id)).then_some(id)
            })
    }
    /// Allow forwarding only for explicitly transit-enabled final nodes.
    pub fn permits_transit(&self, d: u64) -> bool {
        self.destinations.get(&d).is_some_and(|r| r.transit)
    }
    /// Report whether this snapshot permits any transit traffic.
    pub fn has_transit(&self) -> bool {
        self.destinations.values().any(|r| r.transit)
    }
    /// Set one bit per validated contact. Parsing guarantees between one and 32 entries.
    pub fn mask(&self) -> u32 {
        u32::MAX >> (32 - self.contacts.len())
    }
}

static ACTIVE: RwLock<Option<Arc<Routes>>> = RwLock::new(None);
/// Clone the immutable routing snapshot without holding a lock during dispatch.
pub fn active() -> Option<Arc<Routes>> {
    ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
}
/// Unpublish the current plan while existing readers finish with their own snapshot.
pub fn clear() {
    *ACTIVE.write().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Read a bounded operator-supplied snapshot, including optional timed windows.
fn read_plan(path: &std::path::Path) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?.take(65537).read_to_string(&mut text)?;
    if text.len() > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "routing table exceeds 64 KiB",
        ));
    }
    Ok(text)
}
/// Load the table before registering cFE contacts or starting network workers.
pub fn load() -> io::Result<u32> {
    if let Some(_path) = std::env::var_os("RUST_BPNODE_SPP_CONTACTS") {
        #[cfg(all(feature = "spp", feature = "epp"))]
        return super::spp_contacts::load(_path);
        #[cfg(not(all(feature = "spp", feature = "epp")))]
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut guard = ACTIVE.write().unwrap_or_else(|e| e.into_inner());
    if let Some(routes) = guard.as_ref() {
        return Ok(routes.mask());
    }
    let Some(path) = std::env::var_os("RUST_BPNODE_ROUTING_TABLE") else {
        return Ok(3);
    };
    for name in [
        "RUST_BPNODE_PEER",
        "RUST_BPNODE_TCPCL_PEER_EID",
        "RUST_BPNODE_RELAY_NODE",
        "RUST_BPNODE_ALT_PEER",
        "RUST_BPNODE_TCPCL_ALT_PEER_EID",
        "RUST_BPNODE_ALT_NEXT_DESTINATION",
        "RUST_BPNODE_ALT_RELAY_NODE",
    ] {
        if std::env::var_os(name).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("routing table conflicts with {name}"),
            ));
        }
    }
    let routes = Arc::new(Routes::parse(&read_plan(path.as_ref())?)?);
    if let Some(root) = routes.graph_root() {
        let local = std::env::var("RUST_BPNODE_TCPCL_LOCAL_EID").map_err(io::Error::other)?;
        if super::tcpcl_admin_eid(&local)?.0 != root {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgr root must match local TCPCL node",
            ));
        }
    }
    let mask = routes.mask();
    *guard = Some(routes);
    Ok(mask)
}

/// Publish a whole replacement between dispatches. Stable contact IDs keep
/// existing sockets, mission controls and delayed custody replies correlated.
pub fn refresh(path: &std::path::Path, last: &mut String) -> io::Result<()> {
    let text = read_plan(path)?;
    if text == *last {
        return Ok(());
    }
    *last = text;
    let next = Routes::parse(last)?;
    let mut state = ACTIVE.write().unwrap_or_else(|e| e.into_inner());
    let Some(old) = state.as_ref() else {
        return Ok(());
    };
    if old.graph_root() != next.graph_root()
        || !old
            .contacts
            .iter()
            .map(|c| (&c.peer, c.address))
            .eq(next.contacts.iter().map(|c| (&c.peer, c.address)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "restart to change routing mode, graph root, contact IDs or addresses",
        ));
    }
    if old.destinations.iter().any(|(dest, prior)| {
        next.destinations
            .get(dest)
            .is_none_or(|new| new.transit != prior.transit)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "retain provisioned destinations and transit policies on reload",
        ));
    }
    *state = Some(Arc::new(next));
    drop(state);
    super::events::SEND.notify();
    // Identify the exact accepted snapshot so operators can correlate a reroute
    // with the plan that reached this node, without logging contact contents.
    use sha2::{Digest, Sha256};
    eprintln!(
        "Rust BPNode installed routing plan {:x}",
        Sha256::digest(last.as_bytes())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Downstream-only changes and equal close/open edges must schedule
    /// exactly one new dispatch pass even when the local hop stays available.
    #[test]
    fn timers_follow_all_graph_edges_in_order() {
        let graph=Routes::parse("cgr 40\nipn:70.0 127.0.0.1:4000 transit 50\nlink 70 50 15 30 100000 1\nlink 40 70 5 40 100000 1\nlink 70 50 30 35 100000 1").unwrap();
        assert_eq!(
            [4, 5, 15, 30, 35, 40].map(|t| graph.next_boundary(t)),
            [Some(5), Some(15), Some(30), Some(35), Some(40), None]
        );
    }

    /// Contact withdrawal, operator gates, and graph direction constrain each
    /// eligible path independently of the socket catalog or plan line order.
    #[test]
    fn graph_recomputes_after_downlink_loss() {
        let example = include_str!("../two_orbiters.cgr");
        let route = |text: &str, disabled: Option<usize>| {
            Routes::parse(text)
                .unwrap()
                .graph_next(50, 1000, 128, 2000, |id| Some(id) != disabled)
                .map(|route| route.contact)
        };
        assert_eq!(route(example, None), Some(0));
        assert_eq!(route(example, Some(0)), Some(1));
        let reversed = example.replace("link 70 50", "link 50 70");
        assert_eq!(route(&reversed, None), Some(1));
        assert_eq!(route(&reversed, Some(1)), None);
        assert_eq!(
            route(
                &example.replace(
                    "ipn:70.0 127.0.0.1:39070 transit 50",
                    "ipn:70.0 127.0.0.1:39070 transit 51"
                ),
                None
            ),
            Some(1)
        );
    }

    /// A later first hop can win. Both complete transmission within each window
    /// and arrival before lifetime expiration are necessary, including at boundaries.
    #[test]
    fn graph_waits_for_earliest_feasible_arrival() {
        let text = "cgr 40\nipn:70.0 127.0.0.1:4556 transit 50\nipn:71.0 127.0.0.1:4557 transit 50\nlink 40 70 0 200 8000 0\nlink 70 50 0 200 8000 50\nlink 40 71 10 20 8000 2\nlink 71 50 21 32 8000 1\nlink 71 40 0 200 8000 0";
        let plan = Routes::parse(text).unwrap();
        let next = |now, size, deadline| {
            plan.graph_next(50, now, size, deadline, |_| true)
                .map(|route| route.contact)
        };
        assert_eq!(next(0, 10, 200), None);
        assert_eq!(next(10, 10, 33), Some(1));
        assert_eq!(next(10, 10, 32), None);
        assert_eq!(next(10, 11, 200), Some(0));
        assert_eq!(next(20, 10, 200), Some(0));
        assert_eq!(next(u64::MAX - 2, 10, u64::MAX), None);
    }

    /// Malformed plans cannot implicitly enable graph mode or supply invalid capacities.
    #[test]
    fn rejects_invalid_graph_configuration() {
        let row = "ipn:70.0 127.0.0.1:4556 transit 50";
        for bad in [
            "link 40 70 1 1 2 0",
            "link 40 40 1 2 3 0",
            "link 40 70 0 1 0 0",
            "link 0 70 1 2 3 0",
            "link 40 70 0 1 3",
            "link 40 70 -1 1 3 0",
            "cgr 41",
        ] {
            assert!(Routes::parse(&format!("cgr 40\n{row}\n{bad}")).is_err());
        }
        for bad in [
            format!("cgr 0\n{row}"),
            format!("{row}\nlink 40 70 0 10 1 0"),
            format!("cgr 40\n{row} 0 20"),
        ] {
            assert!(Routes::parse(&bad).is_err());
        }
    }
    /// Exercise the operator example as shipped and both ends of the contact mask.
    #[test]
    fn example_and_contact_limit() {
        let sample = Routes::parse(include_str!("../four_moc.routes")).unwrap();
        assert_eq!(sample.mask(), 15);
        for (id, dest) in (50..54).enumerate() {
            assert_eq!(sample.lookup(dest, 123), Some(id));
        }
        let rows: Vec<_> = (1..=33)
            .map(|n| format!("ipn:{n}.0 127.0.0.1:{n} send {n}"))
            .collect();
        assert_eq!(
            Routes::parse(&rows[..32].join("\n")).unwrap().mask(),
            u32::MAX
        );
        assert!(Routes::parse(&rows.join("\n")).is_err());
    }

    /// Ensure final destinations can share or select distinct next-hop contacts.
    #[test]
    fn maps_final_nodes_independently_of_next_hop() {
        let routes=Routes::parse("# two neighbors\nipn:70.0 [::1]:4000 transit 50,52\nipn:71.0 127.0.0.1:4100 send 51,53").unwrap();
        assert_eq!(routes.mask(), 3);
        assert_eq!(
            [50, 51, 52, 53, 70].map(|d| routes.lookup(d, 0)),
            [Some(0), Some(1), Some(0), Some(1), None]
        );
        assert!(!routes.permits_transit(51));
    }
    /// Exercise adjacent contact windows and reject ambiguous simultaneous routes.
    #[test]
    fn timed_routes_have_exact_boundaries_and_reject_overlaps() {
        let a = "ipn:70.0 127.0.0.1:4000 transit 50";
        let b = "ipn:71.0 127.0.0.1:4100 transit 50";
        let plan = Routes::parse(&format!("{a} 30 40\n{b} 20 30\n{a} 5 15")).unwrap();
        assert_eq!(
            [5, 15, 30, 40].map(|t| plan.next_boundary(t)),
            [Some(15), Some(20), Some(40), None]
        );
        assert!(plan.permits_transit(50));
        assert_eq!(
            [4, 5, 14, 15, 19, 20, 29, 30, 39, 40].map(|ms| plan.lookup(50, ms)),
            [
                None,
                Some(0),
                Some(0),
                None,
                None,
                Some(1),
                Some(1),
                Some(0),
                Some(0),
                None
            ]
        );
        for extra in [
            format!("{b} 14 20"),
            format!("{a} 3 3"),
            format!("{a} 7 6"),
            format!("{a} -1 3"),
            format!("{} 20 30", b.replace("transit", "send")),
        ] {
            assert!(Routes::parse(&format!("{a} 5 15\n{extra}")).is_err());
        }
    }
    /// Reject conflicting or malformed route definitions before activation.
    #[test]
    fn rejects_ambiguous_or_invalid_routes() {
        let row = "ipn:70.0 127.0.0.1:4000 transit 50";
        for other in [
            "ipn:71.0 127.0.0.1:4100 transit 50",
            "ipn:70.0 127.0.0.1:4100 send 51",
            "ipn:71.0 127.0.0.1:4000 send 52",
            "ipn:72.1 127.0.0.1:4200 transit 53",
            "ipn:72.0 127.0.0.1:0 transit 53",
            "ipn:72.0 127.0.0.1:4200 invalid 53",
            "ipn:72.0 127.0.0.1:4200 transit 53,",
        ] {
            assert!(Routes::parse(&format!("{row}\n{other}")).is_err());
        }
        assert!(Routes::parse("# empty").is_err());
    }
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
mod flight_checks {
    use super::*;
    use crate::assurance::cases;
    use std::{fs, path::Path};
    const ROW: &str = "ipn:20.0 127.0.0.1:39001 send 50";
    // [T510] Check route endpoints and disallow overlapping contact windows.
    #[test]
    fn enforce_route_identity_and_windows() {
        for text in [
            ROW.replace("ipn:20", "ipn:020"),
            ROW.replace("127.0.0.1", "0.0.0.0"),
            ROW.replace("50", "0"),
            format!("{ROW}\ncgr 10"),
            format!("cgr 10\ncgr 10\n{ROW}"),
            format!("cgr 10\n{ROW}\n{ROW}"),
            format!("{ROW} 20 30\n{ROW} 15 25"),
        ] {
            assert!(Routes::parse(&text).is_err(), "{text}");
        }
        assert!(Routes::parse(&format!("{ROW} 20 30\n{ROW} 15 20")).is_ok());
    }
    // [T511] Keep active routes intact after invalid replacement plans.
    #[test]
    fn reload_preserves_provisioned_contacts() {
        cases(
            "native_routes::flight_checks::reload_preserves_provisioned_contacts",
            &[
                ("conflict", "ROUTING_TABLE=routes PEER=127.0.0.1:31000"),
                ("root", "ROUTING_TABLE=routes TCPCL_LOCAL_EID=ipn:11.0"),
                ("reload", "ROUTING_TABLE=routes"),
            ],
            |case| {
                let path = Path::new("routes");
                fs::write(path, " ".repeat(65537)).unwrap();
                assert!(read_plan(path).is_err());
                fs::write(
                    path,
                    if case == "root" {
                        format!("cgr 10\n{ROW}")
                    } else {
                        ROW.into()
                    },
                )
                .unwrap();
                if case != "reload" {
                    assert!(load().is_err());
                    return;
                }
                assert_eq!(load().unwrap(), 1);
                let old = active().unwrap();
                let mut last = String::new();
                for text in [
                    format!("cgr 10\n{ROW}"),
                    ROW.replace("send", "transit"),
                    ROW.replace("50", "51"),
                    ROW.replace("39001", "39002"),
                ] {
                    fs::write(path, text).unwrap();
                    assert!(refresh(path, &mut last).is_err());
                    assert!(Arc::ptr_eq(&old, &active().unwrap()));
                }
                fs::write(path, format!("{ROW} 1 50")).unwrap();
                refresh(path, &mut last).unwrap();
                assert!(!Arc::ptr_eq(&old, &active().unwrap()));
            },
        );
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
    // [T563] Require canonical administrative node spelling when loading a contact.
    #[test]
    fn canonical_admin_id_uses_normalized_node() {
        let text = |name: &str| format!("{name} 127.0.0.1:39002 send 50");
        // Exercise both the URI admission and the downstream canonicality check.
        assert!(Routes::parse(&text("ipn:0.0")).is_err());
        assert!(check_peer_spelling("ipn:0.0", super::super::Ipn(0, 0)).is_err());
        check_peer_spelling("ipn:20.0", super::super::Ipn(20, 0)).unwrap();
        assert!(Routes::parse(&text("ipn:0.20.0")).is_err());
        assert!(Routes::parse(&text("ipn:20.0")).is_ok());
    }
}
