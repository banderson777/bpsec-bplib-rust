//! Startup forwarding table for native BPNode. Each unique TCPCL neighbor owns
//! one sender. A final IPN node has at most one eligible next hop at a time, across all services.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, RwLock},
};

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
#[derive(Debug, Default)]
struct Destination {
    transit: bool,
    windows: Vec<Window>,
}

#[derive(Debug, Default)]
pub struct Routes {
    pub contacts: Vec<Contact>,
    destinations: BTreeMap<u64, Destination>,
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
            let (start, end) = match fields.as_slice() {
                [_, _, _, _] => (0, u64::MAX),
                [_, _, _, _, a, b] => (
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
            let peer = fields[0];
            let node = super::tcpcl_admin_eid(peer).map_err(|_| invalid("invalid next-hop EID"))?;
            if node.0 == 0 || peer != format!("ipn:{}.0", node.0) {
                return Err(invalid("expected canonical administrative IPN EID"));
            }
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
                table.contacts.push(Contact {
                    peer: peer.to_owned(),
                    address,
                    destinations: Vec::new(),
                });
                i
            };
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
                    || route.windows.iter().any(|w| start < w.end && w.start < end)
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
        Ok(table)
    }

    /// Select the active route using DTN-epoch milliseconds; gaps leave work queued.
    pub fn lookup(&self, destination: u64, now: u64) -> Option<usize> {
        let windows = &self.destinations.get(&destination)?.windows;
        let i = windows.partition_point(|w| w.start <= now).checked_sub(1)?;
        (now < windows[i].end).then_some(windows[i].contact)
    }
    pub fn permits_transit(&self, d: u64) -> bool {
        self.destinations.get(&d).is_some_and(|r| r.transit)
    }
    pub fn has_transit(&self) -> bool {
        self.destinations.values().any(|r| r.transit)
    }
    pub fn mask(&self) -> u32 {
        u32::MAX >> (32 - self.contacts.len())
    }
}

static ACTIVE: RwLock<Option<Arc<Routes>>> = RwLock::new(None);
pub fn active() -> Option<Arc<Routes>> {
    ACTIVE.read().unwrap_or_else(|e| e.into_inner()).clone()
}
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
    if !old
        .contacts
        .iter()
        .map(|c| (&c.peer, c.address))
        .eq(next.contacts.iter().map(|c| (&c.peer, c.address)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "restart to change provisioned contact IDs or addresses",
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
    #[test]
    fn timed_routes_have_exact_boundaries_and_reject_overlaps() {
        let a = "ipn:70.0 127.0.0.1:4000 transit 50";
        let b = "ipn:71.0 127.0.0.1:4100 transit 50";
        let plan = Routes::parse(&format!("{a} 30 40\n{b} 20 30\n{a} 5 15")).unwrap();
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
