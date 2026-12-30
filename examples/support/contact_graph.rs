//! Earliest predicted arrival for one whole bundle over scheduled directed links.
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    io,
};

// Hold peer and transport state for one contact.
#[derive(Debug)]
struct Link {
    to: u64,
    start: u64,
    end: u64,
    bits_per_second: u64,
    light_time_ms: u64,
}

/// A node label describes the earliest known arrival, the first departure and
/// its provisioned TCPCL contact. Earlier arrivals may wait for later contacts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Label {
    arrival: u64,
    departure: u64,
    contact: usize,
}

// Store candidate links and contact constraints for route selection.
#[derive(Debug)]
pub(super) struct Graph {
    pub root: u64,
    outgoing: BTreeMap<u64, Vec<Link>>,
}

impl Graph {
    /// Start an empty directed contact graph rooted at the local node number.
    pub fn new(root: u64) -> Self {
        Self {
            root,
            outgoing: BTreeMap::new(),
        }
    }

    /// Yield neighbors with a directed link from this node at the current DTN millisecond.
    /// An overlapping window may yield a neighbor more than once.
    pub fn open_neighbors(&self, now: u64) -> impl Iterator<Item = u64> + '_ {
        self.outgoing
            .get(&self.root)
            .into_iter()
            .flatten()
            .filter(move |link| link.start <= now && now < link.end)
            .map(|link| link.to)
    }

    /// Expose scheduled edges for the dispatcher timer, including downstream
    /// changes that can alter the best route without changing local visibility.
    pub fn boundaries(&self) -> impl Iterator<Item = u64> + '_ {
        self.outgoing
            .values()
            .flatten()
            .flat_map(|link| [link.start, link.end])
    }

    /// Read a directed contact in DTN milliseconds, bits/s and milliseconds of OWLT.
    pub fn add(&mut self, fields: &[&str]) -> io::Result<()> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected link FROM TO START END RATE_BPS OWLT_MS",
            )
        };
        let [from, to, start, end, rate, owlt] = fields else {
            return Err(invalid());
        };
        let number = |s: &str| s.parse::<u64>().map_err(|_| invalid());
        let (from, to, start, end, rate, owlt) = (
            number(from)?,
            number(to)?,
            number(start)?,
            number(end)?,
            number(rate)?,
            number(owlt)?,
        );
        if from == 0 || to == 0 || from == to || start >= end || rate == 0 {
            return Err(invalid());
        }
        self.outgoing.entry(from).or_default().push(Link {
            to,
            start,
            end,
            bits_per_second: rate,
            light_time_ms: owlt,
        });
        Ok(())
    }

    /// Time-dependent Dijkstra search. Serialization must finish by contact end
    /// on every hop. OWLT can extend past that boundary. A winning future local
    /// departure leaves the bundle queued until its start. Ties favor earlier
    /// local departure, then the lower contact ID. Arithmetic overflow rules a path out.
    pub fn next(
        &self,
        dest: u64,
        now: u64,
        bytes: usize,
        deadline: u64,
        first_hop: impl Fn(u64) -> Option<usize>,
    ) -> Option<super::Dispatch> {
        if !route_candidate(bytes != 0, now < deadline, dest != self.root) {
            return None;
        }
        let mut best = BTreeMap::new();
        let root = Label {
            arrival: now,
            departure: now,
            contact: usize::MAX,
        };
        // Carry the chosen first link's last feasible start through later hops.
        // Keep it out of Label so it cannot change route ranking or tie breaks.
        let mut pending = BinaryHeap::from([Reverse((root, self.root, u64::MAX))]);
        best.insert(self.root, root);
        let bit_ms = bytes as u128 * 8000;
        while let Some(Reverse((label, node, latest_start))) = pending.pop() {
            if best.get(&node) != Some(&label) {
                continue;
            }
            if node == dest {
                return (label.departure == now).then_some(super::Dispatch {
                    contact: label.contact,
                    latest_start,
                });
            }
            for link in self.outgoing.get(&node).into_iter().flatten() {
                let start = label.arrival.max(link.start);
                if start >= link.end {
                    continue;
                }
                let (contact, departure) = if node == self.root {
                    let Some(id) = first_hop(link.to) else {
                        continue;
                    };
                    (id, start)
                } else {
                    (label.contact, label.departure)
                };
                let duration = bit_ms.div_ceil(u128::from(link.bits_per_second));
                let Ok(duration) = u64::try_from(duration) else {
                    continue;
                };
                let Some(finish) = start.checked_add(duration).filter(|t| *t <= link.end) else {
                    continue;
                };
                let Some(arrival) = finish
                    .checked_add(link.light_time_ms)
                    .filter(|t| *t <= deadline)
                else {
                    continue;
                };
                let candidate = Label {
                    arrival,
                    departure,
                    contact,
                };
                if best.get(&link.to).is_none_or(|prev| candidate < *prev) {
                    best.insert(link.to, candidate);
                    let latest = if node == self.root {
                        link.end - duration
                    } else {
                        latest_start
                    };
                    pending.push(Reverse((candidate, link.to, latest)));
                }
            }
        }
        None
    }
}

// Evaluate one next hop against the active contact plan.
fn route_candidate(nonempty: bool, current: bool, remote: bool) -> bool {
    nonempty && current && remote
}

// [OPS08] Gate route search on remaining lifetime and nonlocal nonempty traffic.
#[test]
fn mcdc_contact_graph_policy() {
    crate::decision::observe(
        "route_candidate",
        |[nonempty, current, remote]| route_candidate(nonempty, current, remote),
        &[7],
    );
}

// [T363] Refuse each invalid edge before mutating the contact graph.
#[test]
fn invalid_edges_never_enter_dispatch() {
    let mut g = Graph::new(1);
    let link = ["1", "2", "5", "10", "128", "0"];
    for (field, value) in [(0, "0"), (1, "0"), (1, "1"), (2, "10"), (4, "0")] {
        let mut invalid = link;
        invalid[field] = value;
        assert!(g.add(&invalid).is_err());
        assert_eq!(g.boundaries().count(), 0);
    }
    g.add(&link).unwrap();
    for (now, n) in [(4, 0), (5, 1), (9, 1), (10, 0)] {
        assert_eq!(g.open_neighbors(now).count(), n);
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
    // [T509] Choose faster indirect links and reject stale labels or infeasible departures.
    #[test]
    fn reject_stale_labels_and_invalid_departures() {
        let mut g = Graph::new(10);
        g.add(&["10", "20", "1", "500", "8000", "80"]).unwrap();
        g.add(&["10", "30", "1", "500", "8000", "1"]).unwrap();
        g.add(&["30", "20", "1", "500", "8000", "1"]).unwrap();
        let next = |dest, size, deadline| {
            g.next(dest, 1, size, deadline, |hop| Some(usize::from(hop == 30)))
        };
        assert_eq!(next(20, 1, 500).unwrap().contact, 1);
        for (dest, size, end) in [(20, 0, 500), (20, 1, 1), (10, 1, 500), (50, 1, 500)] {
            assert!(next(dest, size, end).is_none());
        }
    }
}
