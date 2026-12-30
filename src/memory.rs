//! Per-process BPNode transfer workspace. The cap is on admitted work, not RSS.
//! A reservation covers a frame plus headroom for rewriting and BPSec copies.
//! Never block with a database snapshot or a partial transfer reservation.
use std::{
    io,
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::Duration,
};

/// Charge four wire images for a live transfer, including working copies.
/// This is a sizing policy, not an allocator measurement.
const IMAGES: usize = 4;
const SMALL: usize = 4096;

/// Counters from one consistent pool snapshot, in charged bytes.
#[derive(Clone, Copy, Default, Debug)]
pub struct Usage {
    /// Bytes charged to live reservations.
    pub current: usize,
    /// Highest simultaneous charge since node initialization.
    pub peak: usize,
    /// Failed reservation attempts, including retries of the same frame.
    pub denied: u64,
    /// Active bulk send charges. Small messages share the original control reserve.
    pub outbound: usize,
    /// Capacity waits, counted once per call even if a wakeup loses a race.
    pub waits: u64,
    /// Sleeping workers. Avoid a condition-variable broadcast when no one waits.
    pub waiting: usize,
}

// Account for allocations against the configured memory limit.
struct Pool {
    limit: usize,
    reserve: usize,
    usage: Mutex<Usage>,
    released: Condvar,
}

impl Pool {
    /// Keep half the data allowance available to ingress and handoff when
    /// multiple contacts compete. A single large frame may use the full
    /// data allowance, so lowering concurrency never lowers the sender MRU.
    fn fits(&self, usage: &Usage, capacity: usize, held: usize, outbound: bool) -> bool {
        let Some(target) = capacity.checked_mul(IMAGES) else {
            return false;
        };
        let data = self.limit - self.reserve;
        let bulk = capacity > SMALL;
        let ceiling = if bulk { data } else { self.limit };
        let growth = target.saturating_sub(held);
        growth <= ceiling.saturating_sub(usage.current)
            && (!outbound
                || !bulk
                || usage.outbound == 0
                || growth <= (data / 2).saturating_sub(usage.outbound))
    }

    /// Wait on the same lock as lease release, rechecking the exact predicate
    /// after every wakeup. Never sleep for a request which cannot fit an empty pool.
    fn wait<'a>(
        &self,
        mut usage: std::sync::MutexGuard<'a, Usage>,
        capacity: usize,
        outbound: bool,
        timeout: Duration,
    ) -> std::sync::MutexGuard<'a, Usage> {
        if !timeout.is_zero()
            && !self.fits(&usage, capacity, 0, outbound)
            && self.fits(&Usage::default(), capacity, 0, outbound)
        {
            usage.waits = usage.waits.saturating_add(1);
            usage.waiting += 1;
            usage = self
                .released
                .wait_timeout_while(usage, timeout, |u| !self.fits(u, capacity, 0, outbound))
                .unwrap_or_else(|e| e.into_inner())
                .0;
            usage.waiting -= 1;
        }
        usage
    }
}

/// Carry the exact allocation request out of a failed SQLite scan. This lets
/// workers wait after all row references and transaction guards are gone.
#[derive(Debug)]
struct Pressure {
    capacity: usize,
    outbound: bool,
}
impl std::fmt::Display for Pressure {
    /// Format the budget for diagnostics without changing the accounting state.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BPNode transfer memory exhausted")
    }
}
impl std::error::Error for Pressure {}

/// Shared by all native ingress, dispatch, handoff and egress workers.
/// The default is unrestricted and avoids locks when accounting is disabled.
#[derive(Clone, Default)]
pub struct Budget(Option<Arc<Pool>>);

impl Budget {
    /// Leave one eighth (up to 64 KiB) available for small control traffic.
    /// Frame length, not unverified wire contents, decides eligibility.
    pub fn new(limit: usize) -> io::Result<Self> {
        if limit < 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "memory budget must be at least 65536 bytes",
            ));
        }
        Ok(Self(Some(Arc::new(Pool {
            limit,
            reserve: (limit / 8).min(65536),
            usage: Mutex::default(),
            released: Condvar::new(),
        }))))
    }

    /// Freeze one policy for the node's lifetime, including worker restarts.
    /// Invalid input must never silently disable admission control.
    pub fn node() -> io::Result<&'static Self> {
        static NODE: OnceLock<Option<Budget>> = OnceLock::new();
        NODE.get_or_init(|| match std::env::var_os("RUST_BPNODE_MEMORY_BYTES") {
            None => Some(Self::default()),
            Some(v) => Self::new(v.to_str()?.parse().ok()?).ok(),
        })
        .as_ref()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid RUST_BPNODE_MEMORY_BYTES",
            )
        })
    }

    /// Maximum single wire size that fits a data reservation even after
    /// adding the host ID. Do not advertise an impossible receive MRU.
    pub fn wire_limit(&self, configured: u32) -> u32 {
        self.0.as_ref().map_or(configured, |p| {
            ((p.limit - p.reserve) / IMAGES - 16).min(configured as usize) as u32
        })
    }

    /// Sample active reservations, high-water mark and failed reservations.
    pub fn usage(&self) -> Usage {
        self.0
            .as_ref()
            .map(|p| *p.usage.lock().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default()
    }

    /// Reserve before reading or copying a frame. Drop releases all charges.
    pub fn reserve(&self, capacity: usize) -> io::Result<Lease> {
        self.acquire(capacity, false, Duration::ZERO)
    }

    /// Reserve a durable outbound frame without waiting under a SQLite read lock.
    pub fn reserve_outbound(&self, capacity: usize) -> io::Result<Lease> {
        self.acquire(capacity, true, Duration::ZERO)
    }

    /// Allow brief receiver-side backpressure before reading the first byte
    /// of a fresh transfer. Never call while holding another reservation.
    pub fn reserve_wait(&self, capacity: usize, timeout: Duration) -> io::Result<Lease> {
        self.acquire(capacity, false, timeout)
    }

    /// Return true only when a refused local allocation can now be retried.
    /// Socket WouldBlock and unrelated database errors must not trigger this.
    pub fn retry_ready(&self, error: &io::Error, timeout: Duration) -> bool {
        let Some(demand) = error.get_ref().and_then(|e| e.downcast_ref::<Pressure>()) else {
            return false;
        };
        self.ready(demand.capacity, demand.outbound, timeout)
    }

    /// Advisory check for dispatchers. Admission is checked atomically again
    /// when copying a selected row. A zero timeout is safe inside a scan.
    pub fn outbound_ready(&self, capacity: usize, timeout: Duration) -> bool {
        self.ready(capacity, true, timeout)
    }

    /// Check a complete fresh request without taking ownership of a permit.
    fn ready(&self, capacity: usize, outbound: bool, timeout: Duration) -> bool {
        self.0.as_ref().is_none_or(|pool| {
            let usage = pool.usage.lock().unwrap_or_else(|e| e.into_inner());
            let usage = pool.wait(usage, capacity, outbound, timeout);
            pool.fits(&usage, capacity, 0, outbound)
        })
    }

    /// Atomically claim capacity after an optional wait. Only an initial
    /// outbound frame participates in the bulk scheduler, never reassembly.
    fn acquire(&self, capacity: usize, outbound: bool, timeout: Duration) -> io::Result<Lease> {
        let mut lease = Lease {
            budget: self.clone(),
            charged: 0,
            outbound: outbound && capacity > SMALL,
        };
        lease.claim(capacity, timeout)?;
        Ok(lease)
    }
}

/// A non-clonable permit held across allocation, processing and commit.
#[derive(Default)]
pub struct Lease {
    budget: Budget,
    charged: usize,
    outbound: bool,
}

impl Lease {
    /// Atomically account only the growth of a partial transfer. A refusal
    /// leaves its previous charge intact until the session discards the buffer.
    #[cfg(feature = "tcpcl")]
    pub(crate) fn grow(&mut self, capacity: usize) -> io::Result<()> {
        self.claim(capacity, Duration::ZERO)
    }

    /// Wait only for a new reservation. Failed growth leaves an existing
    /// charge intact until the caller tears down the partial transfer.
    fn claim(&mut self, capacity: usize, timeout: Duration) -> io::Result<()> {
        let Some(pool) = &self.budget.0 else {
            return Ok(());
        };
        let usage = pool.usage.lock().unwrap_or_else(|e| e.into_inner());
        let mut usage = pool.wait(usage, capacity, self.outbound, timeout);
        if !pool.fits(&usage, capacity, self.charged, self.outbound) {
            usage.denied = usage.denied.saturating_add(1);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                Pressure {
                    capacity,
                    outbound: self.outbound,
                },
            ));
        }
        // fits checked multiplication and addition under this lock.
        let add = (capacity * IMAGES).saturating_sub(self.charged);
        if self.outbound {
            usage.outbound += add;
        }
        self.charged += add;
        usage.current += add;
        usage.peak = usage.peak.max(usage.current);
        Ok(())
    }
}

impl Drop for Lease {
    /// Return this reservation exactly once when its final owner leaves scope.
    fn drop(&mut self) {
        if let Some(pool) = &self.budget.0 {
            if self.charged == 0 {
                return;
            }
            let mut usage = pool.usage.lock().unwrap_or_else(|e| e.into_inner());
            usage.current -= self.charged;
            if self.outbound {
                usage.outbound -= self.charged;
            }
            if usage.waiting != 0 {
                // Different lengths and directions can be blocked together.
                // A single arbitrary waiter might not be able to proceed.
                drop(usage);
                pool.released.notify_all();
            }
        }
    }
}
