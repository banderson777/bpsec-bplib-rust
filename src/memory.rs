//! Per-process BPNode transfer workspace. The cap is on admitted work, not RSS.
//! A reservation covers a frame plus headroom for rewriting and BPSec copies.
//! No wait while holding a database snapshot, transfer ACK or another permit.
use std::{
    io,
    sync::{Arc, Mutex, OnceLock},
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
}

struct Pool {
    limit: usize,
    reserve: usize,
    usage: Mutex<Usage>,
}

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
        let mut lease = Lease {
            budget: self.clone(),
            charged: 0,
        };
        lease.grow(capacity)?;
        Ok(lease)
    }
}

/// A non-clonable permit held across allocation, processing and commit.
#[derive(Default)]
pub struct Lease {
    budget: Budget,
    charged: usize,
}

impl Lease {
    /// Atomically account only the growth of a partial transfer. A refusal
    /// leaves its previous charge intact until the session discards the buffer.
    pub(crate) fn grow(&mut self, capacity: usize) -> io::Result<()> {
        let Some(pool) = &self.budget.0 else {
            return Ok(());
        };
        let ceiling = if capacity <= SMALL {
            pool.limit
        } else {
            pool.limit - pool.reserve
        };
        let mut usage = pool.usage.lock().unwrap_or_else(|e| e.into_inner());
        let target = capacity.checked_mul(IMAGES);
        let extra = target.map(|n| n.saturating_sub(self.charged));
        let Some(add) = extra.filter(|&n| n <= ceiling.saturating_sub(usage.current)) else {
            usage.denied = usage.denied.saturating_add(1);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "BPNode transfer memory exhausted",
            ));
        };
        self.charged += add;
        usage.current += add;
        usage.peak = usage.peak.max(usage.current);
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(pool) = &self.budget.0 {
            pool.usage.lock().unwrap_or_else(|e| e.into_inner()).current -= self.charged;
        }
    }
}
