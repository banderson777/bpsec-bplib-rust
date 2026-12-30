// SPDX-License-Identifier: Apache-2.0
//! FIFO turns for competing local SQLite writers. No payload buffering.
use std::{io, sync::Mutex, thread, time::Duration};

/// Sources and relays have independent SQLite connections. Line up their
/// writes before SQLite can enter progressively longer busy waits. Maintenance and
/// other processes still arbitrate through SQLite. Never gate socket I/O.
pub(super) struct WriteQueue {
    turns: Mutex<std::collections::VecDeque<std::thread::ThreadId>>,
    changed: std::sync::Condvar,
}

// Track which writer may enter the protected section.
pub(super) struct Turn<'a>(&'a WriteQueue);

impl WriteQueue {
    // Initialize the writer queue in its idle state.
    pub(super) const fn new() -> Self {
        Self {
            turns: Mutex::new(std::collections::VecDeque::new()),
            changed: std::sync::Condvar::new(),
        }
    }

    // Read the queue depth for scheduling or backpressure.
    #[cfg(all(test, any(feature = "tcpcl", feature = "epp")))]
    pub(super) fn depth(&self) -> usize {
        self.turns.lock().unwrap().len()
    }

    /// A timed-out offer must leave no hole ahead of the next writer.
    pub(super) fn enter(&self, limit: Duration) -> io::Result<Turn<'_>> {
        let id = thread::current().id();
        let mut queue = self
            .turns
            .lock()
            .map_err(|_| io::Error::other("writer queue poisoned"))?;
        if queue.contains(&id) {
            return Err(io::Error::other("recursive queue write"));
        }
        queue.push_back(id);
        let (mut queue, _) = self
            .changed
            .wait_timeout_while(queue, limit, |q| q.front() != Some(&id))
            .map_err(|_| io::Error::other("writer queue poisoned"))?;
        if queue.front() != Some(&id) {
            queue.retain(|t| *t != id);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(Turn(self))
    }
}

impl Drop for Turn<'_> {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        let mut queue = self.0.turns.lock().unwrap_or_else(|e| e.into_inner());
        queue.pop_front();
        self.0.changed.notify_all();
    }
}
