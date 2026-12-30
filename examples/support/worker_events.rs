//! Native worker coordination. Notifications are hints; SQLite remains authoritative.
use super::{dtn_now_ms, native_routes, wait_for_worker_cycle, Store};
use std::{
    sync::{mpsc, Condvar, Mutex},
    time::{Duration, Instant},
};

pub(super) static SEND: Event = Event::new();
pub(super) static HANDOFF: Event = Event::new();

/// A generation rather than a Boolean lets every sender observe the same change.
/// Snapshot it before the SQLite scan so a commit racing with sleep is not lost.
pub(super) struct Event {
    generation: Mutex<u64>,
    changed: Condvar,
}

impl Event {
    // Initialize a wakeup source for worker events.
    const fn new() -> Self {
        Self {
            generation: Mutex::new(0),
            changed: Condvar::new(),
        }
    }

    /// Coalesce a burst of commits without allocating one notification per frame.
    pub(super) fn notify(&self) {
        let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        *generation = generation.wrapping_add(1);
        self.changed.notify_all();
    }

    /// Enforce the configured pacing floor, then sleep only until the first
    /// event or deadline. Shutdown sends the stop message before notifying.
    pub(super) fn wait(
        &self,
        stop: &mpsc::Receiver<()>,
        seen: &mut u64,
        pacing: Duration,
        idle: Duration,
    ) -> bool {
        let started = Instant::now();
        if !wait_for_worker_cycle(stop, pacing) {
            return false;
        }
        let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                return false;
            }
            let remaining = idle.saturating_sub(started.elapsed());
            if *generation != *seen || remaining.is_zero() {
                *seen = *generation;
                return true;
            }
            generation = self
                .changed
                .wait_timeout(generation, remaining)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

/// A periodic resync catches out-of-process database writers, advancing wall
/// clocks and plan-dependent feasibility changes not caused by an insertion.
pub(super) const RESYNC: Duration = Duration::from_millis(100);

/// Include both edges of route windows. A closing preferred contact can make
/// another path eligible even when no other contact opens at that instant.
pub(super) fn dispatch_delay(store: &Store, scanned_at: u64) -> Duration {
    let mut due = scanned_at.saturating_add(RESYNC.as_millis() as u64);
    if let Some(routes) = native_routes::active() {
        if let Some(t) = routes.next_boundary(scanned_at) {
            due = due.min(t);
        }
    }
    for window in super::CONTACT_WINDOWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
    {
        for edge in [window.start, window.end] {
            if edge > scanned_at {
                due = due.min(edge);
            }
        }
    }
    if let Ok(Some(t)) = store.next_retry_after(scanned_at) {
        due = due.min(t);
    }
    Duration::from_millis(due.saturating_sub(dtn_now_ms().unwrap_or(scanned_at))).min(RESYNC)
}

/// Linux cFE: wait on the listening socket and an independent shutdown pipe.
/// Several workers can observe one connection; accept remains nonblocking.
#[cfg(all(unix, any(test, feature = "tcpcl", feature = "stcp")))]
pub(super) fn readable(
    listener: &std::net::TcpListener,
    shutdown: &std::os::unix::net::UnixStream,
) -> bool {
    use std::os::fd::AsRawFd;
    let descriptor = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut fds = [
        descriptor(listener.as_raw_fd()),
        descriptor(shutdown.as_raw_fd()),
    ];
    loop {
        // SAFETY: both borrowed descriptors stay live throughout poll, and
        // the writable array contains exactly the number of entries supplied.
        let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if result >= 0 {
            return fds[1].revents == 0 && fds[0].revents & libc::POLLIN != 0;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            eprintln!("BPNode listener wait failed: {err}");
            return false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, thread};

    /// A notification between the scan and the wait must survive coalescing.
    /// The next idle wait must then block, and shutdown must interrupt it.
    #[test]
    fn commit_before_wait_and_stop_while_idle() {
        let event = Arc::new(Event::new());
        let (stop, rx) = mpsc::channel();
        let (sent, done) = mpsc::channel();
        event.notify();
        event.notify();
        let worker = event.clone();
        let thread = thread::spawn(move || {
            let mut seen = 0;
            for _ in 0..2 {
                let active = worker.wait(&rx, &mut seen, Duration::ZERO, Duration::from_secs(30));
                sent.send(active).unwrap();
            }
        });
        assert!(done.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            done.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        stop.send(()).unwrap();
        event.notify();
        assert!(!done.recv_timeout(Duration::from_secs(2)).unwrap());
        thread.join().unwrap();
    }

    /// A backlog may notify before the next wait. Only shutdown may
    /// bypass a refused peer's pacing floor.
    #[test]
    fn queued_event_obeys_floor_and_stop_interrupts_it() {
        let event = Event::new();
        let (stop, rx) = mpsc::channel();
        let mut seen = 0;
        event.notify();
        let start = Instant::now();
        let floor = Duration::from_millis(15);
        assert!(event.wait(&rx, &mut seen, floor, Duration::ZERO));
        assert!(start.elapsed() >= floor);
        assert_eq!(seen, 1);
        stop.send(()).unwrap();
        event.notify();
        assert!(!event.wait(&rx, &mut seen, floor, Duration::ZERO));
    }

    /// Every static contact has its own cursor, including a sender still busy
    /// when the other worker consumes the same queue change.
    #[test]
    fn notifications_reach_independent_senders_and_expire() {
        let event = Event::new();
        let (_stop, rx) = mpsc::channel();
        let mut cursors = [0, 0];
        event.notify();
        for seen in &mut cursors {
            assert!(event.wait(&rx, seen, Duration::ZERO, Duration::from_secs(1)));
            assert_eq!(*seen, 1);
        }
        let start = Instant::now();
        assert!(event.wait(
            &rx,
            &mut cursors[0],
            Duration::ZERO,
            Duration::from_millis(20)
        ));
        assert!(start.elapsed() >= Duration::from_millis(20));
    }

    /// A real connection wakes the listener; closing the stop endpoint wakes
    /// every idle acceptor without opening a synthetic network connection.
    #[cfg(unix)]
    #[test]
    fn listener_wakes_on_socket_and_shutdown() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(readable(&listener, &rx));
        drop(listener.accept().unwrap());
        let (sent, done) = mpsc::channel();
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| sent.send(readable(&listener, &rx)).unwrap());
            }
            assert_eq!(
                done.recv_timeout(Duration::from_millis(20)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            drop(tx);
            for _ in 0..4 {
                assert!(!done.recv_timeout(Duration::from_secs(2)).unwrap());
            }
        });
    }

    /// Due retries cannot hide the next future deadline. A matching durable
    /// release must remove its timer from the next wakeup calculation.
    #[test]
    fn released_or_already_due_retries_do_not_wake_idle_workers() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        for n in 1..=3u8 {
            let frame = [n; 17];
            store.accept(&frame).unwrap();
            store
                .arm_custody_retry(&frame, 0, u64::from(n) * 100)
                .unwrap();
        }
        assert_eq!(store.next_retry_after(100).unwrap(), Some(200));
        store.release_local(&[2; 17]).unwrap();
        assert_eq!(store.next_retry_after(100).unwrap(), Some(300));
        assert_eq!(store.next_retry_after(300).unwrap(), None);
    }

    /// Graph contacts can be blocked on empty channels when stop begins.
    /// The dispatcher owns their senders and is joined last. It must be
    /// signalled before any earlier receiver is joined, even at maximum pacing.
    #[cfg(feature = "tcpcl")]
    #[test]
    fn graph_shutdown_wakes_receivers_before_joining_dispatcher() {
        use super::super::Workers;
        for pacing in [Duration::ZERO, Duration::from_millis(u32::MAX.into())] {
            let mut workers = Workers::default();
            let (started, ready) = mpsc::channel();
            let (finished, done) = mpsc::channel();
            let mut slots = Vec::new();
            for id in 0..4 {
                let (tx, rx) = mpsc::sync_channel::<u64>(1);
                slots.push(tx);
                let started = started.clone();
                let finished = finished.clone();
                workers
                    .start(format!("blocked-{id}"), move |_stop| {
                        started.send(()).unwrap();
                        assert!(rx.recv().is_err());
                        finished.send(()).unwrap();
                    })
                    .unwrap();
            }
            workers
                .start("idle-dispatch".into(), move |stop| {
                    let mut seen = 0;
                    started.send(()).unwrap();
                    while SEND.wait(&stop, &mut seen, pacing, Duration::from_secs(60)) {}
                    drop(slots);
                })
                .unwrap();
            for _ in 0..5 {
                ready.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            let joiner = thread::spawn(move || {
                drop(workers);
                finished.send(()).unwrap();
            });
            for _ in 0..5 {
                done.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            joiner.join().unwrap();
        }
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
mod mission_checks {
    use super::*;
    // [T520] Include the next closing edge while skipping the past opening.
    #[test]
    fn bounded_rescan_includes_future_edges() {
        crate::assurance::cases(
            "events::mission_checks::bounded_rescan_includes_future_edges",
            &[("edge", "")],
            |_| {
                let db = Store::open(":memory:".as_ref()).unwrap();
                let now = dtn_now_ms().unwrap();
                super::super::CONTACT_WINDOWS.lock().unwrap()[0] = super::super::ContactWindow {
                    start: now - 1,
                    end: now + 10,
                };
                assert!(dispatch_delay(&db, now) <= Duration::from_millis(10));
            },
        );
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
    use super::*;
    use std::{
        net::{TcpListener, TcpStream},
        os::unix::net::UnixStream,
        thread,
    };
    // Wake the waiting worker so it can reconsider its state.
    extern "C" fn interrupt(_: libc::c_int) {}
    // [T568] Continue the listener wait on interruption and yield to the EPP timer owner on interruption.
    #[test]
    fn interrupted_wait_rechecks_shutdown_and_datagram_timers() {
        crate::assurance::cases("events::recovery_checks::interrupted_wait_rechecks_shutdown_and_datagram_timers",&[("signal","")],|_|{
// Install a no-op signal handler only in the disposable child process.
// SAFETY: SIGUSR1 accepts a C handler taking one int. The target thread
// stays alive until every scoped helper has joined.
let target=unsafe{
assert_ne!(libc::signal(libc::SIGUSR1,interrupt as *const () as libc::sighandler_t),libc::SIG_ERR);
libc::pthread_self()
};
let notify=||{
// SAFETY: target is this live test thread, never a process group.
assert_eq!(unsafe{libc::pthread_kill(target,libc::SIGUSR1)},0);
};
let listener=TcpListener::bind("127.0.0.1:0").unwrap();
let (tx,rx)=UnixStream::pair().unwrap();
thread::scope(|s|{
s.spawn(||{for _ in 0..5{thread::sleep(Duration::from_millis(15));notify();}
std::io::Write::write_all(&mut &tx,b"x").unwrap();});
assert!(!readable(&listener,&rx));
});
let (_hold,rx)=UnixStream::pair().unwrap();
let _client=TcpStream::connect(listener.local_addr().unwrap()).unwrap();
assert!(readable(&listener,&rx));
let reserve=||match std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap(){std::net::SocketAddr::V4(v)=>v,_=>unreachable!()};
let channel=bpsec_bplib_rust::epp::Channel::open(reserve(),reserve()).unwrap();
thread::scope(|s|{
s.spawn(||{for _ in 0..5{thread::sleep(Duration::from_millis(15));notify();}});
let start=Instant::now();
assert!(!channel.wait_readable(Duration::from_secs(4)).unwrap());
assert!(start.elapsed()<Duration::from_secs(3));
});
});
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
    use super::*;
    // [T597] Distinguish listener hangup and operating system poll failure from readiness and recover after restoring descriptor capacity.
    #[test]
    fn listener_hangup_and_poll_resource_failure() {
        crate::assurance::cases(
            "events::resilience_checks::listener_hangup_and_poll_resource_failure",
            &[("poll", "")],
            |_| {
                use std::net::{SocketAddr, TcpListener, UdpSocket};
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let (_tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
                socket2::SockRef::from(&listener)
                    .shutdown(std::net::Shutdown::Both)
                    .unwrap();
                assert!(!readable(&listener, &rx));
                let reserve = || match UdpSocket::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
                {
                    SocketAddr::V4(addr) => addr,
                    _ => unreachable!(),
                };
                let channel = bpsec_bplib_rust::epp::Channel::open(reserve(), reserve()).unwrap();
                // Linux rejects a two-entry poll above the process's soft descriptor limit.
                // Only this single-test subprocess changes the limit. Keep one descriptor
                // available for the evidence logger and restore stdin before asserting.
                let mut old = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: live rlimit structures, stdin unused in the child, dup owns
                // its copy until close. No listener or channel descriptor is replaced.
                let (ready, error) = unsafe {
                    assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut old), 0);
                    let saved = libc::dup(0);
                    assert!(saved > 0);
                    let limit = libc::rlimit { rlim_cur: 1, ..old };
                    assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
                    assert_eq!(libc::close(0), 0);
                    let ready = readable(&listener, &rx);
                    let error = channel.wait_readable(Duration::ZERO);
                    assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &old), 0);
                    assert_eq!(libc::dup2(saved, 0), 0);
                    assert_eq!(libc::close(saved), 0);
                    (ready, error)
                };
                assert!(!ready);
                assert_eq!(error.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
                assert!(!channel.wait_readable(Duration::ZERO).unwrap());
            },
        );
    }
}
