// SPDX-License-Identifier: Apache-2.0
// Loaded only in a private copy of the instrumented cFS example.
#[cfg(test)]
mod boundary {
    use super::*;
    use std::{cell::Cell, io, net::TcpListener, path::Path};

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(super) enum Event {
        Release,
        Nonblocking,
        SecondWorker,
    }
    thread_local! { static NEXT: Cell<Option<Event>> = const { Cell::new(None) }; }

    pub(super) fn take(event: Event) -> bool {
        NEXT.with(|slot| slot.get() == Some(event) && slot.take().is_some())
    }

    pub(super) struct Listener(pub(super) TcpListener);
    impl Listener {
        pub(super) fn set_nonblocking(&self, value: bool) -> io::Result<()> {
            if take(Event::Nonblocking) {
                return Err(io::Error::other("simulated nonblocking error"));
            }
            self.0.set_nonblocking(value)
        }
    }

    pub(super) fn between_read_and_claim(frame: &[u8]) {
        if take(Event::Release) {
            let other = Store::open(Path::new("expiry.db")).unwrap();
            assert!(other.is_pending(frame).unwrap());
            other.release_local_group(&[frame]).unwrap();
            assert!(!other.is_pending(frame).unwrap());
        }
    }

    #[test]
    fn pending_recheck() {
        let plan =
            native_routes::Routes::parse("ipn:50.0 127.0.0.1:4556 transit 43 990 1009").unwrap();
        for sequence in 1..=2 {
            let store = Store::open(Path::new("expiry.db")).unwrap();
            let bundle = Bundle {
                destination: Ipn(43, 1),
                source: Ipn(42, 1),
                report_to: Some(Ipn(0, 0)),
                creation_time_ms: 1000,
                sequence,
                lifetime_ms: 10,
                payload: b"gap",
            };
            bpsec_bplib_rust::flight_ingress::admit(&store, &bundle).unwrap();
            assert!(store.oldest().unwrap().is_some());
            NEXT.set((sequence == 2).then_some(Event::Release));
            expire_unrouted(&store, &plan, 1011, None, &mut ExpiryScan::default()).unwrap();
            assert_eq!(NEXT.get(), None);
            assert!(store.oldest().unwrap().is_none());
        }
    }

    #[test]
    fn startup_rollback() {
        for event in [Event::Nonblocking, Event::SecondWorker] {
            let addr = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let mut active = None;
            let plan = || ingress_plan(false, None, Duration::ZERO).unwrap();
            NEXT.set(Some(event));
            assert!(!stream_ingress(plan(), addr, &mut active));
            assert_eq!(NEXT.get(), None);
            assert!(active.is_none());
            assert!(stream_ingress(plan(), addr, &mut active));
            let running = active.take().unwrap();
            assert_eq!(running._workers.threads.len(), 2);
            drop(running);
            TcpListener::bind(addr).unwrap();
        }
    }
}
