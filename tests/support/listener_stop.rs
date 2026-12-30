// SPDX-License-Identifier: Apache-2.0
// Included only in Linux test modules. Each child runs a single loopback server.

/// Allow the blocking accept to return EINTR without installing SA_RESTART.
extern "C" fn wake_accept(_: libc::c_int) {}

/// In an isolated subprocess, interrupt the test's own loopback listener,
/// then shut it down. A hard accept error must escape the retry loop.
fn check_listener(name: &str, interrupt: bool, run: impl FnOnce() -> std::io::Error) {
    use std::{
        fs,
        net::TcpListener,
        os::fd::{AsRawFd, FromRawFd},
        process::Command,
    };
    if std::env::var("DTN_ACCEPT_TEST").as_deref() != Ok(name) {
        let root = std::env::temp_dir().join(format!(
            "accept-{}-{}",
            std::process::id(),
            name.replace("::", "-")
        ));
        fs::create_dir(&root).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .current_dir(&root)
            .args(["--exact", name, "--nocapture"])
            .env("DTN_ACCEPT_TEST", name)
            .env_remove("BPNODE_STCP_PIPELINE")
            .output()
            .unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    // SAFETY: the child has only this test. Its no-op handler lives until exit.
    let target = unsafe {
        if interrupt {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = wake_accept as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(
                libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()),
                0
            );
        }
        libc::pthread_self()
    };
    let before = fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .collect::<std::collections::HashSet<_>>();
    let helper = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(5));
            if start.elapsed() > std::time::Duration::from_secs(6) {
                eprintln!("test listener did not open");
                std::process::exit(2);
            }
            for entry in fs::read_dir("/proc/self/fd").unwrap().flatten() {
                let Ok(path) = fs::read_link(entry.path()) else {
                    continue;
                };
                if before.contains(&path) || !path.to_string_lossy().starts_with("socket:[") {
                    continue;
                }
                let fd: i32 = entry.file_name().to_str().unwrap().parse().unwrap();
                // SAFETY: dup returns an independent descriptor. Only adopt it once,
                // after confirming this is the new listener in the isolated child.
                let listener = unsafe {
                    let copy = libc::dup(fd);
                    if copy < 0 {
                        continue;
                    }
                    let mut yes = 0i32;
                    let mut size = std::mem::size_of_val(&yes) as libc::socklen_t;
                    if libc::getsockopt(
                        copy,
                        libc::SOL_SOCKET,
                        libc::SO_ACCEPTCONN,
                        (&mut yes as *mut i32).cast(),
                        &mut size,
                    ) != 0
                        || yes != 1
                    {
                        libc::close(copy);
                        continue;
                    }
                    TcpListener::from_raw_fd(copy)
                };
                if !listener.local_addr().is_ok_and(|a| a.ip().is_loopback()) {
                    continue;
                }
                if interrupt {
                    for _ in 0..3 {
                        std::thread::sleep(std::time::Duration::from_millis(30));
                        // SAFETY: the test thread remains alive until join below.
                        assert_eq!(unsafe { libc::pthread_kill(target, libc::SIGUSR1) }, 0);
                    }
                }
                // SAFETY: shutdown borrows the verified live listener.
                assert_eq!(
                    unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) },
                    0
                );
                return;
            }
        }
    });
    let error = run();
    helper.join().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
}
