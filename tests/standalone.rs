// SPDX-License-Identifier: Apache-2.0
//! Exercise the packaged programs through their CLI and durable stores.
use bpsec_bplib_rust::host_custody::Store;
use std::{
    env, fs,
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const CUSTODY: &str = env!("CARGO_BIN_EXE_custody_node");
const LUNAR: &str = env!("CARGO_BIN_EXE_lunar_node");
const ID: &str = "00000000000000010000000000000002";

// Own the temporary files for one isolated integration test.
struct Lab(PathBuf);
// Own the worker state for one running instance.
struct Worker(Child);

impl Drop for Worker {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

impl Drop for Lab {
    // Release owned resources when the value leaves scope.
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

impl Lab {
    // Initialize an isolated environment for the command-line test.
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("dtn-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    // Construct an invocation of the standalone test program.
    fn command(&self, bin: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(bin);
        cmd.current_dir(&self.0)
            .args(args)
            .env_remove("BPNODE_STCP_PIPELINE")
            .env_remove("BPNODE_STCP_WINDOW");
        cmd
    }

    // Run the selected command with the test arguments.
    fn cli(&self, bin: &str, args: &[&str], ok: bool) -> Output {
        let mut proc = Worker(
            self.command(bin, args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        wait_until(|| proc.0.try_wait().unwrap().is_some());
        let mut buf = Vec::new();
        use std::io::Read;
        proc.0.stdout.take().unwrap().read_to_end(&mut buf).unwrap();
        let mut err = Vec::new();
        proc.0.stderr.take().unwrap().read_to_end(&mut err).unwrap();
        let status = proc.0.wait().unwrap();
        assert_eq!(
            status.success(),
            ok,
            "{args:?} {}",
            String::from_utf8_lossy(&err)
        );
        if !ok {
            assert_eq!(status.code(), Some(1));
        }
        Output {
            stdout: buf,
            stderr: err,
            status,
        }
    }

    // Start the standalone service for the test case.
    fn service(&self, bin: &str, args: &[&str]) -> Worker {
        // These are externally supervised services. SIGKILL won't flush LLVM counters.
        let mut cmd = self.command(bin, args);
        if let Some(path) = env::var_os("DTN_CONTINUOUS_PROFILE") {
            cmd.env("LLVM_PROFILE_FILE", path);
        } else {
            cmd.env("LLVM_PROFILE_FILE", self.0.join("service-%p.profraw"));
        }
        Worker(cmd.spawn().unwrap())
    }

    // Check whether the current contact still has work awaiting completion.
    fn pending(&self, db: &str) -> Vec<Vec<u8>> {
        let store = Store::open(&self.0.join(db)).unwrap();
        // The service can release a sequence between two separate queries.
        // Observe up to three frames in one ordered SQLite read snapshot.
        let mut frames = Vec::new();
        store
            .oldest_matching(|frame| {
                frames.push(frame.to_vec());
                frames.len() == 3
            })
            .unwrap();
        frames
    }

    // Drive a transfer and check what arrives at the destination.
    fn deliver(
        &self,
        source: &str,
        sink: &str,
        mut sender: Worker,
        mut receiver: Worker,
        expected: &[u8],
    ) {
        wait_until(|| {
            assert!(sender.0.try_wait().unwrap().is_none());
            assert!(receiver.0.try_wait().unwrap().is_none());
            self.pending(source).is_empty() && self.pending(sink) == [expected]
        });
        drop(sender);
        drop(receiver);
        assert_eq!(self.pending(sink), [expected]);
        assert!(self.pending(source).is_empty());
    }
}

// Poll for the expected condition up to the test deadline.
fn wait_until(mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !check() {
        assert!(Instant::now() < deadline, "standalone node timeout");
        thread::sleep(Duration::from_millis(20));
    }
}

// Allocate a local address for an isolated network test.
fn loopback() -> String {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}

// [DB17] Send replayed input once and retain sink bytes across shutdown.
#[test]
fn custody_cli_replays_and_drains_to_durable_sink() {
    let lab = Lab::new("custody");
    let payload = b"science\0payload";
    fs::write(lab.0.join("data"), payload).unwrap();
    lab.cli(CUSTODY, &["enqueue", "src", "bad", "data"], false);
    assert!(!lab.0.join("src").exists());
    for _ in 0..2 {
        lab.cli(CUSTODY, &["enqueue", "src", ID, "data"], true);
    }
    let mut frame = 1u64.to_be_bytes().to_vec();
    frame.extend(2u64.to_be_bytes());
    frame.extend(payload);
    assert_eq!(lab.pending("src"), [frame.as_slice()]);
    let addr = loopback();
    let sink = lab.service(CUSTODY, &["run", "sink", &addr, "sink"]);
    let source = lab.service(CUSTODY, &["run", "src", "127.0.0.1:0", &addr]);
    lab.deliver("src", "sink", source, sink, &frame);
}

// [BP11] Check empty dispatch and invalid adjacency then retain and deliver through contact recovery and reject corrupt CRC or wrong destination.
#[test]
fn lunar_cli_delivers_over_contact_and_checks_crc() {
    let lab = Lab::new("lunar");
    for (dir, id, other) in [("src", 1, 10), ("sink", 10, 1)] {
        fs::create_dir(lab.0.join(dir)).unwrap();
        #[cfg(feature="pause")]
        fs::write(lab.0.join(dir).join("pause.conf"),format!("enabled=true\nlocal_node={id}\nupstream_node={other}\ndownstream_node={other}\nstorage_bytes=10000000\ningress_bytes_per_second=10000000\nstorage_percent=90\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=2\n")).unwrap();
        #[cfg(not(feature = "pause"))]
        let _ = (id, other);
    }
    poll_empty_lunar_store(&lab);
    fs::write(lab.0.join("data"), b"camera\0data").unwrap();
    lab.cli(LUNAR, &["inject", "src", "1", "9", "2", "data"], true);
    let mut frame = lab.pending("src/store.db").pop().unwrap();
    let addr = loopback();
    fs::write(lab.0.join("src/links"), format!("out 10 {addr} 3 0\n")).unwrap();
    let bad = lab.cli(LUNAR, &["run", "src", "0"], false);
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid contact window"));
    exercise_route_hold(&lab, &frame);
    fs::write(lab.0.join("src/links"), format!("out 10 {addr} 200 0\n")).unwrap();
    fs::write(lab.0.join("sink/links"), format!("in 1 {addr}\n")).unwrap();
    let sink = lab.service(LUNAR, &["run", "sink", "0"]);
    let source = lab.service(LUNAR, &["run", "src", "0"]);
    lab.deliver("src/store.db", "sink/store.db", source, sink, &frame);
    fs::write(lab.0.join("received"), &frame).unwrap();
    let decoded = lab.cli(LUNAR, &["extract", "received", "out"], true);
    assert_eq!(decoded.stdout, b"1 9 2\n");
    assert_eq!(fs::read(lab.0.join("out")).unwrap(), b"camera\0data");
    *frame.last_mut().unwrap() ^= 1;
    fs::write(lab.0.join("received"), frame).unwrap();
    lab.cli(LUNAR, &["extract", "received", "bad"], false);
    assert!(!lab.0.join("bad").exists());
    // An intact CRC is insufficient when another endpoint owns the bundle.
    use bpsec_bplib_rust::bundle::{Bundle, Ipn};
    let mut other = vec![0; 16];
    other.extend(
        Bundle {
            source: Ipn(1, 2),
            destination: Ipn(11, 2),
            report_to: Some(Ipn(0, 0)),
            sequence: 9,
            creation_time_ms: 1000,
            lifetime_ms: 86400000,
            payload: b"camera",
        }
        .encode_with_crc32c(),
    );
    fs::write(lab.0.join("other"), other).unwrap();
    let error = lab.cli(LUNAR, &["extract", "other", "bad"], false);
    assert!(String::from_utf8_lossy(&error.stderr).contains("wrong destination"));
    assert!(!lab.0.join("bad").exists());
}

// [T368] Reject invalid node settings before starting the service.
#[test]
fn invalid_node_configuration_fails_before_service() {
    let lab = Lab::new("invalid-config");
    let invalid = "z".repeat(32);
    for args in [
        &["enqueue", "store", &invalid, "absent"][..],
        &["run", "store", "127.0.0.1:0", "bad"],
        &["run", "store", "invalid", "sink", "extra", "extra"],
        &["other"],
    ] {
        lab.cli(CUSTODY, args, false);
        assert!(!lab.0.join("store").exists());
    }
    lab.cli(LUNAR, &["other"], false);
    fs::write(lab.0.join("short"), [0; 15]).unwrap();
    let out = lab.cli(LUNAR, &["extract", "short", "output"], false);
    assert!(String::from_utf8_lossy(&out.stderr).contains("short frame"));
    assert!(!lab.0.join("output").exists());
}

// Verify that a route hold delays transmission until contact resumes.
fn exercise_route_hold(lab: &Lab, frame: &[u8]) {
    // Phase 1 stays closed for this epoch. Port zero cannot accept TCP.
    fs::write(
        lab.0.join("src/links"),
        "out 99 127.0.0.1:0 18446744073709551614 1\nout 10 127.0.0.1:0\n",
    )
    .unwrap();
    let log = lab.0.join("attempts");
    let mut cmd = lab.command(LUNAR, &["run", "src", "0"]);
    let profile = env::var_os("DTN_CONTINUOUS_PROFILE")
        .unwrap_or_else(|| lab.0.join("hold-%p.profraw").into_os_string());
    let mut unavailable = Worker(
        cmd.env("LLVM_PROFILE_FILE", profile)
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    wait_until(|| {
        assert!(unavailable.0.try_wait().unwrap().is_none());
        fs::read(&log)
            .unwrap()
            .windows(b"forward 10:".len())
            .filter(|w| *w == b"forward 10:")
            .count()
            >= 2
    });
    drop(unavailable);
    assert!(!fs::read_to_string(log).unwrap().contains("forward 99:"));
    assert_eq!(lab.pending("src/store.db"), [frame]);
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
    // [T519] Enforce private source cache metadata and revalidate pinned roles and signatures before restoring a session.
    #[cfg(all(unix, feature = "pq"))]
    #[test]
    fn key_package_replay_and_pinning() {
        use bpsec_crypto::bpk1::{receive, restore, start};
        use std::os::unix::fs::PermissionsExt;
        if env::var_os("BP_CACHE_CHILD").is_none() {
            let root = Lab::new("package");
            fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
            let output = Command::new(env::current_exe().unwrap())
                .current_dir(&root.0)
                .args([
                    "--exact",
                    "mission_checks::key_package_replay_and_pinning",
                    "--nocapture",
                ])
                .env("BP_CACHE_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let session = [4; 16];
        assert!(restore(&session).unwrap().is_none());
        fs::create_dir("pq.source").unwrap();
        assert!(restore(&session).is_err());
        fs::remove_dir("pq.source").unwrap();
        fs::write("pq.source", b"short").unwrap();
        assert!(restore(&session).is_err());
        fs::remove_file("pq.source").unwrap();
        // Provider-independent checks above also run on systems without ML-KEM.
        // AlmaLinux evidence additionally requires actual packet and cache paths.
        let available = Command::new("openssl")
            .args(["list", "-kem-algorithms"])
            .output()
            .unwrap();
        if !String::from_utf8_lossy(&available.stdout).contains("ML-KEM-768") {
            eprintln!("ML-KEM unavailable, metadata checks only");
            return;
        }
        for (name, algorithm) in [("sign", "ML-DSA-65"), ("kem", "ML-KEM-768")] {
            let key = format!("{name}.pem");
            assert!(Command::new("openssl")
                .args(["genpkey", "-algorithm", algorithm, "-out", &key])
                .status()
                .unwrap()
                .success());
            assert!(Command::new("openssl")
                .args([
                    "pkey",
                    "-in",
                    &key,
                    "-pubout",
                    "-out",
                    &format!("{name}.pub")
                ])
                .status()
                .unwrap()
                .success());
        }
        let source = start(&session, 42).unwrap();
        let packet = source.packet;
        receive(&session, &packet).unwrap();
        assert_eq!(restore(&session).unwrap().unwrap().timestamp, 42);
        assert!(receive(&[5; 16], &packet).is_err());
        assert!(receive(&session, &packet[..packet.len() - 1]).is_err());
        let mut other = packet.clone();
        *other.last_mut().unwrap() ^= 1;
        assert!(receive(&session, &other).is_err());
        assert!(restore(&[5; 16]).is_err());
        fs::set_permissions("pq.source", fs::Permissions::from_mode(0o640)).unwrap();
        assert!(restore(&session).is_err());
        fs::set_permissions("pq.source", fs::Permissions::from_mode(0o600)).unwrap();
        // Only temporary fixtures in this private directory. Keep the published
        // transcript intact while checking failure of the local cache signature.
        let mut cache = fs::read("pq.source").unwrap();
        for pos in [packet.len() - 1, cache.len() - 1] {
            cache[pos] ^= 1;
            fs::write("pq.source", &cache).unwrap();
            assert!(restore(&session).is_err());
            cache[pos] ^= 1;
        }
        fs::write("pq.source", &cache).unwrap();
        for (dst, src) in [
            ("sign.pub", "kem.pub"),
            ("kem.pem", "sign.pem"),
            ("sign.pem", "kem.pem"),
            ("kem.pub", "sign.pub"),
        ] {
            fs::rename(dst, "original").unwrap();
            fs::copy(src, dst).unwrap();
            if matches!(dst, "sign.pub" | "kem.pem") {
                assert!(receive(&session, &packet).is_err());
            } else {
                assert!(restore(&session).is_err());
                assert!(start(&session, 43).is_err());
            }
            fs::rename("original", dst).unwrap();
        }
        assert_eq!(restore(&session).unwrap().unwrap().packet, packet);
    }
    // [T518] Reject unsupported options before storage and require distinct alternate addresses and node IDs.
    #[test]
    fn invalid_dispatch_options_fail_before_listening() {
        let dir = Lab::new("dispatch-options");
        let bind = loopback();
        for args in [
            vec!["run", "db", &bind, "sink", "policy", "extra"],
            vec!["other", "db", &bind, "sink"],
        ] {
            dir.cli(CUSTODY, &args, false);
        }
        #[cfg(feature = "pause")]
        {
            let output = dir
                .command(CUSTODY, &["run", "db", &bind, "sink"])
                .env("BPNODE_STCP_PIPELINE", "1")
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("pipeline is unavailable"));
        }
        assert!(!dir.0.join("db").exists());
        #[cfg(feature = "pause")]
        for (port, node) in [(1, 4), (2, 3), (2, 4)] {
            let policy = format!("enabled=true\nlocal_node=2\nupstream_node=1\ndownstream_node=3\nstorage_bytes=100\ningress_bytes_per_second=1000\nstorage_percent=75\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=10\nalternate_addr=127.0.0.1:{port}\nalternate_node={node}\n");
            fs::write(dir.0.join("policy"), policy).unwrap();
            let addr = loopback();
            let args = ["run", "routes", &addr, "127.0.0.1:1", "policy"];
            if node == 3 || port == 1 {
                let output = dir.cli(CUSTODY, &args, false);
                assert!(String::from_utf8_lossy(&output.stderr)
                    .contains("alternate must be a distinct peer"));
            } else {
                use std::{
                    io::Read,
                    net::{Shutdown, TcpStream},
                };
                let mut worker = dir.service(CUSTODY, &args);
                wait_until(|| {
                    assert!(worker.0.try_wait().unwrap().is_none());
                    let Ok(mut stream) = TcpStream::connect(&addr) else {
                        return false;
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(4)))
                        .unwrap();
                    stream.shutdown(Shutdown::Write).unwrap();
                    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                    true
                });
            }
        }
    }
}

// Check for completion without introducing additional traffic.
fn poll_empty_lunar_store(lab: &Lab) {
    use std::{
        io::Read,
        net::{Shutdown, TcpStream},
    };
    let links = lab.0.join("src/links");
    fs::write(&links, "unknown 42\n").unwrap();
    let output = lab.cli(LUNAR, &["run", "src", "0"], false);
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid adjacency"));
    let inlet = loopback();
    fs::write(&links, format!("in 10 {inlet}\nout 10 127.0.0.1:0\n")).unwrap();
    let mut worker = lab.service(LUNAR, &["run", "src", "0"]);
    // One accept per listener per pass. Observing both EOFs proves the
    // scheduler ran between them with no admitted frame, even on a busy host.
    for _ in 0..2 {
        wait_until(|| {
            assert!(worker.0.try_wait().unwrap().is_none());
            let Ok(mut stream) = TcpStream::connect(&inlet) else {
                return false;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            true
        });
    }
    drop(worker);
    assert!(lab.pending("src/store.db").is_empty());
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
    // [T571] Reset the ingress interval after an idle second and keep the sink empty on incomplete transfers.
    #[test]
    fn lunar_ingress_window_rolls_over_before_a_new_contact() {
        use std::io::Read;
        use std::net::{Shutdown, TcpStream};
        let lab = Lab::new("lunar-reset");
        let addr = loopback();
        let path = lab.0.join("sink");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("pause.conf"),"enabled=true\nlocal_node=10\nupstream_node=1\ndownstream_node=1\nstorage_bytes=10000000\ningress_bytes_per_second=10000000\nstorage_percent=90\ningress_percent=90\npause_seconds=1\nmax_pause_seconds=2\n").unwrap();
        fs::write(path.join("links"), format!("in 1 {addr}\n")).unwrap();
        let worker = lab.service(LUNAR, &["run", "sink", "0"]);
        for i in 0..2 {
            if i == 1 {
                std::thread::sleep(std::time::Duration::from_millis(1050));
            }
            wait_until(|| {
                let Ok(mut s) = TcpStream::connect(&addr) else {
                    return false;
                };
                s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                s.shutdown(Shutdown::Write).unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                true
            });
        }
        drop(worker);
        assert!(lab.pending("sink/store.db").is_empty());
    }
}
