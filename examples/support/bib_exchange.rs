//! Runs a full-scope payload BIB exchange on native cFE application tasks.

use bpsec_bplib_rust::{
    bib::{add_payload_bib_with_scope, verify_payload_bib_with_scope, IntegrityScope},
    bundle::{Bundle, Ipn},
    connection::StcpConnection,
    experimental_combined,
};
use bpsec_crypto::{KeyHandle, SoftwareCryptoProvider, Usage};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(8);
const SOURCE: Ipn = Ipn(10, 0);
const DESTINATION: Ipn = Ipn(50, 1);
const PAYLOAD: &[u8] = b"native cFE full-scope payload BIB";

/// Loads the fixture key and runs the configured source or destination task.
pub fn run(role: &str) -> Result<(), Box<dyn std::error::Error>> {
    let key_path = std::env::var_os("RUST_BPSEC_BIB_KEY_FILE").ok_or("missing BIB key file")?;
    let key = SoftwareCryptoProvider::load(key_path, Usage::Integrity)?;
    let encryption = std::env::var_os("RUST_BPSEC_BCB_KEY_FILE")
        .map(|path| SoftwareCryptoProvider::load(path, Usage::Confidentiality))
        .transpose()?;
    // A second key must never silently change a strict integrity fixture.
    let experimental = std::env::var_os("RUST_BPSEC_EXPERIMENTAL_COMBINED");
    if experimental.is_some() != encryption.is_some() || experimental.is_some_and(|v| v != "1") {
        return Err("combined lab mode requires explicit opt-in and a BCB key".into());
    }
    match role {
        "source" => send(&key, encryption.as_ref(), false),
        "source-expect-rejection" => send(&key, encryption.as_ref(), true),
        "destination" => receive(
            &key,
            encryption.as_ref(),
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
            io::stdout(),
        ),
        _ => Err("unknown native BIB fixture role".into()),
    }
}

/// Signs the fixed plaintext fixture and checks the destination response.
fn send(
    key: &KeyHandle,
    encryption: Option<&KeyHandle>,
    expect_rejection: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let peer: SocketAddr = std::env::var("RUST_BPSEC_BIB_PEER")?.parse()?;
    if !peer.is_ipv4() || !peer.ip().is_loopback() {
        return Err("BIB fixture requires a loopback IPv4 peer".into());
    }
    let wire = sign_fixture(key, encryption)?;
    let mut session =
        StcpConnection::new(TcpStream::connect_timeout(&peer, TIMEOUT)?, 1024, TIMEOUT)?;
    session.send(&wire)?;
    verify_response(session.receive(), expect_rejection)
}

/// Delivers the payload to the echo step only after full-scope verification.
fn receive(
    key: &KeyHandle,
    encryption: Option<&KeyHandle>,
    listener: TcpListener,
    mut output: impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    let socket = accept_peer(listener, &mut output)?;
    let mut session = StcpConnection::new(socket, 1024, TIMEOUT)?;
    let wire = session.receive()?;
    let plain = if let Some(encryption) = encryption {
        experimental_combined::open(&wire, key, encryption, SOURCE)?
    } else {
        verify_payload_bib_with_scope(&wire, key, SOURCE, IntegrityScope::FULL)?
    };
    let bundle = Bundle::decode(&plain)?;
    if bundle.destination != DESTINATION || bundle.source != SOURCE {
        return Err("unexpected verified BIB bundle endpoints".into());
    }
    session.send(bundle.payload)?;
    writeln!(output, "BIB destination delivered the verified payload")?;
    Ok(())
}

// Prepare signed input with the fixture's source identity.
fn sign_fixture(
    key: &KeyHandle,
    encryption: Option<&KeyHandle>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let creation_time_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .checked_sub(Duration::from_secs(946_684_800))
        .ok_or("host time precedes DTN epoch")?
        .as_millis()
        .try_into()?;
    let bundle = Bundle {
        source: SOURCE,
        destination: DESTINATION,
        report_to: Some(SOURCE),
        creation_time_ms,
        sequence: 0,
        lifetime_ms: 60_000,
        payload: PAYLOAD,
    };
    let plain = bundle.encode_with_crc32c();
    let wire = if let Some(encryption) = encryption {
        experimental_combined::seal(&plain, key, encryption, SOURCE)?
    } else {
        add_payload_bib_with_scope(&plain, key, SOURCE, IntegrityScope::FULL)?
    };
    Ok(wire)
}

// Wait for an inbound loopback peer until the fixture deadline.
fn accept_peer(
    listener: TcpListener,
    mut output: impl Write,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    listener.set_nonblocking(true)?;
    writeln!(
        output,
        "BIB destination listening on {}",
        listener.local_addr()?
    )?;
    output.flush()?;
    let deadline = Instant::now() + TIMEOUT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    };
    Ok(socket)
}

// Authenticate the returned record before accepting it.
fn verify_response(
    result: io::Result<Vec<u8>>,
    expect_rejection: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match result {
        Ok(payload) if !expect_rejection && payload == PAYLOAD => {
            writeln!(io::stdout(), "BIB source received the verified payload")?;
            Ok(())
        }
        Err(error) if expect_rejection && error.kind() == io::ErrorKind::UnexpectedEof => {
            writeln!(
                io::stdout(),
                "BIB source received no payload after rejection"
            )?;
            Ok(())
        }
        Err(error) => Err(error.into()),
        Ok(_) => Err("unexpected BIB destination response".into()),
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
    // [T526] Distinguish a clean peer close from a timeout or unexpected delivery.
    #[test]
    fn rejection_requires_clean_peer_close() {
        if std::env::var_os("BP_CLOSE_TEST").is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "bib_exchange::mission_checks::rejection_requires_clean_peer_close",
                ])
                .env("BP_CLOSE_TEST", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed")
            );
            return;
        }
        for expected in [false, true] {
            assert_eq!(
                verify_response(Ok(PAYLOAD.to_vec()), expected).is_ok(),
                !expected
            );
            assert!(verify_response(Ok(b"different".to_vec()), expected).is_err());
            assert_eq!(
                verify_response(Err(io::ErrorKind::UnexpectedEof.into()), expected).is_ok(),
                expected
            );
            assert!(verify_response(Err(io::ErrorKind::TimedOut.into()), expected).is_err());
        }
    }
    // [T524] Bind signed exchange to a loopback peer and require explicit combined mode.
    #[test]
    fn enforce_signed_exchange_configuration() {
        use std::process::Command;
        let Ok(case) = std::env::var("BP_BIB_CASE") else {
            let root = temp();
            std::fs::write(root.join("mac"), [4; 64]).unwrap();
            std::fs::write(root.join("bcb"), [6; 32]).unwrap();
            for case in [
                "ipv6", "remote", "missing", "disabled", "combined", "strict",
            ] {
                let mut cmd = Command::new(std::env::current_exe().unwrap());
                cmd.args([
                    "--exact",
                    "bib_exchange::mission_checks::enforce_signed_exchange_configuration",
                ])
                .current_dir(&root)
                .env("BP_BIB_CASE", case)
                .env("RUST_BPSEC_BIB_KEY_FILE", "mac")
                .env_remove("RUST_BPSEC_BCB_KEY_FILE")
                .env_remove("RUST_BPSEC_EXPERIMENTAL_COMBINED");
                if matches!(case, "disabled" | "combined" | "missing") {
                    cmd.env(
                        "RUST_BPSEC_EXPERIMENTAL_COMBINED",
                        if case == "disabled" { "0" } else { "1" },
                    );
                }
                if matches!(case, "disabled" | "combined") {
                    cmd.env("RUST_BPSEC_BCB_KEY_FILE", "bcb");
                }
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let peer = match case {
                    "remote" => "192.0.2.1:9".to_owned(),
                    "ipv6" => "[::1]:9".to_owned(),
                    _ => listener.local_addr().unwrap().to_string(),
                };
                cmd.env("RUST_BPSEC_BIB_PEER", peer);
                let mut child = cmd.stdout(std::process::Stdio::null()).spawn().unwrap();
                if matches!(case, "strict" | "combined") {
                    listener.set_nonblocking(true).unwrap();
                    let deadline = Instant::now() + TIMEOUT;
                    let socket = loop {
                        if let Ok((s, _)) = listener.accept() {
                            break s;
                        }
                        assert!(Instant::now() < deadline && child.try_wait().unwrap().is_none());
                        std::thread::sleep(Duration::from_millis(5));
                    };
                    let mut contact = StcpConnection::new(socket, 1024, TIMEOUT).unwrap();
                    let wire = contact.receive().unwrap();
                    let mac =
                        SoftwareCryptoProvider::load(root.join("mac"), Usage::Integrity).unwrap();
                    let plain = if case == "strict" {
                        verify_payload_bib_with_scope(&wire, &mac, SOURCE, IntegrityScope::FULL)
                            .unwrap()
                    } else {
                        let key =
                            SoftwareCryptoProvider::load(root.join("bcb"), Usage::Confidentiality)
                                .unwrap();
                        experimental_combined::open(&wire, &mac, &key, SOURCE).unwrap()
                    };
                    let bundle = Bundle::decode(&plain).unwrap();
                    assert_eq!(bundle.destination, DESTINATION);
                    contact.send(bundle.payload).unwrap();
                }
                assert!(child.wait().unwrap().success(), "{case}");
            }
            std::fs::remove_dir_all(root).unwrap();
            return;
        };
        let result = run("source");
        if matches!(case.as_str(), "combined" | "strict") {
            result.unwrap();
        } else {
            let message = result.unwrap_err().to_string();
            assert!(
                message.contains(if matches!(case.as_str(), "remote" | "ipv6") {
                    "loopback"
                } else {
                    "opt-in"
                })
            );
        }
    }
    // Create a temporary path for this test's private files.
    fn temp() -> std::path::PathBuf {
        let mut token = [0; 8];
        bpsec_crypto::random(&mut token).unwrap();
        let dir = std::env::temp_dir().join(format!("bp-evidence-{:x}", u64::from_be_bytes(token)));
        std::fs::create_dir(&dir).unwrap();
        dir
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
    // [T550] Require both signed bundle addresses before responding to the sender.
    #[test]
    fn signed_exchange_checks_both_endpoints() {
        let key = SoftwareCryptoProvider::relay_vectors().0;
        for mode in ["ok", "source", "destination"] {
            // Test-harness prefixes and capture settings must never govern readiness.
            std::thread::scope(|scope| {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let addr = listener.local_addr().unwrap();
                let server = scope.spawn(move || {
                    let mut report = Vec::new();
                    let r = receive(
                        &SoftwareCryptoProvider::relay_vectors().0,
                        None,
                        listener,
                        &mut report,
                    );
                    if mode == "ok" {
                        r.unwrap();
                    } else {
                        assert_eq!(
                            r.unwrap_err().to_string(),
                            "unexpected verified BIB bundle endpoints"
                        );
                    }
                    let mut expected = format!("BIB destination listening on {addr}\n");
                    if mode == "ok" {
                        expected.push_str("BIB destination delivered the verified payload\n");
                    }
                    assert_eq!(report, expected.as_bytes());
                });
                let mut socket =
                    StcpConnection::new(TcpStream::connect(addr).unwrap(), 1024, TIMEOUT).unwrap();
                let b = Bundle {
                    source: if mode == "source" { Ipn(11, 0) } else { SOURCE },
                    destination: if mode == "destination" {
                        Ipn(51, 1)
                    } else {
                        DESTINATION
                    },
                    report_to: Some(SOURCE),
                    creation_time_ms: 1,
                    sequence: 0,
                    lifetime_ms: 60000,
                    payload: PAYLOAD,
                };
                let wire = bpsec_bplib_rust::bib::add_payload_bib_with_scope(
                    &b.encode_with_crc32c(),
                    &key,
                    SOURCE,
                    IntegrityScope::FULL,
                )
                .unwrap();
                socket.send(&wire).unwrap();
                if mode == "ok" {
                    assert_eq!(socket.receive().unwrap(), PAYLOAD);
                } else {
                    assert!(socket.receive().is_err());
                }
                server.join().unwrap();
            });
        }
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
    // [T601] Require the BIB destination to stop waiting at its admission deadline.
    #[test]
    fn bib_destination_expires_without_a_source() {
        let start = Instant::now();
        let e = accept_peer(
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            io::sink(),
        )
        .unwrap_err()
        .downcast::<io::Error>()
        .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(start.elapsed() >= Duration::from_secs(8));
    }
}

// Supplemental contact qualification.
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
mod contact_checks {
    use super::*;
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/listener_stop.rs"
    ));
    /// Require the listener to report shutdown immediately instead of waiting for the deadline.
    #[test]
    fn closed_bib_listener_is_terminal() {
        check_listener(
            "bib_exchange::contact_checks::closed_bib_listener_is_terminal",
            false,
            || {
                accept_peer(
                    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
                    io::sink(),
                )
                .unwrap_err()
                .downcast::<io::Error>()
                .map(|e| *e)
                .unwrap()
            },
        );
    }
}
