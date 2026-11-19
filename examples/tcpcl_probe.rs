//! Open one TCPCLv4 session to a loopback BPNode contact.

use bpsec_bplib_rust::tcpcl::{handshake, send_single_segment, SessionInit};
use std::{
    env, io,
    net::{SocketAddr, TcpStream},
    time::Duration,
};

/// Connects to an isolated legacy node and checks its advertised identity.
fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: tcpcl_probe LOOPBACK:PORT EXPECTED_NODE_ID [BUNDLE_FILE]",
        )
    };
    let address: SocketAddr = args
        .next()
        .and_then(|arg| arg.parse().ok())
        .ok_or_else(usage)?;
    let expected = args.next().ok_or_else(usage)?;
    let bundle = args.next();
    if args.next().is_some() {
        return Err(usage());
    }
    if !address.ip().is_loopback() {
        return Err(usage());
    }
    let timeout = Duration::from_secs(2);
    let mut socket = TcpStream::connect_timeout(&address, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let peer = handshake(
        &mut socket,
        true,
        &SessionInit {
            keepalive_seconds: 0,
            segment_mru: 4096,
            transfer_mru: 65536,
            node_id: "ipn:10.0".into(),
        },
    )?;
    if peer.node_id != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected peer: {}", peer.node_id),
        ));
    }
    println!(
        "TCPCLv4 established with {} (segment MRU {}, transfer MRU {})",
        peer.node_id, peer.segment_mru, peer.transfer_mru
    );
    if let Some(path) = bundle {
        use std::io::Read;
        let file = std::fs::File::open(path)?;
        let limit = peer.segment_mru.min(peer.transfer_mru).min(65536);
        let mut bundle = Vec::new();
        file.take(limit + 1).read_to_end(&mut bundle)?;
        if bundle.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bundle exceeds probe limit",
            ));
        }
        send_single_segment(&mut socket, &peer, 1, &bundle)?;
        println!("TCPCLv4 transfer 1 acknowledged ({} bytes)", bundle.len());
    }
    Ok(())
}
