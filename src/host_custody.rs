//! Durable hop-by-hop transfer for the Rust host profile.
//! A data frame starts with a globally unique, producer-assigned 16-byte ID.
use crate::connection::StcpConnection;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

pub const MAX_FRAME: usize = 16 * 1024 * 1024;
const ID_BYTES: usize = 16;
const ACK: &[u8] = b"ACK1";

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn id(frame: &[u8]) -> io::Result<&[u8]> {
    if frame.len() <= ID_BYTES || frame.len() > MAX_FRAME {
        return Err(invalid(
            "expected a 16-byte ID followed by a bounded payload",
        ));
    }
    Ok(&frame[..ID_BYTES])
}

pub struct Store(Connection);

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS records (
                sequence INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, digest BLOB NOT NULL, frame BLOB
            );
            CREATE INDEX IF NOT EXISTS pending ON records(sequence)
                WHERE frame IS NOT NULL;",
        )?;
        Ok(Self(db))
    }

    /// Commit before acknowledging. A retained digest also recognizes a
    /// retransmission after the payload has been handed off and released.
    pub fn accept(&self, frame: &[u8]) -> io::Result<()> {
        let key = id(frame)?;
        let digest = Sha256::digest(frame);
        let inserted = self
            .0
            .execute(
                "INSERT INTO records(id,digest,frame) VALUES(?,?,?) ON CONFLICT(id) DO NOTHING",
                params![key, &digest[..], frame],
            )
            .map_err(io::Error::other)?;
        if inserted == 0 {
            let stored: Vec<u8> = self
                .0
                .query_row("SELECT digest FROM records WHERE id=?", [key], |row| {
                    row.get(0)
                })
                .map_err(io::Error::other)?;
            if stored != digest[..] {
                return Err(invalid("ID reused for different data"));
            }
        }
        Ok(())
    }

    pub fn oldest(&self) -> rusqlite::Result<Option<Vec<u8>>> {
        self.0
            .query_row(
                "SELECT frame FROM records WHERE frame IS NOT NULL ORDER BY sequence LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
    }

    /// A failed send, invalid ACK, or lost connection leaves the row pending.
    /// Only the matching durable acceptance lets this node discard its bytes.
    pub fn forward_one(&self, peer: SocketAddr, timeout: Duration) -> io::Result<bool> {
        Ok(self.forward_controlled(peer, timeout, None)?.0)
    }

    /// Forward one frame and return an optional post-acceptance pause for this neighbor.
    pub fn forward_controlled(
        &self,
        peer: SocketAddr,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
    ) -> io::Result<(bool, Duration)> {
        let Some(frame) = self.oldest().map_err(io::Error::other)? else {
            return Ok((false, Duration::ZERO));
        };
        let key = id(&frame)?;
        let tcp = TcpStream::connect_timeout(&peer, timeout)?;
        let mut link = StcpConnection::new(tcp, MAX_FRAME, timeout)?;
        link.send(&frame)?;
        let reply = link.receive_bounded(20)?;
        if reply.strip_prefix(ACK) != Some(key) {
            return Err(invalid("incorrect custody ACK"));
        }
        self.0
            .execute("UPDATE records SET frame=NULL WHERE id=?", [key])
            .map_err(io::Error::other)?;
        let delay = if let Some(p) = policy {
            match link.receive_bounded(256) {
                Ok(wire) if wire.len() <= 256 => p.delay(&wire, key).unwrap_or_default(),
                _ => Duration::ZERO,
            }
        } else {
            Duration::ZERO
        };
        Ok((true, delay))
    }

    /// One transfer per connection gives interrupted frames a clean retry boundary.
    pub fn receive_one(&self, stream: TcpStream, timeout: Duration) -> io::Result<()> {
        self.receive_controlled(stream, timeout, None, &mut 0, 0)
    }

    /// Commit and ACK first, then evaluate logical pending storage and the ingress meter.
    pub fn receive_controlled(
        &self,
        stream: TcpStream,
        timeout: Duration,
        policy: Option<crate::pause::Policy>,
        ingress: &mut u64,
        sequence: u64,
    ) -> io::Result<()> {
        let mut link = StcpConnection::new(stream, MAX_FRAME, timeout)?;
        let frame = link.receive()?;
        self.accept(&frame)?;
        let key = id(&frame)?;
        link.send(&[ACK, key].concat())?;
        if let Some(p) = policy {
            *ingress = ingress.saturating_add(frame.len() as u64);
            let stored = self
                .0
                .query_row(
                    "SELECT COALESCE(SUM(length(frame)),0) FROM records WHERE frame IS NOT NULL",
                    [],
                    |row| row.get(0),
                )
                .map_err(io::Error::other)?;
            if let Some(signal) = p.signal(key, stored, *ingress, sequence)? {
                link.send(&signal)?;
            }
        }
        Ok(())
    }
}
