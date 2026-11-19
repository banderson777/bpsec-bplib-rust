//! Owns the TCP stream used by one STCP session.

use crate::{read_stcp_frame, write_stcp_frame};
use std::io;
use std::net::TcpStream;
use std::time::Duration;

/// A blocking STCP connection with a configured frame limit.
pub struct StcpConnection {
    stream: Option<TcpStream>,
    max_len: usize,
}

impl StcpConnection {
    /// Takes ownership of a connected socket and configures its read and write
    /// timeouts. These are socket I/O timeouts, applied per blocking operation.
    pub fn new(stream: TcpStream, max_len: usize, timeout: Duration) -> io::Result<Self> {
        if max_len == 0 || timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame limit and socket timeout must be positive",
            ));
        }
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self {
            stream: Some(stream),
            max_len,
        })
    }

    /// Reads one frame. A framing or I/O error closes the session because
    /// bytes may already have been consumed from the stream.
    pub fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.transfer(read_stcp_frame)
    }

    /// Sends one frame. Invalid local frame lengths leave the connection usable.
    /// A socket error closes the session because a partial frame may be on wire.
    pub fn send(&mut self, bundle: &[u8]) -> io::Result<()> {
        if bundle.is_empty() || bundle.len() > self.max_len || u32::try_from(bundle.len()).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid STCP frame length",
            ));
        }
        self.transfer(|stream, max_len| write_stcp_frame(stream, bundle, max_len))
    }

    /// Runs one frame operation and releases the socket on error.
    fn transfer<T>(
        &mut self,
        operation: impl FnOnce(&mut TcpStream, usize) -> io::Result<T>,
    ) -> io::Result<T> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "STCP session closed"))?;
        let result = operation(stream, self.max_len);
        if result.is_err() {
            self.stream.take();
        }
        result
    }
}
