//! Shared TCP deadlines and optional STCP sessions.

#[cfg(feature = "stcp")]
use crate::{read_stcp_frame, write_stcp_frame};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// A blocking STCP connection with a configured frame limit.
#[cfg(feature = "stcp")]
pub struct StcpConnection {
    stream: Option<TcpStream>,
    max_len: usize,
    timeout: Duration,
}

#[cfg(feature = "stcp")]
impl StcpConnection {
    /// Takes ownership of a connected socket and configures its read and write
    /// deadline for each complete frame transfer.
    pub fn new(stream: TcpStream, max_len: usize, timeout: Duration) -> io::Result<Self> {
        if max_len == 0 || timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame limit and socket timeout must be positive",
            ));
        }
        stream.set_nonblocking(false)?;
        Ok(Self {
            stream: Some(stream),
            max_len,
            timeout,
        })
    }

    /// Reads one frame. A framing or I/O error closes the session because
    /// bytes may already have been consumed from the stream.
    pub fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.transfer(|stream, max_len| read_stcp_frame(stream, max_len))
    }

    /// Receive an STCP data frame with a permit that survives the read.
    pub(crate) fn receive_reserved(&mut self) -> io::Result<(Vec<u8>, crate::memory::Lease)> {
        self.transfer(|stream, limit| {
            let mut frame = Vec::new();
            // Only fresh data admissions wait, never the custody ACK reader.
            let wait = (stream.remaining()? / 10).min(Duration::from_millis(25));
            let lease = crate::stcp::read_reserved(
                stream,
                limit,
                &mut frame,
                crate::memory::Budget::node()?,
                wait,
            )?;
            Ok((frame, lease))
        })
    }

    /// Limit an incoming control frame before allocating its body.
    pub fn receive_bounded(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        self.transfer(|stream, max_len| read_stcp_frame(stream, max_len.min(limit)))
    }

    /// Reuse receive storage while enforcing the complete-frame deadline.
    pub fn receive_into(&mut self, bundle: &mut Vec<u8>) -> io::Result<()> {
        bundle.clear();
        self.transfer(|stream, max_len| crate::read_stcp_frame_into(stream, max_len, bundle))
    }

    /// Sends one frame. Invalid local frame lengths leave the connection usable.
    /// A socket error closes the session because a partial frame may be on wire.
    pub fn send(&mut self, bundle: &[u8]) -> io::Result<()> {
        self.check_frame_length(bundle.len())?;
        self.transfer(|stream, max_len| write_stcp_frame(stream, bundle, max_len))
    }

    /// Validate the local ceiling and the four-byte wire length before socket I/O.
    fn check_frame_length(&self, len: usize) -> io::Result<()> {
        if len == 0 || len > self.max_len || u32::try_from(len).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid STCP frame length",
            ));
        }
        Ok(())
    }

    /// Runs one frame operation and releases the socket on error.
    fn transfer<T>(
        &mut self,
        operation: impl FnOnce(&mut DeadlineStream<'_>, usize) -> io::Result<T>,
    ) -> io::Result<T> {
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "STCP session closed"))?;
        let result = operation(
            &mut DeadlineStream::new(stream, self.timeout)?,
            self.max_len,
        );
        if result.is_err() {
            self.stream.take();
        }
        result
    }
}

/// Applies one monotonic deadline to a sequence of reads and writes on a
/// blocking TCP socket. Socket timeouts are updated before each operation.
/// Create a fresh wrapper for each handshake or transfer.
pub struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
    exchange_end: Option<&'a std::sync::Mutex<Instant>>,
}

impl<'a> DeadlineStream<'a> {
    /// Borrows the socket for a single I/O budget. The caller configures it
    /// in blocking mode and decides whether to retain it after an error.
    pub fn new(stream: &'a mut TcpStream, timeout: Duration) -> io::Result<Self> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "deadline must be positive",
            ));
        }
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "socket deadline overflow")
        })?;
        Ok(Self {
            stream,
            deadline,
            exchange_end: None,
        })
    }

    /// Optionally enforce a shorter exchange deadline inside the fixed contact
    /// budget. A protocol handler can advance this after durable admission even
    /// when TLS owns the stream. No lock is held during socket I/O.
    pub fn with_exchange_deadline(mut self, end: &'a std::sync::Mutex<Instant>) -> Self {
        self.exchange_end = Some(end);
        self
    }

    /// Computes the remaining budget before issuing another socket operation.
    fn remaining(&self) -> io::Result<Duration> {
        let end = match self.exchange_end {
            None => self.deadline,
            Some(end) => self.deadline.min(
                *end.lock()
                    .map_err(|_| io::Error::other("exchange clock poisoned"))?,
            ),
        };
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "socket deadline expired",
            ))
        } else {
            Ok(remaining)
        }
    }

    /// Normalizes platform-specific blocking socket timeout errors.
    fn normalize(result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(io::Error::new(io::ErrorKind::TimedOut, error))
            }
            result => result,
        }
    }
}

impl Read for DeadlineStream<'_> {
    /// Reads using the remaining frame budget.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        Self::normalize(self.stream.read(buffer))
    }
}

impl Write for DeadlineStream<'_> {
    /// Writes using the remaining frame budget.
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        Self::normalize(self.stream.write(buffer))
    }

    /// Flushes the underlying unbuffered TCP stream.
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

// [T390] Enforce positive deadlines and reject invalid local frames without closing the stream.
#[cfg(all(test, feature = "stcp"))]
#[test]
fn local_frame_limits_preserve_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let timeout = Duration::from_secs(2);
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    assert!(DeadlineStream::new(&mut client, Duration::ZERO).is_err());
    assert!(StcpConnection::new(client.try_clone().unwrap(), 0, timeout).is_err());
    assert!(StcpConnection::new(client.try_clone().unwrap(), 2, Duration::ZERO).is_err());
    let mut tx = StcpConnection::new(client, 2, timeout).unwrap();
    let mut rx = StcpConnection::new(server, 2, timeout).unwrap();
    assert!(tx.send(b"").is_err());
    assert!(tx.send(b"abc").is_err());
    // Check 4 GiB without allocating a frame. A local refusal must leave TCP usable.
    #[cfg(target_pointer_width = "64")]
    {
        tx.max_len = usize::MAX;
        tx.check_frame_length(u32::MAX as usize).unwrap();
        assert_eq!(
            tx.check_frame_length(u32::MAX as usize + 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    tx.send(b"ab").unwrap();
    assert_eq!(rx.receive().unwrap(), b"ab");
}
