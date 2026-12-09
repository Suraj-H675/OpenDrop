use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Per-frame budget independent of fragmented reads, temporary OS socket
/// timeouts or peer-controlled chunk boundaries. The underlying socket has
/// a short read timeout so a shutdown or failed TLS channel is noticed.
pub(crate) struct FrameDeadlineReader<'a, R: Read> {
    pub(crate) input: &'a mut R,
    pub(crate) started: Instant,
    pub(crate) limit: Duration,
    pub(crate) running: &'a AtomicBool,
    pub(crate) session_active: Option<&'a AtomicBool>,
}
impl<R: Read> Read for FrameDeadlineReader<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.running.load(Ordering::Acquire)
                || self
                    .session_active
                    .is_some_and(|session| !session.load(Ordering::Acquire))
            {
                // read_exact retries Interrupted, but this session cannot resume.
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "receiver stopping or guest session revoked",
                ));
            }
            if self.started.elapsed() >= self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "frame read deadline",
                ));
            }
            match self.input.read(bytes) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A single in-memory byte arrives, then the owner stops this session.
    struct StopAfterByte<'a>(&'a AtomicBool);
    impl Read for StopAfterByte<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            assert!(
                self.0.swap(false, Ordering::AcqRel),
                "read from stopped transport"
            );
            out[0] = b'a';
            Ok(1)
        }
    }

    // Bound the standard read_exact retry loop itself. A regression fails on
    // the third poll, instead of spinning or depending on a wall-clock timer.
    struct TwoPolls<R>(R, u8);
    impl<R: Read> Read for TwoPolls<R> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            assert!(self.1 <= 2, "read_exact retried after owner stop");
            self.0.read(out)
        }
    }

    #[test]
    fn owner_stop_during_partial_exact_read_returns_on_the_next_poll() {
        let running = AtomicBool::new(true);
        let mut source = StopAfterByte(&running);
        let guard = FrameDeadlineReader {
            input: &mut source,
            started: Instant::now(),
            limit: Duration::from_secs(60),
            running: &running,
            session_active: None,
        };
        let mut reader = TwoPolls(guard, 0);
        let mut bytes = [0; 2];
        let err = reader.read_exact(&mut bytes).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(reader.1, 2);
    }

    #[test]
    fn real_io_interrupt_retries_and_transport_error_is_not_relabelled() {
        struct ResetAfterInterrupt<'a> {
            running: &'a AtomicBool,
            polls: u8,
        }
        impl Read for ResetAfterInterrupt<'_> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.polls += 1;
                match self.polls {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        // A real error completes this in-flight read, even if
                        // the owner also stopped while the transport was busy.
                        self.running.store(false, Ordering::Release);
                        Err(io::ErrorKind::ConnectionReset.into())
                    }
                    _ => panic!("read after terminal transport error"),
                }
            }
        }
        let running = AtomicBool::new(true);
        let mut source = ResetAfterInterrupt {
            running: &running,
            polls: 0,
        };
        let mut reader = FrameDeadlineReader {
            input: &mut source,
            started: Instant::now(),
            limit: Duration::from_secs(60),
            running: &running,
            session_active: None,
        };
        let err = reader.read_exact(&mut [0; 1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(source.polls, 2);
    }
}
