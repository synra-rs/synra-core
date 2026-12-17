//! Wake an in-flight handshake or frame read on shutdown. On Windows,
//! shutdown on a duplicate handle may leave a blocking read asleep.
use crate::{
    link::{LinkError, LinkStream},
    supervisor::Cancellation,
};
use mio::{Events, Interest, Poll, Token, Waker, net::TcpStream};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub(super) struct Interruptible {
    socket: TcpStream,
    poll: Poll,
    events: Events,
    _wake: Arc<Waker>,
    stop: Cancellation,
    read: Cell<Option<Instant>>,
    write: Cell<Option<Duration>>,
}

impl Interruptible {
    pub(super) fn new(socket: std::net::TcpStream, stop: &Cancellation) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let mut socket = TcpStream::from_std(socket);
        let poll = Poll::new()?;
        poll.registry().register(
            &mut socket,
            Token(0),
            Interest::READABLE | Interest::WRITABLE,
        )?;
        let wake = Arc::new(Waker::new(poll.registry(), Token(1))?);
        stop.wake_on_cancel(&wake);
        Ok(Self {
            socket,
            poll,
            events: Events::with_capacity(2),
            _wake: wake,
            stop: stop.clone(),
            read: Cell::new(None),
            write: Cell::new(None),
        })
    }

    fn perform(
        &mut self,
        deadline: Option<Instant>,
        mut operation: impl FnMut(&mut TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        while !self.stop.is_cancelled() {
            let left = deadline.map(|end| end.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match operation(&mut self.socket) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
            if let Err(error) = self.poll.poll(&mut self.events, left)
                && error.kind() != io::ErrorKind::Interrupted
            {
                return Err(error);
            }
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }
}

impl Read for Interruptible {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.perform(self.read.get(), |socket| socket.read(bytes))
    }
}

impl Write for Interruptible {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let deadline = self
            .write
            .get()
            .and_then(|limit| Instant::now().checked_add(limit));
        self.perform(deadline, |socket| socket.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl LinkStream for Interruptible {
    fn set_read_deadline(&self, timeout: Duration) -> Result<(), LinkError> {
        self.read.set(Instant::now().checked_add(timeout));
        Ok(())
    }

    fn set_write_deadline(&self, timeout: Duration) -> Result<(), LinkError> {
        self.write.set(Some(timeout));
        Ok(())
    }
}
