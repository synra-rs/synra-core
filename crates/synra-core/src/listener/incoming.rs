//! Readiness and cancellation for the TCP accept loop.

use std::io;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::{Events, Interest, Poll, Token, Waker};

use crate::host::Host;
use crate::supervisor::Cancellation;

/// One consumer of the host's listening socket. Waiting never locks the host.
pub struct Incoming {
    listener: mio::net::TcpListener,
    poll: Poll,
    events: Events,
    cancel: Cancellation,
    _waker: Arc<Waker>,
}

impl Incoming {
    /// Prepare a readiness wait for the currently bound listener.
    ///
    /// # Errors
    /// Reports an absent listener or an OS error preparing socket notifications.
    pub fn new(host: &Host, cancel: &Cancellation) -> io::Result<Self> {
        Self::from_listener(host.clone_listener()?, cancel)
    }

    fn from_listener(listener: TcpListener, cancel: &Cancellation) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let mut listener = mio::net::TcpListener::from_std(listener);
        let poll = Poll::new()?;
        poll.registry()
            .register(&mut listener, Token(0), Interest::READABLE)?;
        let waker = Arc::new(Waker::new(poll.registry(), Token(1))?);
        cancel.wake_on_cancel(&waker);
        Ok(Self {
            listener,
            poll,
            events: Events::with_capacity(2),
            cancel: cancel.clone(),
            _waker: waker,
        })
    }

    /// Take the next connection in blocking mode. Cancellation and expiry return `None`.
    ///
    /// # Errors
    /// Reports OS failures while waiting, accepting or configuring a connection.
    pub fn accept(&mut self, timeout: Option<Duration>) -> io::Result<Option<TcpStream>> {
        let started = Instant::now();
        while !self.cancel.is_cancelled() {
            // Drain all queued accepts before waiting for another edge, including connections
            // that arrived between registration and the first call.
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let stream = TcpStream::from(stream);
                    // Windows inherits nonblocking mode. The handshake uses blocking IO.
                    stream.set_nonblocking(false)?;
                    return Ok(Some(stream));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
            let remaining = timeout.map(|limit| limit.saturating_sub(started.elapsed()));
            if remaining == Some(Duration::ZERO) {
                break;
            }
            if let Err(error) = self.poll.poll(&mut self.events, remaining)
                && error.kind() != io::ErrorKind::Interrupted
            {
                return Err(error);
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
