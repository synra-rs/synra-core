use std::task::Poll;

use super::{
    DeviceAnnouncement, DiscoveryService, DiscoverySocket, Duration, Host, Instant,
    OfflineAnnouncement, QUERY_INTERVAL, SocketError, Ticked,
};

impl DiscoveryService {
    /// Binds both sockets.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`] when either socket cannot be bound. A caller decides whether that is fatal: the daemon does
    /// not, because a kernel that could not start without discovery would be one that cannot run with its wireless
    /// switched off.
    pub fn bind(ours: DeviceAnnouncement) -> Result<Self, SocketError> {
        Self::bind_with_interval(ours, QUERY_INTERVAL)
    }

    /// Binds both sockets with a chosen broadcast interval, for a test that must not wait one out.
    ///
    /// # Errors
    ///
    /// As [`DiscoveryService::bind`].
    pub fn bind_with_interval(
        ours: DeviceAnnouncement,
        interval: Duration,
    ) -> Result<Self, SocketError> {
        Self::bind_on(ours, synra_protocol::limits::DISCOVERY_PORT, interval)
    }

    /// Binds both sockets, with the responder on a chosen port.
    ///
    /// # Why the port is a parameter when the protocol fixes it
    ///
    /// Because a caller may have a reason to move it — two kernels on one host for a test, or a network where the
    /// well-known port is taken by something else — and a flag that reported a port it did not use is worse than no flag.
    /// The **default** is the protocol's constant, which is what keeps two devices able to find each other: a device that
    /// listened somewhere else could not be found by anything that did not already know where to look.
    ///
    /// The querier stays on an ephemeral port, and that is not configurable. It is where the answers to this device's own
    /// queries arrive, and it is deliberately *not* the shared port — a device that queried from there would have every
    /// answer land on the socket it shares with every other device on the machine.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`] when either socket cannot be bound.
    pub fn bind_on(
        ours: DeviceAnnouncement,
        responder_port: u16,
        interval: Duration,
    ) -> Result<Self, SocketError> {
        Self::bind_at(
            ours,
            std::net::Ipv4Addr::UNSPECIFIED,
            responder_port,
            interval,
        )
    }

    /// Bind two ephemeral local sockets. No packets will be broadcast to the LAN.
    ///
    /// # Errors
    /// Returns the socket failure if either bind fails.
    pub fn bind_loopback(ours: DeviceAnnouncement) -> Result<Self, SocketError> {
        Self::bind_at(ours, std::net::Ipv4Addr::LOCALHOST, 0, QUERY_INTERVAL)
    }

    /// Ask a single local responder for its announcement.
    ///
    /// # Errors
    /// Returns a packet encoding or socket send failure.
    pub fn query_loopback(&self, port: u16) -> Result<usize, SocketError> {
        self.querier
            .send_query(&self.ours, (std::net::Ipv4Addr::LOCALHOST, port).into())
    }

    fn bind_at(
        ours: DeviceAnnouncement,
        address: std::net::Ipv4Addr,
        responder_port: u16,
        interval: Duration,
    ) -> Result<Self, SocketError> {
        Ok(Self {
            loopback_only: address.is_loopback(),
            responder: DiscoverySocket::bind_worker(std::net::SocketAddr::from((
                address,
                responder_port,
            )))?,
            querier: DiscoverySocket::bind_worker(std::net::SocketAddr::from((address, 0)))?,
            ours,
            // Due immediately, so the first tick broadcasts rather than waiting an interval for a kernel that has just
            // started and has nothing in its table.
            next_query: Instant::now(),
            interval,
            broadcasting: false,
            last_query: None,
            last_sent: None,
        })
    }

    /// The address the responder is bound to.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`] when it cannot be read.
    pub fn responder_address(&self) -> Result<std::net::SocketAddr, SocketError> {
        self.responder.local_addr()
    }

    /// The address the querier is bound to, which is where answers arrive.
    ///
    /// # Errors
    ///
    /// [`SocketError::Bind`] when it cannot be read.
    pub fn querier_address(&self) -> Result<std::net::SocketAddr, SocketError> {
        self.querier.local_addr()
    }

    /// Runs one pass.
    ///
    /// `now_ms` is the wall clock the table records; `now` is the monotonic clock the broadcast interval is measured
    /// against. They are two different clocks on purpose: the first goes into a database and to a client, and the second
    /// only has to be steady — a wall clock that stepped backwards would stop the broadcasts entirely.
    /// `on_demand` is a deadline another thread has published — a client that asked for a scan — and a tick before it
    /// broadcasts whatever the interval says.
    pub fn tick(&mut self, host: &mut Host, now_ms: i64, now: Instant, on_demand: i64) -> Ticked {
        let mut ticked = self.receive_pending(host, now_ms);
        self.query_if_due(now_ms, now, on_demand, &mut ticked);
        ticked
    }

    pub(super) fn receive_pending(&mut self, host: &mut Host, now_ms: i64) -> Ticked {
        // Both the worker and manual ticks run here before sending replies or
        // queries. Keep the bound port and the advertised features unchanged.
        if self.ours.device_id == host.device_id()
            && self.ours.display_name != host.announced_name()
        {
            host.announced_name()
                .clone_into(&mut self.ours.display_name);
        }
        let mut ticked = Ticked::default();

        // The responder first: a query that arrives while this device is broadcasting is another device waiting for an
        // answer, and making it wait for a broadcast to finish is making it wait for no reason.
        self.drain(host, now_ms, &mut ticked, Which::Responder);
        // Then the querier, where the answers to this device's own queries arrive.
        self.drain(host, now_ms, &mut ticked, Which::Querier);
        ticked
    }

    /// True if queries were attempted since `start` and every local send failed.
    /// Silence after a successful send and isolated loopback sessions are not failures.
    #[must_use]
    pub fn broadcasts_failed_since(&self, start: Instant) -> bool {
        self.last_query.is_some_and(|time| time >= start)
            && self.last_sent.is_none_or(|time| time < start)
    }

    pub(super) fn query_if_due(
        &mut self,
        now_ms: i64,
        now: Instant,
        on_demand: i64,
        ticked: &mut Ticked,
    ) {
        // ★ A client's scan is why this exists. Without it the answer to "look for devices now" would be "wait up to
        // `QUERY_INTERVAL` for the next scheduled broadcast", which is a scan that finds nothing for twenty seconds and
        // then finds everything — the worst of both.
        if self.loopback_only {
            return;
        }
        let demanded = on_demand > 0 && now_ms < on_demand;
        if now >= self.next_query || demanded {
            // ★ One line per burst. A scan re-broadcasts on every tick until its deadline; one line per attempt would
            // bury the pairing frames the console exists to show. The first broadcast is the interesting one.
            if !self.broadcasting {
                synra_observe::wire::note("lan", "query");
                self.broadcasting = true;
            }
            // ★ Each address is reported on its own. "Nothing was found" and "nothing could be asked" are different
            // answers, and one failure among several interfaces is not a failure of the scan.
            self.last_query = Some(now);
            for (_, result) in self.querier.broadcast_query(&self.ours) {
                match result {
                    Ok(_) => self.last_sent = Some(now),
                    Err(error) => ticked.errors.push(error),
                }
            }
            ticked.broadcast = true;
            // The next one is measured from now rather than from the last due time, so a tick that ran late does not
            // produce a burst of catch-up broadcasts. A demanded broadcast does **not** push the scheduled one back any
            // further than the interval already does, so a scan does not delay the next scheduled query by a full
            // interval on top of the scan itself.
            self.next_query = now + self.interval;
        } else {
            self.broadcasting = false;
        }
    }

    /// Reads every datagram waiting on one socket.
    fn drain(&self, host: &mut Host, now_ms: i64, ticked: &mut Ticked, which: Which) {
        let socket = match which {
            Which::Responder => &self.responder,
            Which::Querier => &self.querier,
        };
        // Bounded, so a device flooding the port cannot hold the loop for ever. Whatever is left waits for the next tick,
        // and a peer that filled this budget has already been heard from.
        for _ in 0..MAX_DATAGRAMS_PER_TICK {
            match socket.receive_packet(host, now_ms) {
                Ok(Poll::Ready(Some(packet))) => {
                    // Every query gets an answer, including unchanged announcements. Responses and goodbyes never do.
                    if let Some(source) = packet.reply_to {
                        ticked.askers.push(source);
                    }
                    ticked.absorbed.push(packet.absorbed);
                }
                // A datagram about this device, which is the ordinary case for a broadcast.
                Ok(Poll::Ready(None)) => {}
                Ok(Poll::Pending) => return,
                // Ignore unrelated LAN traffic without delaying a valid query behind it.
                Err(SocketError::Malformed { .. }) => {}
                Err(error) => {
                    ticked.errors.push(error);
                    return;
                }
            }
        }
    }

    /// Answers one device.
    ///
    /// # Errors
    ///
    /// [`SocketError::Send`] when the answer cannot be sent. A query that cannot be answered is reported rather than
    /// retried: the device that asked will ask again on its next broadcast.
    pub fn answer(&self, to: std::net::SocketAddr) -> Result<usize, SocketError> {
        self.responder.send_response(&self.ours, to)
    }

    /// Answers every device that asked during a tick.
    ///
    /// # Why this is separate from the tick
    ///
    /// Because an answer sends on a socket, and the socket is here while the table is the host's. Keeping them apart is
    /// what makes the decision — *who asked and is waiting* — testable without a network, and a send is the part that
    /// only a network can be wrong about.
    ///
    /// Returns one result per asker, because one address failing is not a failure of the others.
    #[must_use]
    pub fn answer_pending(
        &self,
        ticked: &Ticked,
    ) -> Vec<(std::net::SocketAddr, Result<usize, SocketError>)> {
        ticked
            .askers
            .iter()
            .map(|address| (*address, self.responder.send_response(&self.ours, *address)))
            .collect()
    }

    /// Announces that this device is leaving.
    ///
    /// # Errors
    ///
    /// Never — the failures are returned in the list, one per address, because a device that is shutting down has no
    /// second chance and every interface deserves its own attempt.
    #[must_use]
    pub fn goodbye(
        &self,
        timestamp: i64,
    ) -> Vec<(std::net::SocketAddr, Result<usize, SocketError>)> {
        if self.loopback_only {
            return Vec::new();
        }
        self.querier.broadcast_offline(&OfflineAnnouncement {
            device_id: self.ours.device_id,
            timestamp,
        })
    }
}

/// How many datagrams one pass will read from one socket.
const MAX_DATAGRAMS_PER_TICK: usize = 64;

/// Which of the two sockets is being drained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    /// The well-known port, where queries arrive.
    Responder,
    /// The ephemeral port, where answers arrive.
    Querier,
}
