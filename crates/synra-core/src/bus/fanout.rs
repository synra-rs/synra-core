//! The bus itself, and the one lock it publishes under.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Instant;

use parking_lot::{Condvar, Mutex};

use super::queue::Subscriber;
use super::subscription::{Delivery, SUBSCRIBER_QUEUE_CAPACITY, SubscriberId};

/// What a drain leaves behind: the numbered events still queued, whether the queue overflowed, and how many were
/// dropped.
///
/// Named rather than written inline because `type_complexity` is right: a five-tuple in a signature is one a reader has
/// to unpack positionally at every call site, and the three facts deserve to be named once.
type Drained<E> = (Vec<(u64, E)>, bool, u64);

/// The kernel's event bus.
///
/// # Why one bus and not one per subscriber
///
/// The sequence number is a property of the *stream*, so a bus per subscriber would give each its own numbering — and
/// two interfaces comparing what they saw would disagree about which event came first. One bus, one numbering, many
/// readers.
///
/// # Why the sequence starts at one
///
/// Because the client library's tracker does: a subscriber that starts at zero would see the first event as a
/// repeat. The numbering is part of the wire contract, so it is asserted by a test rather than left to `0` being the
/// natural default.
pub struct EventBus<E> {
    pub(super) stream: Mutex<Stream<E>>,
    ready: Condvar,
    next_id: AtomicU64,
}

pub(super) struct Stream<E> {
    next_seq: u64,
    pub(super) subscribers: Vec<(SubscriberId, Subscriber<E>)>,
}

impl<E> Default for EventBus<E> {
    fn default() -> Self {
        Self::new()
    }
}

/// Hand-written rather than derived, and deliberately not requiring `E: Debug`.
///
/// A bus's state is its counters, not its events: an event type that cannot be printed (a wire payload holding
/// something unprintable) should not make the bus unprintable, and a derived `Debug` would print a queue that belongs
/// to each subscriber rather than the bus.
impl<E> std::fmt::Debug for EventBus<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventBus")
            .field("subscribers", &self.subscriber_count())
            .field("next_seq", &self.next_sequence())
            .finish()
    }
}

impl<E> EventBus<E> {
    /// A bus with no subscribers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stream: Mutex::new(Stream {
                next_seq: 1,
                subscribers: Vec::new(),
            }),
            ready: Condvar::new(),
            next_id: AtomicU64::new(1),
        }
    }

    /// How many subscribers there are.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.stream.lock().subscribers.len()
    }

    /// The sequence number the next event will carry.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.stream.lock().next_seq
    }

    /// The last sequence number handed out, if any.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.next_sequence().checked_sub(1).filter(|last| *last > 0)
    }
}

impl<E: Clone> EventBus<E> {
    /// Adds a subscriber and returns its identity.
    ///
    /// # Why the caller must unsubscribe
    ///
    /// The bus holds the queue, so a subscriber that went away without unsubscribing is memory held for the life of the
    /// kernel — and a caller that opened a window per device would leak one per window. [`EventBus::unsubscribe`] is
    /// the counterpart, and the interface's teardown calls it.
    pub fn subscribe(&self) -> SubscriberId {
        let id = SubscriberId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.stream.lock().subscribers.push((id, Subscriber::new()));
        id
    }

    /// Removes a subscriber.
    ///
    /// Returns whether it was there, so a caller that unsubscribed twice can tell a second call from a subscriber it
    /// never had — the two are different mistakes and a `bool` is what distinguishes them.
    pub fn unsubscribe(&self, id: SubscriberId) -> bool {
        let mut stream = self.stream.lock();
        let before = stream.subscribers.len();
        stream.subscribers.retain(|(existing, _)| *existing != id);
        let removed = stream.subscribers.len() != before;
        drop(stream);
        if removed {
            self.ready.notify_all();
        }
        removed
    }

    /// Emits an event to every subscriber.
    ///
    /// # Sequence numbers follow publication order
    ///
    /// Assign the number while holding the same lock as the queues. Otherwise a second producer can publish its
    /// event first and wake the bridge with an apparent gap. Building deliveries stays outside this lock.
    ///
    /// # What happens to a full queue
    ///
    /// The oldest event is dropped and the count goes up. The subscriber is not blocked, retried or disconnected: an
    /// interface that is behind should be told it is behind, and a bus that refused to emit would be one where a
    /// resizing window pauses device discovery.
    ///
    /// Returns the sequence number the event was given.
    pub fn emit(&self, event: E) -> u64 {
        let mut stream = self.stream.lock();
        let seq = stream.next_seq;
        stream.next_seq = seq.saturating_add(1);
        let mut wake = false;
        for (_, subscriber) in &mut stream.subscribers {
            wake |= subscriber.queue.is_empty();
            if subscriber.queue.len() >= SUBSCRIBER_QUEUE_CAPACITY {
                // The oldest, because the newest describes the world as it is now.
                subscriber.queue.pop_front();
                subscriber.dropped = subscriber.dropped.saturating_add(1);
                subscriber.overflowed = true;
            }
            subscriber.queue.push_back((seq, event.clone()));
            subscriber.delivered = subscriber.delivered.saturating_add(1);
        }
        drop(stream);
        if wake {
            self.ready.notify_all();
        }
        seq
    }

    /// Takes everything waiting for a subscriber.
    ///
    /// Returns `None` when there is **nothing to hand over**: no events waiting and no loss to report. That is a poll
    /// rather than a wait, and `None` is what makes a drain terminate — a `while let Some(delivery) = take(id)` around a
    /// call that answered `Some` with an empty batch is an unbounded loop, so a caller that wrote one would have a
    /// *hang* rather than a failing test.
    ///
    /// [`Delivery::Behind`] is returned even when no events survived, because the **loss** is the thing being handed
    /// over: a subscriber told nothing after an overflow would go on drawing a picture with a hole in it.
    pub fn take(&self, id: SubscriberId) -> Option<Delivery<E>> {
        self.drain(id, None).and_then(Self::delivery)
    }

    /// Drains immediately if ready. Otherwise blocks until publication, removal or the deadline.
    ///
    /// # Errors
    ///
    /// [`RecvTimeoutError::Disconnected`] means the subscription is gone. [`RecvTimeoutError::Timeout`]
    /// leaves it active so a worker can perform scheduled maintenance before waiting again.
    pub fn take_until(
        &self,
        id: SubscriberId,
        deadline: Instant,
    ) -> Result<Delivery<E>, RecvTimeoutError> {
        let batch = self
            .drain(id, Some(deadline))
            .ok_or(RecvTimeoutError::Disconnected)?;
        Self::delivery(batch).ok_or(RecvTimeoutError::Timeout)
    }

    fn delivery((drained, overflowed, missed): Drained<E>) -> Option<Delivery<E>> {
        // ★ The lock is released before the `Delivery` is built. Clippy's `significant_drop_in_scrutinee` is about
        // resource contention rather than about correctness, and it is right here: a guard held while a `Vec` is moved
        // into an enum keeps every other emitter waiting for a construction that does not touch the guarded data.
        // The number of the **first** event survives into the delivery, and the rest follow from it: the queue is in
        // emit order and contiguous except after an overflow, which is what `missed` reports. A subscriber can then
        // say `first_seq + index` for each event and know exactly where the gap is.
        let first_seq = drained.first().map_or(0, |(seq, _)| *seq);
        let events: Vec<E> = drained.into_iter().map(|(_, event)| event).collect();
        if overflowed {
            return Some(Delivery::Behind {
                events,
                first_seq,
                missed,
            });
        }
        if events.is_empty() {
            return None;
        }
        Some(Delivery::Events { events, first_seq })
    }

    /// Empties a subscriber's queue and reports its overflow state, with the lock held for nothing else.
    ///
    /// Returns `(events, overflowed, dropped)`. The flag is cleared here because the caller is about to tell the
    /// subscriber: telling it again on the next read would report the same loss twice, and a caller that reacted to each
    /// report would re-read a snapshot per read. The *count* is not cleared, because a diagnostic wants the total rather
    /// than the per-read figure.
    fn drain(&self, id: SubscriberId, deadline: Option<Instant>) -> Option<Drained<E>> {
        let mut stream = self.stream.lock();
        if let Some(deadline) = deadline {
            self.ready.wait_while_until(
                &mut stream,
                |state| {
                    state
                        .subscribers
                        .iter()
                        .any(|(key, sub)| *key == id && sub.queue.is_empty() && !sub.overflowed)
                },
                deadline,
            );
        }
        // ★ `match` rather than `?`, and the reason is a lint rather than taste: `significant_drop_in_scrutinee` reads
        // an early `return` as "the guard can be dropped here", which is true of this one and is the point — the guard
        // is released on the way out, and a caller that passed an identity the bus never issued is not a case worth
        // holding a lock for. What matters is that the *contains* path releases it too, which a block scope does.
        let Some((_, subscriber)) = stream
            .subscribers
            .iter_mut()
            .find(|(existing, _)| *existing == id)
        else {
            drop(stream);
            return None;
        };
        let events: Vec<(u64, E)> = subscriber.queue.drain(..).collect();
        let missed = subscriber.dropped;
        let overflowed = subscriber.overflowed;
        subscriber.overflowed = false;
        drop(stream);
        Some((events, overflowed, missed))
    }

    /// Peeks at what is waiting without taking it.
    ///
    /// For a caller that has to decide whether to read before reading — a worker that wants to batch, say. The
    /// overflow flag is not cleared, because nothing was delivered.
    #[must_use]
    pub fn peek(&self, id: SubscriberId) -> Option<Delivery<E>> {
        // Read under the lock, decide, and release before building the delivery — the same reasoning as `take`.
        let (queued, overflowed, missed) = {
            let stream = self.stream.lock();
            match stream
                .subscribers
                .iter()
                .find(|(existing, _)| *existing == id)
            {
                Some((_, subscriber)) => (
                    subscriber.queue.iter().cloned().collect::<Vec<(u64, E)>>(),
                    subscriber.overflowed,
                    subscriber.dropped,
                ),
                None => return None,
            }
        };
        let first_seq = queued.first().map_or(0, |(seq, _)| *seq);
        let events: Vec<E> = queued.into_iter().map(|(_, event)| event).collect();
        if overflowed {
            return Some(Delivery::Behind {
                events,
                first_seq,
                missed,
            });
        }
        Some(Delivery::Events { events, first_seq })
    }
}
