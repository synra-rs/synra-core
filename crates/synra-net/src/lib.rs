//! Transport: what happens between two devices once a socket exists.
//!
//! # The split, and why it is where it is
//!
//! The protocol defines the frames. The host owns TCP and its plaintext Hello exchange.
//! This crate supplies the transport state machines used by the host.
//!
//! * [`backoff`] — when to try a peer again, and how long to wait.
//! * [`liveness`] — whether an open socket is still carrying anything.
//! * [`write_queue`] — what to do when a peer stops reading.
//!
//! The scheduling state machines own no clock and perform no IO, taking the current time from the caller.
//!
//! # What is deliberately not here
//!
//! No async runtime, device authentication, sockets or discovery listeners.
//!
//! # The three failures this crate exists to prevent
//!
//! * **Retrying in a tight loop.** A peer that is merely asleep becomes a peer whose network is saturated.
//! * **Never noticing a dead link.** An unplugged cable does not close a TCP socket, so an application that only
//!   waits on reads waits forever.
//! * **Losing a message quietly.** A queue that drops to stay bounded turns a slow peer into a missing message.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Test code is exempt from the no-panic rules; see `synra-protocol` for the reasoning.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::needless_pass_by_value,
    )
)]

pub mod backoff;
pub mod liveness;
pub mod write_queue;

pub use backoff::{Backoff, BackoffRefusal, MAX_ATTEMPTS, PendingRetry, ResetReason, RetryTrigger};
pub use liveness::{DeathReason, HeartbeatAction, LinkHealth, Liveness};
pub use write_queue::{CloseReason, QueueOutcome, QueueRefusal, WriteQueue};
