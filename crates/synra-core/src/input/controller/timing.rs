//! The sender owns the rolling window. Only the resulting counters and optional local receipts
//! cross the state lock. Sample identifiers never travel to the other device.

use super::{Client, Command, Instant};
use serde::{Serialize, Serializer};

const HISTORY: usize = 120;
// One in flight plus at most 64 queued packets can finish between successive page calls.
const MAX_RECEIPTS: usize = 65;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Receipt {
    first: u64,
    last: u64,
    kind: &'static str,
    #[serde(serialize_with = "age_micros", rename = "ageUs")]
    acknowledged_at: Instant,
}

// The page can bracket serialization with two reads of performance.now(). Returning the age
// removes the wait for the next status call without assuming a shared origin for the clocks.
fn age_micros<S: Serializer>(at: &Instant, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(u64::try_from(at.elapsed().as_micros()).unwrap_or(u64::MAX))
}

const fn kind(commands: &[Command]) -> &'static str {
    match commands {
        [Command::Move { .. }] => "move",
        [Command::Scroll { .. }] => "scroll",
        [Command::LeftClick | Command::RightClick] => "click",
        _ => "button",
    }
}

pub(super) struct Timings {
    samples: [u64; HISTORY],
    len: usize,
    cursor: usize,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            samples: [0; HISTORY],
            len: 0,
            cursor: 0,
        }
    }
}

impl Timings {
    fn record(&mut self, elapsed_ms: u64) -> [u64; 3] {
        if let Some(slot) = self.samples.get_mut(self.cursor) {
            *slot = elapsed_ms;
        }
        self.cursor = (self.cursor + 1) % HISTORY;
        self.len = (self.len + 1).min(HISTORY);
        let mut sorted = self.samples;
        let values = sorted.get_mut(..self.len).unwrap_or_default();
        values.sort_unstable();
        [50, 95, 99].map(|p| {
            values
                .get((self.len - 1) * p / 100)
                .copied()
                .unwrap_or_default()
        })
    }

    pub(super) fn acknowledge(
        &mut self,
        client: &Client,
        sequence: u64,
        queued: Instant,
        ids: Option<(u64, u64)>,
        commands: &[Command],
    ) {
        if commands.is_empty() {
            client.state.lock().acknowledged = sequence;
            return;
        }
        let now = Instant::now();
        let ms = u64::try_from(now.duration_since(queued).as_millis()).unwrap_or(u64::MAX);
        let [median, p95, p99] = self.record(ms);
        let mut state = client.state.lock();
        state.acknowledged = sequence;
        state.p50_ms = median;
        state.p95_ms = p95;
        state.p99_ms = p99;
        if let Some((first, last)) = ids
            && state.receipts.len() < MAX_RECEIPTS
        {
            state.receipts.push(Receipt {
                first,
                last,
                kind: kind(commands),
                acknowledged_at: now,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Timings;

    #[test]
    fn percentiles_count_only_the_last_120_acks() {
        let mut timings = Timings::default();
        assert_eq!(timings.record(1000), [1000; 3]);
        for value in 1..120 {
            timings.record(value);
        }
        assert_eq!(timings.record(120), [60, 114, 118]);
    }
}
