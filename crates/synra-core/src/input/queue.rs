use super::Command;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::time::Instant;

pub(super) struct Sample {
    pub(super) commands: Vec<Command>,
    pub(super) at: Instant,
    /// Only local diagnostics need the page's first and last contributing sample ids.
    pub(super) ids: Option<(u64, u64)>,
}

#[derive(Default)]
pub(super) struct Queue {
    pending: Mutex<Pending>,
    ready: Condvar,
}

#[derive(Default)]
struct Pending {
    samples: VecDeque<Sample>,
    closed: bool,
}

impl Queue {
    pub(super) fn push(
        &self,
        commands: Vec<Command>,
        sample_id: Option<u64>,
    ) -> Result<(), String> {
        if commands.len() > 16 || !commands.iter().all(|command| command.valid()) {
            return Err("invalid pointer commands".to_owned());
        }
        if commands.is_empty() {
            return Ok(());
        }
        let mut pending = self.pending.lock();
        if pending.closed {
            return Err("input queue closed".to_owned());
        }
        let queue = &mut pending.samples;
        if let ([next], Some(last)) = (commands.as_slice(), queue.back_mut())
            && let [previous] = last.commands.as_mut_slice()
        {
            let merged = match (*previous, *next) {
                (Command::Move { dx: ax, dy: ay }, Command::Move { dx: bx, dy: by }) => {
                    Some(Command::Move {
                        dx: ax + bx,
                        dy: ay + by,
                    })
                }
                (Command::Scroll { dx: ax, dy: ay }, Command::Scroll { dx: bx, dy: by }) => {
                    Some(Command::Scroll {
                        dx: ax + bx,
                        dy: ay + by,
                    })
                }
                _ => None,
            };
            if let Some(merged) = merged.filter(|command| command.valid()) {
                *previous = merged;
                if let Some(id) = sample_id {
                    last.ids = Some((last.ids.map_or(id, |(first, _)| first), id));
                }
                return Ok(());
            }
        }
        if queue.len() >= 64 {
            return Err("input queue overflow".to_owned());
        }
        queue.push_back(Sample {
            commands,
            at: Instant::now(),
            ids: sample_id.map(|id| (id, id)),
        });
        let wake = queue.len() == 1;
        drop(pending);
        if wake {
            self.ready.notify_one();
        }
        Ok(())
    }

    pub(super) fn close(&self) {
        let mut pending = self.pending.lock();
        pending.closed = true;
        pending.samples.clear();
        drop(pending);
        self.ready.notify_one();
    }

    pub(super) fn closed(&self) -> bool {
        self.pending.lock().closed
    }

    /// The controller is the only consumer. An empty batch is due only at the heartbeat deadline.
    pub(super) fn next(&self, heartbeat: Instant) -> Option<Sample> {
        let mut pending = self.pending.lock();
        self.ready.wait_while_until(
            &mut pending,
            |state| !state.closed && state.samples.is_empty(),
            heartbeat,
        );
        if pending.closed {
            return None;
        }
        Some(pending.samples.pop_front().unwrap_or_else(|| Sample {
            commands: Vec::new(),
            at: Instant::now(),
            ids: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn motion_accumulates_without_crossing_a_button_boundary() {
        let queue = Queue::default();
        queue
            .push(vec![Command::Move { dx: 2.0, dy: -1.0 }], Some(8))
            .unwrap();
        queue
            .push(vec![Command::Move { dx: 3.0, dy: -2.0 }], Some(10))
            .unwrap();
        queue.push(vec![Command::LeftDown], Some(11)).unwrap();
        queue
            .push(vec![Command::Move { dx: 4.0, dy: 0.0 }], Some(12))
            .unwrap();
        queue.push(vec![Command::LeftUp], None).unwrap();
        let pop = |ids| {
            let sample = queue.next(Instant::now()).unwrap();
            assert_eq!(sample.ids, ids);
            sample.commands
        };
        assert_eq!(
            pop(Some((8, 10))),
            vec![Command::Move { dx: 5.0, dy: -3.0 }]
        );
        assert_eq!(pop(Some((11, 11))), vec![Command::LeftDown]);
        assert_eq!(
            pop(Some((12, 12))),
            vec![Command::Move { dx: 4.0, dy: 0.0 }]
        );
        assert_eq!(pop(None), vec![Command::LeftUp]);
    }

    #[test]
    fn an_idle_queue_heartbeats_but_real_input_takes_priority() {
        let queue = Queue::default();
        let now = Instant::now();
        assert!(queue.next(now).unwrap().commands.is_empty());
        queue.push(vec![Command::LeftDown], None).unwrap();
        assert_eq!(queue.next(now).unwrap().commands, vec![Command::LeftDown]);
    }

    #[test]
    fn close_discards_pending_input_and_rejects_new_commands() {
        let queue = Queue::default();
        queue.push(vec![Command::LeftClick], None).unwrap();
        queue.close();
        let now = Instant::now();
        assert!(queue.next(now).is_none());
        assert!(queue.push(vec![Command::LeftClick], None).is_err());
    }
}
