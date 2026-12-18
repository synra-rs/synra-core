//! Validate the actual canonical ABI, including 64-bit IDs and fractional coordinates.
use super::Fixture;
use synra_plugin_sdk::gestures::{Contacts, GestureBatch, Guest, SampleKind, ViewError};

impl Guest for Fixture {
    fn sample(batch: GestureBatch) -> Result<Option<u64>, ViewError> {
        if batch.view_id != 9 || batch.node != 3 || batch.generation != (1 << 35) {
            return Err(ViewError::Stale);
        }
        if (batch.width, batch.height, batch.scale) != (320., 640., 2.5) {
            return Err(ViewError::Rejected);
        }
        match batch.samples.as_slice() {
            [start, second, moved] => {
                let Contacts::One(first) = start.points else {
                    return Err(ViewError::Rejected);
                };
                let Contacts::Two((a, b)) = moved.points else {
                    return Err(ViewError::Rejected);
                };
                if !matches!(start.kind, SampleKind::Down)
                    || !matches!(second.kind, SampleKind::Down)
                    || !matches!(moved.kind, SampleKind::Move)
                    || (first.id, a.id, b.id) != (3, 3, 5)
                    || (first.x, a.y, b.x) != (-0.5, 27.25, 9.75)
                    || (moved.first_id, moved.id) != (3, 5)
                {
                    return Err(ViewError::Rejected);
                }
                Ok(Some(moved.time_us + 120_000))
            }
            [released]
                if matches!(released.points, Contacts::Empty)
                    && matches!(released.kind, SampleKind::Up) =>
            {
                Ok(None)
            }
            _ => Err(ViewError::Rejected),
        }
    }
}
