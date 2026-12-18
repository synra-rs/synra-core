//! Host-to-guest capture data. UI ownership and cancellation remain host-side.
use std::fmt;

/// Maximum contacts in a native capture.
pub const MAX_CONTACTS: usize = 2;
/// Maximum records lowered in one guest invocation.
pub const MAX_BATCH: usize = 8;

/// Public capture identity and logical bounds. Never sufficient to authorize input.
#[derive(Clone, Copy, PartialEq)]
pub struct Surface {
    /// Host-issued view identifier.
    pub view_id: u64,
    /// Fresh on each activation, including a restart on the same node.
    pub generation: u64,
    /// Local node in the published view.
    pub node: u32,
    /// Logical width.
    pub width: f64,
    /// Logical height.
    pub height: f64,
    /// Physical pixels per logical unit.
    pub scale: f64,
}

/// Coordinates may leave the surface while capture is held.
#[derive(Clone, Copy, PartialEq)]
pub struct Contact {
    /// Stable until lifted.
    pub id: u32,
    /// Logical horizontal offset.
    pub x: f64,
    /// Logical vertical offset.
    pub y: f64,
}

impl Contact {
    /// Reject non-finite and unreasonable coordinates before they reach a guest.
    #[must_use]
    pub fn valid(self) -> bool {
        self.x.abs() <= 100_000. && self.y.abs() <= 100_000.
    }
}

/// Inline contact set. Order can change between samples.
#[derive(Clone, Copy, PartialEq)]
pub enum Contacts {
    /// All fingers lifted.
    Empty,
    /// One finger.
    One(Contact),
    /// Two fingers with different identifiers.
    Two([Contact; MAX_CONTACTS]),
}

impl Contacts {
    /// Stable for this sample only. Match fingers by ID.
    #[must_use]
    pub const fn as_slice(&self) -> &[Contact] {
        match self {
            Self::Empty => &[],
            Self::One(point) => std::slice::from_ref(point),
            Self::Two(pair) => pair,
        }
    }
}

/// The platform boundary that produced a sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A contact was added.
    Down,
    /// The latest movement for one unchanged contact set.
    Move,
    /// Includes the lifting contact.
    FinalPosition,
    /// Remaining contacts after the lift.
    Up,
    /// One timer requested by the guest.
    Hold,
}

/// Absolute positions with provenance for coalesced movement.
#[derive(Clone, Copy, PartialEq)]
pub struct Sample {
    /// Earliest included ID.
    pub first_id: u64,
    /// Last included ID.
    pub id: u64,
    /// Local monotonic capture time in microseconds.
    pub time_us: u64,
    /// Boundary or movement.
    pub kind: Kind,
    /// Contacts at this boundary.
    pub points: Contacts,
}

/// A bounded, immutable call. No coordinates appear in diagnostic formatting.
#[derive(Clone, PartialEq)]
pub struct Batch {
    surface: Surface,
    samples: Vec<Sample>,
}

// Construction excludes NaNs in all fields and no mutable access escapes.
impl Eq for Batch {}

impl fmt::Debug for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Batch")
            .field("view", &self.surface.view_id)
            .field("generation", &self.surface.generation)
            .field("node", &self.surface.node)
            .field("count", &self.samples.len())
            .finish()
    }
}

impl Batch {
    /// Check local invariants. The first sample may resume an existing contact set.
    /// The foreground owner checks cross-batch continuity and current authority.
    #[must_use]
    pub fn new(surface: Surface, samples: Vec<Sample>) -> Option<Self> {
        if !(1..=MAX_BATCH).contains(&samples.len())
            || surface.generation == 0
            || !surface.scale.is_finite()
            || surface.scale <= 0.
            || ![surface.width, surface.height]
                .iter()
                .all(|&v| v > 0. && v <= 100_000.)
        {
            return None;
        }
        let mut previous: Option<&Sample> = None;
        for sample in &samples {
            let points = sample.points.as_slice();
            if sample.first_id == 0
                || sample.id < sample.first_id
                || previous.is_some_and(|last| {
                    last.id.checked_add(1) != Some(sample.first_id)
                        || last.time_us > sample.time_us
                        || !transition(last, sample)
                })
                || !points.iter().all(|point| point.valid())
                || matches!(points, [a,b] if a.id == b.id)
                || (sample.kind == Kind::Up && points.len() >= MAX_CONTACTS)
                || (sample.kind != Kind::Up && points.is_empty())
            {
                return None;
            }
            previous = Some(sample);
        }
        Some(Self { surface, samples })
    }

    /// Public metadata of the active capture.
    #[must_use]
    pub const fn surface(&self) -> Surface {
        self.surface
    }

    /// Ordered samples in a single clock domain.
    #[must_use]
    pub fn samples(&self) -> &[Sample] {
        &self.samples
    }
}

fn transition(last: &Sample, next: &Sample) -> bool {
    let old = last.points.as_slice();
    let new = next.points.as_slice();
    let contains = |set: &[Contact], subset: &[Contact]| {
        subset.iter().all(|p| set.iter().any(|q| p.id == q.id))
    };
    if last.kind == Kind::FinalPosition {
        return next.kind == Kind::Up
            && new.len() + 1 == old.len()
            && last.time_us == next.time_us
            && contains(old, new);
    }
    match next.kind {
        Kind::Up => false,
        Kind::Down => new.len() == old.len() + 1 && contains(new, old),
        _ => old.len() == new.len() && contains(new, old),
    }
}

#[cfg(test)]
mod tests;
