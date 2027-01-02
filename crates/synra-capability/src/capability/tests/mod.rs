//! The capability tests.

use rstest::rstest;

use crate::domain::Domain;

use super::{Capability, CapabilityError, MAX_LEN, MAX_SEGMENTS, Segment};

mod matching;
mod representation;
mod syntax;
