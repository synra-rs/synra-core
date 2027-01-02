use core::fmt;

use super::{Capability, CapabilityError};

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl core::str::FromStr for Capability {
    type Err = CapabilityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Serialises as the capability string, and deserialises through the parser.
///
/// Validation on the way in is what makes this safe: a capability reconstructed from a database or a
/// configuration file is checked by the same grammar as one written in a manifest, so a stored grant cannot
/// become a value the matcher was never designed for.
impl From<Capability> for String {
    fn from(value: Capability) -> Self {
        value.text.into_string()
    }
}
