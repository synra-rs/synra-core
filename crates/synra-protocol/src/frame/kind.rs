use core::fmt;

use super::FrameError;

/// What a frame carries.
///
/// An unknown kind is a protocol violation rather than something to ignore: the kinds are a closed
/// set, and a byte outside it means the stream is not what the peer believes it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum FrameKind {
    /// A JSON envelope.
    Envelope = 0x01,
    /// A binary chunk of a transfer.
    Chunk = 0x02,
    /// A heartbeat. Empty body.
    Ping = 0x03,
    /// A heartbeat reply. Empty body.
    Pong = 0x04,
    /// Link establishment.
    Hello = 0x05,
    /// Link establishment accepted.
    HelloAck = 0x06,
    /// Deliberate shutdown, with a reason code.
    Bye = 0x07,
}

impl FrameKind {
    /// The byte written on the wire.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a kind byte.
    ///
    /// # Errors
    ///
    /// [`FrameError::UnknownKind`] for any byte outside the defined set.
    pub const fn from_u8(value: u8) -> Result<Self, FrameError> {
        match value {
            0x01 => Ok(Self::Envelope),
            0x02 => Ok(Self::Chunk),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Pong),
            0x05 => Ok(Self::Hello),
            0x06 => Ok(Self::HelloAck),
            0x07 => Ok(Self::Bye),
            other => Err(FrameError::UnknownKind { kind: other }),
        }
    }

    /// Whether a frame of this kind must have an empty body.
    #[must_use]
    pub const fn requires_empty_body(self) -> bool {
        matches!(self, Self::Ping | Self::Pong)
    }
}

impl fmt::Display for FrameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Envelope => "envelope",
            Self::Chunk => "chunk",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::Hello => "hello",
            Self::HelloAck => "hello-ack",
            Self::Bye => "bye",
        })
    }
}
