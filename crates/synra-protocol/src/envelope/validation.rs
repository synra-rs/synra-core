use super::{DeviceId, Envelope, EnvelopeError, RequestId, helpers::check_depth};
use crate::limits::MAX_PAYLOAD_LEN;

impl Envelope {
    /// Checks the invariants that do not depend on routing state.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::NotForUs`], [`EnvelopeError::NilField`] or
    /// [`EnvelopeError::PayloadTooLarge`].
    pub fn validate(&self, local: DeviceId) -> Result<(), EnvelopeError> {
        if self.target != local {
            return Err(EnvelopeError::NotForUs {
                target: self.target,
                local,
            });
        }
        if self.from.is_nil() {
            return Err(EnvelopeError::NilField { field: "from" });
        }
        if self.trace_id.is_zero() {
            return Err(EnvelopeError::NilField { field: "traceId" });
        }
        if let Some(payload) = &self.payload {
            let len = payload.get().len();
            if len > MAX_PAYLOAD_LEN {
                return Err(EnvelopeError::PayloadTooLarge {
                    len,
                    max: MAX_PAYLOAD_LEN,
                });
            }
            check_depth(payload.get())?;
        }
        Ok(())
    }

    /// Checks a reply names a request we actually made.
    ///
    /// Kept separate from [`Self::validate`] because it needs the set of outstanding requests, which
    /// belongs to the session layer rather than to the envelope.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError::UnknownReply`] if `replyTo` is set and the predicate rejects it.
    pub fn check_reply_to(
        &self,
        mut is_outstanding: impl FnMut(&RequestId) -> bool,
    ) -> Result<(), EnvelopeError> {
        if let Some(reply_to) = self.reply_to
            && !is_outstanding(&reply_to)
        {
            return Err(EnvelopeError::UnknownReply { reply_to });
        }
        Ok(())
    }
}
