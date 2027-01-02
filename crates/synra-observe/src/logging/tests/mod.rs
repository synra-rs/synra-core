//! The logging module's tests.

use super::*;
use crate::redact::Redaction;
use rstest::rstest;
use std::sync::atomic::AtomicI64;

use crate::redact::REDACTED;
use std::sync::Arc;

use crate::redact::Redactor;
use std::sync::atomic::Ordering;

mod levels;
mod redaction;
mod temporary;
mod writer;
