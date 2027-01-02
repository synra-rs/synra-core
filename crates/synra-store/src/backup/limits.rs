//! Keep import work bounded even when a zip header understates the inflated length.
use std::io::{self, Read, Write};

use super::{BackupError, io_error};

pub(super) const MANIFEST: u64 = 1024 * 1024;
pub(super) const PLUGINS: u64 = 16 * MANIFEST;
pub(super) const KERNEL: u64 = 8 * 1024 * MANIFEST;

pub(super) const fn check(name: &'static str, size: u64, limit: u64) -> Result<(), BackupError> {
    if size > limit {
        return Err(BackupError::EntryTooLarge { name, limit });
    }
    Ok(())
}

pub(super) fn copy(
    name: &'static str,
    size: u64,
    limit: u64,
    mut input: impl Read,
    output: &mut impl Write,
) -> Result<(), BackupError> {
    check(name, size, limit)?;
    io::copy(&mut input.by_ref().take(limit), output).map_err(io_error)?;
    // Probe for overflow without ever writing the extra byte.
    if input.read(&mut [0]).map_err(io_error)? != 0 {
        return Err(BackupError::EntryTooLarge { name, limit });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_declared_and_inflated_lengths_are_bounded() {
        let mut out = Vec::new();
        assert!(copy("test", 4, 3, &b"abcd"[..], &mut out).is_err());
        assert!(out.is_empty());
        assert!(copy("test", 1, 3, &b"abcd"[..], &mut out).is_err());
        assert_eq!(out, b"abc");
        out.clear();
        copy("test", 3, 3, &b"abc"[..], &mut out).expect("exact limit");
        assert_eq!(out, b"abc");
    }
}
