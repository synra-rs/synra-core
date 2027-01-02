//! Reasons the platform rejected an external URL or a local path.
use core::fmt;

use serde::{Deserialize, Serialize};

/// Why a URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum UrlRefusal {
    /// It is empty.
    Empty,
    /// It is longer than [`crate::MAX_URL_LEN`].
    TooLong,
    /// It has no scheme.
    NoScheme,
    /// It uses a scheme that names something local.
    LocalScheme,
    /// It is plain HTTP, and insecure URLs are not allowed.
    Insecure,
    /// It has no host.
    NoHost,
    /// It contains a control character, which could be used to forge a prompt or a log line.
    ControlCharacter,
}

impl fmt::Display for UrlRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.explain())
    }
}

impl UrlRefusal {
    /// A sentence for the user.
    #[must_use]
    pub const fn explain(self) -> &'static str {
        match self {
            Self::Empty => "the address is empty",
            Self::TooLong => "the address is too long",
            Self::NoScheme => "the address has no scheme",
            Self::LocalScheme => {
                "the address names something on this computer, which is not a web page"
            }
            Self::Insecure => {
                "the address is not secure, so what it shows could be changed in transit"
            }
            Self::NoHost => "the address has no host",
            Self::ControlCharacter => "the address contains an invisible character",
        }
    }
}

/// Why a path was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PathRefusal {
    /// It is empty.
    Empty,
    /// It is not absolute, so what it names depends on the working directory.
    NotAbsolute,
    /// It has no extension and no way to tell what it is, which for `open-path` means it cannot be proven not to
    /// be a program.
    UnknownKind,
    /// Its extension marks it as executable or installable.
    Executable,
    /// It is outside the plugin's sandbox, and revealing it would disclose what exists on the disk.
    OutsideSandbox,
    /// It contains a control character.
    ControlCharacter,
    /// One of its components names a Windows device rather than a file.
    ReservedName,
    /// One of its components contains a colon, which on Windows opens an alternate data stream.
    AlternativeStream,
    /// It begins in the Windows device namespace — a `\\?\` or `\\.\` prefix, or a UNC share.
    DeviceNamespace,
}

impl fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.explain())
    }
}

impl PathRefusal {
    /// A sentence for the user.
    #[must_use]
    pub const fn explain(self) -> &'static str {
        match self {
            Self::Empty => "the path is empty",
            Self::NotAbsolute => {
                "the path is relative, so it depends on where the application is running"
            }
            Self::UnknownKind => "the path has no extension, so there is no way to tell what it is",
            Self::Executable => {
                "the path is a program or an installer, and opening it would run it"
            }
            Self::OutsideSandbox => "the path is outside the plugin's own data directory",
            Self::ControlCharacter => "the path contains an invisible character",
            Self::ReservedName => {
                "the path names a device \u{2014} Windows resolves names like NUL and CON before the file system, so what \
                 it would write to is not where it says"
            }
            Self::AlternativeStream => {
                "the path names an alternate data stream, which is a hidden second file on Windows and an ordinary name \
                 everywhere else"
            }
            Self::DeviceNamespace => {
                "the path starts in the Windows device namespace, where the same text does not mean the same place"
            }
        }
    }
}
