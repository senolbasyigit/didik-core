//! The error type shared by every parser.

use std::fmt;

/// Shorthand for results carrying an [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The data ended before the structure did.
    Truncated,
    /// The bytes contradict the format.
    Malformed,
    /// Valid, but not something this code reads.
    Unsupported,
    /// A limit set by the caller was reached.
    Limit,
}

/// A parse failure and the absolute offset it was noticed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// The category of the failure.
    pub kind: ErrorKind,
    /// Absolute offset in the input.
    pub offset: u64,
    /// What was being read.
    pub what: String,
}

impl Error {
    /// Creates an error.
    pub fn new(kind: ErrorKind, offset: u64, what: impl Into<String>) -> Self {
        Self {
            kind,
            offset,
            what: what.into(),
        }
    }
    /// The bytes contradict the format.
    pub fn malformed(offset: u64, what: impl Into<String>) -> Self {
        Self::new(ErrorKind::Malformed, offset, what)
    }
    /// Valid, but not read by this code.
    pub fn unsupported(offset: u64, what: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unsupported, offset, what)
    }
    /// A limit was reached.
    pub fn limit(offset: u64, what: impl Into<String>) -> Self {
        Self::new(ErrorKind::Limit, offset, what)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            ErrorKind::Truncated => "unexpected end of data",
            ErrorKind::Malformed => "malformed data",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::Limit => "limit reached",
        };
        write!(
            f,
            "{kind} at offset {:#x}: {}",
            self.offset,
            crate::text::safe(&self.what)
        )
    }
}

impl std::error::Error for Error {}
