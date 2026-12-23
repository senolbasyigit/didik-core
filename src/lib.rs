//! Building blocks for reading files you do not trust.
//!
//! Every read is bounds checked, every error names the byte offset where it
//! happened, and everything that can grow has a limit chosen by the caller.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod entropy;
pub mod error;
pub mod hash;
pub mod inflate;
pub mod mutate;
pub mod reader;
pub mod text;

pub use error::{Error, ErrorKind, Result};
pub use reader::{Endian, Reader, Span};
