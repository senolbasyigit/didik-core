//! Building blocks for reading files you do not trust.
//!
//! Every read is bounds checked, every error names the byte offset where it
//! happened, and everything that can grow has a limit chosen by the caller.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli;
pub mod entropy;
pub mod error;
pub mod hash;
pub mod inflate;
pub mod json;
pub mod mutate;
pub mod path;
pub mod reader;
pub mod text;

pub use error::{Error, ErrorKind, Result};
pub use json::Json;
pub use reader::{Endian, Reader, Span};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
