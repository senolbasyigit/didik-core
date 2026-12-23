//! The small part of a command line that every tool needs.

use crate::error::{Error, Result};
use std::io::{ErrorKind as Io, Read, Write};
use std::process::ExitCode;

/// Parsed arguments.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Args {
    /// Arguments that are not options, in order.
    pub positional: Vec<String>,
    /// Options without a value, for example `--json`.
    pub flags: Vec<String>,
    /// Options with a value, for example `--limit 10`.
    pub values: Vec<(String, String)>,
}

impl Args {
    /// Parses arguments. `flags` take no value, `values` take one, given as
    /// `--name value` or `--name=value`. After `--` everything is positional.
    pub fn parse(
        args: impl IntoIterator<Item = String>,
        flags: &[&str],
        values: &[&str],
    ) -> std::result::Result<Self, String> {
        let mut out = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                out.positional.extend(args);
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                out.positional.push(arg);
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
                None => (arg, None),
            };
            if values.contains(&name.as_str()) {
                let value = inline
                    .or_else(|| args.next())
                    .ok_or(format!("{name} needs a value"))?;
                out.values.push((name, value));
            } else if flags.contains(&name.as_str()) && inline.is_none() {
                out.flags.push(name);
            } else {
                return Err(format!("unknown option {name}"));
            }
        }
        Ok(out)
    }
    /// True when the flag was given.
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
    /// The last value given for an option.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Reads a whole file, refusing anything larger than `max` bytes.
pub fn read_file(path: &str, max: u64) -> std::result::Result<Vec<u8>, String> {
    let fail = |e: std::io::Error| format!("{path}: {e}");
    let file = std::fs::File::open(path).map_err(fail)?;
    let mut data = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(fail)?;
    if data.len() as u64 > max {
        return Err(format!("{path}: larger than the {max} byte limit"));
    }
    Ok(data)
}

/// Writes to standard output. A closed pipe is not an error.
pub fn print(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != Io::BrokenPipe => Err(Error::malformed(0, format!("output: {e}"))),
        _ => Ok(()),
    }
}

/// Prints `tool: message` to standard error, made safe, and returns exit code 2.
pub fn fail(tool: &str, message: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "{tool}: {}", crate::text::safe(message));
    ExitCode::from(2)
}
