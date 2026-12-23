//! Turning names stored in archives into paths that stay where they belong.

use crate::error::{Error, Result};
use std::path::PathBuf;

/// Converts an archive member name to a relative path that is safe to join.
///
/// Rejects anything that could escape the target directory or mean something
/// special on Windows, on every platform: absolute paths, drive letters,
/// `..`, NUL and control characters, alternate data streams, device names
/// such as `NUL`, and components ending in a dot or space.
///
/// This checks names only. Whoever extracts must also refuse to write through
/// symbolic links.
pub fn relative(name: &str) -> Result<PathBuf> {
    let bad = |why: &str| Err(Error::malformed(0, format!("unsafe path {name:?}: {why}")));
    if name.starts_with(['/', '\\']) {
        return bad("absolute");
    }
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return bad("parent directory");
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return bad("reserved character");
        }
        if part.ends_with(['.', ' ']) {
            return bad("trailing dot or space");
        }
        if is_device(part) {
            return bad("device name");
        }
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        return bad("empty");
    }
    Ok(out)
}

fn is_device(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    matches!(prefix.as_str(), "COM" | "LPT")
        && matches!(
            chars.next(),
            Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')
        )
        && chars.next().is_none()
}
