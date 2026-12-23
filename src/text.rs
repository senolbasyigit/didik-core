//! Text taken from untrusted files, made safe to print.

use std::fmt::Write;

/// True for characters that can move the cursor, hide text or reorder it.
pub fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Escapes control, invisible and bidirectional characters.
///
/// A file name containing a terminal escape sequence prints as text instead
/// of being obeyed by the terminal. Backslashes are doubled so the result is
/// unambiguous.
pub fn safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    push_safe(&mut out, s);
    out
}

fn push_safe(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// Like [`safe`] for bytes: invalid UTF-8 becomes `\xNN`.
pub fn safe_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        push_safe(&mut out, chunk.valid());
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// A classic hex dump, 16 bytes per line, starting at absolute offset `base`.
pub fn hexdump(data: &[u8], base: u64) -> String {
    let mut out = String::new();
    for (i, line) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:08x} ", base.saturating_add(i as u64 * 16));
        for k in 0..16 {
            if k == 8 {
                out.push(' ');
            }
            match line.get(k) {
                Some(b) => {
                    let _ = write!(out, " {b:02x}");
                }
                None => out.push_str("   "),
            }
        }
        out.push_str("  |");
        out.extend(line.iter().map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        }));
        out.push_str("|\n");
    }
    out
}

/// Aligns rows into columns separated by two spaces. Cells are made safe.
///
/// A column is padded to 80 characters at most, so one very long cell cannot
/// multiply the size of the output by the number of rows.
pub fn table<R: AsRef<[String]>>(header: &[&str], rows: &[R]) -> String {
    let rows: Vec<Vec<String>> = std::iter::once(header.iter().map(|h| (*h).to_owned()).collect())
        .chain(
            rows.iter()
                .map(|r| r.as_ref().iter().map(|c| safe(c)).collect()),
        )
        .collect();
    let mut width = vec![0; rows.iter().map(Vec::len).max().unwrap_or(0)];
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count().min(80));
        }
    }
    let mut out = String::new();
    for row in &rows {
        let mut line = String::new();
        for (w, cell) in width.iter().zip(row) {
            let _ = write!(line, "{cell:<w$}  ");
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}
