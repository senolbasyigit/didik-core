//! Decompresses gzip, zlib or raw DEFLATE from a file to standard output.

use didik_core::{cli, inflate};
use std::{io::Write, process::ExitCode};

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        return cli::fail("inflate", "usage: inflate <file>");
    };
    let max = 1 << 30;
    let data = match cli::read_file(&path, max) {
        Ok(data) => data,
        Err(e) => return cli::fail("inflate", &e),
    };
    let result = inflate::gzip(&data, max as usize)
        .or_else(|_| inflate::zlib(&data, max as usize))
        .or_else(|_| inflate::inflate(&data, max as usize));
    match result {
        Ok(out) if std::io::stdout().write_all(&out.data).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(2),
        Err(e) => cli::fail("inflate", &e.to_string()),
    }
}
