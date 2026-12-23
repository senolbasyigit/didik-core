# didik-core

**Building blocks for reading files you do not trust.** No dependencies, no `unsafe`.

Parsers for executables, archives and captures all need the same few things,
and get the same few things wrong: an offset that overflows, a length that
allocates 4 GB, a file name that clears your terminal. `didik-core` is the shared
answer to those.

It is the base of the didik tools. *Didik didik aramak* is Turkish for searching
something down to the last thread.

| Module | What it gives you |
|---|---|
| `reader` | A bounds-checked cursor. Errors carry the absolute file offset. LEB128, both byte orders. |
| `inflate` | DEFLATE, zlib and gzip with an exact output limit. Reports how much input was used. |
| `hash` | CRC-32, Adler-32, MD5, SHA-1, SHA-256. |
| `text` | Escapes control, invisible and bidirectional characters before they reach a terminal. Hex dump, tables. |
| `path` | Turns archive member names into relative paths, or refuses. Same rules on every platform. |
| `json` | A small value type and writer with stable key order. |
| `entropy` | Shannon entropy, whole or per window. |
| `mutate` | Seeded input damage for robustness tests in plain `cargo test`. |
| `cli` | Argument parsing and file reading with a size limit. |

## Use

```toml
[dependencies]
didik-core = { git = "https://github.com/senolbasyigit/didik-core" }
```

```rust
use didik_core::{Reader, inflate};

let data = [0x50, 0x4b, 0x03, 0x04];
let mut r = Reader::new(&data);
assert_eq!(r.u32()?, 0x0403_4b50);

let err = r.u8().unwrap_err();
assert_eq!(err.offset, 4); // where it went wrong

// Never produces more than the 1 MiB allowed here.
let packed = [0x4b, 0x04, 0x00];
assert_eq!(inflate::inflate(&packed, 1 << 20)?.data, b"a");
# Ok::<(), didik_core::Error>(())
```

## What is tested

- Inflate output is compared with zlib's for stored, fixed, dynamic and
  Huffman-only blocks, cut at every byte, and with thousands of damaged inputs.
- Hashes are checked against published vectors.

Not done: coverage-guided fuzzing, and any claim of constant-time behaviour.
`inflate` favours clarity over speed.

## License

MIT or Apache-2.0, at your option.
