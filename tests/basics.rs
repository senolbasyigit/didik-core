use didik_core::hash::{adler32, crc32, hex, md5, sha1, sha256};
use didik_core::{Endian, ErrorKind, Json, Reader, cli::Args, entropy, path, text};

#[test]
fn published_hash_vectors() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn reads_both_byte_orders_and_reports_absolute_offsets() {
    let data = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut r = Reader::new(&data).with_base(0x100);
    assert_eq!(r.u16().unwrap(), 0x0201);
    let mut r = r.sub(2, 4).unwrap().with_endian(Endian::Big);
    assert_eq!(r.offset(), 0x102);
    assert_eq!(r.u32().unwrap(), 0x0304_0506);
    let e = r.u8().unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Truncated, 0x106));
}

#[test]
fn hostile_ranges_do_not_overflow() {
    let r = Reader::new(&[0; 8]);
    assert!(r.sub(u64::MAX, 1).is_err());
    assert!(r.sub(1, u64::MAX).is_err());
    assert!(r.sub(8, 0).is_ok());
    assert!(r.peek(usize::MAX).is_none());
    let mut r = Reader::new(&[0; 8]).with_base(u64::MAX);
    assert!(r.skip(u64::MAX).is_err());
    assert!(r.seek(9).is_err());
}

#[test]
fn leb128_limits() {
    let uleb = |b: &[u8], bits| Reader::new(b).uleb(bits);
    assert_eq!(uleb(&[0xe5, 0x8e, 0x26], 32).unwrap(), 624_485);
    assert_eq!(
        uleb(&[0xff, 0xff, 0xff, 0xff, 0x0f], 32).unwrap(),
        u64::from(u32::MAX)
    );
    assert!(uleb(&[0xff, 0xff, 0xff, 0xff, 0x1f], 32).is_err());
    assert!(uleb(&[0x80; 20], 64).is_err());
    let sleb = |b: &[u8], bits| Reader::new(b).sleb(bits);
    assert_eq!(sleb(&[0xc0, 0xbb, 0x78], 32).unwrap(), -123_456);
    assert_eq!(
        sleb(&[0x80, 0x80, 0x80, 0x80, 0x78], 32).unwrap(),
        i64::from(i32::MIN)
    );
    assert!(sleb(&[0x80, 0x80, 0x80, 0x80, 0x70], 32).is_err());
    let min = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f];
    assert_eq!(sleb(&min, 64).unwrap(), i64::MIN);
}

#[test]
fn strings_are_bounded() {
    assert_eq!(Reader::new(b"abc\0d").cstr(3).unwrap(), b"abc");
    assert_eq!(
        Reader::new(b"abcd\0").cstr(3).unwrap_err().kind,
        ErrorKind::Limit
    );
    assert_eq!(
        Reader::new(b"abc").cstr(3).unwrap_err().kind,
        ErrorKind::Truncated
    );
}

#[test]
fn terminal_escapes_are_neutralised() {
    assert_eq!(
        text::safe("a\x1b[2Jb\u{202e}c\\"),
        "a\\u{1b}[2Jb\\u{202e}c\\\\"
    );
    assert_eq!(text::safe("şçö 日本"), "şçö 日本");
    assert_eq!(text::safe_bytes(b"ok\xff\n"), "ok\\xff\\n");
    assert_eq!(
        text::hexdump(b"Hi\n", 16),
        format!("00000010  48 69 0a{:42}|Hi.|\n", "")
    );
}

#[test]
fn json_is_escaped_and_ordered() {
    let v = Json::object()
        .with("b", 1u8)
        .with("a", vec!["x\"\u{1b}\u{202e}", "é"])
        .with("n", Option::<u8>::None)
        .with("f", f64::NAN);
    assert_eq!(
        v.to_string(),
        r#"{"b":1,"a":["x\"\u001b\u202e","é"],"n":null,"f":null}"#
    );
    assert_eq!(Json::object().with("k", 1u8).pretty(), "{\n  \"k\": 1\n}");
}

#[test]
fn archive_names_cannot_escape() {
    for ok in ["a/b.txt", "./a", "a\\b", ".hidden", "console.txt", "com10"] {
        assert!(path::relative(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        ".",
        "/etc/passwd",
        "\\\\host\\x",
        "../x",
        "a/../../x",
        "a\\..\\x",
        "C:/x",
        "C:x",
        "a:stream",
        "nul",
        "NUL.txt",
        "a/com1.log",
        "a.",
        "a ",
        "a\0b",
        "lpt\u{b9}",
    ] {
        assert!(path::relative(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn entropy_range() {
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(entropy::shannon(&[]), 0.0);
    assert_eq!(entropy::shannon(&[9; 100]), 0.0);
    assert!((entropy::shannon(&all) - 8.0).abs() < 1e-9);
}

#[test]
fn arguments() {
    let parse =
        |a: &[&str]| Args::parse(a.iter().map(|s| (*s).to_owned()), &["--json"], &["--limit"]);
    let a = parse(&["f", "--json", "--limit=3", "--limit", "4", "--", "--x"]).unwrap();
    assert!(a.has("--json"));
    assert_eq!(a.value("--limit"), Some("4"));
    assert_eq!(a.positional, ["f", "--x"]);
    assert!(parse(&["--limit"]).is_err());
    assert!(parse(&["--nope"]).is_err());
    assert!(parse(&["--json=1"]).is_err());
}

#[test]
fn tables_align_and_one_long_cell_stays_cheap() {
    let row = |a: &str, b: &str| vec![a.to_owned(), b.to_owned()];
    let out = text::table(&["name", "n"], &[row("a", "1"), row("long\u{1b}", "2")]);
    assert_eq!(out, "name        n\na           1\nlong\\u{1b}  2\n");

    let mut rows = vec![row("a", "1"); 1000];
    rows.push(row(&"x".repeat(100_000), "2"));
    let out = text::table(&["name", "n"], &rows);
    assert!(out.len() < 200_000);
    assert!(out.contains(&"x".repeat(100_000)));
}
