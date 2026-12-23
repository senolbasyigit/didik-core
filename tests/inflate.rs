use didik_core::{ErrorKind, inflate, mutate::storm};

const REPEAT: &[u8] = include_bytes!("data/repeat.txt");
const MIXED: &[u8] = include_bytes!("data/mixed.txt");
const NOISE: &[u8] = include_bytes!("data/noise.bin");
const RAW: [(&[u8], &[u8]); 5] = [
    (include_bytes!("data/repeat.dynamic.deflate"), REPEAT),
    (include_bytes!("data/repeat.fixed.deflate"), REPEAT),
    (include_bytes!("data/mixed.dynamic.deflate"), MIXED),
    (include_bytes!("data/mixed.huffman.deflate"), MIXED),
    (include_bytes!("data/noise.stored.deflate"), NOISE),
];
const ZLIB: &[u8] = include_bytes!("data/mixed.zlib");
const GZIP: &[u8] = include_bytes!("data/mixed.gz");

#[test]
fn every_block_type_matches_zlib() {
    for (packed, plain) in RAW {
        let out = inflate::inflate(packed, plain.len()).unwrap();
        assert!(out.data == plain);
        assert_eq!(out.consumed, packed.len());
    }
}

#[test]
fn trailing_bytes_are_not_consumed() {
    for (packed, plain) in RAW {
        let mut longer = packed.to_vec();
        longer.extend_from_slice(b"next record");
        let out = inflate::inflate(&longer, plain.len()).unwrap();
        assert!(out.data == plain);
        assert_eq!(out.consumed, packed.len());
    }
}

#[test]
fn wrappers_check_their_sums() {
    let out = inflate::zlib(ZLIB, MIXED.len()).unwrap();
    assert!(out.data == MIXED && out.consumed == ZLIB.len());
    let out = inflate::gzip(GZIP, MIXED.len()).unwrap();
    assert!(out.data == MIXED && out.consumed == GZIP.len());

    let mut bad = ZLIB.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        inflate::zlib(&bad, 1 << 20).unwrap_err().kind,
        ErrorKind::Malformed
    );
    let mut bad = GZIP.to_vec();
    let crc = bad.len() - 8;
    bad[crc] ^= 1;
    assert_eq!(inflate::gzip(&bad, 1 << 20).unwrap_err().offset, crc as u64);
}

#[test]
fn output_limit_is_exact() {
    for (packed, plain) in RAW {
        let e = inflate::inflate(packed, plain.len() - 1).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Limit);
    }
    assert_eq!(
        inflate::inflate(RAW[0].0, 0).unwrap_err().kind,
        ErrorKind::Limit
    );
}

#[test]
fn every_truncation_is_an_error() {
    for (packed, plain) in RAW {
        for n in 0..packed.len() {
            let e = inflate::inflate(&packed[..n], plain.len()).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Truncated, "cut at {n}");
        }
    }
}

#[test]
fn invalid_streams_are_named() {
    // Reserved block type, wrong stored length, distance before the start.
    for bad in [
        &[0x07][..],
        &[0x01, 1, 0, 0, 0, 0],
        &[0x03 | 0x80, 0x01, 0, 0],
    ] {
        assert_eq!(
            inflate::inflate(bad, 100).unwrap_err().kind,
            ErrorKind::Malformed
        );
    }
}

#[test]
fn damaged_input_never_panics_or_exceeds_the_limit() {
    let seeds: Vec<&[u8]> = RAW.iter().map(|r| r.0).chain([ZLIB, GZIP]).collect();
    storm(&seeds, 1500, |data| {
        for f in [inflate::inflate, inflate::zlib, inflate::gzip] {
            if let Ok(out) = f(data, 50_000) {
                assert!(out.data.len() <= 50_000 && out.consumed <= data.len());
            }
        }
    });
}
