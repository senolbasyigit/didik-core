//! Deterministic input mutation for robustness tests.
//!
//! Not a coverage-guided fuzzer. It is a cheap check that runs in ordinary
//! `cargo test` and reproduces from a seed.

/// A small, fast, non-cryptographic generator (SplitMix64).
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// Creates a generator from a seed.
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// A number below `n`, or 0 when `n` is 0.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

const EDGES: [u64; 10] = [
    0,
    1,
    0x7f,
    0x80,
    0xff,
    0x7fff,
    0xffff,
    0x7fff_ffff,
    0xffff_ffff,
    u64::MAX,
];

/// Returns a damaged copy of `input`: flipped bits, edge-case integers,
/// truncation, removed, repeated and overwritten ranges.
pub fn mutate(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(4) {
        if out.is_empty() {
            break;
        }
        let at = rng.below(out.len());
        let len = 1 + rng.below((out.len() - at).min(64));
        match rng.below(8) {
            0 | 1 => out[at] ^= 1 << rng.below(8),
            2 => out[at] = rng.next_u64() as u8,
            3 | 4 => {
                let value = EDGES[rng.below(EDGES.len())];
                let bytes = if rng.below(2) == 0 {
                    value.to_le_bytes()
                } else {
                    value.to_be_bytes()
                };
                let size = 1 << rng.below(4);
                let bytes = if rng.below(2) == 0 {
                    &bytes[..size]
                } else {
                    &bytes[8 - size..]
                };
                for (o, b) in out[at..].iter_mut().zip(bytes) {
                    *o = *b;
                }
            }
            5 => out.truncate(at),
            6 => {
                out.drain(at..at + len);
            }
            _ => {
                let copy = out[at..at + len].to_vec();
                let to = rng.below(out.len() + 1);
                out.splice(to..to, copy);
            }
        }
    }
    out
}

/// Calls `check` with `rounds` mutations of every seed. A panic in `check`
/// reports the round, which reproduces the input.
pub fn storm(seeds: &[&[u8]], rounds: u64, mut check: impl FnMut(&[u8])) {
    struct Guard(usize, u64);
    impl Drop for Guard {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("mutation failed: seed input {}, round {}", self.0, self.1);
            }
        }
    }
    for (i, seed) in seeds.iter().enumerate() {
        for round in 0..rounds {
            let guard = Guard(i, round);
            check(&mutate(seed, &mut Rng::new((i as u64) << 40 | round)));
            drop(guard);
        }
    }
}
