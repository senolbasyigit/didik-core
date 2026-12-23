//! Shannon entropy, the quick test for packed or encrypted data.

/// Bits of entropy per byte, from 0.0 (constant) to 8.0 (uniform).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut count = [0u64; 256];
    for &b in data {
        count[usize::from(b)] += 1;
    }
    let total = data.len() as f64;
    count
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum::<f64>()
        .max(0.0)
}

/// Entropy of each consecutive window, as `(offset, bits per byte)`.
pub fn windows(data: &[u8], size: usize) -> impl Iterator<Item = (u64, f64)> + '_ {
    let size = size.max(1);
    data.chunks(size)
        .enumerate()
        .map(move |(i, w)| ((i * size) as u64, shannon(w)))
}
