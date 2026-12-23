//! Little-endian SimpleBitPack and BitPack, with byte-aligned polynomial boundaries.
use super::{K, N, OMEGA, poly::Poly};

pub type Hints = [[bool; N]; K];

// Signed polynomials encode bound - coefficient. Unsigned polynomials encode directly.
pub fn pack(p: &Poly, width: usize, bound: Option<i32>, out: &mut [u8]) {
    assert_eq!(out.len(), width * N / 8);
    let mut bytes = out.iter_mut();
    let (mut word, mut bits) = (0u32, 0);
    for &x in p {
        let v = bound.map_or(x, |b| b - x) as u32;
        debug_assert!(v < 1 << width);
        word |= v << bits;
        bits += width;
        while bits >= 8 {
            *bytes.next().unwrap() = word as u8;
            word >>= 8;
            bits -= 8;
        }
    }
}

pub fn unpack(input: &[u8], width: usize, bound: Option<i32>) -> Poly {
    assert_eq!(input.len(), width * N / 8);
    let mut bytes = input.iter();
    let (mut word, mut bits) = (0u32, 0);
    std::array::from_fn(|_| {
        while bits < width {
            word |= (*bytes.next().unwrap() as u32) << bits;
            bits += 8;
        }
        let v = (word & ((1 << width) - 1)) as i32;
        word >>= width;
        bits -= width;
        bound.map_or(v, |b| b - v)
    })
}

pub fn w1_encode(w: &[Poly; K]) -> [u8; K * N / 2] {
    let mut bytes = [0; K * N / 2];
    for (p, chunk) in w.iter().zip(bytes.as_chunks_mut::<{ N / 2 }>().0) {
        pack(p, 4, None, chunk);
    }
    bytes
}

pub fn encode_hints(hints: &Hints, out: &mut [u8]) {
    out.fill(0);
    let mut end = 0;
    for (row, h) in hints.iter().enumerate() {
        for (i, &bit) in h.iter().enumerate() {
            if bit {
                out[end] = i as u8;
                end += 1;
            }
        }
        out[OMEGA + row] = end as u8;
    }
}

pub fn decode_hints(input: &[u8]) -> Option<Hints> {
    let mut hints = [[false; N]; K];
    let mut start = 0;
    for (h, &end) in hints.iter_mut().zip(&input[OMEGA..]) {
        let end = end as usize;
        if end < start || end > OMEGA {
            return None;
        }
        let indices = &input[start..end];
        if indices.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        for &idx in indices {
            h[idx as usize] = true;
        }
        start = end;
    }
    input[start..OMEGA].iter().all(|&b| b == 0).then_some(hints)
}
