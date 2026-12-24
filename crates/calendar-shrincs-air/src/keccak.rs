// SPDX-License-Identifier: MIT
//! Bit-level Keccak-f[1600] round constraints and the matching witness round.
use crate::{
    DELTA, MAIN_COLS, PARITY,
    constraints::{konst, xor},
    program::{CONT, FRESH, RC, ROUND},
};
use air::Field;
use stark_core::Frame;

pub(crate) const RHO: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
pub(crate) const IOTA: [u64; 24] = [
    0x1,
    0x8082,
    0x800000000000808a,
    0x8000000080008000,
    0x808b,
    0x80000001,
    0x8000000080008081,
    0x8000000000008009,
    0x8a,
    0x88,
    0x80008009,
    0x8000000a,
    0x8000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x80000001,
    0x8000000080008008,
];
/// Bit positions that a round constant can set.
pub(crate) const POS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];

/// Parity and theta definitions, one transition and one Boolean check per state bit.
pub(crate) const CONSTRAINTS: usize = 2 * 320 + 2 * 1600;

/// Column parities and theta corrections of one state.
pub(crate) fn theta(lanes: &[u64; 25]) -> ([u64; 5], [u64; 5]) {
    let parity: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |p, y| p ^ lanes[x + 5 * y]));
    let delta = std::array::from_fn(|x| parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1));
    (parity, delta)
}

/// One Keccak-f[1600] round on the witness side.
pub(crate) fn round(lanes: &mut [u64; 25], r: usize) {
    let (_, delta) = theta(lanes);
    let mut b = [0u64; 25];
    for (i, &lane) in lanes.iter().enumerate() {
        let (x, y) = (i % 5, i / 5);
        b[y + 5 * ((2 * x + 3 * y) % 5)] = (lane ^ delta[x]).rotate_left(RHO[i] as u32);
    }
    for (dst, src) in lanes
        .as_chunks_mut::<5>()
        .0
        .iter_mut()
        .zip(b.as_chunks::<5>().0)
    {
        for x in 0..5 {
            dst[x] = src[x] ^ (!src[(x + 1) % 5] & src[(x + 2) % 5]);
        }
    }
    lanes[0] ^= IOTA[r];
}

/// Round rows force the next state to theta, rho, pi, chi and iota of the current one.
/// A fresh absorption clears the capacity and a continued one carries it. Rate bits of
/// an absorbing row are bound by the machine constraints instead.
pub(crate) fn constraints<F: Field>(f: &Frame<'_, F>, emit: &mut impl FnMut(F)) {
    let a = f.current;
    let fixed = &a[MAIN_COLS..];
    let one = konst::<F>(1);
    let mut b = [F::default(); 1600];
    for x in 0..5 {
        for z in 0..64 {
            let i = x * 64 + z;
            let parity = (1..5).fold(a[i], |p, y| xor(p, a[i + 320 * y]));
            emit(a[PARITY + i] - parity);
            let left = a[PARITY + 64 * ((x + 4) % 5) + z];
            let right = a[PARITY + 64 * ((x + 1) % 5) + (z + 63) % 64];
            emit(a[DELTA + i] - xor(left, right));
            for y in 0..5 {
                let src = x + 5 * y;
                let dest = y + 5 * ((2 * x + 3 * y) % 5);
                b[64 * dest + (z + RHO[src]) % 64] = xor(a[64 * src + z], a[DELTA + i]);
            }
        }
    }
    let mut rc = [F::default(); 64];
    for (j, p) in POS.iter().enumerate() {
        rc[*p] = fixed[RC + j];
    }
    let (round, fresh, cont) = (fixed[ROUND], fixed[FRESH], fixed[CONT]);
    for i in 0..1600 {
        let neighbor = |d: usize| b[i / 320 * 320 + (i + d * 64) % 320];
        let chi = xor(b[i], (one - neighbor(1)) * neighbor(2));
        let mut v = round * (f.next[i] - chi);
        if i < 64 {
            // The round constant columns vanish outside round rows.
            v = v - rc[i] * (one - chi - chi);
        }
        if i >= 1088 {
            v = v + fresh * f.next[i] + cont * (f.next[i] - a[i]);
        }
        emit(v);
    }
    // Absorbed rate bits are free witness values, so every state bit is checked.
    for &bit in &a[..1600] {
        emit(bit * (bit - one));
    }
}
