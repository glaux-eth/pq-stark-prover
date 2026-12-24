//! Width-12 Goldilocks Poseidon2 permutation chip (`118` intermediate S-box tap columns).

use crate::fp;
use air::Field;
use pq_hash::poseidon2_w12::{DIAG, EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};

fn external<F: Field>(s: [F; 12]) -> [F; 12] {
    let b: [F; 12] = core::array::from_fn(|i| {
        let k = i & !3;
        let next = s[k + (i + 1) % 4];
        s[k] + s[k + 1] + s[k + 2] + s[k + 3] + s[i] + next + next
    });
    core::array::from_fn(|i| {
        let j = i % 4;
        b[i] + b[j] + b[j + 4] + b[j + 8]
    })
}

fn seventh<F: Field>(x: F) -> F {
    let y = x * x;
    y * y * (y * x)
}

/// Evaluate one Poseidon2-W12 permutation, tapping every S-box output into columns `12..130`.
pub fn run<F: Field>(input: [F; 12], mut tap: impl FnMut(usize, F) -> F) -> [F; 12] {
    let mid = half(input, false, &mut tap);
    half(mid, true, |i, v| tap(i + 59, v))
}

fn half<F: Field>(input: [F; 12], second: bool, mut tap: impl FnMut(usize, F) -> F) -> [F; 12] {
    let mut s = input;
    let full =
        |s: [F; 12], constants: [[u64; 12]; 4], base: usize, tap: &mut dyn FnMut(usize, F) -> F| {
            let mut state = s;
            for (r, round) in constants.into_iter().enumerate() {
                state = external(core::array::from_fn(|i| {
                    seventh(state[i] + F::lift(fp(round[i])))
                }));
                for (i, x) in state.iter_mut().enumerate() {
                    *x = tap(base + 12 * r + i, *x);
                }
            }
            state
        };
    if !second {
        s = full(external(s), EXTERNAL_INITIAL, 12, &mut tap);
    }
    let start = if second { 11 } else { 0 };
    for (r, &c) in INTERNAL[start..start + 11].iter().enumerate() {
        s[0] = tap(
            if second { 12 + r } else { 60 + r },
            seventh(s[0] + F::lift(fp(c))),
        );
        let sum = s.into_iter().fold(F::default(), |a, b| a + b);
        s = core::array::from_fn(|i| sum + s[i] * F::lift(fp(DIAG[i])));
    }
    if second {
        full(s, EXTERNAL_FINAL, 23, &mut tap)
    } else {
        s
    }
}

pub fn digest<F: Field>(row: &[F], dm: F) -> [F; 6] {
    core::array::from_fn(|i| row[118 + i] + dm * row[i])
}
