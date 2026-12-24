//! One Poseidon2-W12 permutation per row, with one witness cell per S-box output.
use crate::fp;
use air::Field;
use pq_hash::poseidon2_w12::{DIAG, EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};

/// 12 inputs, then 48 + 22 + 48 taps. Full rounds tap after the linear layer.
pub const COLS: usize = 130;
/// The last round's taps are the permutation output.
pub const OUTPUT: usize = COLS - 12;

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

fn sbox<F: Field>(x: F, constant: u64) -> F {
    let x = x + F::lift(fp(constant));
    let square = x * x;
    square * square * (square * x)
}

fn full<F: Field>(
    mut s: [F; 12],
    rounds: &[[u64; 12]; 4],
    base: usize,
    tap: &mut impl FnMut(usize, F) -> F,
) -> [F; 12] {
    for (r, round) in rounds.iter().enumerate() {
        s = external(core::array::from_fn(|i| sbox(s[i], round[i])));
        for (i, x) in s.iter_mut().enumerate() {
            *x = tap(base + 12 * r + i, *x);
        }
    }
    s
}

/// `tap(column, value)` returns the wire used from there on. The witness stores
/// the value. The constraints compare it with the cell and return the cell.
pub fn run<F: Field>(input: [F; 12], mut tap: impl FnMut(usize, F) -> F) -> [F; 12] {
    let mut s = full(external(input), &EXTERNAL_INITIAL, 12, &mut tap);
    for (r, &constant) in INTERNAL.iter().enumerate() {
        s[0] = tap(60 + r, sbox(s[0], constant));
        let sum = s.into_iter().fold(F::default(), |a, b| a + b);
        s = core::array::from_fn(|i| sum + s[i] * F::lift(fp(DIAG[i])));
    }
    full(s, &EXTERNAL_FINAL, 82, &mut tap)
}
