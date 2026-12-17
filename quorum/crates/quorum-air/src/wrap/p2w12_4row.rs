//! Four-row Poseidon2-W12 chip shared with the pinned wrap geometry.
use super::*;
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

// A tap stores the post-linear state for full rounds and the S-box
// output for a partial round. The returned wire always has degree one.
fn step<F: Field>(phase: usize, mut s: [F; 12], mut tap: impl FnMut(usize, F) -> F) -> [F; 12] {
    let full = |v: [F; 12], rc: [u64; 12]| {
        external(core::array::from_fn(|i| seventh(v[i] + F::lift(fp(rc[i])))))
    };
    let save = |v: [F; 12], at: usize, t: &mut dyn FnMut(usize, F) -> F| {
        core::array::from_fn(|i| t(at + i, v[i]))
    };
    let partial = |mut v: [F; 12], r: usize, t: &mut dyn FnMut(usize, F) -> F| {
        v[0] = t(
            r % 12 + if r < 12 { 12 } else { 0 },
            seventh(v[0] + F::lift(fp(INTERNAL[r]))),
        );
        let sum = v.into_iter().fold(F::default(), |a, b| a + b);
        core::array::from_fn(|i| sum + v[i] * F::lift(fp(DIAG[i])))
    };
    match phase {
        0 => {
            s = save(full(external(s), EXTERNAL_INITIAL[0]), 0, &mut tap);
            s = save(full(s, EXTERNAL_INITIAL[1]), 12, &mut tap);
            full(s, EXTERNAL_INITIAL[2])
        }
        1 => {
            s = save(full(s, EXTERNAL_INITIAL[3]), 0, &mut tap);
            for r in 0..12 {
                s = partial(s, r, &mut tap);
            }
            s
        }
        2 => {
            for r in 12..22 {
                s = partial(s, r, &mut tap);
            }
            s = save(full(s, EXTERNAL_FINAL[0]), 10, &mut tap);
            full(s, EXTERNAL_FINAL[1])
        }
        _ => {
            s = save(full(s, EXTERNAL_FINAL[2]), 0, &mut tap);
            save(full(s, EXTERNAL_FINAL[3]), 12, &mut tap)
        }
    }
}
pub fn fill(input: [Fp; 12], rows: &mut [[Fp; WIDTH]]) -> [Fp; 12] {
    let mut s = input;
    for (phase, row) in rows.iter_mut().enumerate() {
        row[..12].copy_from_slice(&s);
        row[36..42].copy_from_slice(&input[..6]);
        s = step(phase, s, |i, v| {
            row[12 + i] = v;
            v
        });
    }
    s
}
pub fn eval<F: Field>(c: &[F], n: &[F], phase: [F; 4], emit: &mut impl FnMut(F)) {
    // Each equation selects one residual on each phase. The selector has
    // degree 3n/4 and the largest selected expression has degree 7(n-1).
    let mut residuals = [F::default(); 36];
    for (j, gate) in phase.into_iter().enumerate() {
        let s = step(j, c[..12].try_into().unwrap(), |i, v| {
            residuals[i] = residuals[i] + gate * (c[12 + i] - v);
            c[12 + i]
        });
        if j < 3 {
            for i in 0..12 {
                residuals[24 + i] = residuals[24 + i] + gate * (n[i] - s[i]);
            }
        }
    }
    for v in residuals {
        emit(v);
    }
    for i in 0..6 {
        emit(phase[0] * (c[36 + i] - c[i]));
        emit((F::lift(Fp::ONE) - phase[3]) * (n[12 + i] - c[36 + i]));
    }
}
