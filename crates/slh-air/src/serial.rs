//! Serial unpacking. Each opcode specifies the next two registers, two
//! memory equalities and one additional equality (usually a word check).
use crate::{columns::*, schedule::*};
use air::Field;
use pq_field::Fp;
fn k<F: Field>(n: u64) -> F {
    F::lift(pq_field::Fp::from_canonical_checked(n).unwrap())
}

pub(crate) fn instruction<F: Field>(op: usize, c: &[F], public: &[Fp], hi: F, lo: F) -> [F; 5] {
    let (a, b, m, t) = (c[RC0], c[RC1], c[MEM0], c[MEM1]);
    let (x, s) = (c[NIB], c[CSUM]);
    let z = F::default();
    let word = lo + k::<F>(65536) * hi;
    let pair = |n, sum, check| [n, sum, m - a, t - b, check];
    match op {
        0..4 => [
            z,
            z,
            if op & 1 == 0 { m } else { z },
            if op & 2 == 0 { t } else { z },
            z,
        ],
        PUB_INIT => pair(k::<F>(1 << 32) * a + k::<F>(65536) * b, z, z),
        PUB_CHECK..DECODE => pair(z, z, x + a - F::lift(public[op - PUB_CHECK])),
        DECODE..TREE => match op - DECODE {
            0 | 5 => pair(k::<F>(1 << 20) * a + k::<F>(256) * b, z, z),
            1 | 6 => [
                k::<F>(1 << 28) * b,
                z,
                m - k::<F>(16) * a - b,
                t,
                x + a - word,
            ],
            2 | 7 => pair(x + k::<F>(65536) * a + k::<F>(16) * b, z, z),
            3 | 8 => [
                k::<F>(1 << 24) * b,
                z,
                m - k::<F>(256) * a - b,
                t,
                x + a - word,
            ],
            4 => pair(z, z, x + k::<F>(4096) * a + b - word),
            9 => [
                x + k::<F>(1 << 22) * a + k::<F>(1 << 13) * b,
                z,
                m,
                t - b,
                z,
            ],
            10 => [z, k::<F>(32) * b, m - a, t, x + k::<F>(16) * a + b - word],
            11 => [
                k::<F>(1 << 27) * a + k::<F>(1 << 18) * b,
                z,
                m - s - a,
                t - b,
                z,
            ],
            12 => pair(z, z, x + k::<F>(512) * a + b - word),
            13 => [k::<F>(1 << 25) * a + k::<F>(65536) * b, z, m, t - b, z],
            _ => [z, z, m, t, x + a - word],
        },
        TREE => pair(a + k::<F>(256) * b, s, z),
        33 => pair(z, s, x + k::<F>(1 << 24) * a + k::<F>(1 << 40) * b - s),
        34 => [z, k::<F>(512) * s + m, z, t - m, z],
        NIBBLE..CHECKSUM => {
            let pos = op - NIBBLE;
            let n = x * k::<F>(16) + a;
            let sum = s + k::<F>(15) - a;
            if pos % 4 == 3 {
                [z, sum, m, t, n - if pos == 3 { hi } else { lo }]
            } else {
                [n, sum, m, t, z]
            }
        }
        CHECKSUM => [z, s - k::<F>(256) * a, m, t, z],
        44 => [z, s - k::<F>(16) * a, m, t, z],
        45 => [z, z, m, t, s - a],
        CHECK_ROOT => [z, z, m - hi, t - lo, z],
        // Both c and 34-c fit in six bits, fixing the digit bus layer.
        CHAIN_RANGE => [z, z, m, z, a - c[CHAIN]],
        _ => unreachable!(),
    }
}
pub(crate) fn eval<F: Field>(
    c: &[F],
    p: &[F],
    n: &[F],
    public: &[Fp],
    hi: F,
    lo: F,
    mut emit: impl FnMut(F),
) {
    let one = k::<F>(1);
    let mut weights = [F::default(); 64];
    weights[0] = one;
    for b in 0..6 {
        for i in 0..1 << b {
            let v = weights[i] * p[P_OP_BIT + b];
            weights[i + (1 << b)] = v;
            weights[i] = weights[i] - v;
        }
    }
    let mut sums = [F::default(); 5];
    for (op, &weight) in weights[..=CHAIN_RANGE].iter().enumerate() {
        for (sum, x) in sums.iter_mut().zip(instruction(op, c, public, hi, lo)) {
            *sum = *sum + weight * x
        }
    }
    emit(n[96] - sums[0]);
    emit(n[97] - sums[1]);
    for &x in &sums[2..] {
        emit(x)
    }
    emit(
        weights[CHECKSUM] * c[RC0] * (one - c[RC0])
            + weights[CHAIN_RANGE] * (c[RC0] + c[RC1] - k::<F>(34)),
    );
    emit(p[P_FIRST_ROW] * c[NIB]);
    emit(p[P_FIRST_ROW] * c[CSUM])
}
