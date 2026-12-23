//! Eight consecutive coefficients per row. Commit all integer lifts before
//! the extension challenge, then evaluate the exact product identity.
use super::*;
use ml_dsa_65::{BETA, GAMMA1, GAMMA2, K, L, N, OMEGA, Q};
use sponge::{QUEUE, STATE_BITS, WORDS};

const LANES: usize = 8;
const STRIDE: usize = N / LANES;
const TERMS: usize = L + 1;
const LIMIT: i64 = (GAMMA1 - BETA - 1) as i64;
const G: i64 = GAMMA2 as i64;

// Fixed input polynomials are A[i,*], -2^d t1[i], z[*], c.
const LEFT: usize = sponge::FIXED_END;
pub(super) const RIGHT: usize = LEFT + TERMS * LANES;
pub(super) const HINT: usize = RIGHT + TERMS * LANES;
const SELECT: usize = HINT + LANES;
const ACTIVE: usize = SELECT + L;
const FIRST: usize = ACTIVE + 1;
const LAST: usize = FIRST + 1;
pub(super) const FINISH: usize = LAST + 1;
pub(super) const FIXED_END: usize = FINISH + 1;

// Keep three coefficient streams contiguous for the second phase.
const WEIGHT: usize = sponge::MAIN_END;
const SLACK: usize = WEIGHT + 1;
pub(super) const W: usize = SLACK + 6;
const QUOTIENT: usize = W + LANES;
const UPPER: usize = QUOTIENT + LANES;
const LANE: usize = UPPER + LANES;

// Relative offsets inside a lane.
const Z_PLUS: usize = 0;
const Z_MINUS: usize = Z_PLUS + 20;
const TOP_BITS: usize = Z_MINUS + 20;
const QUOT_BITS: usize = TOP_BITS + 54;
const HIGH: usize = QUOT_BITS + 31;
const OUTPUT: usize = HIGH + 4;
const MAG: usize = OUTPUT + 4;
const REST: usize = MAG + 18;
const POS: usize = REST + 18;
const EXTRA: usize = POS + 1;
const WIDTH: usize = EXTRA + 1;
pub(super) const MAIN_END: usize = LANE + LANES * WIDTH;
pub(super) const EVALUATIONS: usize = 2 * TERMS + 3;
pub(super) const CONSTRAINTS: usize = LANES * (WIDTH + 11) + 8 + WORDS + EVALUATIONS + 1;

pub(super) fn set_poly(
    f: &mut Columns<Fp>,
    start: usize,
    i: usize,
    lhs: &[[i32; N]; TERMS],
    rhs: &[[i32; N]; TERMS],
    h: &[bool; N],
) {
    for (j, &hint) in h.iter().enumerate() {
        let row = start + i * STRIDE + j / LANES;
        let lane = j % LANES;
        for t in 0..TERMS {
            f[LEFT + t * LANES + lane][row] = signed(lhs[t][j].into());
            f[RIGHT + t * LANES + lane][row] = signed(rhs[t][j].into());
        }
        f[HINT + lane][row] = Fp::from(hint as u32);
        if i < L {
            f[SELECT + i][row] = Fp::ONE;
        }
        f[ACTIVE][row] = Fp::ONE;
        if j == 0 {
            f[FIRST][row] = Fp::ONE;
        }
        if j == N - 1 {
            f[LAST][row] = Fp::ONE;
            if i == K - 1 {
                f[FINISH][row] = Fp::ONE;
            }
        }
    }
}

fn integer(v: Fp) -> i64 {
    if v.as_u64() > pq_field::P / 2 {
        -((-v).as_u64() as i64)
    } else {
        v.as_u64() as i64
    }
}

fn product(f: &Columns<Fp>, start: usize) -> [i64; 2 * N] {
    let mut result = [0; 2 * N];
    for t in 0..TERMS {
        let read = |base: usize| -> [i64; N] {
            std::array::from_fn(|j| integer(f[base + t * LANES + j % LANES][start + j / LANES]))
        };
        let a = read(LEFT);
        let b = read(RIGHT);
        for (i, &x) in a.iter().enumerate() {
            for (dst, &y) in result[i..i + N].iter_mut().zip(&b) {
                *dst += x * y;
            }
        }
    }
    result
}

fn decompose(x: i64) -> (i64, i64) {
    let r = x.rem_euclid(i64::from(Q));
    let hi = (r + G - 1) / (2 * G);
    if hi == 16 {
        (0, r - i64::from(Q))
    } else {
        (hi, r - 2 * G * hi)
    }
}

pub(super) fn witness(air: &Verification, m: &mut Columns<Fp>) {
    let f = &air.fixed;
    let products: Vec<_> = (0..K).map(|i| product(f, air.start + i * STRIDE)).collect();
    let mut weight = 0i64;
    let mut queue = [Fp::ZERO; WORDS];
    for row in 0..air.rows() {
        let mut word = 0u32;
        m[WEIGHT][row] = signed(weight);
        for (j, &v) in queue.iter().enumerate() {
            m[QUEUE + j][row] = v;
        }
        for lane in 0..LANES {
            let (z, raw, upper) = if f[ACTIVE][row] == Fp::ONE {
                let i = (row - air.start) / STRIDE;
                let j = (row - air.start) % STRIDE * LANES + lane;
                let p = &products[i];
                let z = if i < L {
                    integer(f[RIGHT + i * LANES + lane][row])
                } else {
                    0
                };
                (z, p[j] - p[j + N], p[j + N])
            } else {
                (0, 0, 0)
            };
            let (high, low) = decompose(raw);
            let w = 2 * G * high + low;
            let k = (raw - w) / i64::from(Q);
            let hint = integer(f[HINT + lane][row]);
            weight += hint;
            let pos = i64::from(low > 0);
            let mag = low.abs() - pos;
            let extra = i64::from(low == -G);
            let out = (high + hint * (2 * pos - 1)).rem_euclid(16);
            word |= (out as u32) << (4 * lane);
            m[W + lane][row] = signed(w);
            m[QUOTIENT + lane][row] = signed(k);
            m[UPPER + lane][row] = signed(upper);
            for (offset, width, value) in [
                (Z_PLUS, 20, LIMIT + z),
                (Z_MINUS, 20, LIMIT - z),
                (TOP_BITS, 54, upper),
                (QUOT_BITS, 31, k),
                (HIGH, 4, high),
                (OUTPUT, 4, out),
                (MAG, 18, mag),
                (REST, 18, G - 1 + extra - mag),
                (POS, 1, pos),
                (EXTRA, 1, extra),
            ] {
                bits(m, row, LANE + lane * WIDTH + offset, width, value as u64);
            }
        }
        if f[FINISH][row] == Fp::ONE {
            bits(m, row, SLACK, 6, (OMEGA as i64 - weight) as u64);
            weight = 0;
        }
        queue.rotate_left(1);
        queue[WORDS - 1] = Fp::from(word);
    }
}

// Evaluate all 15 polynomials in reverse row order. Every polynomial
// occupies exactly 32 rows, including leading zero coefficients.
pub(super) fn evaluations(air: &Verification, m: &Columns<Fp>, r: Fp3) -> Columns<Fp3> {
    let mut aux = vec![vec![Fp3::ZERO; air.rows()]; EVALUATIONS];
    for (j, col) in aux.iter_mut().enumerate() {
        let (source, base) = if j < 2 * TERMS {
            (&air.fixed, LEFT + j * LANES)
        } else {
            (m, W + (j - 2 * TERMS) * LANES)
        };
        let mut acc = Fp3::ZERO;
        for row in (air.start..air.start + K * STRIDE).rev() {
            if air.fixed[LAST][row] == Fp::ONE {
                acc = Fp3::ZERO;
            }
            for lane in (0..LANES).rev() {
                acc = acc * r + Fp3::from_base(source[base + lane][row]);
            }
            col[row] = acc;
        }
    }
    aux
}

fn scale<F: Ring>(mut value: F, mut n: u32) -> F {
    let mut result = F::default();
    while n != 0 {
        if n & 1 == 1 {
            result = result + value;
        }
        n >>= 1;
        value = value + value;
    }
    result
}

fn signed_pack<F: Ring>(bits: &[F]) -> F {
    let (&sign, rest) = bits.split_last().unwrap();
    rest.iter()
        .rev()
        .fold(F::default() - sign, |a, &b| a + a + b)
}

pub(super) fn evaluate<F: Ring>(
    m: &[F],
    f: &[F],
    aux: &[F],
    next: &[F],
    r: F,
    emit: &mut impl FnMut(F),
) {
    let one = f[ONE];
    let limit = scale(one, LIMIT as u32);
    let g = scale(one, G as u32);
    let sixteen = scale(one, 16);
    let mut weight = m[WEIGHT];
    let mut word = F::default();
    for lane in (0..LANES).rev() {
        let base = LANE + lane * WIDTH;
        let b = &m[base..base + WIDTH];
        for &bit in b {
            emit(bit * (bit - one));
        }
        // Group i checks z[i] once. All six copies come from the same
        // verifier-decoded RHS, repeated for each output polynomial.
        let z = (0..L).fold(F::default(), |v, i| {
            v + f[SELECT + i] * f[RIGHT + i * LANES + lane]
        });
        emit(pack(&b[Z_PLUS..Z_MINUS]) - limit - z);
        emit(pack(&b[Z_MINUS..TOP_BITS]) - limit + z);
        emit(signed_pack(&b[TOP_BITS..QUOT_BITS]) - m[UPPER + lane]);
        emit(signed_pack(&b[QUOT_BITS..HIGH]) - m[QUOTIENT + lane]);

        let high = pack(&b[HIGH..OUTPUT]);
        let out = pack(&b[OUTPUT..MAG]);
        let mag = pack(&b[MAG..REST]);
        let rest = pack(&b[REST..POS]);
        let (pos, extra) = (b[POS], b[EXTRA]);
        // Nonpositive low = -mag, positive low = mag+1. Only the
        // wrapping zero bucket admits the additional low value -gamma2.
        emit(mag + rest - g + one - extra);
        emit(extra * high);
        emit(extra * pos);
        emit(extra * (mag - g));
        let low = pos * (mag + mag + one) - mag;
        emit(m[W + lane] - scale(high, 2 * G as u32) - low);
        let h = f[HINT + lane];
        emit(h * (h - one));
        weight = weight + h;
        let diff = out - high - h * (pos + pos - one);
        emit(diff * (diff - sixteen) * (diff + sixteen));
        word = scale(word, 16) + out;
    }

    for &bit in &m[SLACK..W] {
        emit(bit * (bit - one));
    }
    let next_weight = next[STATE_BITS + WORDS];
    emit(next_weight * f[FINISH]);
    emit(next_weight - weight + f[FINISH] * (scale(one, OMEGA as u32) - pack(&m[SLACK..W])));
    for i in 0..WORDS - 1 {
        emit(next[STATE_BITS + i] - m[QUEUE + i + 1]);
    }
    emit(next[STATE_BITS + WORDS - 1] - f[ACTIVE] * word);

    // r comes from the transcript after committing m. Its powers are
    // constants in the trace variables, even at the out-of-domain point.
    let shifted = &next[STATE_BITS + WORDS + 1..];
    for j in 0..EVALUATIONS {
        let (source, base) = if j < 2 * TERMS {
            (f, LEFT + j * LANES)
        } else {
            (m, W + (j - 2 * TERMS) * LANES)
        };
        let mut acc = (one - f[LAST]) * shifted[j];
        for lane in (0..LANES).rev() {
            acc = acc * r + source[base + lane];
        }
        emit(f[ACTIVE] * (aux[j] - acc));
    }
    let p = (0..TERMS).fold(F::default(), |v, j| v + aux[j] * aux[j + TERMS]);
    let mut rn = r;
    for _ in 0..N.ilog2() {
        rn = rn * rn;
    }
    let [w, k, upper] = aux[2 * TERMS..] else {
        unreachable!()
    };
    emit(f[FIRST] * (p - w - scale(k, Q as u32) - (one + rn) * upper));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{fixture, residuals, statement};

    #[test]
    fn modified_w1_with_matching_queue_word() {
        let (pk, sig) = fixture();
        let air = inputs::expand(&statement(&pk, &sig)).unwrap();
        let mut m = air.trace();
        let row = air.start;
        let old = m[LANE + OUTPUT][row];
        let new = Fp::ONE - old;
        m[LANE + OUTPUT][row] = new;
        m[QUEUE + WORDS - 1][row + 1] += new - old;
        // The only residual on this row is lane zero's UseHint relation.
        let use_hint = 2 + sponge::CONSTRAINTS + LANES * (WIDTH + 11) - 1;
        assert_eq!(residuals(&air, &m, [row]), [(row, use_hint)]);
    }

    #[test]
    fn exact_decomposition_endpoints() {
        let q = i64::from(Q);
        assert_eq!(decompose(q - G), (0, -G));
        assert_eq!(decompose(q - G - 1), (15, G));
        assert_eq!(decompose(q - 1), (0, -1));
        for hi in 0..16 {
            let center = 2 * hi * G;
            for lo in [1 - G, -1, 0, 1, G] {
                assert_eq!(decompose(center + lo), (hi, lo));
            }
        }
    }

    #[test]
    fn lift_bounds() {
        let q = i64::from(Q);
        // Each coefficient of either the unreduced or the negacyclic
        // product contains at most N products for each input pair.
        let bound = (N as i64) * (q - 1) * (L as i64 * LIMIT + 1);
        assert!(bound < 1 << 53);
        assert!((bound + q) / q < 1 << 30);
        assert!(bound + (1 << 53) + (1 << 30) * q + q < i64::MAX);
    }
}
