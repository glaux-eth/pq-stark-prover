use super::*;

// Keccak intermediates, state, draw queue and public words.
const SPONGE: usize = 640 + 1600 + 68 + 17;
// Per draw: six bit arrays plus sign, take, reject, two range pairs,
// division, rejection, sampling, rotation link and ring equality.
const DRAW: usize = 4 * 14 + 11 + 21 + 3 + 4 + 1 + 2 + 2 + 1 + 1;
pub(super) const TOTAL: usize = SPONGE + 2 * DRAW + N + 3 * 3 + 26 + 9;

pub(super) fn constant<F: Ring>(one: F, n: u64) -> F {
    (0..64 - n.leading_zeros())
        .rev()
        .fold(F::default(), |v, i| {
            let d = v + v;
            if n >> i & 1 == 1 { d + one } else { d }
        })
}

pub(super) fn pack<F: Ring>(bits: &[F]) -> F {
    bits.iter().rev().fold(F::default(), |v, &bit| v + v + bit)
}

fn boolean<F: Ring>(one: F, b: F, emit: &mut impl FnMut(F)) {
    emit(b * (b - one));
}

fn unsigned<F: Ring>(one: F, bits: &[F], emit: &mut impl FnMut(F)) -> F {
    for &b in bits {
        boolean(one, b, emit);
    }
    pack(bits)
}

fn residue<F: Ring>(one: F, v: F, bits: &[F], emit: &mut impl FnMut(F)) {
    emit(v - pack(&bits[..14]));
    emit(v + pack(&bits[14..]) - constant(one, u64::from(Q - 1)));
    for &b in bits {
        boolean(one, b, emit);
    }
}

impl Instance {
    pub(super) fn arithmetic<F: Ring>(&self, f: &Frame<'_, F>, emit: &mut impl FnMut(F)) {
        let a = f.current;
        let one = a[ONE];
        let k = |n| constant(one, n);
        let q = k(u64::from(Q));
        let zero = F::default();
        let rot = |i: usize, steps: usize| {
            if i >= steps {
                a[ROT + i - steps]
            } else {
                zero - a[ROT + N + i - steps]
            }
        };
        let mut products = [zero; 2];
        for (i, &h) in self.h.iter().enumerate() {
            let h = k(u64::from(h));
            for (step, acc) in products.iter_mut().enumerate() {
                *acc = *acc + h * rot(i, step);
            }
        }
        let mut count = a[COUNT];
        let mut norm = a[NORM];
        let mut length = a[LENGTH];
        let first = a[LANES + TAKE];
        let second = a[LANES + STRIDE + TAKE];
        for j in 0..2 {
            let d = &a[LANES + j * STRIDE..][..STRIDE];
            let (take, reject, m) = (d[TAKE], d[REJECT], d[DIV]);
            for b in [take, reject, d[SIGN]] {
                boolean(one, b, emit);
            }
            residue(one, d[C], &d[C_BITS..S1], emit);
            emit(a[QUEUE + j] - q * m - d[C]);
            emit(reject * (m - k(5)));
            emit((0..5).fold(one - reject, |v, i| v * (m - k(i))));
            // An accepted draw must be consumed until count reaches N.
            // Thereafter terminal equality prevents any further increments.
            emit(take * (one - a[SAMPLE] + reject));
            emit((a[SAMPLE] * (one - reject) - take) * (k(N as u64) - count));
            count = count + take;

            let s1 = d[S1];
            residue(one, s1 + k(6144), &d[S1_BITS..SIGN], emit);
            let mag = unsigned(one, &d[MAG..QUOTIENT], emit);
            let s2 = mag * (one - d[SIGN] - d[SIGN]);
            let quotient = unsigned(one, &d[QUOTIENT..], emit) - k(1 << 20);
            let select = |v: F, w: F| if j == 0 { v } else { v + first * (w - v) };
            emit(take * (s2 - select(rot(0, 0), rot(0, 1))));
            let product = select(products[0], products[1]);
            emit(take * (s1 + product - d[C] - q * quotient));
            norm = norm + take * (s1 * s1 + s2 * s2);
            length = length + take * (k(9) + pack(&d[MAG + 7..QUOTIENT]));
        }
        for i in 0..N {
            let (r, s, t) = (rot(i, 0), rot(i, 1), rot(i, 2));
            let shifted = r + (first + second) * (s - r) + first * second * (t - s - s + r);
            emit((one - a[LAST]) * (f.next[ROT + i] - shifted));
        }

        let norm_room = unsigned(one, &a[NORM_SLACK..LEN_SLACK], emit);
        let bit_room = unsigned(one, &a[LEN_SLACK..MAIN_COLS], emit);
        for (col, value, target) in [
            (COUNT, count, k(N as u64)),
            (NORM, norm, k(NORM_BOUND) - norm_room),
            (LENGTH, length, k(5000) - bit_room),
        ] {
            emit(a[FIRST] * a[col]);
            emit((one - a[LAST]) * (f.next[col] - value));
            emit(a[LAST] * (value - target));
        }
    }
}
