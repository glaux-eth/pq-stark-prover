use super::*;
use pq_field::TWO_ADIC_GENERATORS;

pub fn root(size: usize) -> Fp {
    assert!(size.is_power_of_two());
    TWO_ADIC_GENERATORS[size.ilog2() as usize]
}
pub(crate) fn scale(x: Fp2, s: Fp) -> Fp2 {
    Fp2([x.0[0] * s, x.0[1] * s])
}

pub trait Scalar: Field + Send + Sync {
    fn times(self, v: Fp) -> Self;
}
impl Scalar for Fp {
    fn times(self, v: Fp) -> Self {
        self * v
    }
}
impl Scalar for Fp2 {
    fn times(self, v: Fp) -> Self {
        scale(self, v)
    }
}

pub(crate) fn powers(start: Fp, ratio: Fp, len: usize) -> Vec<Fp> {
    let mut x = start;
    (0..len)
        .map(|_| {
            let v = x;
            x *= ratio;
            v
        })
        .collect()
}

/// Natural-order radix-2 transform with reusable stage twiddles.
pub struct Transform {
    twiddles: Vec<Fp>,
    normalization: Option<Fp>,
}
impl Transform {
    pub fn new(size: usize, inverse: bool) -> Self {
        let mut g = root(size);
        if inverse {
            g = g.inv().unwrap();
        }
        let mut twiddles = vec![Fp::ONE; size];
        for i in 1..size.ilog2() {
            let half = 1 << i;
            let ratio = g.pow((size / (2 * half)) as u64);
            for j in half + 1..2 * half {
                twiddles[j] = twiddles[j - 1] * ratio;
            }
        }
        Self {
            twiddles,
            normalization: inverse.then(|| Fp::from(size as u32).inv().unwrap()),
        }
    }
    pub fn apply<F: Scalar>(&self, v: &mut [F]) {
        let n = v.len();
        assert_eq!(n, self.twiddles.len());
        if n == 1 {
            return;
        }
        for i in 0..n {
            let j = i.reverse_bits() >> (usize::BITS - n.ilog2());
            if i < j {
                v.swap(i, j);
            }
        }
        for i in 0..n.ilog2() {
            let h = 1 << i;
            for block in v.chunks_exact_mut(2 * h) {
                let (l, r) = block.split_at_mut(h);
                for ((a, b), &w) in l.iter_mut().zip(r).zip(&self.twiddles[h..2 * h]) {
                    let t = b.times(w);
                    *b = *a - t;
                    *a = *a + t;
                }
            }
        }
        if let Some(s) = self.normalization {
            for x in v {
                *x = x.times(s);
            }
        }
    }
}

pub(crate) fn lde<const C: usize>(rows: &[[Fp; C]], b: usize, offset: Fp) -> Vec<Vec<Fp>> {
    let n = rows.len();
    let inv = Transform::new(n, true);
    let forward = Transform::new(n * b, false);
    let shift = powers(Fp::ONE, offset, n);
    let mut cols = vec![Vec::new(); C];
    parallel(&mut cols, |i, col| {
        col.reserve_exact(n * b);
        col.extend(rows.iter().map(|r| r[i]));
        inv.apply(col);
        for (x, &s) in col.iter_mut().zip(&shift) {
            *x *= s;
        }
        col.resize(n * b, Fp::ZERO);
        forward.apply(col);
    });
    cols
}

/// Evaluate on a subgroup from its values. A single batch inverse suffices.
/// The caller uses extension points outside the subgroup.
pub(crate) fn weights(z: Fp2, size: usize) -> Vec<Fp2> {
    let g = root(size);
    let mut partial = Vec::with_capacity(size);
    let mut x = Fp::ONE;
    let mut total = Fp2::ONE;
    for _ in 0..size {
        partial.push(total);
        total *= z - Fp2::lift(x);
        x *= g;
    }
    let mut factor = scale(
        (z.pow(size as u64) - Fp2::ONE) * total.inv().unwrap(),
        Fp::from(size as u32).inv().unwrap(),
    );
    let inv = g.inv().unwrap();
    for w in partial.iter_mut().rev() {
        x *= inv;
        *w = scale(*w * factor, x);
        factor *= z - Fp2::lift(x);
    }
    partial
}

#[test]
fn roundtrip() {
    for k in 0..=10 {
        let n = 1 << k;
        let v = powers(Fp::ONE, W, n);
        let mut a = v.clone();
        Transform::new(n, false).apply(&mut a);
        assert_eq!(
            a[1 % n],
            v.iter().rev().fold(Fp::ZERO, |acc, &c| acc * root(n) + c)
        );
        Transform::new(n, true).apply(&mut a);
        assert_eq!(a, v);
    }
}
