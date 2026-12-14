use super::*;
use air::{AirConfig, FIXED, Fixed, Row, public_words};
use fft::{Transform, powers, root, scale, weights};

pub type Columns<F> = Vec<Vec<F>>;
pub fn row<F: Copy, const N: usize>(cols: &Columns<F>, i: usize) -> [F; N] {
    core::array::from_fn(|j| cols[j][i])
}

fn public_values(slots: &[PublicSlot]) -> Vec<[Fp; 12]> {
    let mut values: Vec<_> = slots.iter().map(public_words).collect();
    values.resize(slots.len().next_power_of_two(), *values.last().unwrap());
    values
}
fn interpolate<const N: usize>(values: &[[Fp; N]], z: Fp2) -> [Fp2; N] {
    let mut result = [Fp2::ZERO; N];
    for (r, w) in values.iter().zip(weights(z, values.len())) {
        for (acc, &x) in result.iter_mut().zip(r) {
            if x != Fp::ZERO {
                *acc += scale(w, x);
            }
        }
    }
    result
}

pub struct Ood {
    pub current: Row<Fp2>,
    pub next: Row<Fp2>,
    pub fixed: Fixed<Fp2>,
    pub chunks: [Fp2; CHUNKS],
}
impl Ood {
    pub fn bytes(&self) -> Vec<u8> {
        [
            encode(&self.current),
            encode(&self.next),
            encode(&self.chunks),
            encode(&self.fixed),
        ]
        .concat()
    }
    pub fn read(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            current: r.array()?,
            next: r.array()?,
            chunks: r.array()?,
            fixed: r.array()?,
        })
    }
    pub fn check(&self, z: Fp2, alpha: Fp2, slots: &[PublicSlot]) -> Result<()> {
        let public = public_values(slots);
        // Fixed columns have period SLOT, hence argument X^N including the shift.
        let n = public.len() * SLOT;
        let cfg = air::RoundConstants::default();
        let words = interpolate(&public, z);
        let rc = cfg.constants(z.pow((n / 32) as u64));
        let mut sum = Fp2::ZERO;
        let mut power = Fp2::ONE;
        air::evaluate(&self.current, &self.next, &self.fixed, &rc, &words, |v| {
            sum += power * v;
            power *= alpha;
        });
        let zn = z.pow(n as u64);
        if sum != horner(&self.chunks, zn) * (zn - Fp2::ONE) {
            return Err(Error::Air);
        }
        Ok(())
    }
}

/// Compute Q on the nested 8n coset, then slice its coefficients.
pub fn quotient(
    trace: &Columns<Fp>,
    slots: &[PublicSlot],
    alpha: Fp2,
    b: usize,
    cfg: &AirConfig,
    fixed: &Columns<Fp>,
) -> (Columns<Fp2>, Vec<Fp2>) {
    let public = public_values(slots);
    // Fixed columns have period SLOT, hence argument X^N including the shift.
    let n = public.len() * SLOT;
    let size = n * 8;

    let g = root(size);
    let constants: Vec<[Fp; 9]> = powers(W.pow((n / 32) as u64), root(256), 256)
        .into_iter()
        .map(|y| cfg.constants(y))
        .collect();
    let inv_z: Vec<_> = powers(W.pow(n as u64), root(8), 8)
        .into_iter()
        .map(|x| (x - Fp::ONE).inv().unwrap())
        .collect();
    let mut powers_alpha = Vec::new();
    let mut power = Fp2::ONE;
    air::evaluate(
        &[Fp::ZERO; WIDTH],
        &[Fp::ZERO; WIDTH],
        &cfg.program[0],
        &constants[0],
        &public[0],
        |_| {
            powers_alpha.push(power);
            power *= alpha;
        },
    );
    let public_coeff = Transform::new(public.len(), true);
    let polys: [Vec<Fp>; 12] = core::array::from_fn(|i| {
        let mut v: Vec<_> = public.iter().map(|r| r[i]).collect();
        public_coeff.apply(&mut v);
        v
    });
    let xs = powers(W, g, size);
    let mut q = vec![Fp2::ZERO; size];
    parallel(&mut q, |i, v| {
        let r: Row<_> = row(trace, i * (b / 8));
        let next: Row<_> = row(trace, ((i + 8) % size) * (b / 8));
        let p: Fixed<_> = row::<_, FIXED>(fixed, (i % (8 * SLOT)) * (b / 8));
        let words = core::array::from_fn(|j| horner(&polys[j], xs[i]));
        let mut sum = Fp2::ZERO;
        let mut weights = powers_alpha.iter();
        air::evaluate(&r, &next, &p, &constants[i % 256], &words, |a| {
            sum += scale(*weights.next().unwrap(), a);
        });
        *v = scale(sum, inv_z[i % 8]);
    });

    Transform::new(size, true).apply(&mut q);
    q.truncate(CHUNKS * n);
    let unshift = powers(Fp::ONE, W.inv().unwrap(), q.len());
    parallel(&mut q, |i, x| *x = scale(*x, unshift[i]));
    let shift = powers(Fp::ONE, W, n);
    let forward = Transform::new(n * b, false);
    let mut chunks = vec![Vec::new(); CHUNKS];
    parallel(&mut chunks, |i, col| {
        col.reserve_exact(n * b);
        col.extend(
            q[i * n..(i + 1) * n]
                .iter()
                .zip(&shift)
                .map(|(&v, &s)| scale(v, s)),
        );
        col.resize(n * b, Fp2::ZERO);
        forward.apply(col);
    });
    (chunks, q)
}
pub fn ood(trace: &Trace, q: &[Fp2], z: Fp2, cfg: &AirConfig) -> Ood {
    let n = trace.rows.len();
    let ws = weights(z, n);
    let mut columns = [(Fp2::ZERO, Fp2::ZERO); WIDTH];
    parallel(&mut columns, |j, (a, b)| {
        for (i, &w) in ws.iter().enumerate() {
            *a += scale(w, trace.rows[i][j]);
            *b += scale(w, trace.rows[(i + 1) % n][j]);
        }
    });
    Ood {
        fixed: interpolate(&cfg.program, z.pow((n / SLOT) as u64)),
        current: columns.map(|p| p.0),
        next: columns.map(|p| p.1),
        chunks: core::array::from_fn(|j| horner(&q[j * n..(j + 1) * n], z)),
    }
}

pub struct Deep {
    z: Fp2,
    hz: Fp2,
    weights: Vec<Fp2>,
    at_z: Fp2,
    at_hz: Fp2,
    linear: Fp2,
}
impl Deep {
    pub fn new(t: &mut KeccakTranscript, n: usize, z: Fp2, o: &Ood) -> Self {
        t.absorb(5, &o.bytes()).unwrap();
        let rho = t.challenge_fp2(18, 0);
        let linear = t.challenge_fp2(20, 0);
        let mut power = Fp2::ONE;
        let weights: Vec<_> = (0..2 * WIDTH + CHUNKS + FIXED)
            .map(|_| {
                let w = power;
                power *= rho;
                w
            })
            .collect();
        let dot = |slice: &[Fp2], offset: usize| {
            slice
                .iter()
                .zip(&weights[offset..])
                .fold(Fp2::ZERO, |acc, (&x, &w)| acc + x * w)
        };
        let at_z =
            dot(&o.current, 0) + dot(&o.chunks, 2 * WIDTH) + dot(&o.fixed, 2 * WIDTH + CHUNKS);
        let at_hz = dot(&o.next, WIDTH);
        Self {
            z,
            hz: scale(z, root(n)),
            weights,
            at_z,
            at_hz,
            linear,
        }
    }
    pub fn value(&self, x: Fp, r: &Row<Fp>, q: &[Fp2; CHUNKS], fixed: &Fixed<Fp>) -> Fp2 {
        let mut a = -self.at_z;
        let mut b = -self.at_hz;
        for (i, &v) in r.iter().enumerate() {
            a += scale(self.weights[i], v);
            b += scale(self.weights[i + WIDTH], v);
        }
        for (i, &v) in q.iter().enumerate() {
            a += self.weights[2 * WIDTH + i] * v;
        }
        for (i, &v) in fixed.iter().enumerate() {
            a += scale(self.weights[2 * WIDTH + CHUNKS + i], v);
        }
        let x = Fp2::lift(x);
        let d = x - self.z;
        let e = x - self.hz;
        (a * e + b * d) * (d * e).inv().unwrap() * (x + self.linear)
    }
}
