use super::*;
use fft::{Fft, Scalar, coset, horner, parallel, unshift};

fn powers(x: Fp3, len: usize) -> Vec<Fp3> {
    core::iter::successors(Some(Fp3::ONE), |&v| Some(v * x))
        .take(len)
        .collect()
}

pub struct Composition<'a, A> {
    pub air: &'a A,
    pub public: &'a [Fp],
    pub challenges: [Fp3; 2],
    public_eval: Fp3,
    weights: Vec<Fp3>,
}
impl<'a, A: Air> Composition<'a, A> {
    pub fn new<T: Transcript>(
        air: &'a A,
        public: &'a [Fp],
        challenges: [Fp3; 2],
        t: &mut T,
        aux: Option<T::Digest>,
    ) -> Result<Self> {
        if aux.is_some() != (A::AUX_COLS != 0) {
            return Err(Error::Shape);
        }
        if let Some(d) = aux {
            t.absorb_digest(d);
        }
        let weights = powers(t.squeeze_fp3(), A::NUM_CONSTRAINTS);
        Ok(Self {
            air,
            public,
            challenges,
            public_eval: air.public_eval(public, challenges),
            weights,
        })
    }
    fn eval<F: Scalar>(&self, frame: Frame<'_, F>) -> Fp3 {
        let mut sum = Fp3::ZERO;
        let mut weights = self.weights.iter();
        self.air.eval_constraints(frame, |v| {
            sum += v.weighted(*weights.next().expect("too many constraints"))
        });
        assert!(weights.next().is_none(), "missing constraints");
        sum
    }
    pub fn check(&self, n: usize, z: Fp3, ood: &[Fp3]) -> Result<()> {
        if ood.len() != ood_len::<A>() {
            return Err(Error::Shape);
        }
        let (current, rest) = ood.split_at(width::<A>());
        let (q, next) = rest.split_at(A::MAX_DEGREE - 1);
        let zn = z.pow(n as u64);
        let c = self.eval(Frame {
            x: z,
            current,
            next,
            public: self.public,
            challenges: self.challenges,
            public_eval: self.public_eval,
        });
        if c != horner(q, zn) * (zn - Fp3::ONE) {
            return Err(Error::Constraint);
        }
        Ok(())
    }
    /// Evaluate only the nested cosets required by the constraint degree.
    pub fn quotient<const CHECK: bool>(&self, trace: &Polys<'_>) -> Result<Columns<Fp3>> {
        let n = trace.main[0].len();
        let m = trace.fixed.first().map_or(n, Vec::len);
        let d = A::MAX_DEGREE.next_power_of_two();
        let fft = Fft::new(n, false);
        let small = Fft::new(m, false);
        let mut q = vec![Fp3::ZERO; n * d];
        let (mut main, mut fixed, mut aux) = (vec![], vec![], vec![]);
        let mut values = vec![Fp3::ZERO; n];
        let mut points = vec![Fp::ONE; n];
        for i in 1..n {
            points[i] = points[i - 1] * root(n);
        }
        // An AIR without auxiliary columns can still supply an extension
        // value. Use the base-field shortcut only when it is representable.
        let base_only = trace.aux.is_empty() && self.public_eval.0[1..] == [Fp::ZERO; 2];
        for j in 0..d {
            let shift = W * root(n * d).pow(j as u64);
            let inv = (shift.pow(n as u64) - Fp::ONE).inv().unwrap();
            coset(trace.main, &fft, shift, &mut main);
            if !trace.fixed.is_empty() {
                coset(trace.fixed, &small, shift.pow((n / m) as u64), &mut fixed);
            }
            if !trace.aux.is_empty() {
                coset(trace.aux, &fft, shift, &mut aux);
            }
            fft::chunks(&mut values, |start, part| {
                let mut base_current = Vec::with_capacity(width::<A>());
                let mut base_next = Vec::with_capacity(A::NEXT_COLS.len());
                let mut ext_current = Vec::new();
                let mut ext_next = Vec::new();
                for (offset, v) in part.iter_mut().enumerate() {
                    let i = start + offset;
                    let x = points[i] * shift;
                    let at = |col: usize, row: usize| {
                        if col < main.len() {
                            main[col][row]
                        } else {
                            fixed[col - main.len()][row % m]
                        }
                    };
                    let k = (i + 1) % n;
                    let sum = if base_only {
                        base_current.clear();
                        base_current.extend((0..width::<A>()).map(|c| at(c, i)));
                        base_next.clear();
                        base_next.extend(A::NEXT_COLS.iter().map(|&c| at(c, k)));
                        self.eval(Frame {
                            x,
                            current: &base_current,
                            next: &base_next,
                            public: self.public,
                            challenges: [Fp::ZERO; 2],
                            public_eval: self.public_eval.0[0],
                        })
                    } else {
                        let get = |c: usize, r: usize| {
                            if c < main.len() + fixed.len() {
                                Fp3::lift(at(c, r))
                            } else {
                                aux[c - main.len() - fixed.len()][r]
                            }
                        };
                        ext_current.clear();
                        ext_current.extend((0..width::<A>()).map(|c| get(c, i)));
                        ext_next.clear();
                        ext_next.extend(A::NEXT_COLS.iter().map(|&c| get(c, k)));
                        self.eval(Frame {
                            x: Fp3::lift(x),
                            current: &ext_current,
                            next: &ext_next,
                            public: self.public,
                            challenges: self.challenges,
                            public_eval: self.public_eval,
                        })
                    };
                    *v = sum.mul_base(inv);
                }
            });
            for (dst, &v) in q[j..].iter_mut().step_by(d).zip(&values) {
                *dst = v;
            }
        }
        Fft::new(n * d, true).apply(&mut q);
        let bound = (A::MAX_DEGREE - 1) * n;
        if CHECK && q[bound..].iter().any(|&v| v != Fp3::ZERO) {
            return Err(Error::Constraint);
        }
        q.truncate(bound);
        unshift(&mut q, W);
        Ok(q.chunks(n).map(<[_]>::to_vec).collect())
    }
}
pub struct Polys<'a> {
    pub main: &'a Columns<Fp>,
    pub fixed: &'a Columns<Fp>,
    pub aux: &'a Columns<Fp3>,
    pub q: &'a Columns<Fp3>,
}
impl Polys<'_> {
    fn coeff(&self, c: usize, i: usize) -> Fp3 {
        if c < self.main.len() {
            return Fp3::lift(self.main[c][i]);
        }
        let c = c - self.main.len();
        if c < self.fixed.len() {
            let stride = self.main[0].len() / self.fixed[c].len();
            return if i.is_multiple_of(stride) {
                Fp3::lift(self.fixed[c][i / stride])
            } else {
                Fp3::ZERO
            };
        }
        let c = c - self.fixed.len();
        if c < self.aux.len() {
            self.aux[c][i]
        } else {
            self.q[c - self.aux.len()][i]
        }
    }
    pub fn ood<A: Air>(&self, z: Fp3) -> Vec<Fp3> {
        let n = self.main[0].len();
        let hz = z.mul_base(root(n));
        let w = width::<A>() + self.q.len();
        let mut out = vec![Fp3::ZERO; w + A::NEXT_COLS.len()];
        parallel(&mut out, |j, v| {
            let (col, x) = if j < w {
                (j, z)
            } else {
                (A::NEXT_COLS[j - w], hz)
            };
            *v = (0..n)
                .rev()
                .fold(Fp3::ZERO, |a, i| a * x + self.coeff(col, i));
        });
        out
    }
}
pub struct Deep {
    z: Fp3,
    hz: Fp3,
    weights: Vec<Fp3>,
    at_z: Fp3,
    at_hz: Fp3,
    linear: Fp3,
}
impl Deep {
    pub fn new<A: Air>(t: &mut impl Transcript, n: usize, z: Fp3, ood: &[Fp3]) -> Self {
        t.absorb_fp3_slice(ood);
        let weights = powers(t.squeeze_fp3(), ood.len());
        let w = width::<A>() + A::MAX_DEGREE - 1;
        let mut at_z = Fp3::ZERO;
        let mut at_hz = Fp3::ZERO;
        for (i, (&v, &r)) in ood.iter().zip(&weights).enumerate() {
            if i < w {
                at_z += v * r;
            } else {
                at_hz += v * r;
            }
        }
        Self {
            z,
            hz: z.mul_base(root(n)),
            weights,
            at_z,
            at_hz,
            linear: t.squeeze_fp3(),
        }
    }
    /// Batch coefficients before synthetic division. Only the single
    /// combined DEEP polynomial needs a full-domain transform.
    pub fn codeword<A: Air>(&self, trace: &Polys<'_>, b: usize) -> Vec<Fp3> {
        let n = trace.main[0].len();
        let w = width::<A>() + trace.q.len();
        let mut sums = vec![[Fp3::ZERO; 2]; n];
        parallel(&mut sums, |i, s| {
            for (c, weight) in self.weights[..w].iter().enumerate() {
                s[0] += *weight * trace.coeff(c, i);
            }
            for (j, &c) in A::NEXT_COLS.iter().enumerate() {
                s[1] += self.weights[w + j] * trace.coeff(c, i);
            }
        });
        let mut out = vec![Fp3::ZERO; n * b];
        let (mut a, mut h) = (Fp3::ZERO, Fp3::ZERO);
        for i in (1..n).rev() {
            a = sums[i][0] + self.z * a;
            h = sums[i][1] + self.hz * h;
            out[i] += a + h;
            out[i - 1] = (a + h) * self.linear;
        }
        let mut power = Fp::ONE;
        for x in &mut out[..n] {
            *x = x.mul_base(power);
            power *= W;
        }
        Fft::new(out.len(), false).apply(&mut out);
        out
    }
    pub fn value<A: Air>(&self, x: Fp, row: &[Fp3]) -> Fp3 {
        let x = Fp3::lift(x);
        let mut a = -self.at_z;
        let mut h = -self.at_hz;
        for (&v, &w) in row.iter().zip(&self.weights) {
            a += v * w;
        }
        for (&c, &w) in A::NEXT_COLS.iter().zip(&self.weights[row.len()..]) {
            h += row[c] * w;
        }
        (x + self.linear) * (a * (x - self.z).inv().unwrap() + h * (x - self.hz).inv().unwrap())
    }
}

/// Check an identity whose challenges and openings are bound by an outer AIR.
pub fn check_identity<A: Air>(
    air: &A,
    n: usize,
    public: &[Fp],
    challenges: [Fp3; 2],
    alpha: Fp3,
    z: Fp3,
    ood: &[Fp3],
) -> Result<()> {
    if public.len() != A::PUBLIC_INPUTS_LEN || z.0[2] == Fp::ZERO || !n.is_power_of_two() {
        return Err(Error::Shape);
    }
    Composition {
        air,
        public,
        challenges,
        public_eval: air.public_eval(public, challenges),
        weights: powers(alpha, A::NUM_CONSTRAINTS),
    }
    .check(n, z, ood)
}
