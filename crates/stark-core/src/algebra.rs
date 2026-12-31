use super::*;
use fft::{Fft, coset, horner, parallel, unshift};

fn powers<E: ExtField>(x: E, len: usize) -> Vec<E> {
    core::iter::successors(Some(E::ONE), |&v| Some(v * x))
        .take(len)
        .collect()
}

pub struct Composition<'a, A, E> {
    pub air: &'a A,
    pub public: &'a [Fp],
    pub challenges: [E; 2],
    public_eval: E,
    weights: Vec<E>,
}
impl<'a, E: ExtField, A: Air<E>> Composition<'a, A, E> {
    pub fn new<T: ExtTranscript<E>>(
        air: &'a A,
        public: &'a [Fp],
        challenges: [E; 2],
        t: &mut T,
        aux: Option<T::Digest>,
    ) -> Result<Self> {
        if aux.is_some() != (A::AUX_COLS != 0) {
            return Err(Error::Shape);
        }
        if let Some(d) = aux {
            t.absorb_digest(d);
        }
        let weights = powers(E::squeeze(t), A::NUM_CONSTRAINTS);
        Ok(Self {
            air,
            public,
            challenges,
            public_eval: air.public_eval(public, challenges),
            weights,
        })
    }
    fn eval<F: Scalar>(&self, frame: Frame<'_, F>, weight: impl Fn(F, E) -> E) -> E {
        let mut sum = E::ZERO;
        let mut weights = self.weights.iter();
        self.air.eval_constraints(frame, |v| {
            sum += weight(v, *weights.next().expect("too many constraints"))
        });
        assert!(weights.next().is_none(), "missing constraints");
        sum
    }
    pub fn check(&self, n: usize, z: E, ood: &[E]) -> Result<()> {
        if ood.len() != ood_len_ext::<A, E>() {
            return Err(Error::Shape);
        }
        let (current, rest) = ood.split_at(width::<A, E>());
        let (q, next) = rest.split_at(A::MAX_DEGREE - 1);
        let zn = z.pow(n as u64);
        let c = self.eval(
            Frame {
                x: z,
                current,
                next,
                public: self.public,
                challenges: self.challenges,
                public_eval: self.public_eval,
            },
            |v, w| v * w,
        );
        if c != horner(q, zn) * (zn - E::ONE) {
            return Err(Error::Constraint);
        }
        Ok(())
    }
    /// Evaluate only the nested cosets required by the constraint degree.
    pub fn quotient<const CHECK: bool>(&self, trace: &Polys<'_, E>) -> Result<Columns<E>> {
        let n = trace.main[0].len();
        let m = trace.fixed.first().map_or(n, Vec::len);
        let d = A::MAX_DEGREE.next_power_of_two();
        let fft = Fft::new(n, false);
        let small = Fft::new(m, false);
        let mut q = vec![E::ZERO; n * d];
        let (mut main, mut fixed, mut aux) = (vec![], vec![], vec![]);
        let mut values = vec![E::ZERO; n];
        let mut points = vec![Fp::ONE; n];
        for i in 1..n {
            points[i] = points[i - 1] * root(n);
        }
        // An AIR without auxiliary columns can still supply an extension
        // value. Use the base-field shortcut only when it is representable.
        let base_only = trace.aux.is_empty() && self.public_eval.as_base().is_some();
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
                let mut base_current = Vec::with_capacity(width::<A, E>());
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
                        base_current.extend((0..width::<A, E>()).map(|c| at(c, i)));
                        base_next.clear();
                        base_next.extend(A::NEXT_COLS.iter().map(|&c| at(c, k)));
                        self.eval(
                            Frame {
                                x,
                                current: &base_current,
                                next: &base_next,
                                public: self.public,
                                challenges: [Fp::ZERO; 2],
                                public_eval: self.public_eval.as_base().unwrap(),
                            },
                            |v, w| w.scale(v),
                        )
                    } else {
                        let get = |c: usize, r: usize| {
                            if c < main.len() + fixed.len() {
                                E::lift(at(c, r))
                            } else {
                                aux[c - main.len() - fixed.len()][r]
                            }
                        };
                        ext_current.clear();
                        ext_current.extend((0..width::<A, E>()).map(|c| get(c, i)));
                        ext_next.clear();
                        ext_next.extend(A::NEXT_COLS.iter().map(|&c| get(c, k)));
                        self.eval(
                            Frame {
                                x: E::lift(x),
                                current: &ext_current,
                                next: &ext_next,
                                public: self.public,
                                challenges: self.challenges,
                                public_eval: self.public_eval,
                            },
                            |v, w| v * w,
                        )
                    };
                    *v = sum.scale(inv);
                }
            });
            for (dst, &v) in q[j..].iter_mut().step_by(d).zip(&values) {
                *dst = v;
            }
        }
        Fft::new(n * d, true).apply_threaded(&mut q);
        let bound = (A::MAX_DEGREE - 1) * n;
        if CHECK && q[bound..].iter().any(|&v| v != E::ZERO) {
            return Err(Error::Constraint);
        }
        q.truncate(bound);
        unshift(&mut q, W);
        Ok(q.chunks(n).map(<[_]>::to_vec).collect())
    }
}
pub struct Polys<'a, E> {
    pub main: &'a Columns<Fp>,
    pub fixed: &'a Columns<Fp>,
    pub aux: &'a Columns<E>,
    pub q: &'a Columns<E>,
}
impl<E: ExtField> Polys<'_, E> {
    fn coeff(&self, c: usize, i: usize) -> E {
        if c < self.main.len() {
            return E::lift(self.main[c][i]);
        }
        let c = c - self.main.len();
        if c < self.fixed.len() {
            let stride = self.main[0].len() / self.fixed[c].len();
            return if i.is_multiple_of(stride) {
                E::lift(self.fixed[c][i / stride])
            } else {
                E::ZERO
            };
        }
        let c = c - self.fixed.len();
        if c < self.aux.len() {
            self.aux[c][i]
        } else {
            self.q[c - self.aux.len()][i]
        }
    }
    pub fn ood<A: Air<E>>(&self, z: E) -> Vec<E> {
        let n = self.main[0].len();
        let hz = z.scale(root(n));
        let w = width::<A, E>() + self.q.len();
        let mut out = vec![E::ZERO; w + A::NEXT_COLS.len()];
        parallel(&mut out, |j, v| {
            let (col, x) = if j < w {
                (j, z)
            } else {
                (A::NEXT_COLS[j - w], hz)
            };
            *v = (0..n)
                .rev()
                .fold(E::ZERO, |a, i| a * x + self.coeff(col, i));
        });
        out
    }
}
pub struct Deep<E = Fp3> {
    z: E,
    hz: E,
    weights: Vec<E>,
    at_z: E,
    at_hz: E,
    linear: E,
}
impl<E: ExtField> Deep<E> {
    pub fn new<A: Air<E>>(t: &mut impl ExtTranscript<E>, n: usize, z: E, ood: &[E]) -> Self {
        t.absorb_ext_slice(ood);
        let weights = powers(E::squeeze(t), ood.len());
        let w = width::<A, E>() + A::MAX_DEGREE - 1;
        let mut at_z = E::ZERO;
        let mut at_hz = E::ZERO;
        for (i, (&v, &r)) in ood.iter().zip(&weights).enumerate() {
            if i < w {
                at_z += v * r;
            } else {
                at_hz += v * r;
            }
        }
        Self {
            z,
            hz: z.scale(root(n)),
            weights,
            at_z,
            at_hz,
            linear: E::squeeze(t),
        }
    }
    /// Batch coefficients before synthetic division. Only the single
    /// combined DEEP polynomial needs a full-domain transform.
    pub fn codeword<A: Air<E>>(&self, trace: &Polys<'_, E>, b: usize) -> Vec<E> {
        let n = trace.main[0].len();
        let w = width::<A, E>() + trace.q.len();
        let mut sums = vec![[E::ZERO; 2]; n];
        parallel(&mut sums, |i, s| {
            for (c, weight) in self.weights[..w].iter().enumerate() {
                s[0] += *weight * trace.coeff(c, i);
            }
            for (j, &c) in A::NEXT_COLS.iter().enumerate() {
                s[1] += self.weights[w + j] * trace.coeff(c, i);
            }
        });
        let mut out = vec![E::ZERO; n * b];
        let (mut a, mut h) = (E::ZERO, E::ZERO);
        for i in (1..n).rev() {
            a = sums[i][0] + self.z * a;
            h = sums[i][1] + self.hz * h;
            out[i] += a + h;
            out[i - 1] = (a + h) * self.linear;
        }
        let mut power = Fp::ONE;
        for x in &mut out[..n] {
            *x = x.scale(power);
            power *= W;
        }
        Fft::new(out.len(), false).apply_threaded(&mut out);
        out
    }
    pub fn value<A: Air<E>>(&self, x: Fp, row: &[E]) -> E {
        let x = E::lift(x);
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
pub fn check_identity<A: Air<E>, E: ExtField>(
    air: &A,
    n: usize,
    public: &[Fp],
    challenges: [E; 2],
    alpha: E,
    z: E,
    ood: &[E],
) -> Result<()> {
    if public.len() != A::PUBLIC_INPUTS_LEN || !z.valid_ood() || !n.is_power_of_two() {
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
