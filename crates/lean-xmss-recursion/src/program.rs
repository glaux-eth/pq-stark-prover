//! Compile the child AIR identity, DEEP openings, and FRI folds to a 2-lane `Fp4` program.

use crate::{
    CAPACITY,
    engine::{Engine, L1_FIXED_WIDTH, L1Spec, Spec},
    fp,
    fp4_alu::{
        Inst,
        Op::{self, *},
    },
    schedule::{Inputs, Query},
};
use air::Field;
use core::{
    cell::RefCell,
    ops::{Add, Mul, Sub},
};
use pq_field::{Fp, Fp4};
use pq_hash::poseidon2_w12::Digest;
use stark_core::{Air, Frame, ood_len_ext, root};
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Program {
    pub lanes: [Vec<Inst>; 2],
    pub order: Vec<usize>,
    cache: BTreeMap<(Op, usize, usize, u64), usize>,
}

impl Program {
    fn lane(&self) -> usize {
        usize::from(self.lanes[1].len() < self.lanes[0].len())
    }

    fn push(&mut self, l: usize, op: Op, a: usize, b: usize, k: Fp) -> usize {
        let id = 2 * self.lanes[l].len() + l + 1;
        self.lanes[l].push(Inst { op, a, b, k });
        self.order.push(id);
        id
    }

    fn ins(&mut self, op: Op, a: usize, b: usize, k: Fp) -> usize {
        let key = (op, a, b, k.as_u64());
        if let Some(&v) = self.cache.get(&key) {
            return v;
        }
        let v = self.push(self.lane(), op, a, b, k);
        self.cache.insert(key, v);
        v
    }

    fn binary(&mut self, op: Op, a: usize, b: usize) -> usize {
        self.ins(op, a, b, Fp::ZERO)
    }

    fn scale(&mut self, a: usize, k: Fp) -> usize {
        self.ins(Scale, a, 0, k)
    }

    fn literal(&mut self, k: Fp) -> usize {
        self.ins(Literal, 0, 0, k)
    }

    fn begin(&mut self, l: usize, a: usize) -> usize {
        self.push(l, Scale, a, 0, Fp::ONE)
    }

    fn horner(&mut self, x: usize, coeff: &[usize]) -> usize {
        let l = self.lane();
        let mut v = self.begin(l, *coeff.last().unwrap());
        for &c in coeff.iter().rev().skip(1) {
            v = self.push(l, Horner, x, c, Fp::ZERO);
        }
        v
    }

    fn word(&mut self, words: &[usize], i: usize) -> usize {
        self.binary([Word0, Word1, Word2][i % 3], words[i / 3], 0)
    }

    fn packed(&mut self, rho: usize, words: &[usize], len: usize) -> usize {
        assert_eq!(words.len(), len.div_ceil(3));
        let l = self.lane();
        let mut v = self.push(l, Literal, 0, 0, Fp::ZERO);
        for (i, &w) in words.iter().rev().enumerate() {
            v = match (i, len % 3) {
                (0, 1) => self.push(l, Word0, w, 0, Fp::ZERO),
                (0, 2) => self.push(l, Pack2, w, rho, Fp::ZERO),
                _ => self.push(l, Pack3, w, rho, Fp::ZERO),
            };
        }
        v
    }

    fn horner_next<A: Air<Fp4>>(&mut self, rho: usize, q: &Query) -> usize {
        let mut cols = A::NEXT_COLS;
        let mut terms = Vec::new();
        while let Some((&i, tail)) = cols.split_first() {
            if i >= A::MAIN_COLS + A::PREP_COLS {
                terms.push((Horner, rho, q.aux[i - A::MAIN_COLS - A::PREP_COLS]));
            } else if tail.len() > 2 && i.is_multiple_of(3) && tail.starts_with(&[i + 1, i + 2]) {
                terms.push((Pack3, q.main[i / 3], rho));
                cols = &tail[2..];
                continue;
            } else {
                terms.push((Horner, rho, self.word(&q.main, i)));
            }
            cols = tail;
        }
        let l = self.lane();
        let (op, _, last) = terms.pop().unwrap();
        assert_eq!(op, Horner);
        let mut v = self.begin(l, last);
        for (op, a, b) in terms.into_iter().rev() {
            v = self.push(l, op, a, b, Fp::ZERO);
        }
        v
    }

    fn pow2(&mut self, mut a: usize, n: usize) -> usize {
        for _ in 0..n {
            a = self.binary(Mul, a, a);
        }
        a
    }

    fn quartics(&mut self, words: &mut Vec<usize>, len: usize) {
        *words = (0..len)
            .map(|i| {
                let j = 4 * i / 3;
                self.ins(
                    [Word0, Word1, Word2][i % 3],
                    words[j],
                    words[j + 1],
                    Fp::ONE,
                )
            })
            .collect();
    }

    fn child_identity<S: Spec>(&mut self, t: &Inputs, grandchild: Option<(Digest, Digest)>) {
        let words: Vec<_> = (0..S::Child::PUBLIC_INPUTS_LEN)
            .map(|i| self.word(&t.public, i))
            .collect();
        let public_eval = if S::AUX {
            let l = self.lane();
            let mut v = self.begin(l, words[0]);
            for &w in &words[1..] {
                v = self.push(l, Horner, t.challenges[1], w, Fp::ZERO);
            }
            v
        } else {
            0
        };
        let quot_cols = S::Child::MAX_DEGREE - 1;
        let split = t.ood.len() - S::Child::NEXT_COLS.len();
        let width = split - quot_cols;
        let mut residuals = Vec::new();
        {
            let cell = RefCell::new(&mut *self);
            let reg = |id| Reg(Some(&cell), id, Fp::ZERO);
            let ood: Vec<_> = t.ood.iter().copied().map(reg).collect();
            let current = &ood[..width];
            let next = &ood[split..];
            let challenges = t.challenges.map(reg);
            let emit = |v: Reg<'_>| residuals.push(v.id(&cell));
            if !S::AUX {
                let public = core::array::from_fn(|i| reg(words[i]));
                lean_xmss_air::eval_symbolic(current, next, &public, emit);
            } else {
                let (l0_vk, l0_root) =
                    grandchild.expect("L2 child_identity requires L0 vk and fixed root");
                Engine::<CAPACITY, L1_FIXED_WIDTH, L1Spec>::evaluate(
                    &l0_vk,
                    &l0_root,
                    Frame {
                        x: reg(t.z),
                        current,
                        next,
                        public: &[],
                        challenges,
                        public_eval: reg(public_eval),
                    },
                    emit,
                );
            }
        }
        assert_eq!(residuals.len(), S::Child::NUM_CONSTRAINTS);
        let composition = self.horner(t.alpha, &residuals);
        let zn = self.pow2(t.z, S::ROWS.ilog2() as usize);
        let q = self.horner(zn, &t.ood[width..split]);
        let one = self.literal(Fp::ONE);
        let van = self.binary(Sub, zn, one);
        let rhs = self.binary(Mul, q, van);
        self.binary(Equal, composition, rhs);
    }

    fn fold(&mut self, mut values: Vec<usize>, mut ratio: usize) -> usize {
        let arity = values.len();
        while values.len() > 1 {
            let n = values.len();
            let l = self.lane();
            self.begin(l, ratio);
            for i in 0..n / 2 {
                values[i] = self.push(
                    l,
                    Butterfly,
                    values[i],
                    values[i + n / 2],
                    root(n).inv().unwrap().pow(i as u64),
                );
            }
            values.truncate(n / 2);
            if n > 2 {
                ratio = self.binary(Mul, ratio, ratio);
            }
        }
        self.scale(values[0], fp(arity as u64).inv().unwrap())
    }

    fn select(&mut self, mut values: Vec<usize>, bits: &[usize]) -> usize {
        for &bit in bits {
            let l = self.lane();
            self.begin(l, bit);
            for i in 0..values.len() / 2 {
                values[i] = self.push(l, Mux, values[2 * i], values[2 * i + 1], Fp::ZERO);
            }
            values.truncate(values.len() / 2);
        }
        values[0]
    }

    pub fn compile<S: Spec>(t: &mut Inputs, grandchild: Option<(Digest, Digest)>) -> Self {
        let mut p = Self::default();
        let quot_cols = S::Child::MAX_DEGREE - 1;
        let fri_start = 3 + usize::from(S::AUX);

        p.quartics(&mut t.ood, ood_len_ext::<S::Child, Fp4>());
        p.quartics(&mut t.poly, S::PARAMS.final_len);
        for q in &mut t.queries {
            if S::AUX {
                p.quartics(&mut q.aux, S::Child::AUX_COLS);
            }
            p.quartics(&mut q.quotient, quot_cols);
            for (fold, &(len, _)) in q.fri.iter_mut().zip(&S::OPENINGS[fri_start..]) {
                p.quartics(&mut fold.group, len / 4);
            }
        }

        p.child_identity::<S>(t, grandchild);

        let r = t.rho;
        let fixed_start = S::Child::MAIN_COLS;
        let aux_start = fixed_start + S::Child::PREP_COLS;
        let width = aux_start + S::Child::AUX_COLS;
        let split = width + quot_cols;
        let mut powers = vec![p.literal(Fp::ONE)];
        for i in 1..=split {
            powers.push(p.binary(Mul, powers[i - 1], r));
        }
        let at_z = p.horner(r, &t.ood[..split]);
        let at_h = p.horner(r, &t.ood[split..]);
        let hz = p.scale(t.z, root(S::ROWS));

        for q in &t.queries {
            let main = p.packed(r, &q.main, fixed_start);
            let fixed = p.packed(r, &q.fixed, S::Child::PREP_COLS);
            let aux = S::AUX.then(|| p.horner(r, &q.aux));
            let quotient = p.horner(r, &q.quotient);
            let l = p.lane();
            p.begin(l, main);
            p.push(l, Mac, fixed, powers[fixed_start], Fp::ZERO);
            if let Some(aux) = aux {
                p.push(l, Mac, aux, powers[aux_start], Fp::ZERO);
            }
            let current = p.push(l, Mac, quotient, powers[width], Fp::ZERO);
            let shifted = p.horner_next::<S::Child>(r, q);
            let eval = |p: &mut Self, row, at, z| {
                let d = p.binary(Sub, q.x, z);
                let inv = p.binary(Inv, d, 0);
                let diff = p.binary(Sub, row, at);
                p.binary(Mul, diff, inv)
            };
            let a = eval(&mut p, current, at_z, t.z);
            let h = eval(&mut p, shifted, at_h, hz);
            let l = p.lane();
            p.begin(l, a);
            let sum = p.push(l, Mac, h, powers[split], Fp::ZERO);
            let linear = p.binary(Add, q.x, t.linear);
            let mut expected = p.binary(Mul, sum, linear);
            for (j, f) in q.fri.iter().enumerate() {
                let selected = p.select(
                    f.group.clone(),
                    &q.bits[f.depth..f.depth + f.group.len().ilog2() as usize],
                );
                p.binary(Equal, selected, expected);
                let ratio = p.binary(Mul, t.betas[j], f.inverse);
                expected = p.fold(f.group.clone(), ratio);
            }
            let point = p.pow2(q.x, (S::ROWS / S::PARAMS.final_len).ilog2() as usize);
            let final_value = p.horner(point, &t.poly);
            p.binary(Equal, expected, final_value);
        }
        assert!(
            p.lanes.iter().all(|l| l.len() < S::PERIOD),
            "ALU lane lengths ({}, {}) must be < period {}",
            p.lanes[0].len(),
            p.lanes[1].len(),
            S::PERIOD
        );
        p
    }
}

type Arena<'a> = RefCell<&'a mut Program>;

#[derive(Clone, Copy, Default)]
struct Reg<'a>(Option<&'a Arena<'a>>, usize, Fp);

impl Field for Reg<'_> {
    fn lift(x: Fp) -> Self {
        Self(None, 0, x)
    }
}

impl<'a> Reg<'a> {
    fn id(self, c: &Arena<'_>) -> usize {
        if self.0.is_some() {
            self.1
        } else {
            c.borrow_mut().literal(self.2)
        }
    }

    fn bin(self, b: Self, op: Op, f: impl FnOnce(Fp, Fp) -> Fp) -> Self {
        let Some(c) = self.0.or(b.0) else {
            return Self::lift(f(self.2, b.2));
        };
        let x = self.id(c);
        let y = b.id(c);
        let id = c.borrow_mut().binary(op, x, y);
        Self(Some(c), id, Fp::ZERO)
    }
}

impl Add for Reg<'_> {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        self.bin(b, Add, |a, b| a + b)
    }
}

impl Sub for Reg<'_> {
    type Output = Self;
    fn sub(self, b: Self) -> Self {
        self.bin(b, Sub, |a, b| a - b)
    }
}

impl Mul for Reg<'_> {
    type Output = Self;
    fn mul(self, b: Self) -> Self {
        self.bin(b, Mul, |a, b| a * b)
    }
}
