//! Compile the signature identity and query checks to a straight-line program.
use super::*;
use alloc::collections::BTreeMap;
use core::{
    cell::RefCell,
    ops::{Add, Mul, Sub},
};
use fp3_alu::{
    Inst,
    Op::{self, *},
};
use slh_air::SlhAir;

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
    // Memory is single-assignment. Addresses 1..=2*period are instruction
    // results in row order, followed by two bridge words per row. The
    // evaluation order can differ from row order because reads use LogUp.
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

    // Extract every scalar before starting the accumulator. An intervening
    // Word instruction would overwrite the preceding partial polynomial.
    fn horner_next<A: Air>(&mut self, rho: usize, q: &Query) -> usize {
        let mut cols = A::NEXT_COLS;
        let mut terms = Vec::new();
        while let Some((&i, tail)) = cols.split_first() {
            if i >= A::MAIN_COLS + A::PREP_COLS {
                terms.push((Horner, rho, q.aux[i - A::MAIN_COLS - A::PREP_COLS]));
            } else if i.is_multiple_of(3) && tail.starts_with(&[i + 1, i + 2]) {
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
    fn signature(&mut self, t: &Inputs) {
        let y = self.pow2(t.z, 13);
        let rc = air::RoundConstants::default();
        let constants: [usize; 9] = core::array::from_fn(|i| {
            let coeff = if i == 8 {
                &rc.partial[..]
            } else {
                &rc.full[i][..]
            };
            let words: Vec<_> = coeff.iter().map(|&x| self.literal(x)).collect();
            self.horner(y, &words)
        });
        let mut public = [0; 12];
        let zero = self.literal(Fp::ZERO);
        for (j, chunk) in t.public.as_chunks::<4>().0.iter().enumerate() {
            let power = self.scale(t.z, root(4).inv().unwrap().pow(j as u64));
            let weight = self.literal(fp(4).inv().unwrap());
            let mut w = weight;
            let mut x = power;
            for _ in 0..2 {
                let one = self.literal(Fp::ONE);
                let term = self.binary(Add, one, x);
                w = self.binary(Mul, w, term);
                x = self.binary(Mul, x, x);
            }
            for i in 0..12 {
                let v = self.binary([Word0, Word1, Word2][i % 3], chunk[i / 3], 0);
                let term = self.binary(Mul, v, w);
                public[i] = self.binary(Add, if j == 0 { zero } else { public[i] }, term);
            }
        }
        let mut residuals = Vec::new();
        {
            let cell = RefCell::new(&mut *self);
            let reg = |id| Reg(Some(&cell), id, Fp::ZERO);
            air::evaluate(
                &core::array::from_fn(|i| reg(t.ood[i])),
                &core::array::from_fn(|i| reg(t.ood[107 + i])),
                &core::array::from_fn(|i| reg(t.ood[62 + i])),
                &constants.map(reg),
                &public.map(reg),
                |v| residuals.push(v.id(&cell)),
            );
        }
        assert_eq!(residuals.len(), SigAir::<4>::NUM_CONSTRAINTS);
        let composition = self.horner(t.alpha, &residuals);
        let zn = self.pow2(y, 5);
        let q = self.horner(zn, &t.ood[100..107]);
        let one = self.literal(Fp::ONE);
        let van = self.binary(Sub, zn, one);
        let rhs = self.binary(Mul, q, van);
        self.binary(Equal, composition, rhs);
    }
    fn slh_identity<S: Spec>(&mut self, t: &Inputs) {
        const {
            assert!(SlhAir::PUBLIC_INPUTS_LEN != RecSlhAir::PUBLIC_INPUTS_LEN);
            assert!(
                S::Child::PUBLIC_INPUTS_LEN == SlhAir::PUBLIC_INPUTS_LEN
                    || S::Child::PUBLIC_INPUTS_LEN == RecSlhAir::PUBLIC_INPUTS_LEN
            );
        }
        let is_l0 = S::Child::PUBLIC_INPUTS_LEN == SlhAir::PUBLIC_INPUTS_LEN;
        let words: Vec<_> = (0..S::Child::PUBLIC_INPUTS_LEN)
            .map(|i| self.word(&t.public, i))
            .collect();
        // Public evaluation takes the first word as the leading coefficient.
        let public_eval = if is_l0 {
            0
        } else {
            let l = self.lane();
            let mut v = self.begin(l, words[0]);
            for &w in &words[1..] {
                v = self.push(l, Horner, t.challenges[1], w, Fp::ZERO);
            }
            v
        };
        let split = t.ood.len() - S::Child::NEXT_COLS.len();
        let width = split - 7;
        let mut residuals = Vec::new();
        {
            let cell = RefCell::new(&mut *self);
            let reg = |id| Reg(Some(&cell), id, Fp::ZERO);
            let ood: Vec<_> = t.ood.iter().copied().map(reg).collect();
            let current = &ood[..width];
            let next = &ood[split..];
            let challenges = t.challenges.map(reg);
            let emit = |v: Reg<'_>| residuals.push(v.id(&cell));
            if is_l0 {
                let public = core::array::from_fn(|i| reg(words[i]));
                slh_air::constraints::eval_symbolic(current, next, &public, challenges, emit);
            } else {
                RecSlhAir::evaluate(
                    &slh_air::VK_DIGEST_SLH_L0,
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
    // Split f(t) and f(-t) into even and odd parts. Each stage squares
    // beta/x and halves the group. Delay all factors of 1/2 to the end.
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
    // Use the authenticated index bits from low to high. Each
    // layer of the binary selection tree shares its bit in the accumulator.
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
    pub fn compile<S: Spec>(t: &Inputs) -> Self {
        let mut p = Self::default();
        if S::AUX {
            p.slh_identity::<S>(t)
        } else {
            p.signature(t)
        }
        let r = t.rho;
        let fixed_start = S::Child::MAIN_COLS;
        let aux_start = fixed_start + S::Child::PREP_COLS;
        let width = aux_start + S::Child::AUX_COLS;
        let split = width + 7;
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
            let shifted = if S::AUX {
                p.horner_next::<S::Child>(r, q)
            } else {
                main
            };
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
            "lane lengths {} {}",
            p.lanes[0].len(),
            p.lanes[1].len()
        );
        p
    }
}

// Constants have no arena until combined with a wire. This lets the generic
// signature evaluator allocate its DAG without global state or thread locals.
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

#[test]
fn base_leaf_packing_preserves_partial_words() {
    // Set unused limbs to nonzero values to detect padding consumed as data.
    let mut memory = [Fp3::ZERO; 16];
    memory[10] = Fp3([fp(11), fp(17), fp(23)]);
    memory[11] = Fp3([fp(1), fp(2), fp(3)]);
    memory[12] = Fp3([fp(4), fp(5), fp(6)]);
    for len in 1usize..=6 {
        let mut p = Program::default();
        let out = p.packed(10, &[11, 12][..len.div_ceil(3)], len);
        let mut acc = Fp3::ONE;
        for id in p.order {
            let ins = p.lanes[(id - 1) % 2][(id - 1) / 2];
            acc = ins.execute(memory[ins.a], memory[ins.b], acc);
            memory[id] = acc;
        }
        let expected = (1..=len).rev().fold(Fp3::ZERO, |a, i| {
            a * memory[10] + Fp3::from_base(fp(i as u64))
        });
        assert_eq!(memory[out], expected);
    }
}
