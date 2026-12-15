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
    // Memory is single-assignment. Addresses 1..=16384 are instruction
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
    fn packed(&mut self, rho: usize, words: &[usize]) -> usize {
        let l = self.lane();
        self.push(l, Literal, 0, 0, Fp::ZERO);
        let mut v = 0;
        for (i, &w) in words.iter().rev().enumerate() {
            v = self.push(l, if i == 0 { Pack2 } else { Pack3 }, w, rho, Fp::ZERO);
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
    // Split f(t) and f(-t) into even and odd parts. Each stage squares
    // beta/x and halves the group. Delay all three factors of 1/2 to the end.
    fn fold(&mut self, mut values: Vec<usize>, mut ratio: usize) -> usize {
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
        self.scale(values[0], fp(8).inv().unwrap())
    }
    // Use the three authenticated index bits from low to high. Each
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
    pub fn compile(t: &Inputs) -> Self {
        let mut p = Self::default();
        p.signature(t);
        let r = t.rho;
        let mut powers = vec![p.literal(Fp::ONE)];
        for i in 1..=107 {
            powers.push(p.binary(Mul, powers[i - 1], r));
        }
        // OOD order is main (62), fixed (38), quotient (7), next (62).
        // Both openings use the same main row. Restore the next weights
        // with a single multiplication by rho^107 after division.
        let at_z = p.horner(r, &t.ood[..107]);
        let at_h = p.horner(r, &t.ood[107..]);
        let hz = p.scale(t.z, root(1 << 18));
        for q in &t.queries {
            let main = p.packed(r, &q.main);
            let fixed = p.packed(r, &q.fixed);
            let quotient = p.horner(r, &q.quotient);
            let l = p.lane();
            p.begin(l, main);
            p.push(l, Mac, fixed, powers[62], Fp::ZERO);
            let current = p.push(l, Mac, quotient, powers[100], Fp::ZERO);
            let eval = |p: &mut Self, row, at, z| {
                let d = p.binary(Sub, q.x, z);
                let inv = p.binary(Inv, d, 0);
                let diff = p.binary(Sub, row, at);
                p.binary(Mul, diff, inv)
            };
            let a = eval(&mut p, current, at_z, t.z);
            let h = eval(&mut p, main, at_h, hz);
            let l = p.lane();
            p.begin(l, a);
            let sum = p.push(l, Mac, h, powers[107], Fp::ZERO);
            let linear = p.binary(Add, q.x, t.linear);
            let mut expected = p.binary(Mul, sum, linear);
            for (j, f) in q.fri.iter().enumerate() {
                let selected = p.select(f.group.clone(), &q.bits[f.depth..f.depth + 3]);
                p.binary(Equal, selected, expected);
                let ratio = p.binary(Mul, t.betas[j], f.inverse);
                expected = p.fold(f.group.clone(), ratio);
            }
            let point = p.pow2(q.x, 12);
            let final_value = p.horner(point, &t.poly);
            p.binary(Equal, expected, final_value);
        }
        assert!(
            p.lanes.iter().all(|l| l.len() < PERIOD),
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
