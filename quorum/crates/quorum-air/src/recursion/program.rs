//! Compile the child verifier and quorum relation to exact arithmetic.
use super::*;
use core::{
    cell::RefCell,
    ops::{Add, Mul, Sub},
};
use fp3_alu::{
    Inst,
    Op::{self, *},
};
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
    pub(in crate::recursion) fn binary(&mut self, op: Op, a: usize, b: usize) -> usize {
        self.ins(op, a, b, Fp::ZERO)
    }
    pub(in crate::recursion) fn scale(&mut self, a: usize, k: Fp) -> usize {
        self.ins(Scale, a, 0, k)
    }
    pub(in crate::recursion) fn literal(&mut self, k: Fp) -> usize {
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
    pub(in crate::recursion) fn word(&mut self, words: &[usize], i: usize) -> usize {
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
    fn horner_next<A: Air<E>, E: ExtField>(&mut self, rho: usize, q: &Query) -> usize {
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
    fn child_identity<S: ChildSpec<E>, E: ExtField>(&mut self, t: &Inputs) {
        let words: Vec<_> = (0..S::Child::PUBLIC_INPUTS_LEN)
            .map(|i| self.word(&t.public, i))
            .collect();
        let public_eval = if S::HORNER_PUBLIC {
            let lane = self.lane();
            let mut value = self.begin(lane, words[0]);
            for &word in &words[1..] {
                value = self.push(lane, Horner, t.challenges[1], word, Fp::ZERO);
            }
            value
        } else {
            0
        };
        let split = t.ood.len() - S::Child::NEXT_COLS.len();
        let width = split - 8;
        let mut residuals = Vec::new();
        {
            let cell = RefCell::new(&mut *self);
            let reg = |id| Reg(Some(&cell), id, Fp::ZERO);
            let ood: Vec<_> = t.ood.iter().copied().map(reg).collect();
            let current = &ood[..width];
            let next = &ood[split..];
            let challenges = t.challenges.map(reg);
            let emit = |v: Reg<'_>| residuals.push(v.id(&cell));
            S::eval(
                Frame {
                    x: reg(t.z),
                    current,
                    next,
                    public: &[],
                    challenges,
                    public_eval: if S::HORNER_PUBLIC {
                        reg(public_eval)
                    } else {
                        Reg::default()
                    },
                },
                &words.iter().copied().map(reg).collect::<Vec<_>>(),
                emit,
            );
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
    // The sponge exports two triples per rate block. A quartic word
    // spans two triples, starting at offset 0, 1 or 2. Word instructions
    // with k=1 join the consecutive triples instead of extracting a scalar.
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
            .collect()
    }
    pub fn compile<S: ChildSpec<E>, E: ExtField>(t: &mut Inputs) -> Self {
        let mut p = Self::default();
        if E::LIMBS == 4 {
            p.quartics(&mut t.ood, quorum_zk::stark::ood_len_ext::<S::Child, E>());
            p.quartics(&mut t.poly, S::PARAMS.final_len);
            for q in &mut t.queries {
                p.quartics(&mut q.aux, S::Child::AUX_COLS);
                p.quartics(&mut q.quotient, 9);
                for (fold, &(len, _)) in q.fri.iter_mut().zip(&S::OPENINGS[4..]) {
                    p.quartics(&mut fold.group, len / 4);
                }
            }
        }
        p.child_identity::<S, E>(t);
        p.binary(Inv, t.eta, 0);
        let r = t.rho;
        let fixed_start = S::Child::MAIN_COLS;
        let aux_start = fixed_start + S::Child::PREP_COLS;
        let width = aux_start + S::Child::AUX_COLS;
        let split = width + 8;
        let mut powers = vec![p.literal(Fp::ONE)];
        for i in 1..=split {
            powers.push(p.binary(Mul, powers[i - 1], r));
        }
        let at_z = p.horner(r, &t.ood[..split]);
        let at_h = p.horner(r, &t.ood[split..]);
        let hz = p.scale(t.z, root(S::ROWS));
        // Folding maps x to its power by the product of all arities.
        let folded = S::OPENINGS[4..]
            .iter()
            .map(|&(len, _)| (len / E::LIMBS).ilog2() as usize)
            .sum();
        for q in &t.queries {
            let main = p.packed(r, &q.main, fixed_start);
            let fixed = p.packed(r, &q.fixed, S::Child::PREP_COLS);
            let aux = p.horner(r, &q.aux);
            let quotient = p.horner(r, &q.quotient[..8]);
            let l = p.lane();
            p.begin(l, main);
            p.push(l, Mac, fixed, powers[fixed_start], Fp::ZERO);
            p.push(l, Mac, aux, powers[aux_start], Fp::ZERO);
            let current = p.push(l, Mac, quotient, powers[width], Fp::ZERO);
            let shifted = p.horner_next::<S::Child, E>(r, q);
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
            let deep = p.binary(Mul, sum, linear);
            let scaled = p.binary(Mul, t.eta, deep);
            let mut expected = p.binary(Add, q.quotient[8], scaled);
            for (j, f) in q.fri.iter().enumerate() {
                let selected = p.select(
                    f.group.clone(),
                    &q.bits[f.depth..f.depth + f.group.len().ilog2() as usize],
                );
                p.binary(Equal, selected, expected);
                let ratio = p.binary(Mul, t.betas[j], f.inverse);
                expected = p.fold(f.group.clone(), ratio);
            }
            let point = p.pow2(q.x, folded);
            let final_value = p.horner(point, &t.poly);
            p.binary(Equal, expected, final_value);
        }
        p
    }
}

// Constants have no arena until combined with a wire. This lets the generic
// signature evaluator allocate its DAG without global state or thread locals.
pub(super) type Arena<'a> = RefCell<&'a mut Program>;
#[derive(Clone, Copy, Default)]
pub(super) struct Reg<'a>(Option<&'a Arena<'a>>, usize, Fp);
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

use crate::encoding::{TREE_DEPTH, VERSION};
use crate::fold::{Bytes, Port};
#[cfg(test)]
use crate::l1a::QUORUM_START;
use crate::roster::{KEY_ID_TAG, NODE_TAG, OCCUPIED_LEAF_TAG};

/// Quorum rows and arithmetic lanes are sized independently. Port addresses
/// depend only on their fixed row and the child period.
pub fn compile_quorum(
    program: &mut Program,
    steps: &mut [Step],
    t: &Inputs,
    start: usize,
) -> Result<usize> {
    let arena = RefCell::new(program);
    let mut relation = Relation {
        arena: &arena,
        ports: Vec::new(),
        period: steps.len(),
        start,
    };
    relation.compile(&t.public);
    let end = start + relation.ports.len();
    let period = steps.len();
    if end > period - 2 {
        return Err(Error::Parameters);
    }
    for (step, port) in steps[start..end].iter_mut().zip(relation.ports) {
        step.quorum = Some(port);
        step.set(ABS);
        if matches!(port, Port::HashTail(_) | Port::Padding) {
            step.set(CONT);
        }
        if let Port::HashIn(_, tag) = port {
            step.constant = Fp::from(tag);
        }
    }
    steps[period - 2].quorum = Some(Port::End(true));
    steps[period - 2].set(ABS);
    steps[period - 1].quorum = Some(Port::End(false));
    steps[period - 1].set(ABS);
    Ok(end)
}

pub(super) struct Relation<'a> {
    pub(super) arena: &'a Arena<'a>,
    pub(super) ports: Vec<Port>,
    pub(super) period: usize,
    pub(super) start: usize,
}

impl<'a> Relation<'a> {
    pub(super) fn port(&mut self, source: Port) -> [usize; 2] {
        let row = self.start + self.ports.len();
        self.ports.push(source);
        [port(self.period, row, 0), port(self.period, row, 1)]
    }

    pub(super) fn words<const N: usize>(&self, addrs: &[usize; 2]) -> [Reg<'a>; N] {
        core::array::from_fn(|i| self.word(addrs, i))
    }

    pub(super) fn word(&self, addrs: &[usize], i: usize) -> Reg<'a> {
        Reg(
            Some(self.arena),
            self.arena.borrow_mut().word(addrs, i),
            Fp::ZERO,
        )
    }

    pub(super) fn end_words(&self) -> [Reg<'a>; 8] {
        let p = self.period;
        let [a, b, c, d, e, f] = self.words(&[port(p, p - 1, 0), port(p, p - 1, 1)]);
        let [g, h] = self.words(&[port(p, p - 2, 0), port(p, p - 2, 1)]);
        [a, b, c, d, e, f, g, h]
    }

    pub(super) fn read<const N: usize>(&mut self, source: Port) -> [Reg<'a>; N] {
        let addr = self.port(source);
        self.words(&addr)
    }

    pub(super) fn eq(&self, a: Reg<'a>, b: Reg<'a>) {
        let a = a.id(self.arena);
        let b = b.id(self.arena);
        self.arena.borrow_mut().binary(Equal, a, b);
    }

    pub(super) fn same<const N: usize>(&self, a: [Reg<'a>; N], b: [Reg<'a>; N]) {
        for (lhs, rhs) in a.into_iter().zip(b) {
            self.eq(lhs, rhs);
        }
    }

    pub(super) fn boolean(&self, v: Reg<'a>) {
        self.eq(v * (v - constant(1)), constant(0));
    }

    pub(super) fn nonzero(&self, v: Reg<'a>) {
        let v = v.id(self.arena);
        self.arena.borrow_mut().binary(Inv, v, 0);
    }

    fn bytes<const N: usize>(&mut self, source: Bytes) -> [Reg<'a>; N] {
        core::array::from_fn(|i| self.read::<1>(Port::Byte(source, i))[0])
    }

    pub(super) fn bind_w32(&self, words: [Reg<'a>; 6], bytes: &[Reg<'a>; 32]) {
        for (word, limb) in words.into_iter().zip(bytes.chunks(6)) {
            self.eq(word, big_endian(limb));
        }
    }

    // Return the base-field hash and its checked uint32 limbs in increasing
    // integer significance. When hi is all ones, canonicality forces lo to zero.
    pub(super) fn canonical_hash(
        &mut self,
        source: Bytes,
        bytes: &[Reg<'a>; 48],
    ) -> ([Reg<'a>; 6], [Reg<'a>; 12]) {
        let limbs: [Reg<'a>; 12] =
            core::array::from_fn(|i| big_endian(&bytes[(11 - i) * 4..(12 - i) * 4]));
        let inverses = self.read(Port::CanonicalInverses(source));
        self.canonical_limbs(limbs, inverses)
    }

    pub(super) fn canonical_limbs(
        &self,
        limbs: [Reg<'a>; 12],
        inverses: [Reg<'a>; 6],
    ) -> ([Reg<'a>; 6], [Reg<'a>; 12]) {
        let hash = core::array::from_fn(|i| {
            let lo = limbs[10 - 2 * i];
            let hi = limbs[11 - 2 * i];
            self.eq(
                lo * ((constant(u64::from(u32::MAX)) - hi) * inverses[i] - constant(1)),
                constant(0),
            );
            lo + constant(1 << 32) * hi
        });
        (hash, limbs)
    }

    pub(super) fn strict_order(&mut self, active: Reg<'a>, a: [Reg<'a>; 12], b: [Reg<'a>; 12]) {
        let bytes = self.bytes::<48>(Bytes::Difference);
        let low: [Reg<'a>; 6] = self.read(Port::Borrows(false));
        let high: [Reg<'a>; 6] = self.read(Port::Borrows(true));
        self.compare_limbs(active, a, b, &bytes, low.into_iter().chain(high));
    }

    pub(super) fn compare_limbs(
        &self,
        active: Reg<'a>,
        a: [Reg<'a>; 12],
        b: [Reg<'a>; 12],
        bytes: &[Reg<'a>; 48],
        borrows: impl Iterator<Item = Reg<'a>>,
    ) {
        let mut borrow = constant(1);
        for (i, next_borrow) in borrows.enumerate() {
            self.boolean(next_borrow);
            let d = little_endian(&bytes[4 * i..4 * i + 4]);
            self.eq(b[i] - a[i] - borrow, d - constant(1 << 32) * next_borrow);
            borrow = next_borrow;
        }
        self.eq(active * borrow, constant(0));
    }

    fn policy(&mut self, words: [Reg<'a>; 6]) -> Reg<'a> {
        let p = self.bytes::<32>(Bytes::Policy);
        self.bind_w32(words, &p);
        let mode = p[1];
        self.boolean(mode);
        self.eq(p[0], constant(u64::from(VERSION)));
        self.eq(p[2], constant(TREE_DEPTH as u64));
        for &reserved in p[4..8].iter().chain(&p[20..]) {
            self.eq(reserved, constant(0));
        }
        let capacity = p[3];
        self.eq(
            (capacity - constant(16)) * (capacity - constant(64)) * (capacity - constant(128)),
            constant(0),
        );
        let threshold = big_endian(&p[8..12]);
        self.nonzero(threshold);
        let [hi_inverse, lo_inverse] = self.read(Port::EpochInverses);
        self.eq(
            big_endian(&p[12..16]) * hi_inverse + big_endian(&p[16..20]) * lo_inverse,
            constant(1),
        );
        let slack = self.bytes::<4>(Bytes::ThresholdSlack);
        self.eq(
            little_endian(&slack),
            (constant(1) - mode) * (capacity - threshold),
        );
        mode
    }

    fn hash(
        &mut self,
        job: usize,
        tag: u32,
        input: [Reg<'a>; 6],
        tail: [Reg<'a>; 6],
    ) -> [Reg<'a>; 6] {
        let initial = self.read(Port::HashIn(job, tag));
        self.same(initial, input);
        let continuation = self.read(Port::HashTail(job));
        self.same(continuation, tail);
        if tag == NODE_TAG {
            let padding = self.read(Port::Padding);
            self.same(
                padding,
                [
                    constant(1),
                    constant(0),
                    constant(0),
                    constant(0),
                    constant(0),
                    constant(0),
                ],
            );
        }
        self.read(Port::HashOut(job))
    }

    fn compile(&mut self, child: &[usize]) {
        let [root_hash, digest, policy, summary, middle, tail]: [[Reg<'a>; 6]; 6] =
            core::array::from_fn(|i| self.read(Port::Outer(i)));
        let minimum = [
            summary[2], summary[3], summary[4], summary[5], middle[0], middle[1],
        ];
        let maximum = [middle[2], middle[3], middle[4], middle[5], tail[0], tail[1]];
        let [packed, total_weight, a, b, c, d] = self.read(Port::Carry(false));
        let [e, f] = self.read(Port::Carry(true));
        let last = [a, b, c, d, e, f];
        let [slot_index] = self.read(Port::Index);
        let [active, weight, path_index, closed] = self.read(Port::Approval);
        let [count] = self.bytes(Bytes::Count);
        let one = constant(1);
        let zero = constant(0);
        self.boolean(active);
        self.boolean(closed);
        self.eq(packed, count + constant(256) * closed);
        self.eq(closed * active, zero);
        self.eq((one - active) * weight, zero);
        let weight_bytes = self.bytes::<4>(Bytes::Weight);
        self.eq(weight, little_endian(&weight_bytes));
        self.nonzero(weight + one - active);
        let mode = self.policy(policy);
        self.eq((one - mode) * (weight - active), zero);

        let digest_bytes = self.bytes::<32>(Bytes::Digest);
        self.bind_w32(digest, &digest_bytes);
        for (i, word) in digest.into_iter().enumerate() {
            self.eq(active * (self.word(child, 6 + i) - word), zero);
        }
        let pk = core::array::from_fn(|i| self.word(child, i));
        let id = self.hash(0, KEY_ID_TAG, pk, [one, zero, zero, zero, zero, zero]);
        let leaf = self.hash(
            1,
            OCCUPIED_LEAF_TAG,
            id,
            [weight, one, zero, zero, zero, zero],
        );

        let low: [Reg<'a>; 6] = self.read(Port::Directions(false));
        let [high] = self.read(Port::Directions(true));
        let mut current = leaf;
        let mut index = zero;
        for (i, direction) in low.into_iter().chain([high]).enumerate() {
            self.boolean(direction);
            index = index + constant(1 << i) * direction;
            let sibling: [Reg<'a>; 6] = self.read(Port::Sibling(i));
            let left: [Reg<'a>; 6] =
                core::array::from_fn(|j| current[j] + direction * (sibling[j] - current[j]));
            let right: [Reg<'a>; 6] = core::array::from_fn(|j| current[j] + sibling[j] - left[j]);
            current = self.hash(2 + i, NODE_TAG, left, right);
        }
        self.eq(index, path_index);
        self.same(
            core::array::from_fn(|i| active * (current[i] - root_hash[i])),
            [zero; 6],
        );

        let logical_id = id.map(|word| active * word);
        let id_bytes = self.bytes::<48>(Bytes::Id);
        let (encoded_id, b) = self.canonical_hash(Bytes::Id, &id_bytes);
        self.same(logical_id, encoded_id);
        let last_bytes = self.bytes::<48>(Bytes::Previous);
        let (encoded_last, a) = self.canonical_hash(Bytes::Previous, &last_bytes);
        self.same(last, encoded_last);
        self.strict_order(active, a, b);

        let next_count = count + active;
        let next_weight = total_weight + weight;
        let next_id: [Reg<'a>; 6] =
            core::array::from_fn(|i| logical_id[i] + (one - active) * last[i]);
        let next_closed = one - active + active * closed;
        let end = self.end_words();
        self.eq(end[0], next_count + constant(256) * next_closed);
        self.eq(end[1], next_weight);
        for i in 0..6 {
            self.eq(end[i + 2], next_id[i]);
        }

        // These polynomials vanish on every other slot index.
        let first = (slot_index - one) * (slot_index - constant(2)) * (slot_index - constant(3));
        let final_slot = slot_index * (slot_index - one) * (slot_index - constant(2));
        for i in 0..6 {
            self.eq(first * (minimum[i] - logical_id[i]), zero);
            self.eq(final_slot * (maximum[i] - next_id[i]), zero);
        }
        self.eq(final_slot * (summary[0] - next_count), zero);
        self.eq(final_slot * (summary[1] - next_weight), zero);
        for word in &tail[2..] {
            self.eq(*word, zero);
        }
    }
}

pub(super) fn constant<'a>(x: u64) -> Reg<'a> {
    Reg::lift(fp(x))
}

pub(super) fn big_endian<'a>(bytes: &[Reg<'a>]) -> Reg<'a> {
    bytes
        .iter()
        .fold(constant(0), |value, &byte| value * constant(256) + byte)
}

pub(super) fn little_endian<'a>(bytes: &[Reg<'a>]) -> Reg<'a> {
    bytes
        .iter()
        .rev()
        .fold(constant(0), |value, &byte| value * constant(256) + byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn execute_checks(program: &Program, ports: &[Port], values: impl Fn(Port) -> [Fp; 6]) -> bool {
        let mut memory = vec![Fp3::ZERO; 4 * PERIOD + 1];
        for (i, &source) in ports.iter().enumerate() {
            let block = values(source);
            for (j, words) in block.as_chunks::<3>().0.iter().enumerate() {
                memory[port(PERIOD, QUORUM_START + i, j)] = Fp3(*words);
            }
        }
        let mut accumulators = [Fp3::ZERO; 2];
        for &id in &program.order {
            let lane = (id - 1) % 2;
            let inst = program.lanes[lane][(id - 1) / 2];
            let (a, b) = (memory[inst.a], memory[inst.b]);
            if inst.op == Equal && a != b {
                return false;
            }
            memory[id] = inst.execute(a, b, accumulators[lane]);
            if !inst.keep() {
                accumulators[lane] = memory[id];
            }
        }
        true
    }

    #[test]
    pub(super) fn strict_order_borrow_across_equal_high_limbs() {
        let a = [u32::MAX, 0, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0];
        let b = [0, 1, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0];
        for (a, b, expected) in [(a, b, true), (b, a, false), (b, b, false)] {
            let mut program = Program::default();
            let ports = {
                let arena = RefCell::new(&mut program);
                let mut relation = Relation {
                    arena: &arena,
                    ports: Vec::new(),
                    period: PERIOD,
                    start: QUORUM_START,
                };
                relation.strict_order(
                    constant(1),
                    a.map(|v| constant(v.into())),
                    b.map(|v| constant(v.into())),
                );
                relation.ports
            };
            let mut borrow = 1;
            let mut differences = [0; 48];
            let borrows: [Fp; 12] = core::array::from_fn(|i| {
                let difference = i64::from(b[i]) - i64::from(a[i]) - borrow;
                borrow = i64::from(difference < 0);
                differences[4 * i..4 * i + 4].copy_from_slice(&(difference as u32).to_le_bytes());
                fp(borrow as u64)
            });
            assert_eq!(
                execute_checks(&program, &ports, |p| match p {
                    Port::Byte(Bytes::Difference, i) => [
                        fp(u64::from(differences[i])),
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO
                    ],
                    Port::Borrows(false) => borrows[..6].try_into().unwrap(),
                    Port::Borrows(true) => borrows[6..].try_into().unwrap(),
                    _ => unreachable!(),
                }),
                expected
            );
        }
    }

    #[test]
    fn key_id_word_rejects_modulus_alias() {
        for x in [
            0,
            pq_field::P - 2,
            pq_field::P - 1,
            pq_field::P,
            pq_field::P + 1,
        ] {
            let mut program = Program::default();
            let ports = {
                let arena = RefCell::new(&mut program);
                let mut relation = Relation {
                    arena: &arena,
                    ports: Vec::new(),
                    period: PERIOD,
                    start: QUORUM_START,
                };
                let bytes = relation.bytes::<48>(Bytes::Id);
                let (hash, _) = relation.canonical_hash(Bytes::Id, &bytes);
                let reduced = Fp::from_u128_reduced(u128::from(x));
                relation.same(
                    hash,
                    [
                        Reg::lift(reduced),
                        constant(0),
                        constant(0),
                        constant(0),
                        constant(0),
                        constant(0),
                    ],
                );
                relation.ports
            };
            let mut bytes = [0; 48];
            bytes[..8].copy_from_slice(&x.to_be_bytes());
            let high_inverse = fp(u64::from(u32::MAX) - (x >> 32))
                .inv()
                .unwrap_or_default();
            let max_inverse = fp(u64::from(u32::MAX)).inv().unwrap();
            assert_eq!(
                execute_checks(&program, &ports, |p| match p {
                    Port::Byte(Bytes::Id, i) => [
                        fp(u64::from(bytes[i])),
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO
                    ],
                    Port::CanonicalInverses(Bytes::Id) => [
                        high_inverse,
                        max_inverse,
                        max_inverse,
                        max_inverse,
                        Fp::ZERO,
                        Fp::ZERO
                    ],
                    _ => unreachable!(),
                }),
                x < pq_field::P
            );
        }
    }
}
