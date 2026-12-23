use super::*;
use crate::encoding::Word;
use crate::fold::{Port, Slot, Statement};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplayError {
    Sampling,
    Proof(Error),
}

impl From<Error> for ReplayError {
    fn from(error: Error) -> Self {
        Self::Proof(error)
    }
}

fn opening<E: ExtField>(
    p: &SlhProof<E>,
    q: usize,
    t: usize,
) -> &quorum_zk::stark::Opening<Poseidon2W12> {
    let query = &p.queries[q];
    match t {
        0 => &query.main,
        1 => query.fixed.as_ref().unwrap(),
        2 => query.aux.as_ref().unwrap(),
        _ => match t - 3 {
            0 => &query.quotient,
            j => &query.fri[j - 1],
        },
    }
}
fn check_shape<S: ChildSpec<E>, E: ExtField>(p: &SlhProof<E>) -> Result<()> {
    if p.aux.is_none()
        || p.ood.len() != quorum_zk::stark::ood_len_ext::<S::Child, E>()
        || p.fri.len() != S::OPENINGS.len() - 4
        || p.final_poly.len() != S::PARAMS.final_len
        || p.queries.len() != S::PARAMS.queries
    {
        return Err(Error::Shape);
    }
    for (j, q) in p.queries.iter().enumerate() {
        if q.aux.is_none() || q.fixed.is_none() || q.fri.len() != S::OPENINGS.len() - 4 {
            return Err(Error::Shape);
        }
        for (t, (len, depth)) in S::OPENINGS.iter().copied().enumerate() {
            let o = opening(p, j, t);
            if o.row.len() != len || o.path.siblings.len() != depth {
                return Err(Error::Shape);
            }
        }
    }
    Ok(())
}

fn block<E: ExtField>(data: Block, p: &SlhProof<E>, words: &[Fp]) -> Digest {
    let chunk = |v: &[Fp]| core::array::from_fn(|i| v.get(i).copied().unwrap_or(Fp::ZERO));
    let ext = |v: &[E], j: usize| {
        core::array::from_fn(|i| {
            v.get((j + i) / E::LIMBS)
                .map_or(Fp::ZERO, |x| x.limbs()[(j + i) % E::LIMBS])
        })
    };
    match data {
        Block::Public(j) => chunk(&words[j..]),
        Block::Main => p.main,
        Block::Aux => p.aux.unwrap(),
        Block::Quotient => p.quotient,
        Block::Fri(j) => p.fri[j],
        Block::Ood(j) => ext(&p.ood, j),
        Block::Poly(j) => ext(&p.final_poly, j),
        Block::Prefix(..) => unreachable!(),
        Block::Leaf(q, t, j) => chunk(&opening(p, q, t).row[j..]),
        Block::Sibling(q, t, h) => opening(p, q, t).path.siblings[h],
    }
}
fn limbs(x: u64) -> [Fp; 3] {
    [fp(x & 8191), fp((x >> 13) & 8191), fp(x >> 26)]
}
fn inverse(x: Fp) -> Fp {
    x.inv().unwrap_or_default()
}
impl<S: ChildSpec<E>, E: ExtField> Engine<S, 4, FIXED_WIDTH, E> {
    pub(crate) fn build_trace(
        &self,
        children: [&SlhProof<E>; SLOT_COUNT],
        pairs: &[(Word, Word); SLOT_COUNT],
        slots: &[Slot; SLOT_COUNT],
        statement: &Statement,
        public: &[Fp; 36],
    ) -> core::result::Result<Columns<Fp>, ReplayError> {
        let words = pairs.map(|(pk, msg)| slh_air::slh_public_words(&pk, &msg));
        let mut carry = Carry::default();
        let mut values = Vec::with_capacity(SLOT_COUNT);
        for (index, ((pk, _), slot)) in pairs.iter().zip(slots).enumerate() {
            let slot_values = SlotValues::new(statement, public, index, pk, *slot, carry)?;
            let incoming = carry.words();
            carry = slot_values.end();
            values.push((incoming, slot_values));
        }
        let carries = core::array::from_fn(|i| values[i].0);
        self.build_trace_words(children, &words, &carries, |i, p| values[i].1.port(p))
    }
}

impl<S: ChildSpec<E>, E: ExtField, const M: usize, const D: usize> Engine<S, M, D, E> {
    pub(crate) fn build_trace_words<const N: usize>(
        &self,
        children: [&SlhProof<E>; M],
        words: &[[Fp; N]; M],
        carries: &[[Fp; 8]; M],
        values: impl Fn(usize, Port) -> [Fp; 6],
    ) -> core::result::Result<Columns<Fp>, ReplayError> {
        let shift = 32 - S::PARAMS.grinding;
        let n = M * S::PERIOD;
        let mut cols = (0..S::WIDTH)
            .map(|_| Vec::with_capacity(n))
            .collect::<Vec<_>>();
        let g = root(n);
        let last = inverse(g);
        let mut x = Fp::ONE;
        for (slot, p) in children.into_iter().enumerate() {
            check_shape::<S, E>(p)?;
            let mut rows = vec![[Fp::ZERO; MAIN_WIDTH + 8]; S::PERIOD];
            let mut memory = vec![E::ZERO; 4 * S::PERIOD + 1];
            let mut state = self.vk;
            let mut input = [Fp::ZERO; 12];
            let mut idx = Fp::ZERO;
            let mut point = Fp::ZERO;
            let mut draws = Vec::with_capacity(S::PARAMS.queries);
            let mut pow = 0;
            for (r, step) in self.steps.iter().enumerate() {
                let has = |k| step.has(k);
                let mut row = [Fp::ZERO; MAIN_WIDTH + 8];
                row[BASE_MAIN..MAIN_WIDTH].copy_from_slice(&carries[slot]);
                if r == S::PERIOD - 1 {
                    row[183..185].copy_from_slice(&rows[r - 1][130..132]);
                }
                row[139..145].copy_from_slice(&state);

                row[174] = fp(slot as u64);
                row[175] = inverse(x - Fp::ONE);
                row[176] = inverse(x - last);
                x *= g;
                let mut data = match step.data {
                    Some(Block::Prefix(j, t)) => {
                        let o = opening(p, j, t);
                        crate::prefix(
                            o.salt,
                            o.row.len(),
                            draws[j],
                            o.path.siblings.len(),
                            if t < 4 {
                                S::PARAMS.blowup.ilog2() as usize
                            } else {
                                0
                            },
                        )?
                    }
                    Some(d) => block(d, p, &words[slot]),
                    None => Default::default(),
                };
                for (flag, pos) in [
                    (PAD0, 0),
                    (PAD2, 2),
                    (
                        PAD3,
                        if E::LIMBS == 4 {
                            if step.offset == Fp::ONE { 1 } else { 4 }
                        } else {
                            3
                        },
                    ),
                    (PAD5, 5),
                ] {
                    if has(flag) {
                        data[pos] = Fp::ONE;
                    }
                }
                if has(DRAW) {
                    data[0] = fp(S::BITS as u64);
                    data[1] = Fp::ONE;
                }
                if has(NONCE) {
                    data[0] = idx;
                    data[1] = point;
                    data[2] = Fp::ONE;
                }
                if let Some(port) = step.quorum {
                    data = values(slot, port);
                    if matches!(port, Port::Byte(..))
                        || matches!(port, Port::Parent(port) if port.is_range8())
                    {
                        input[..8].copy_from_slice(&core::array::from_fn::<_, 8, _>(|i| {
                            fp((data[0].as_u64() >> i) & 1)
                        }));
                    }
                }
                row[130..136].copy_from_slice(&data);
                if has(HEAD) || has(POW) {
                    input = [Fp::ZERO; 12];
                    input[..6].copy_from_slice(&state);
                    input[6] = step.constant;
                    if has(POW) {
                        input[6] = fp(10);
                        input[7] = fp(p.nonce >> 32);
                        input[8] = fp(p.nonce & 0xffffffff);
                    }
                }
                row[..12].copy_from_slice(&input);
                let out = p2w12_chip::run(input, |i, v| {
                    row[i] = v;
                    v
                });
                if has(UPDATE) && !has(FREE) {
                    state.copy_from_slice(&out[..6]);
                }
                input = [Fp::ZERO; 12];
                if has(CONT) {
                    input = out;
                    for i in 0..6 {
                        input[i] += data[i];
                    }
                }
                if matches!(step.quorum, Some(Port::HashIn(..))) {
                    input[..6].copy_from_slice(&data);
                    input[6] = step.constant;
                }
                if has(LEAF) {
                    state = data;
                    input[..6].copy_from_slice(&data);
                    input[6] = step.constant;
                }
                row[137] = idx;
                row[138] = point;
                if step.eta && out[..E::LIMBS].iter().all(|&x| x == Fp::ZERO) {
                    return Err(ReplayError::Sampling);
                }
                if has(Z) {
                    check_first_sample(Z, out[E::LIMBS - 1])?;
                    row[173] = inverse(out[E::LIMBS - 1]);
                }
                if has(HIGH) {
                    idx = fp(p.nonce >> 32);
                    row[170..173].copy_from_slice(&limbs(p.nonce >> 32));
                }
                if has(POW) {
                    pow = out[0].as_u64();
                    let mid = (p.nonce >> 8) & 0xffffff;
                    row[170] = fp(mid & 8191);
                    row[171] = fp(mid >> 13);
                    row[172] = fp(p.nonce & 255);
                    idx = fp((1 << 56) + (p.nonce >> 8));
                    point = fp(256 + (p.nonce & 255));
                }
                if has(NONCE) {
                    idx = fp(pow & ((1 << shift) - 1));
                    row[170] = idx;
                }
                if has(POW_END) || has(INDEX) {
                    let v = out[0].as_u64();
                    let top = if has(INDEX) { v >> 32 } else { pow >> shift };
                    row[170..173].copy_from_slice(&limbs(top));
                    row[173] = inverse(fp(top) - fp(0xffffffff));
                    if has(INDEX) {
                        check_first_sample(INDEX, out[0])?;
                        draws.push(v & ((1 << S::BITS) - 1));
                        row[137] = fp(v & ((1 << S::BITS) - 1));
                        row[138] = fp((v >> S::BITS) & ((1 << (32 - S::BITS)) - 1));
                        rows[r - 1][170..173].copy_from_slice(&[
                            fp(v & 8191),
                            fp((v >> 13) & ((1 << (S::BITS - 13)) - 1)),
                            row[138],
                        ]);
                    }
                }
                if let Some((q, b)) = step.bit {
                    let bit = fp((draws[q] >> b) & 1);
                    row[136] = bit;
                    if has(FIRST) {
                        idx = if has(MAIN) { fp(draws[q]) } else { Fp::ZERO };
                        point = step.offset;
                    }
                    row[137] = idx;
                    row[138] = point;
                    if !has(ZERO_INDEX) {
                        state[0] -= if has(FIRST) { bit } else { step.offset * bit };
                    }
                    idx -= step.weight * bit;
                    point *= Fp::ONE + bit * (step.constant - Fp::ONE);
                    let d = p2w12_chip::digest(&row, fp(has(DM) as u64));
                    let pos = 6 * bit.as_u64() as usize;
                    input[pos..pos + 6].copy_from_slice(&d);
                    input[6 - pos..12 - pos].copy_from_slice(&data);
                }
                rows[r] = row;
            }
            for r in 0..S::PERIOD {
                if self.steps[r].has(SHORT) {
                    rows[r][170..173].copy_from_slice(&memory[self.steps[r].links[1]].limbs()[..3]);
                }
                let mut next = [Fp::ZERO; 14];
                next[13] = rows[(r + 1) % S::PERIOD][138];
                let pair =
                    logup::bridge::<S, E, _>(&rows[r], &next, &self.fixed[r][CONTROL..OPCODE]);
                for (j, v) in pair.into_iter().enumerate() {
                    memory[port(S::PERIOD, r, j)] = E::from_fn(|i| v[i]);
                }
                for i in 170..173 {
                    let value = rows[r][i].as_u64() as usize;
                    if value < 8192 {
                        rows[value][169] += Fp::ONE;
                    }
                }
            }
            let mut acc = [E::ZERO; 2];
            for &id in &self.program.order {
                let l = (id - 1) % 2;
                let r = (id - 1) / 2;
                let ins = self.program.lanes[l][r];
                let a = memory[ins.a];
                let b = memory[ins.b];
                let v = ins.execute(a, b, acc[l]);
                memory[id] = v;
                let i = 145 + 12 * l;
                for (j, x) in [a, b, v, acc[l]].into_iter().enumerate() {
                    rows[r][i + 3 * j..i + 3 * j + 3].copy_from_slice(&x.limbs()[..3]);
                    if E::LIMBS == 4 {
                        rows[r][185 + 4 * l + j] = x.limbs()[3]
                    }
                }
                if !ins.keep() {
                    acc[l] = v;
                }
            }
            for (j, lane) in self.program.lanes.iter().enumerate() {
                let i = 154 + 12 * j;
                rows[lane.len()][i..i + 3].copy_from_slice(&acc[j].limbs()[..3]);
                if E::LIMBS == 4 {
                    rows[lane.len()][188 + 4 * j] = acc[j].limbs()[3]
                }
            }
            for (i, col) in cols.iter_mut().enumerate() {
                col.extend(rows.iter().map(|row| row[i]));
            }
        }
        Ok(cols)
    }
}

fn check_first_sample(kind: usize, value: Fp) -> core::result::Result<(), ReplayError> {
    if (kind == Z && value == Fp::ZERO) || (kind == INDEX && value.as_u64() == pq_field::P - 1) {
        return Err(ReplayError::Sampling);
    }
    Ok(())
}

#[test]
fn non_first_try_sample() {
    use crate::{l1a::L1aError, l1b::ProveL1bError};
    assert_eq!(
        check_first_sample(Z, Fp::ZERO).map_err(L1aError::from),
        Err(L1aError::Sampling)
    );
    assert_eq!(
        check_first_sample(INDEX, fp(pq_field::P - 1)).map_err(ProveL1bError::from),
        Err(ProveL1bError::Sampling)
    );
    assert!(check_first_sample(Z, Fp::ONE).is_ok());
    assert!(check_first_sample(INDEX, fp(pq_field::P - 2)).is_ok());
}
