//! Main witness trace builder for the quartic `Engine<M, D, S>`.

use crate::{
    engine::{CONTROL, Engine, MAIN_WIDTH, OPCODE, Spec},
    fp, logup, p2w12_chip,
    schedule::{
        Block, CONT, DM, DRAW, FIRST, FREE, HEAD, INDEX, LEAF, MAIN, NONCE, PAD0, REM, SHORT,
        UPDATE, Z, port,
    },
};
use pq_field::{Fp, Fp4, P};
use pq_hash::{Poseidon2W12, poseidon2_w12::Digest};
use stark_core::{Air, Columns, Error, Opening, Proof, Result, ood_len_ext, root};

pub type ChildProof = Proof<Poseidon2W12, Fp4>;

fn opening(p: &ChildProof, q: usize, t: usize) -> &Opening<Poseidon2W12> {
    let query = &p.queries[q];
    match t {
        0 => &query.main,
        1 => query.fixed.as_ref().unwrap(),
        2 if query.aux.is_some() => query.aux.as_ref().unwrap(),
        _ => match t - 2 - usize::from(query.aux.is_some()) {
            0 => &query.quotient,
            j => &query.fri[j - 1],
        },
    }
}

fn check_shape<S: Spec>(p: &ChildProof) -> Result<()> {
    if p.aux.is_some() != S::AUX
        || p.ood.len() != ood_len_ext::<S::Child, Fp4>()
        || p.fri.len() != S::FRI_ROUNDS
        || p.final_poly.len() != S::PARAMS.final_len
        || p.queries.len() != S::PARAMS.queries
        || p.nonce != 0
    {
        return Err(Error::Shape);
    }
    for (j, q) in p.queries.iter().enumerate() {
        if q.aux.is_some() != S::AUX || q.fixed.is_none() || q.fri.len() != S::FRI_ROUNDS {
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

fn block(data: Block, p: &ChildProof, words: &[Fp]) -> Digest {
    let chunk = |v: &[Fp]| core::array::from_fn(|i| v.get(i).copied().unwrap_or(Fp::ZERO));
    let ext = |v: &[Fp4], j: usize| {
        core::array::from_fn(|i| v.get((j + i) / 4).map_or(Fp::ZERO, |x| x.0[(j + i) % 4]))
    };
    match data {
        Block::Public(j) => chunk(&words[j..]),
        Block::Main => p.main,
        Block::Aux => p.aux.unwrap(),
        Block::Quotient => p.quotient,
        Block::Fri(j) => p.fri[j],
        Block::Ood(j) => ext(&p.ood, j),
        Block::Poly(j) => ext(&p.final_poly, j),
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

impl<const M: usize, const D: usize, S: Spec> Engine<M, D, S> {
    pub fn witness_words(&self, children: &[ChildProof; M], public: &[Fp]) -> Result<Columns<Fp>> {
        if public.len() != Self::PUBLIC_INPUTS_LEN {
            return Err(Error::Shape);
        }
        let n = S::PERIOD * M;
        let mut cols = (0..MAIN_WIDTH)
            .map(|_| Vec::with_capacity(n))
            .collect::<Vec<_>>();
        let g = root(n);
        let last = inverse(g);
        let mut x = Fp::ONE;

        for (slot, (p, words)) in children
            .iter()
            .zip(public.chunks_exact(S::Child::PUBLIC_INPUTS_LEN))
            .enumerate()
        {
            check_shape::<S>(p)?;
            let mut rows = vec![[Fp::ZERO; MAIN_WIDTH]; S::PERIOD];
            let mut memory = vec![Fp4::ZERO; 4 * S::PERIOD + 1];
            let mut state = self.vk;
            let mut input = [Fp::ZERO; 12];
            let mut idx = Fp::ZERO;
            let mut point = Fp::ZERO;
            let mut draws = Vec::with_capacity(S::PARAMS.queries);

            for (r, step) in self.steps.iter().enumerate() {
                let has = |k| step.has(k);
                let mut row = [Fp::ZERO; MAIN_WIDTH];
                row[139..145].copy_from_slice(&state);
                row[174] = fp(slot as u64);
                row[175] = inverse(x - Fp::ONE);
                row[176] = inverse(x - last);
                x *= g;

                let mut data = step.data.map(|d| block(d, p, words)).unwrap_or_default();
                for (pad, cell) in data.iter_mut().enumerate() {
                    if has(PAD0 + pad) {
                        *cell = Fp::ONE;
                    }
                }
                if has(DRAW) {
                    data = [
                        fp(S::BITS as u64),
                        Fp::ONE,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                        Fp::ZERO,
                    ];
                }
                if has(NONCE) {
                    data = [fp(1 << 56), fp(256), Fp::ONE, Fp::ZERO, Fp::ZERO, Fp::ZERO];
                }
                row[130..136].copy_from_slice(&data);

                if has(HEAD) {
                    input = [Fp::ZERO; 12];
                    input[..6].copy_from_slice(&state);
                    input[6] = step.constant;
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
                if has(LEAF) {
                    state = data;
                    input[..6].copy_from_slice(&data);
                    input[6] = Fp::ONE;
                }
                row[137] = idx;
                row[138] = point;

                if has(Z) {
                    if out[3] == Fp::ZERO {
                        return Err(Error::Witness);
                    }
                    row[173] = inverse(out[3]);
                }
                if has(INDEX) {
                    let v = out[0].as_u64();
                    if v >= P - 1 {
                        return Err(Error::Witness);
                    }
                    let top = v >> 32;
                    let draw = (v as usize) & ((1 << S::BITS) - 1);
                    let rem = (v >> S::BITS) & ((1 << (32 - S::BITS)) - 1);
                    draws.push(draw);
                    idx = fp(draw as u64);
                    point = fp(rem);
                    row[137] = idx;
                    row[138] = point;
                    row[170..173].copy_from_slice(&limbs(top));
                    row[173] = inverse(fp(top) - fp(0xffff_ffff));
                    rows[r - 1][170] = fp((draw & 8191) as u64);
                    rows[r - 1][171] = fp((draw >> 13) as u64);
                    rows[r - 1][172] = Fp::ZERO;
                }
                if has(REM) {
                    let rem = point.as_u64();
                    row[170] = fp(rem & 8191);
                    row[171] = fp(rem >> 13);
                    row[172] = Fp::ZERO;
                }
                if let Some((q, b)) = step.bit {
                    let bit = fp(((draws[q] >> b) & 1) as u64);
                    row[136] = bit;
                    if has(FIRST) {
                        idx = if has(MAIN) {
                            fp(draws[q] as u64)
                        } else {
                            Fp::ZERO
                        };
                        point = step.offset;
                    }
                    row[137] = idx;
                    row[138] = point;
                    idx -= step.weight * bit;
                    point *= Fp::ONE + bit * (step.constant - Fp::ONE);
                    let d = p2w12_chip::digest(&row, fp(u64::from(has(DM))));
                    let pos = 6 * bit.as_u64() as usize;
                    input[pos..pos + 6].copy_from_slice(&d);
                    input[6 - pos..12 - pos].copy_from_slice(&data);
                }
                rows[r] = row;
            }

            for r in 0..S::PERIOD {
                if self.steps[r].has(SHORT) {
                    rows[r][170..173].copy_from_slice(&memory[self.steps[r].links[1]].0[..3]);
                }
                let mut next = [Fp::ZERO; 14];
                next[13] = rows[(r + 1) % S::PERIOD][138];
                let pair = logup::bridge::<S, _>(&rows[r], &next, &self.fixed[r][CONTROL..OPCODE]);
                for (j, v) in pair.into_iter().enumerate() {
                    memory[port(S::PERIOD, r, j)] = Fp4(v);
                }
                for i in 170..173 {
                    let value = rows[r][i].as_u64() as usize;
                    if value >= 8192 {
                        return Err(Error::Witness);
                    }
                    rows[value][169] += Fp::ONE;
                }
            }

            let mut acc = [Fp4::ZERO; 2];
            for &id in &self.program.order {
                let l = (id - 1) % 2;
                let r = (id - 1) / 2;
                let ins = self.program.lanes[l][r];
                let a = memory[ins.a];
                let b = memory[ins.b];
                let v = ins.execute(a, b, acc[l]);
                memory[id] = v;
                let i = 145 + 12 * l;
                for (j, word) in [a, b, v, acc[l]].into_iter().enumerate() {
                    rows[r][i + 3 * j..i + 3 * j + 3].copy_from_slice(&word.0[..3]);
                    rows[r][177 + 4 * l + j] = word.0[3];
                }
                if !ins.keep() {
                    acc[l] = v;
                }
            }
            for (j, lane) in self.program.lanes.iter().enumerate() {
                let i = 154 + 12 * j;
                rows[lane.len()][i..i + 3].copy_from_slice(&acc[j].0[..3]);
                rows[lane.len()][180 + 4 * j] = acc[j].0[3];
            }
            for (i, col) in cols.iter_mut().enumerate() {
                col.extend(rows.iter().map(|row| row[i]));
            }
        }
        Ok(cols)
    }
}
