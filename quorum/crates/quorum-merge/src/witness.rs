use super::*;
fn opening<E: ExtField>(
    p: &MergeProof<E>,
    q: usize,
    t: usize,
) -> &stark_core::Opening<Poseidon2W12> {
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
fn block<E: ExtField>(data: Block, p: &MergeProof<E>, words: &[Fp]) -> Digest {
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
        Block::Leaf(q, t, j) => chunk(&opening(p, q, t).row[j..]),
        Block::Sibling(q, t, h) => opening(p, q, t).path.siblings[h],
    }
}
fn inverse(x: Fp) -> Fp {
    x.inv().unwrap_or_default()
}
fn bits(dst: &mut [Fp], v: u64) {
    for (i, x) in dst.iter_mut().enumerate() {
        *x = fp((v >> i) & 1)
    }
}

impl<E: ExtField> Merge4Air<E> {
    fn check_shape(&self, p: &MergeProof<E>) -> Result<()> {
        let params = self.profile.params(self.depth == 2);
        let shape = opening_shape::<E>(params, self.child_bits);
        if p.nonce != 0
            || p.aux.is_none()
            || p.ood.len() != stark_core::ood_len_ext::<Self, E>()
            || p.fri.len() != shape.len() - 4
            || p.final_poly.len() != params.final_len
            || p.queries.len() != params.queries
        {
            return Err(Error::Shape);
        }
        for (j, q) in p.queries.iter().enumerate() {
            if q.aux.is_none() || q.fixed.is_none() || q.fri.len() != p.fri.len() {
                return Err(Error::Shape);
            }
            for (t, &(width, depth)) in shape.iter().enumerate() {
                let o = opening(p, j, t);
                if o.row.len() != width || o.path.siblings.len() != depth {
                    return Err(Error::Shape);
                }
            }
        }
        Ok(())
    }

    pub(super) fn trace(
        &self,
        children: [MergeNode; 4],
        proofs: Option<[&MergeProof<E>; 4]>,
    ) -> Result<Columns<Fp>> {
        let period = self.steps.len();
        if proofs.is_some() != (self.depth > 1) {
            return Err(Error::Shape);
        }
        let n = self.slots * period;
        let mut cols = (0..MAIN_WIDTH)
            .map(|_| Vec::with_capacity(n))
            .collect::<Vec<_>>();
        let g = root(n);
        let last = inverse(g);
        let mut x = Fp::ONE;
        let mut carry = [Fp::ZERO; 21];
        for (slot, child) in children.iter().enumerate().take(self.slots) {
            let words = child.public()?;
            let proof = proofs.map(|p| p[slot]);
            if let Some(p) = proof {
                self.check_shape(p)?;
            }
            let mut rows = vec![[Fp::ZERO; MAIN_WIDTH]; period];
            let mut memory = vec![E::ZERO; 4 * period + 1];
            let mut state = self.vk;
            let mut input = [Fp::ZERO; 12];
            input[..6].copy_from_slice(&carry[..6]);
            input[6] = Fp::from(TAG);
            let mut idx = Fp::ZERO;
            let mut point = Fp::ZERO;
            let mut draws = Vec::new();
            for (r, step) in self.steps.iter().enumerate() {
                let has = |k| step.has(k);
                let mut row = [Fp::ZERO; MAIN_WIDTH];
                row[CARRY..BITS].copy_from_slice(&carry);
                row[139..145].copy_from_slice(&state);

                row[174] = fp(slot as u64);
                row[175] = inverse(x - Fp::ONE);
                row[176] = inverse(x - last);
                x *= g;
                let mut data = match step.data {
                    Some(Block::Public(j)) => words[j..j + 6].try_into().unwrap(),
                    Some(d) => block(d, proof.ok_or(Error::Shape)?, &words),
                    None => Default::default(),
                };
                for (i, x) in data.iter_mut().enumerate() {
                    if has(PAD + i) {
                        *x = Fp::ONE
                    }
                }
                if has(DRAW) {
                    data[0] = fp(self.child_bits as u64);
                    data[1] = Fp::ONE
                }
                if has(NONCE) {
                    data[0] = fp(1 << 56);
                    data[1] = fp(256);
                    data[2] = Fp::ONE
                }
                if r == 3 {
                    carry[18] += data[1];
                    carry[19] += data[2];
                    carry[20] = fp(u64::from(data[1] != Fp::ZERO));
                    bits(&mut row[BITS..BITS + 32], data[2].as_u64());
                    row[173] = inverse(data[2]);
                }
                if (4..16).contains(&r) {
                    let j = r + 2;
                    let diff = data[0].as_u64() as i64
                        - if words[19] == Fp::ZERO {
                            0
                        } else {
                            carry[j].as_u64() as i64
                        }
                        - carry[20].as_u64() as i64;
                    carry[20] = fp(u64::from(diff < 0));
                    row[169] = carry[20];
                    carry[j] = data[1];
                    bits(&mut row[BITS..BITS + 32], data[0].as_u64());
                    bits(&mut row[BITS + 32..], diff as u64);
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
                if has(FINISH) {
                    carry[..6].copy_from_slice(&out[..6]);
                }
                if has(LEAF) {
                    state = data;
                    input[..6].copy_from_slice(&data);
                    input[6] = Fp::ONE;
                }
                row[137] = idx;
                row[138] = point;
                if has(Z) {
                    if out[E::LIMBS - 1] == Fp::ZERO {
                        return Err(Error::Witness);
                    }
                    row[173] = inverse(out[E::LIMBS - 1]);
                }
                if has(INDEX) {
                    let v = out[0].as_u64();
                    if v == pq_field::P - 1 {
                        return Err(Error::Witness);
                    }
                    bits(&mut row[BITS..], v);
                    row[173] = inverse(fp(v >> 32) - fp(0xffffffff));
                    draws.push(v & ((1 << self.child_bits) - 1));
                    row[137] = fp(*draws.last().unwrap());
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
                    idx -= step.weight * bit;
                    point *= Fp::ONE + bit * (step.constant - Fp::ONE);
                    let d = p2w12_chip::digest(&row, fp(has(DM) as u64));
                    let pos = 6 * bit.as_u64() as usize;
                    input[pos..pos + 6].copy_from_slice(&d);
                    input[6 - pos..12 - pos].copy_from_slice(&data);
                }
                rows[r] = row;
            }
            for r in 0..period {
                let mut next = [Fp::ZERO; 14];
                next[13] = rows[(r + 1) % period][138];
                let pair = logup::bridge::<E, _>(&rows[r], &next, &self.fixed[r][CONTROL..OPCODE]);
                for (j, v) in pair.into_iter().enumerate() {
                    memory[port(period, r, j)] = E::from_fn(|i| v[i]);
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
