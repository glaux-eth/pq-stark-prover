use super::*;
fn opening(p: &SigProof, q: usize, t: usize) -> &stark_core::Opening<Poseidon2W12> {
    let query = &p.queries[q];
    match t {
        0 => &query.main,
        1 => query.fixed.as_ref().unwrap(),
        2 => &query.quotient,
        _ => &query.fri[t - 3],
    }
}
fn check_shape(p: &SigProof) -> Result<()> {
    if p.aux.is_some()
        || p.ood.len() != 169
        || p.fri.len() != 4
        || p.final_poly.len() != 64
        || p.queries.len() != 46
    {
        return Err(Error::Shape);
    }
    for (j, q) in p.queries.iter().enumerate() {
        if q.aux.is_some() || q.fixed.is_none() || q.fri.len() != 4 {
            return Err(Error::Shape);
        }
        for (t, (len, depth)) in OPENINGS.into_iter().enumerate() {
            let o = opening(p, j, t);
            if o.row.len() != len || o.path.siblings.len() != depth {
                return Err(Error::Shape);
            }
        }
    }
    Ok(())
}

fn block(data: Block, p: &SigProof, words: &[Fp]) -> Digest {
    let chunk = |v: &[Fp]| core::array::from_fn(|i| v.get(i).copied().unwrap_or(Fp::ZERO));
    let ext = |v: &[Fp3], j: usize| {
        core::array::from_fn(|i| v.get((j + i) / 3).map_or(Fp::ZERO, |x| x.0[i % 3]))
    };
    match data {
        Block::Public(j) => chunk(&words[j..]),
        Block::Main => p.main,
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
impl<const M: usize> RecAir<M> {
    pub fn witness(
        &self,
        children: &[SigProof; M],
        pairs: &[[PublicSlot; 4]; M],
    ) -> Result<Columns<Fp>> {
        let mut cols = (0..MAIN_WIDTH)
            .map(|_| Vec::with_capacity(PERIOD * M))
            .collect::<Vec<_>>();
        let mut public = [Fp::ZERO; 12];
        public[6] = Fp::from(BATCH_TAG);
        let g = root(PERIOD * M);
        let last = inverse(g);
        let mut x = Fp::ONE;
        for (slot, (p, pairs)) in children.iter().zip(pairs).enumerate() {
            check_shape(p)?;
            let words: Vec<_> = pairs.iter().flat_map(air::public_words).collect();
            let mut rows = vec![[Fp::ZERO; MAIN_WIDTH]; PERIOD];
            let mut memory = vec![Fp3::ZERO; 4 * PERIOD + 1];
            let mut state = vk_digest_l0();
            let mut input = [Fp::ZERO; 12];
            let mut idx = Fp::ZERO;
            let mut point = Fp::ZERO;
            let mut draws = [0u64; 46];
            let mut pow = 0;
            for (r, step) in self.steps.iter().enumerate() {
                let has = |k| step.has(k);
                let mut row = [Fp::ZERO; MAIN_WIDTH];
                row[139..145].copy_from_slice(&state);
                row[145..157].copy_from_slice(&public);
                row[186] = fp(slot as u64);
                row[187] = inverse(x - Fp::ONE);
                row[188] = inverse(x - last);
                x *= g;
                let mut data = step.data.map(|d| block(d, p, &words)).unwrap_or_default();
                for (flag, pos) in [(PAD0, 0), (PAD2, 2), (PAD3, 3)] {
                    if has(flag) {
                        data[pos] = Fp::ONE;
                    }
                }
                if has(DRAW) {
                    data[0] = fp(22);
                    data[1] = Fp::ONE;
                }
                if has(NONCE) {
                    data[0] = idx;
                    data[1] = point;
                    data[2] = Fp::ONE;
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
                if has(PUBLIC) {
                    input = public;
                    for i in 0..6 {
                        input[i] += data[i];
                    }
                }
                if has(END) {
                    input = public;
                    input[0] += Fp::ONE;
                }
                row[..12].copy_from_slice(&input);
                let out = p2w12_chip::run(input, |i, v| {
                    row[i] = v;
                    v
                });
                if has(PUBLIC) {
                    public = out;
                }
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
                    row[185] = inverse(out[2]);
                }
                if has(HIGH) {
                    idx = fp(p.nonce >> 32);
                    row[182..185].copy_from_slice(&limbs(p.nonce >> 32));
                }
                if has(POW) {
                    pow = out[0].as_u64();
                    let mid = (p.nonce >> 8) & 0xffffff;
                    row[182] = fp(mid & 8191);
                    row[183] = fp(mid >> 13);
                    row[184] = fp(p.nonce & 255);
                    idx = fp((1 << 56) + (p.nonce >> 8));
                    point = fp(256 + (p.nonce & 255));
                }
                if has(NONCE) {
                    idx = fp(pow & 511);
                    row[182] = idx;
                }
                if has(POW_END) || has(INDEX) {
                    let v = out[0].as_u64();
                    let top = if has(INDEX) { v >> 32 } else { pow >> 9 };
                    row[182..185].copy_from_slice(&limbs(top));
                    row[185] = inverse(fp(top) - fp(0xffffffff));
                    if has(INDEX) {
                        let q = (r - 178) / 2;
                        draws[q] = v & 0x3fffff;
                        row[137] = fp(draws[q]);
                        row[138] = fp((v >> 22) & 1023);
                        rows[r - 1][182..185].copy_from_slice(&[
                            fp(v & 8191),
                            fp((v >> 13) & 511),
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
                    idx -= step.weight * bit;
                    point *= Fp::ONE + bit * (step.constant - Fp::ONE);
                    let d = p2w12_chip::digest(&row, fp(has(DM) as u64));
                    let pos = 6 * bit.as_u64() as usize;
                    input[pos..pos + 6].copy_from_slice(&d);
                    input[6 - pos..12 - pos].copy_from_slice(&data);
                }
                rows[r] = row;
            }
            for r in 0..PERIOD {
                if self.steps[r].has(SHORT) {
                    rows[r][182..185].copy_from_slice(&memory[self.steps[r].links[1]].0);
                }
                let mut next = [Fp::ZERO; 14];
                next[13] = rows[(r + 1) % PERIOD][138];
                let pair = logup::bridge(&rows[r], &next, &self.fixed[r][CONTROL..OPCODE]);
                for (j, v) in pair.into_iter().enumerate() {
                    memory[port(r, j)] = Fp3(v);
                }
                for i in 182..185 {
                    let value = rows[r][i].as_u64() as usize;
                    if value < PERIOD {
                        rows[value][181] += Fp::ONE;
                    }
                }
            }
            let mut acc = [Fp3::ZERO; 2];
            for &id in &self.program.order {
                let l = (id - 1) % 2;
                let r = (id - 1) / 2;
                let ins = self.program.lanes[l][r];
                let a = memory[ins.a];
                let b = memory[ins.b];
                let v = ins.execute(a, b, acc[l]);
                memory[id] = v;
                let i = 157 + 12 * l;
                rows[r][i..i + 12].copy_from_slice([a.0, b.0, v.0, acc[l].0].as_flattened());
                if !ins.keep() {
                    acc[l] = v;
                }
            }
            for (j, lane) in self.program.lanes.iter().enumerate() {
                let i = 166 + 12 * j;
                rows[lane.len()][i..i + 3].copy_from_slice(&acc[j].0);
            }
            for (i, col) in cols.iter_mut().enumerate() {
                col.extend(rows.iter().map(|row| row[i]));
            }
        }
        Ok(cols)
    }
}
