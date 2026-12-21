use super::schedule::contributions;
use super::*;
impl Table {
    pub(super) fn witness(&self, proof: &L1Proof) -> Result<Columns<Fp>> {
        let mut rows = vec![[Fp::ZERO; WIDTH]; ROWS];
        let table = self;
        let k = &table.constants;
        let mut input = [Fp::ZERO; 12];
        let mut regs = [Fp::ZERO; 11];
        let mut proj = Fp::ZERO;
        let mut extra = [Fp::ZERO; 15];
        for j in 0..8192 {
            let block = &mut rows[j * 4..j * 4 + 4];
            for row in block.iter_mut() {
                row[42..53].copy_from_slice(&regs);
                row[54..69].copy_from_slice(&extra);
                row[69] = proj;
            }
            let out = p2w12_4row::fill(input, block);
            let s = &table.s[j];
            let q = &table.q[j % 256];
            input = [Fp::ZERO; 12];
            if j % 256 == 0 {
                regs.fill(Fp::ZERO);
                regs[0] = s[0];
                extra[..5].copy_from_slice(&s[1..6]);
            }
            if j % 256 == 0 && j < T {
                continue;
            } else if j < T && j % 256 < table.slots {
                let query = &proof.queries[j / 256];
                let mut at = 1;
                for (tree, o) in core::iter::once(&query.main)
                    .chain(&query.fixed)
                    .chain(&query.aux)
                    .chain([&query.quotient])
                    .chain(&query.fri)
                    .enumerate()
                {
                    let d = o.path.siblings.len();
                    let prefix = usize::from(tree != 1);
                    let leaves = o.row.len() / 6 + 1 + prefix;
                    let r = j % 256;
                    if r > at + leaves + d {
                        at += leaves + d + 1;
                        continue;
                    }
                    if tree >= 4 && r == at {
                        let arity = o.row.len() / 3;
                        let lane = extra[0].as_u64() >> d;
                        for bit in 0..3 {
                            extra[5 + bit] = fp((lane >> bit) & 1);
                        }
                        extra[14] = root(arity).pow(lane) * extra[1].inv().ok_or(Error::Witness)?;
                        for row in block.iter_mut() {
                            row[54..69].copy_from_slice(&extra);
                            row[69] = proj;
                        }
                    }
                    if r == at && tree != 1 {
                        let data = crate::prefix(
                            o.salt,
                            o.row.len(),
                            extra[0].as_u64(),
                            d,
                            if tree < 4 { 6 } else { 0 },
                        )?;
                        input[..6].copy_from_slice(&data);
                        input[6] = Fp::ONE + q[5];
                        proj = data[0];
                        break;
                    }
                    let at = at + prefix;
                    let leaves = leaves - prefix;
                    if r < at + leaves {
                        if tree == 1 && r == at {
                            input[6] = Fp::ONE;
                        } else {
                            input = out;
                        }
                        let data = core::array::from_fn(|i| {
                            o.row.get(6 * (r - at) + i).copied().unwrap_or(q[19 + i])
                        });
                        for i in 0..6 {
                            input[i] += data[i];
                        }
                        if tree == 3 && r == at + 4 {
                            extra[8..11].copy_from_slice(&data[..3]);
                        }
                        let [a, b] = contributions(data, q);
                        for i in 0..3 {
                            regs[2 + i] += a[i];
                            regs[5 + i] += b[i];
                        }
                    } else if r < at + leaves + d {
                        let h = r - at - leaves;
                        let bit = if tree < 4 { (h + 6) % d } else { h };
                        let id = extra[0].as_u64();
                        let side = ((id >> bit) & 1) as usize;
                        block[3][53] = fp(side as u64);
                        proj -= q[77] * fp(side as u64);
                        regs[1] += q[5] * fp(side as u64);
                        for i in 0..6 {
                            input[side * 6 + i] = out[i] + (Fp::ONE - q[4]) * block[3][36 + i];
                            input[(1 - side) * 6 + i] = o.path.siblings[h][i];
                        }
                    } else {
                        if tree >= 4 {
                            extra[0] = regs[1];
                        }
                        regs[1] = Fp::ZERO;
                        let a = ext(&regs, 2);
                        let b = ext(&regs, 5);
                        if tree >= 3 {
                            let e = if tree == 3 {
                                let x = Fp3::from_base(extra[1]);
                                ext(&extra, 8)
                                    + ext(k, 27)
                                        * (x + ext(k, 6))
                                        * ((a - ext(k, 9))
                                            * (x - ext(k, 0)).inv().ok_or(Error::Witness)?
                                            + (b - ext(k, 12))
                                                * (x - ext(k, 3)).inv().ok_or(Error::Witness)?)
                            } else {
                                a
                            };
                            regs[2..8].fill(Fp::ZERO);
                            regs[8..].copy_from_slice(&e.0);
                        }
                    }
                    if tree >= 4 {
                        let ratio = ext(k, 15 + 3 * (tree - 4)).mul_base(extra[14]);
                        let arity = o.row.len() / 3;
                        let g = root(arity).inv().unwrap();
                        let pair = |a: Fp3, b: Fp3, z: Fp3| a + b + (a - b) * z;
                        let a = ext(&regs, 2);
                        let b = ext(&regs, 5);
                        let c = ext(&extra, 8);
                        let d = ext(&extra, 11);
                        if r < at + arity / 2 {
                            let lo = ext(&o.row, 6 * (r - at));
                            let hi = ext(&o.row, 6 * (r - at) + 3);
                            let dst = if q[66] + q[68] == Fp::ONE {
                                &mut extra[8..14]
                            } else {
                                &mut regs[2..8]
                            };
                            let (u, v) = if q[68] + q[69] == Fp::ONE {
                                let factor =
                                    ratio.mul_base(g.pow((2 * (r - at) - arity / 2) as u64));
                                (
                                    pair(ext(dst, 0), lo, factor),
                                    pair(ext(dst, 3), hi, factor.mul_base(g)),
                                )
                            } else {
                                (lo, hi)
                            };
                            dst[..3].copy_from_slice(&u.0);
                            dst[3..].copy_from_slice(&v.0);
                        } else if q[70] == Fp::ONE {
                            let z = ratio * ratio;
                            extra[8..11].copy_from_slice(&z.0);
                            regs[2..5].copy_from_slice(&pair(c, a, z).0);
                            regs[5..8].copy_from_slice(&pair(d, b, z.mul_base(g * g)).0);
                        } else if q[71] == Fp::ONE {
                            let z = ratio.pow((arity / 2) as u64);
                            let result = pair(a, b, z).mul_base(fp(arity as u64).inv().unwrap());
                            regs[2..5].copy_from_slice(&result.0);
                        }
                        if q[78] == Fp::ONE {
                            extra[1] *= extra[1];
                        }
                        if q[64] == Fp::ONE {
                            extra[5..].fill(Fp::ZERO);
                        }
                    }
                    break;
                }
            }
        }
        // The last inactive segment resets every register and routes a zero input.
        Ok((0..WIDTH)
            .map(|i| rows.iter().map(|r| r[i]).collect())
            .collect())
    }
}
