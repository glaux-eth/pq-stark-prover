use super::*;
use keccak::{BLOCKS, FIRST_LOAD};

pub(super) fn bits(t: &mut Columns<Fp>, row: usize, col: usize, n: usize, value: u64) {
    for (i, c) in t[col..col + n].iter_mut().enumerate() {
        c[row] = Fp::from(((value >> i) & 1) as u32);
    }
}

fn signed(x: i64) -> Fp {
    let v = Fp::from(x.unsigned_abs() as u32);
    if x < 0 { -v } else { v }
}

// MSB-first sign, seven low bits and a terminated unary high part.
fn decode(payload: &[u8]) -> Result<[i64; N]> {
    let mut stream = payload
        .iter()
        .flat_map(|&b| (0..8).rev().map(move |i| (b >> i) & 1));
    let mut s2 = [0; N];
    for x in &mut s2 {
        let mut bit = || stream.next().ok_or(Error::Witness);
        let neg = bit()? == 1;
        for _ in 0..7 {
            *x = 2 * (*x) + i64::from(bit()?);
        }
        while bit()? == 0 {
            *x += 128;
            if *x > 2047 {
                return Err(Error::Witness);
            }
        }
        if neg {
            if *x == 0 {
                return Err(Error::Witness);
            }
            *x = -*x;
        }
    }
    if stream.any(|b| b != 0) {
        return Err(Error::Witness);
    }
    Ok(s2)
}

impl Instance {
    pub(super) fn trace(&self, sig: &[u8]) -> Result<Columns<Fp>> {
        if sig.len() != SIG_LEN || sig[0] != 0x39 || sig[1..41] != self.blocks[0][..40] {
            return Err(Error::Witness);
        }
        let mut rotation = decode(&sig[41..])?;
        rotation[1..].reverse();
        for v in &mut rotation[1..] {
            *v = -*v;
        }
        let mut t = vec![vec![Fp::ZERO; ROWS]; MAIN_COLS];
        let draws = self.sponge(&mut t);
        let mut count = 0usize;
        let mut norm = 0u64;
        let mut length = 0u64;
        let q = i64::from(Q);
        for row in 0..ROWS {
            t[COUNT][row] = Fp::from(count as u32);
            t[NORM][row] = Fp::from_canonical_checked(norm).unwrap();
            t[LENGTH][row] = Fp::from(length as u32);
            for j in 0..N {
                t[ROT + j][row] = signed(rotation[j]);
            }
            let sampling = (FIRST_LOAD + 1..=FIRST_LOAD + 34 * BLOCKS).contains(&row);
            if sampling {
                let start = 2 * (row - FIRST_LOAD - 1);
                for i in 0..68 - start % 68 {
                    t[QUEUE + i][row] = Fp::from(u32::from(draws[start + i]));
                }
            }

            for j in 0..2 {
                let base = LANES + j * STRIDE;
                let raw = t[QUEUE + j][row].as_u64() as i64;
                let c = raw % q;
                let reject = raw >= 5 * q;
                let take = sampling && !reject && count < N;
                t[base + TAKE][row] = Fp::from(take as u32);
                t[base + REJECT][row] = Fp::from(reject as u32);
                t[base + DIV][row] = Fp::from((raw / q) as u32);
                t[base + C][row] = Fp::from(c as u32);
                bits(&mut t, row, base + C_BITS, 14, c as u64);
                bits(&mut t, row, base + C_SLACK, 14, (q - 1 - c) as u64);

                let (s1, v, quotient) = if take {
                    let product: i64 = self
                        .h
                        .iter()
                        .zip(&rotation)
                        .map(|(&h, &x)| x * i64::from(h))
                        .sum();
                    let s1 = (c - product + 6144).rem_euclid(q) - 6144;
                    let v = rotation[0];
                    rotation.rotate_right(1);
                    rotation[0] = -rotation[0];
                    norm += (s1 * s1 + v * v) as u64;
                    length += 9 + (v.unsigned_abs() >> 7);
                    count += 1;
                    (s1, v, (s1 + product - c) / q)
                } else {
                    (0, 0, 0)
                };
                t[base + S1][row] = signed(s1);
                bits(&mut t, row, base + S1_BITS, 14, (s1 + 6144) as u64);
                bits(&mut t, row, base + S1_SLACK, 14, (6144 - s1) as u64);
                t[base + SIGN][row] = Fp::from((v < 0) as u32);
                bits(&mut t, row, base + MAG, 11, v.unsigned_abs());
                bits(
                    &mut t,
                    row,
                    base + QUOTIENT,
                    21,
                    (quotient + (1 << 20)) as u64,
                );
            }
        }
        // An invalid norm still produces a trace. The terminal equality must fail.
        bits(
            &mut t,
            ROWS - 1,
            NORM_SLACK,
            26,
            NORM_BOUND.saturating_sub(norm),
        );
        bits(&mut t, ROWS - 1, LEN_SLACK, 9, 5000 - length);
        Ok(t)
    }
}
