use super::*;
use constraints::{Draw, absorb_key};
use schedule::{IOTA, KEY_BLOCKS, KEY_START, Op, RHO, program, sampling};

pub(crate) fn bits(t: &mut Columns<Fp>, row: usize, col: usize, n: usize, value: u64) {
    for (i, c) in t[col..col + n].iter_mut().enumerate() {
        c[row] = Fp::from(((value >> i) & 1) as u32);
    }
}

fn signed(x: i64) -> Fp {
    let v = fp(x.unsigned_abs());
    if x < 0 { -v } else { v }
}

/// Sign, seven low bits and a terminated unary high part, most significant bit first.
fn decode(payload: &[u8]) -> Result<[i64; N]> {
    let mut stream = payload
        .iter()
        .flat_map(|&b| (0..8).rev().map(move |i| (b >> i) & 1));
    let mut s2 = [0; N];
    for x in &mut s2 {
        let mut bit = || stream.next().ok_or(Error::Witness);
        let negative = bit()? == 1;
        for _ in 0..7 {
            *x = 2 * *x + i64::from(bit()?);
        }
        while bit()? == 0 {
            *x += 128;
            if *x > 2047 {
                return Err(Error::Witness);
            }
        }
        if negative {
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

/// Fill the Keccak columns and return the 612 squeezed draws.
fn sponge(t: &mut Columns<Fp>, input: &[u8; 72], h: &[u32; N]) -> Vec<u16> {
    let mut shake = [0; 136];
    shake[..72].copy_from_slice(input);
    shake[72] = 0x1f;
    shake[135] = 0x80;
    let mut key = [[0; 136]; KEY_BLOCKS];
    let flat = key.as_flattened_mut();
    for (dst, x) in flat.as_chunks_mut::<2>().0.iter_mut().zip(h) {
        *dst = (*x as u16).to_be_bytes();
    }
    flat[2 * N] = 1;
    *flat.last_mut().unwrap() = 0x80;

    let mut lanes = [0u64; 25];
    let mut draws = Vec::new();
    for row in 0..ROWS {
        for (i, &lane) in lanes.iter().enumerate() {
            bits(t, row, STATE + 64 * i, 64, lane);
        }
        let parity: [u64; 5] =
            core::array::from_fn(|x| (0..5).fold(0, |p, y| p ^ lanes[x + 5 * y]));
        let delta: [u64; 5] =
            core::array::from_fn(|x| parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1));
        for x in 0..5 {
            bits(t, row, PARITY + 64 * x, 64, parity[x]);
            bits(t, row, DELTA + 64 * x, 64, delta[x]);
        }
        let mut absorb = |block: &[u8; 136]| {
            for (lane, bytes) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
                *lane ^= u64::from_le_bytes(*bytes);
            }
        };
        match program(row) {
            Op::Shake => absorb(&shake),
            Op::Key(i) => absorb(&key[i]),
            Op::Round(r) => {
                let mut b = [0u64; 25];
                for (i, &lane) in lanes.iter().enumerate() {
                    let (x, y) = (i % 5, i / 5);
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = (lane ^ delta[x]).rotate_left(RHO[i] as u32);
                }
                for (i, lane) in lanes.iter_mut().enumerate() {
                    let at = |d: usize| b[i / 5 * 5 + (i + d) % 5];
                    *lane = at(0) ^ (!at(1) & at(2));
                }
                lanes[0] ^= IOTA[r];
            }
            Op::Load => {
                for lane in &lanes[..17] {
                    for &bytes in lane.to_le_bytes().as_chunks::<2>().0 {
                        draws.push(u16::from_be_bytes(bytes));
                    }
                }
            }
            Op::Hold => {}
            Op::Clear => lanes.fill(0),
        }
    }
    draws
}

/// Build the main trace of a decodable signature. A failed norm or ring
/// equation still yields a trace, which then violates the constraints.
pub fn trace(pk: &[u8], message: &Word, sig: &[u8]) -> Result<Columns<Fp>> {
    let h = decode_key(pk)?;
    if sig.len() != SIG_LEN || sig[0] != 0x39 {
        return Err(Error::Witness);
    }
    let s2 = decode(&sig[41..])?;
    let mut input = [0; 72];
    input[..40].copy_from_slice(&sig[1..41]);
    input[40..].copy_from_slice(message);

    let mut t = vec![vec![Fp::ZERO; ROWS]; MAIN_COLS];
    let draws = sponge(&mut t, &input, &h);
    // The high half is the witness for the reduction modulo X^512 + 1.
    let mut product = [0i64; 2 * N];
    for (i, &x) in s2.iter().enumerate() {
        for (y, &coefficient) in product[i..i + N].iter_mut().zip(&h) {
            *y += x * i64::from(coefficient);
        }
    }

    let q = i64::from(Q);
    let bound = i64::from(S1_BOUND);
    let mut count = 0;
    let mut norm = 0u64;
    let mut length = 0u64;
    let mut drawn = 0;
    for row in 0..ROWS {
        t[COUNT][row] = fp(count as u64);
        t[NORM][row] = fp(norm);
        t[LENGTH][row] = fp(length);
        let active = sampling(row);
        let mut raw = 0;
        if active {
            let end = (drawn / WORDS + 1) * WORDS;
            for (i, &draw) in draws[drawn..end].iter().enumerate() {
                t[QUEUE + i][row] = Fp::from(u32::from(draw));
            }
            raw = i64::from(draws[drawn]);
            drawn += 1;
        }
        let c = raw % q;
        let reject = raw >= 5 * q;
        let take = active && !reject && count < N;
        let (mut s1, mut v, mut quotient, mut carry) = (0, 0, 0, 0);
        if take {
            v = s2[count];
            carry = product[count + N];
            let reduced = product[count] - carry;
            s1 = (c - reduced + bound).rem_euclid(q) - bound;
            quotient = (s1 + reduced - c) / q;
            norm += (s1 * s1 + v * v) as u64;
            length += 9 + (v.unsigned_abs() >> 7);
            count += 1;
        }
        t[LANE + TAKE][row] = Fp::from(u32::from(take));
        t[LANE + REJECT][row] = Fp::from(u32::from(reject));
        t[LANE + SIGN][row] = Fp::from(u32::from(v < 0));
        t[LANE + CARRY][row] = signed(carry);
        for (col, width, value) in [
            (C_BITS, 14, c),
            (C_SLACK, 14, q - 1 - c),
            (S1_BITS, 14, s1 + bound),
            (S1_SLACK, 14, bound - s1),
            (MAG, 11, v.abs()),
            (QUOTIENT, 21, quotient + (1 << 20)),
        ] {
            bits(&mut t, row, LANE + col, width, value as u64);
        }
    }
    // 612 draws leave more than ten standard deviations of margin.
    if count != N {
        return Err(Error::Witness);
    }
    let last = ROWS - 1;
    bits(
        &mut t,
        last,
        NORM_SLACK,
        26,
        NORM_BOUND.saturating_sub(norm),
    );
    bits(
        &mut t,
        last,
        LEN_SLACK,
        9,
        MAX_PAYLOAD_BITS.saturating_sub(length),
    );
    Ok(t)
}

pub(crate) fn auxiliary(main: &Columns<Fp>, tau: Fp4) -> Result<Columns<Fp4>> {
    if main.len() != MAIN_COLS || main.iter().any(|c| c.len() != ROWS) {
        return Err(Error::Shape);
    }
    let row_of = |cols: core::ops::Range<usize>, row: usize| -> Vec<Fp4> {
        main[cols].iter().map(|c| Fp4::from_base(c[row])).collect()
    };
    let tau512 = tau.pow(N as u64);
    let mut acc = [Fp4::ZERO; AUX_COLS];
    let mut out = vec![vec![Fp4::ZERO; ROWS]; AUX_COLS];
    for row in 0..ROWS {
        for (col, &v) in out.iter_mut().zip(&acc) {
            col[row] = v;
        }
        if let Op::Key(block) = program(row) {
            debug_assert_eq!(row, KEY_START + 25 * block);
            let [tail, full] = absorb_key(
                &row_of(0..RATE, row),
                &row_of(0..RATE, row + 1),
                acc[ACC_KEY],
                tau,
            );
            acc[ACC_KEY] = if block + 1 == KEY_BLOCKS { tail } else { full };
        }
        if main[LANE + TAKE][row] != Fp::ZERO {
            let d = row_of(LANE..LANE + LANE_COLS, row);
            let draw = Draw::new(&d);
            for (j, value) in [(ACC_S2, draw.s2), (ACC_RHS, draw.rhs(d[CARRY], tau512))] {
                acc[j] = acc[j] * tau + value;
            }
        }
    }
    Ok(out)
}
