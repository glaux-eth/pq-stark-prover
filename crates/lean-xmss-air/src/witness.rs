//! Trace generation. An invalid signature still fills a complete trace, so the
//! constraints alone decide acceptance.
use crate::*;
use lean_xmss_poseidon::{BASE, LEAF_DOMAIN};

fn put(t: &mut Columns<Fp>, row: usize, base: usize, values: &[Fp]) {
    for (col, &v) in t[base..].iter_mut().zip(values) {
        col[row] = v;
    }
}

fn bits(t: &mut Columns<Fp>, row: usize, base: usize, len: usize, value: u64) {
    for (i, col) in t[base..base + len].iter_mut().enumerate() {
        col[row] = Fp::from(((value >> i) & 1) as u32);
    }
}

fn permute(t: &mut Columns<Fp>, row: usize, lanes: [Fp; 12]) -> [Fp; 12] {
    put(t, row, 0, &lanes);
    poseidon::run(lanes, |col, v| {
        t[col][row] = v;
        v
    })
}

/// First four lanes of the feed-forward compression.
fn compress(t: &mut Columns<Fp>, row: usize, lanes: [Fp; 12]) -> [Fp; 4] {
    let out = permute(t, row, lanes);
    std::array::from_fn(|i| out[i] + lanes[i])
}

pub(crate) fn trace(instance: &Instance, signature: &Signature) -> Result<Columns<Fp>> {
    fill(instance, signature, |_| {})
}

/// `adjust` lets tests replace the honest digits before the schedule is built.
pub(crate) fn fill(
    instance: &Instance,
    signature: &Signature,
    adjust: impl FnOnce(&mut [u64; DIGITS]),
) -> Result<Columns<Fp>> {
    if signature.path.len() != instance.height as usize || signature.epoch != instance.epoch {
        return Err(Error::Shape);
    }
    let epoch = instance.epoch;
    let parameter = &instance.public[PUBLIC_PARAMETER..PUBLIC_MESSAGE];
    let mut t = vec![vec![Fp::ZERO; ROWS]; MAIN_COLS];
    // Compression lanes: payload, parameter, tweak.
    let keyed = |first: &[Fp], second: &[Fp], tweak: u64| {
        let mut lanes = [Fp::ZERO; 12];
        lanes[..first.len()].copy_from_slice(first);
        lanes[first.len()..8].copy_from_slice(second);
        lanes[8..11].copy_from_slice(parameter);
        lanes[11] = fp(tweak);
        lanes
    };

    let lanes = keyed(
        &signature.randomness,
        &instance.public[PUBLIC_MESSAGE..PUBLIC_EPOCH],
        tweak::message(instance.height, epoch),
    );
    let out = permute(&mut t, 0, lanes);
    let words: [u64; WORDS] = std::array::from_fn(|i| (out[i] + lanes[i]).as_u64());
    let mut digits = std::array::from_fn(|i| {
        let (word, place) = (words[i / WORD_DIGITS], i % WORD_DIGITS);
        (word >> (3 * place)) & 7
    });
    adjust(&mut digits);
    let digit = |i: usize| digits.get(i).copied().unwrap_or(0);
    high_parts(&mut t, words.map(|w| w >> 30));

    let mut sponge = [Fp::ZERO; 12];
    sponge[..3].copy_from_slice(parameter);
    sponge[3] = fp(tweak::leaf(epoch));
    sponge[6] = Fp::from(LEAF_DOMAIN);
    sponge = permute(&mut t, 1, sponge);

    // `chain` is also the number of queue shifts so far.
    let mut chain = 0;
    let mut position = digit(0);
    let value_of = |i: usize| signature.chains.get(i).copied().unwrap_or_default();
    let mut value = value_of(0);
    for row in 0..=FINISH_ROW {
        queue(&mut t, row, chain, digit);
        if row < CHAIN_ROW {
            continue;
        }
        put(&mut t, row, NODE, &value);
        put(&mut t, row, SPONGE, &sponge);
        t[POSITION][row] = fp(position);
        t[CHAIN][row] = Fp::from(chain as u32);
        if row == FINISH_ROW {
            sponge[0] += Fp::ONE;
            value = *permute(&mut t, row, sponge).first_chunk().unwrap();
        } else if position == u64::from(BASE) - 1 {
            t[ABSORB][row] = Fp::ONE;
            for (lane, v) in sponge.iter_mut().zip(value) {
                *lane += v;
            }
            sponge = permute(&mut t, row, sponge);
            chain += 1;
            position = digit(chain);
            value = value_of(chain);
        } else {
            let tweak = tweak::chain(epoch, chain as u8, position as u8);
            value = compress(&mut t, row, keyed(&value, &[Fp::ZERO; 4], tweak));
            position += 1;
        }
    }
    // Shift out the spare digits, then hold.
    for row in TREE_ROW..ROWS {
        let shifts = (row - FINISH_ROW).min(SPARE - 1);
        queue(&mut t, row, chain + shifts, digit);
    }

    let mut index = epoch;
    for (level, sibling) in (1u32..).zip(&signature.path) {
        let row = FINISH_ROW + level as usize;
        put(&mut t, row, NODE, &value);
        put(&mut t, row, SPONGE, sibling);
        t[INDEX][row] = Fp::from(index);
        t[BIT][row] = Fp::from(index & 1);
        let (left, right) = if index & 1 == 0 {
            (value, *sibling)
        } else {
            (*sibling, value)
        };
        index >>= 1;
        let lanes = keyed(&left, &right, tweak::tree(level, index));
        value = compress(&mut t, row, lanes);
    }
    let end = TREE_ROW + signature.path.len();
    put(&mut t, end, NODE, &value);
    for row in end..ROWS {
        permute(&mut t, row, [Fp::ZERO; 12]);
    }
    Ok(t)
}

fn queue(t: &mut Columns<Fp>, row: usize, shifts: usize, digit: impl Fn(usize) -> u64) {
    for i in 0..DIGITS {
        t[QUEUE + i][row] = fp(digit(shifts + i));
    }
    bits(t, row, DIGIT_BITS, 3, digit(shifts));
}

/// One high part reaches the checked head on each of the first five rows.
fn high_parts(t: &mut Columns<Fp>, high: [u64; WORDS]) {
    for row in 0..ROWS {
        let tail = &high[row.min(WORDS - 1)..];
        for (i, &v) in tail.iter().enumerate() {
            t[HIGH + i][row] = fp(v);
        }
        bits(t, row, HIGH_BITS, HIGH_LEN, tail[0]);
        // Zero slack has no inverse, so the rejected word P - 1 cannot pass.
        let slack = fp(u64::from(u32::MAX) - (tail[0] >> 2));
        t[INVERSE][row] = slack.inv().unwrap_or_default();
    }
}
