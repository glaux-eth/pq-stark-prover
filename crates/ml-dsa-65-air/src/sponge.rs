//! SHAKE256 with one Keccak round per row. The cyclic trace resets after
//! each squeeze. All idle rows preserve state, including the final padding.
use super::*;

const RATE: usize = 136;
pub(super) const WORDS: usize = RATE / 4;
pub(super) const STATE_BITS: usize = 1600;
const C: usize = STATE_BITS;
const THETA: usize = C + 320;
pub(super) const INPUT: usize = THETA + 320;
pub(super) const QUEUE: usize = INPUT + 8 * RATE;
pub(super) const MAIN_END: usize = QUEUE + WORDS;

const ABSORB: usize = PUBLIC + PUBLIC_LEN;
const ROUND: usize = ABSORB + 1;
const TR: usize = ROUND + 1;
const MU: usize = TR + 1;
pub(super) const CHALLENGE: usize = MU + 1;
const IOTA: usize = CHALLENGE + 1;
const PREFIX_TR: usize = IOTA + 64;
const PREFIX_MU: usize = PREFIX_TR + 1;
const BLOCK: usize = PREFIX_MU + 1;
pub(super) const FIXED_END: usize = BLOCK + WORDS;
pub(super) const CONSTRAINTS: usize = 2 * STATE_BITS + 3 * 320 + 8 * RATE + WORDS + 16;

const RC: [u64; 24] = [
    0x1,
    0x8082,
    0x800000000000808a,
    0x8000000080008000,
    0x808b,
    0x80000001,
    0x8000000080008081,
    0x8000000000008009,
    0x8a,
    0x88,
    0x80008009,
    0x8000000a,
    0x8000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x80000001,
    0x8000000080008008,
];
const ROT: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn padded(input: &[u8], rate: usize) -> Vec<u8> {
    let mut bytes = input.to_vec();
    bytes.push(0x1f);
    bytes.resize(bytes.len().next_multiple_of(rate), 0);
    *bytes.last_mut().unwrap() |= 0x80;
    bytes
}

pub(super) fn schedule(pk: &PublicKey, formatted: &[u8]) -> (Columns<Fp>, usize) {
    let key = padded(pk, RATE);
    let mut message = padded(formatted, RATE);
    // Both prefixes come from the public words checked on squeeze rows.
    message[..64].fill(0);
    let challenge = padded(&[0; 64 + 768], RATE);
    let origin = (key.len() + message.len()) / RATE * 25 + 2;
    let last = origin + challenge.len() / 4 + 25;
    let n = (last + 1).next_power_of_two();
    let mut fixed = vec![vec![Fp::ZERO; n]; FIXED_COLS];
    let mut row = 0;
    for (input, reset) in [(&key, TR), (&message, MU), (&challenge, CHALLENGE)] {
        for (i, block) in input.as_chunks::<RATE>().0.iter().enumerate() {
            // Each challenge block receives the preceding 34 queue words.
            if reset == CHALLENGE {
                row = origin + (i + 1) * WORDS;
            }
            fixed[ABSORB][row] = Fp::ONE;
            if i == 0 && reset == MU {
                fixed[PREFIX_TR][row] = Fp::ONE;
            }
            if i == 0 && reset == CHALLENGE {
                fixed[PREFIX_MU][row] = Fp::ONE;
            }
            for (j, &word) in block.as_chunks::<4>().0.iter().enumerate() {
                fixed[BLOCK + j][row] = Fp::from(u32::from_le_bytes(word));
            }
            row += 1;
            for rc in RC {
                fixed[ROUND][row] = Fp::ONE;
                bits(&mut fixed, row, IOTA, 64, rc);
                row += 1;
            }
        }
        fixed[reset][row] = Fp::ONE;
        row += 1;
    }
    debug_assert_eq!(row, last + 1);
    (fixed, origin + 16)
}

fn parity(a: &[u64; 25]) -> ([u64; 5], [u64; 5]) {
    let c = std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let d = std::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    (c, d)
}

fn round(a: &mut [u64; 25], rc: u64) {
    let (_, d) = parity(a);
    let mut b = [0; 25];
    for (i, &word) in a.iter().enumerate() {
        let (x, y) = (i % 5, i / 5);
        b[y + 5 * ((2 * x + 3 * y) % 5)] = (word ^ d[x]).rotate_left(ROT[i] as u32);
    }
    for (i, v) in a.iter_mut().enumerate() {
        let (x, y) = (i % 5, i / 5);
        *v = b[i] ^ (!b[5 * y + (x + 1) % 5] & b[5 * y + (x + 2) % 5]);
    }
    a[0] ^= rc;
}

// Extend a public rejection stream past the reference crate's fixed buffer.
pub(super) fn xof(seed: &[u8], rate: usize, bytes: usize) -> Vec<u8> {
    let mut a = [0u64; 25];
    let permute = |a: &mut [u64; 25]| {
        for rc in RC {
            round(a, rc);
        }
    };
    for block in padded(seed, rate).chunks_exact(rate) {
        for (v, &word) in a.iter_mut().zip(block.as_chunks::<8>().0) {
            *v ^= u64::from_le_bytes(word);
        }
        permute(&mut a);
    }
    let mut out = Vec::with_capacity(bytes);
    loop {
        out.extend(
            a[..rate / 8]
                .iter()
                .flat_map(|x| x.to_le_bytes())
                .take(bytes - out.len()),
        );
        if out.len() == bytes {
            return out;
        }
        permute(&mut a);
    }
}

pub(super) fn witness(air: &Verification, main: &mut Columns<Fp>) {
    let f = &air.fixed;
    let mut a = [0u64; 25];
    let mut round_idx = 0;
    for row in 0..air.rows() {
        let (c, d) = parity(&a);
        for (i, &word) in a.iter().chain(&c).chain(&d).enumerate() {
            bits(main, row, i * 64, 64, word);
        }
        if f[ABSORB][row] == Fp::ONE {
            for j in 0..WORDS {
                let mut v = f[BLOCK + j][row] + main[QUEUE + j][row];
                if j < 16 {
                    v += f[PREFIX_TR][row] * air.public[j] + f[PREFIX_MU][row] * air.public[16 + j];
                }
                let v = v.as_u64();
                bits(main, row, INPUT + j * 32, 32, v);
                a[j / 2] ^= v << (32 * (j % 2));
            }
            round_idx = 0;
        } else if f[ROUND][row] == Fp::ONE {
            round(&mut a, RC[round_idx]);
            round_idx += 1;
        } else if [TR, MU, CHALLENGE].iter().any(|&i| f[i][row] == Fp::ONE) {
            a.fill(0);
        }
    }
}

fn xor<F: Ring>(a: F, b: F) -> F {
    a + b - (a + a) * b
}

pub(super) fn evaluate<F: Ring>(m: &[F], f: &[F], next: &[F], emit: &mut impl FnMut(F)) {
    let one = f[ONE];
    let two = one + one;
    let reset = f[TR] + f[MU] + f[CHALLENGE];
    let idle = one - reset - f[ROUND] - f[ABSORB];
    for &bit in m[..STATE_BITS].iter().chain(&m[INPUT..QUEUE]) {
        emit(bit * (bit - one));
    }
    for i in 0..320 {
        let c = m[C + i];
        emit(c * (c - one));
        let diff = m[i] + m[i + 320] + m[i + 640] + m[i + 960] + m[i + 1280] - c;
        // The column sum minus its parity must be 0, 2 or 4.
        emit(diff * (diff - two) * (diff - two - two));
        let (x, z) = (i / 64, i % 64);
        emit(
            m[THETA + i]
                - xor(
                    m[C + 64 * ((x + 4) % 5) + z],
                    m[C + 64 * ((x + 1) % 5) + (z + 63) % 64],
                ),
        );
    }
    for j in 0..WORDS {
        let offset = INPUT + 32 * j;
        let mut word = f[BLOCK + j] + m[QUEUE + j];
        if j < 16 {
            word = word + f[PREFIX_TR] * f[PUBLIC + j] + f[PREFIX_MU] * f[PUBLIC + 16 + j];
        }
        emit(f[ABSORB] * (pack(&m[offset..offset + 32]) - word));
    }
    for j in 0..16 {
        let word = pack(&m[32 * j..32 * j + 32]);
        let mut check = f[TR] * (word - f[PUBLIC + j]) + f[MU] * (word - f[PUBLIC + 16 + j]);
        if j < 12 {
            check = check + f[CHALLENGE] * (word - f[PUBLIC + 32 + j]);
        }
        emit(check);
    }
    // Theta and rho/pi. The theta correction has its own column, so
    // chi has degree six, iota seven, and the round selector gives eight.
    let mut b = [F::default(); STATE_BITS];
    for (i, rot) in ROT.iter().enumerate() {
        let (x, y) = (i % 5, i / 5);
        let lane = y + 5 * ((2 * x + 3 * y) % 5);
        for z in 0..64 {
            b[64 * lane + (z + rot) % 64] = xor(m[i * 64 + z], m[THETA + x * 64 + z]);
        }
    }
    for i in 0..STATE_BITS {
        let at = |delta: usize| b[i / 320 * 320 + (i % 320 + delta * 64) % 320];
        let chi = xor(b[i], (one - at(1)) * at(2));
        let output = if i < 64 { xor(chi, f[IOTA + i]) } else { chi };
        let absorb = if i < RATE * 8 {
            xor(m[i], m[INPUT + i])
        } else {
            m[i]
        };
        emit(next[i] - idle * m[i] - f[ABSORB] * absorb - f[ROUND] * output);
    }
}
