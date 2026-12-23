use super::*;
use constraints::{constant, pack};

const RHO: [usize; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const IOTA: [u64; 24] = [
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
const POS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];
pub(super) const FIRST_LOAD: usize = 25;
pub(super) const BLOCKS: usize = 9;
const MESSAGE: usize = FIRST_LOAD + 34 * (BLOCKS - 1) + 1;
const KEY: usize = MESSAGE + 25;
const END: usize = KEY + 7 * 25;

#[derive(Clone, Copy)]
enum Op {
    Absorb(usize),
    Round(usize),
    Load,
    Hold,
    Clear,
}

fn program(row: usize) -> Op {
    match row {
        0 => Op::Absorb(0),
        1..FIRST_LOAD => Op::Round(row - 1),
        FIRST_LOAD..MESSAGE => match (row - FIRST_LOAD) % 34 {
            0 => Op::Load,
            r @ 1..=24 => Op::Round(r - 1),
            _ => Op::Hold,
        },
        MESSAGE..END => match (row - MESSAGE) % 25 {
            0 => Op::Absorb(1 + (row - MESSAGE) / 25),
            r => Op::Round(r - 1),
        },
        _ => Op::Clear,
    }
}

pub(super) fn fixed() -> Columns<Fp> {
    let mut cols = (0..FIXED_COLS)
        .map(|_| Vec::with_capacity(ROWS))
        .collect::<Vec<_>>();
    for row in 0..ROWS {
        let mut values = [Fp::ZERO; FIXED_COLS];
        let mut set = |i: usize| values[i - MAIN_COLS] = Fp::ONE;
        set(ONE);
        if row == 0 {
            set(FIRST);
        }
        if (FIRST_LOAD + 1..=FIRST_LOAD + 34 * BLOCKS).contains(&row) {
            set(SAMPLE);
        }
        if row == ROWS - 1 {
            set(LAST);
        }
        if row == KEY {
            set(MSG_OUT);
        }
        if row == END {
            set(PK_OUT);
        }
        match program(row) {
            Op::Absorb(i) => set(ABSORB + i),
            Op::Round(r) => {
                set(ROUND);
                for (j, p) in POS.iter().enumerate() {
                    if IOTA[r] >> p & 1 != 0 {
                        set(RC + j);
                    }
                }
            }
            Op::Load => {
                set(LOAD);
                set(HOLD);
            }
            Op::Hold => set(HOLD),
            Op::Clear => {}
        }
        for (c, v) in cols.iter_mut().zip(values) {
            c.push(v);
        }
    }
    cols
}

fn xor<F: Ring>(a: F, b: F) -> F {
    let ab = a * b;
    a + b - ab - ab
}

impl Instance {
    pub(super) fn keccak_constraints<F: Ring>(&self, f: &Frame<'_, F>, emit: &mut impl FnMut(F)) {
        let a = f.current;
        let one = a[ONE];
        let mut b = [F::default(); 1600];
        for x in 0..5 {
            for z in 0..64 {
                let i = x * 64 + z;
                let parity = (1..5).fold(a[i], |p, y| xor(p, a[i + 320 * y]));
                emit(a[PARITY + i] - parity);
                let left = a[PARITY + 64 * ((x + 4) % 5) + z];
                let right = a[PARITY + 64 * ((x + 1) % 5) + (z + 63) % 64];
                emit(a[DELTA + i] - xor(left, right));
                for y in 0..5 {
                    let src = x + 5 * y;
                    let dest = y + 5 * ((2 * x + 3 * y) % 5);
                    b[64 * dest + (z + RHO[src]) % 64] = xor(a[64 * src + z], a[DELTA + i]);
                }
            }
        }
        let mut rc = [F::default(); 64];
        for (j, p) in POS.iter().enumerate() {
            rc[*p] = a[RC + j];
        }
        let keep = a[ABSORB + 3..RC].iter().fold(a[HOLD], |v, &s| v + s);
        for i in 0..1600 {
            let neighbor = |d: usize| b[i / 320 * 320 + (i + d * 64) % 320];
            let chi = xor(b[i], (one - neighbor(1)) * neighbor(2));
            let mut out = a[ROUND] * chi + keep * a[i];
            if i < 64 {
                out = out + rc[i] * (one - chi - chi);
            }
            // Exactly one selector can fire. Only later key blocks xor
            // against a previous state. Other absorptions reset capacity too.
            if i < 1088 {
                let mut flip = F::default();
                for (j, block) in self.blocks.iter().enumerate() {
                    if (block[i / 8] >> (i % 8)) & 1 != 0 {
                        if j < 3 {
                            out = out + a[ABSORB + j];
                        } else {
                            flip = flip + a[ABSORB + j];
                        }
                    }
                }
                out = out + flip * (one - a[i] - a[i]);
            }
            emit(f.next[i] - out);
        }

        for i in 0..68 {
            let p = i * 16;
            let hi = pack(&a[p..p + 8]);
            let lo = pack(&a[p + 8..p + 16]);
            let word = constant(one, 256) * hi + lo;
            let shifted = if i < 66 {
                a[QUEUE + i + 2]
            } else {
                F::default()
            };
            emit(f.next[QUEUE + i] - shifted - a[LOAD] * (word - shifted));
        }
        for i in 0..8 {
            let word = pack(&a[32 * i..32 * i + 32]);
            for (gate, index) in [(PK_OUT, i), (MSG_OUT, 8 + i)] {
                emit(a[gate] * (word - constant(one, f.public[index].as_u64())));
            }
        }
        emit(constant(one, f.public[16].as_u64()) - one);
    }

    pub(super) fn sponge(&self, t: &mut Columns<Fp>) -> Vec<u16> {
        let mut lanes = [0u64; 25];
        let mut draws = Vec::new();
        for row in 0..ROWS {
            for (i, &word) in lanes.iter().enumerate() {
                witness::bits(t, row, 64 * i, 64, word);
            }
            let parity: [u64; 5] =
                std::array::from_fn(|x| (0..5).fold(0, |p, y| p ^ lanes[x + 5 * y]));
            let delta: [u64; 5] =
                std::array::from_fn(|x| parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1));
            for x in 0..5 {
                witness::bits(t, row, PARITY + 64 * x, 64, parity[x]);
                witness::bits(t, row, DELTA + 64 * x, 64, delta[x]);
            }
            match program(row) {
                Op::Absorb(i) => {
                    if i < 3 {
                        lanes.fill(0);
                    }
                    for (word, chunk) in lanes.iter_mut().zip(self.blocks[i].as_chunks::<8>().0) {
                        *word ^= u64::from_le_bytes(*chunk);
                    }
                }
                Op::Round(r) => {
                    let mut b = [0u64; 25];
                    for (i, &lane) in lanes.iter().enumerate() {
                        let (x, y) = (i % 5, i / 5);
                        b[y + 5 * ((2 * x + 3 * y) % 5)] =
                            (lane ^ delta[x]).rotate_left(RHO[i] as u32);
                    }
                    for (dst, src) in lanes
                        .as_chunks_mut::<5>()
                        .0
                        .iter_mut()
                        .zip(b.as_chunks::<5>().0)
                    {
                        for x in 0..5 {
                            dst[x] = src[x] ^ (!src[(x + 1) % 5] & src[(x + 2) % 5]);
                        }
                    }
                    lanes[0] ^= IOTA[r];
                }
                Op::Load => {
                    for &lane in &lanes[..17] {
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
}
