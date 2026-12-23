//! SHAKE256 with a 1088-bit rate and little-endian lanes.
use crate::{N, Q, stark_cost::Counts};

const RATE: usize = 136;
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn permute(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        let parity: [u64; 5] =
            std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let mut b = [0; 25];
        for x in 0..5 {
            let d = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let i = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[i] ^ d).rotate_left(ROTATION[i]);
            }
        }
        for (row, tmp) in a
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip(b.as_chunks::<5>().0)
        {
            for x in 0..5 {
                row[x] = tmp[x] ^ (!tmp[(x + 1) % 5] & tmp[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

struct Xof {
    lanes: [u64; 25],
    pos: usize,
    permutations: usize,
}

impl Xof {
    fn xor(&mut self, pos: usize, byte: u8) {
        self.lanes[pos / 8] ^= (byte as u64) << (8 * (pos % 8));
    }

    fn advance(&mut self) {
        permute(&mut self.lanes);
        self.permutations += 1;
        self.pos = 0;
    }

    fn new(prefix: &[u8], msg: &[u8]) -> Self {
        let mut sponge = Self {
            lanes: [0; 25],
            pos: 0,
            permutations: 0,
        };
        for &byte in prefix.iter().chain(msg) {
            sponge.xor(sponge.pos, byte);
            sponge.pos += 1;
            if sponge.pos == RATE {
                sponge.advance();
            }
        }
        sponge.xor(sponge.pos, 0x1f);
        sponge.xor(RATE - 1, 0x80);
        sponge.advance();
        sponge
    }

    fn byte(&mut self) -> u8 {
        if self.pos == RATE {
            self.advance();
        }
        let pos = self.pos;
        self.pos += 1;
        (self.lanes[pos / 8] >> (8 * (pos % 8))) as u8
    }
}

pub fn shake256(input: &[u8], output: &mut [u8]) {
    let mut xof = Xof::new(&[], input);
    output.fill_with(|| xof.byte());
}

pub(crate) fn sample(mut next: impl FnMut() -> u16, counts: &mut Counts) -> [u32; N] {
    std::array::from_fn(|_| {
        loop {
            let candidate = u32::from(next());
            counts.draws += 1;
            if candidate < 5 * Q {
                break candidate % Q;
            }
        }
    })
}

pub(crate) fn hash_to_point(nonce: &[u8], msg: &[u8], counts: &mut Counts) -> [u32; N] {
    let mut xof = Xof::new(nonce, msg);
    let point = sample(|| u16::from_be_bytes([xof.byte(), xof.byte()]), counts);
    counts.permutations = xof.permutations;
    point
}
