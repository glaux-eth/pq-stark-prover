//! Keccak-f[1600]. Lane x + 5*y holds bits z = 0..63, least significant first.
pub type State = [u64; 25];
pub const RATE: usize = 136;
pub type Block = [u8; RATE];
pub const ROUNDS: usize = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum DomainPad {
    #[default]
    Keccak256 = 0x01,
    Shake256 = 0x1f,
}

pub const RC: [u64; ROUNDS] = [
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
pub const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

pub const fn pi(x: usize, y: usize) -> usize {
    y + 5 * ((2 * x + 3 * y) % 5)
}

/// Expose the intermediate values needed to build a single AIR row.
pub fn theta_rho_pi(a: &State) -> ([u64; 5], State) {
    let c: [_; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let mut b = [0; 25];
    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            let i = x + 5 * y;
            b[pi(x, y)] = (a[i] ^ d).rotate_left(RHO[i]);
        }
    }
    (c, b)
}

pub fn chi(b: &State) -> State {
    core::array::from_fn(|i| {
        let row = i / 5 * 5;
        b[i] ^ (!b[row + (i + 1) % 5] & b[row + (i + 2) % 5])
    })
}

pub fn keccak_f1600(state: &mut State) {
    for rc in RC {
        *state = chi(&theta_rho_pi(state).1);
        state[0] ^= rc;
    }
}

pub fn absorb(state: &mut State, block: &Block) {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
}

/// Includes a separate padding block for a rate-aligned message.
pub fn padded_blocks(data: &[u8], pad: DomainPad) -> impl Iterator<Item = Block> + '_ {
    let (blocks, tail) = data.as_chunks::<RATE>();
    let mut last = [0; RATE];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = pad as u8;
    last[RATE - 1] |= 0x80;
    blocks.iter().copied().chain(core::iter::once(last))
}

pub fn digest(state: &State) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (dst, lane) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        dst.copy_from_slice(&lane.to_le_bytes());
    }
    bytes
}

/// The verifier only needs the first 32 bytes of the sponge output.
pub fn hash256(data: &[u8], pad: DomainPad) -> [u8; 32] {
    let mut state = [0; 25];
    for block in padded_blocks(data, pad) {
        absorb(&mut state, &block);
        keccak_f1600(&mut state);
    }
    digest(&state)
}
