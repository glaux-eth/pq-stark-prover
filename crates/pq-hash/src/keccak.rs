//! Keccak-256 with the Ethereum suffix (0x01).
use crate::Digest;

const RC: [u64; 24] = [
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
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in RC {
        let c: [u64; 5] =
            core::array::from_fn(|i| a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20]);
        let mut b = [0; 25];
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let i = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[i] ^ d).rotate_left(RHO[i]);
            }
        }
        for (row, r) in a
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip(b.as_chunks::<5>().0.iter())
        {
            for x in 0..5 {
                row[x] = r[x] ^ (!r[(x + 1) % 5] & r[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

pub fn keccak256(input: &[u8]) -> Digest {
    const RATE: usize = 136;
    fn absorb(state: &mut [u64; 25], block: &[u8]) {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0.iter()) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        keccak_f1600(state);
    }
    let mut state = [0; 25];
    let (blocks, tail) = input.as_chunks::<RATE>();
    for block in blocks {
        absorb(&mut state, block);
    }

    let mut block = [0; RATE];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] = 1;
    block[RATE - 1] |= 0x80;
    absorb(&mut state, &block);
    let mut out = [0; 32];
    for (bytes, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        bytes.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

#[test]
fn keccak_vectors() {
    for (len, digest) in [
        (
            0,
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        ),
        (
            135,
            "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
        ),
        (
            136,
            "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
        ),
        (
            137,
            "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39",
        ),
    ] {
        assert_eq!(crate::hex(&keccak256(&[b'a'; 137][..len])), digest);
    }
}
