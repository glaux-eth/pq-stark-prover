//! SHA-256 compression and the SHA2-128s instantiation of H_msg.
use alloc::vec::Vec;
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (x, b) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *x = u32::from_be_bytes(*b)
    }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = s0
            .wrapping_add(s1)
            .wrapping_add(w[i - 7])
            .wrapping_add(w[i - 16]);
    }
    let mut v = *state;
    for (k, x) in K.into_iter().zip(w) {
        let [a, b, c, d, e, f, g, h] = v;
        let t = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(k)
            .wrapping_add(x);
        let u = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        v = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
    }
    for (s, x) in state.iter_mut().zip(v) {
        *s = s.wrapping_add(x)
    }
}
pub fn seed_block(seed: &[u8; 16]) -> [u8; 64] {
    let mut b = [0; 64];
    b[..16].copy_from_slice(seed);
    b
}
pub fn pk_seed_midstate(seed: &[u8; 16]) -> [u32; 8] {
    let mut s = IV;
    compress(&mut s, &seed_block(seed));
    s
}
pub(crate) fn bytes(s: [u32; 8]) -> [u8; 32] {
    s.map(u32::to_be_bytes).as_flattened().try_into().unwrap()
}
pub(crate) fn hash(parts: &[&[u8]], blocks: &mut Vec<[u8; 64]>) -> [u8; 32] {
    let mut data = Vec::new();
    for p in parts {
        data.extend_from_slice(p)
    }
    let bits = data.len() as u64 * 8;
    data.push(0x80);
    data.resize((data.len() + 8).next_multiple_of(64) - 8, 0);
    data.extend(bits.to_be_bytes());
    let mut s = IV;
    for b in data.as_chunks::<64>().0 {
        compress(&mut s, b);
        blocks.push(*b)
    }
    bytes(s)
}
/// The message includes the Pure mode and context prefix.
pub fn h_msg_sha2_128s(
    r: &[u8; 16],
    pk: &[u8; 32],
    prefixed: &[u8],
    blocks: &mut Vec<[u8; 64]>,
) -> [u8; 30] {
    let d = hash(&[r, pk, prefixed], blocks);
    hash(&[r, &pk[..16], &d, &[0; 4]], blocks)[..30]
        .try_into()
        .unwrap()
}
