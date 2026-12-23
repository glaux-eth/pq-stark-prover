// SPDX-License-Identifier: MIT
//! Pure-Rust, dependency-free Keccak-f[1600] sponge for Ethereum Keccak-256 (`0x01`)
//! and SHAKE256 (`0x1f`) with exact permutation and call instrumentation.
//!
//! EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK benchmark support.

/// Rate in bytes for 256-bit security level (`1600 - 2 * 256 = 1088` bits = `136` bytes).
pub const RATE: usize = 136;

/// Domain-separation suffix for Ethereum Keccak-256 (pre-NIST padding).
pub const SUFFIX_KECCAK256: u8 = 0x01;

/// Domain-separation suffix for NIST FIPS 202 SHAKE256.
pub const SUFFIX_SHAKE256: u8 = 0x1f;

/// Exact hash call and Keccak-f[1600] permutation counters observed during execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashCounter {
    pub keccak256_calls: usize,
    pub keccak256_perms: usize,
    pub shake256_calls: usize,
    pub shake256_perms: usize,
}

impl HashCounter {
    /// Total Keccak-f[1600] permutations executed across both Keccak-256 and SHAKE256.
    pub const fn total_perms(&self) -> usize {
        self.keccak256_perms + self.shake256_perms
    }

    /// Total sponge calls executed across both Keccak-256 and SHAKE256.
    pub const fn total_calls(&self) -> usize {
        self.keccak256_calls + self.shake256_calls
    }

    /// Accumulate another counter into `self`.
    pub fn add_assign(&mut self, other: Self) {
        self.keccak256_calls += other.keccak256_calls;
        self.keccak256_perms += other.keccak256_perms;
        self.shake256_calls += other.shake256_calls;
        self.shake256_perms += other.shake256_perms;
    }
}

fn permute(a: &mut [u64; 25]) {
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    for rc in RC {
        let c = [0, 1, 2, 3, 4].map(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let mut b = [0u64; 25];
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let i = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[i] ^ d).rotate_left(ROT[i]);
            }
        }
        for (row, old) in a
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip(b.as_chunks::<5>().0)
        {
            for x in 0..5 {
                row[x] = old[x] ^ (!old[(x + 1) % 5] & old[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

fn sponge(input: &[u8], suffix: u8, out: &mut [u8]) -> usize {
    let mut state = [0u64; 25];
    let mut perms = 0usize;
    let mut absorb = |block: &[u8]| {
        for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*bytes);
        }
        permute(&mut state);
        perms += 1;
    };
    let (blocks, rest) = input.as_chunks::<RATE>();
    for block in blocks {
        absorb(block);
    }
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] = suffix;
    last[RATE - 1] |= 0x80;
    absorb(&last);

    for (i, block) in out.chunks_mut(RATE).enumerate() {
        if i != 0 {
            permute(&mut state);
            perms += 1;
        }
        for (bytes, lane) in block.chunks_mut(8).zip(state) {
            bytes.copy_from_slice(&lane.to_le_bytes()[..bytes.len()]);
        }
    }
    perms
}

/// Uninstrumented Ethereum Keccak-256 (`0x01` padding) for timing benchmarks.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let _ = sponge(input, SUFFIX_KECCAK256, &mut out);
    out
}

/// Instrumented Ethereum Keccak-256 recording exact calls and Keccak-f[1600] permutations.
pub fn keccak256_counted(input: &[u8], counter: &mut HashCounter) -> [u8; 32] {
    let mut out = [0u8; 32];
    let perms = sponge(input, SUFFIX_KECCAK256, &mut out);
    counter.keccak256_calls += 1;
    counter.keccak256_perms += perms;
    out
}

/// Uninstrumented SHAKE256 (`0x1f` padding).
pub fn shake256(input: &[u8], out: &mut [u8]) {
    let _ = sponge(input, SUFFIX_SHAKE256, out);
}

/// Instrumented SHAKE256 recording exact calls and Keccak-f[1600] permutations.
pub fn shake256_counted(input: &[u8], out: &mut [u8], counter: &mut HashCounter) {
    let perms = sponge(input, SUFFIX_SHAKE256, out);
    counter.shake256_calls += 1;
    counter.shake256_perms += perms;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_keccak256_padding_boundaries_and_counts() {
        let cases = [
            (
                0usize,
                1usize,
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
            (
                135,
                1,
                "29e3704feeca7fb9ba229f0fa04d9b36449cf3ad6e1d85d9cfff3a10df9abc3e",
            ),
            (
                136,
                2,
                "3a5912a7c5faa06ee4fe906253e339467a9ce87d533c65be3c15cb231cdb25f9",
            ),
            (
                137,
                2,
                "bee7fbb405cb0d91a8775e338c4a5e4b5d6b2d051f687fa942043cffdc73bd28",
            ),
        ];
        for (len, expected_perms, expected_hex) in cases {
            let mut counter = HashCounter::default();
            let digest = keccak256_counted(&vec![0u8; len], &mut counter);
            let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(actual, expected_hex);
            assert_eq!(counter.keccak256_calls, 1);
            assert_eq!(counter.keccak256_perms, expected_perms);
            assert_eq!(counter.shake256_calls, 0);
            assert_eq!(counter.shake256_perms, 0);
            assert_eq!(digest, keccak256(&vec![0u8; len]));
        }
    }

    #[test]
    fn multi_block_wots_and_fors_permutation_counts() {
        // WOTS_PK compression input is 842 B = 6 * 136 + 26 -> 7 Keccak-f[1600] permutations.
        let mut wots_ctr = HashCounter::default();
        let _ = keccak256_counted(&[0u8; 842], &mut wots_ctr);
        assert_eq!(wots_ctr.keccak256_calls, 1);
        assert_eq!(wots_ctr.keccak256_perms, 7);

        // FORS_ROOTS compression input is 382 B = 2 * 136 + 110 -> 3 Keccak-f[1600] permutations.
        let mut fors_ctr = HashCounter::default();
        let _ = keccak256_counted(&[0u8; 382], &mut fors_ctr);
        assert_eq!(fors_ctr.keccak256_calls, 1);
        assert_eq!(fors_ctr.keccak256_perms, 3);
    }

    #[test]
    fn shake256_empty_vector_and_counts() {
        let mut out = [0u8; 4];
        let mut ctr = HashCounter::default();
        shake256_counted(&[], &mut out, &mut ctr);
        assert_eq!(out, [0x46, 0xb9, 0xdd, 0x2b]);
        assert_eq!(ctr.shake256_calls, 1);
        assert_eq!(ctr.shake256_perms, 1);
        assert_eq!(ctr.keccak256_calls, 0);

        // Multi-block squeeze (800 B = ceil(800 / 136) = 6 blocks: 1 absorb + 5 extra squeezes).
        let mut wide = [0u8; 800];
        let mut wide_ctr = HashCounter::default();
        shake256_counted(&[0u8; 74], &mut wide, &mut wide_ctr);
        assert_eq!(wide_ctr.shake256_calls, 1);
        assert_eq!(wide_ctr.shake256_perms, 6);
    }
}
