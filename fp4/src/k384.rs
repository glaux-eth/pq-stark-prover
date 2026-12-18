// SPDX-License-Identifier: MIT
use crate::{Fp, Fp4};

pub type Digest384 = [u8; 48];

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
const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for round in ROUND_CONSTANTS {
        let parity: [u64; 5] = core::array::from_fn(|x| {
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
        });
        let mut permuted = [0; 25];
        for x in 0..5 {
            let theta = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                let i = x + 5 * y;
                let destination = y + 5 * ((2 * x + 3 * y) % 5);
                permuted[destination] = (state[i] ^ theta).rotate_left(ROTATIONS[i]);
            }
        }
        for (row, neighbors) in state.chunks_exact_mut(5).zip(permuted.chunks_exact(5)) {
            for x in 0..5 {
                row[x] = neighbors[x] ^ (!neighbors[(x + 1) % 5] & neighbors[(x + 2) % 5]);
            }
        }
        state[0] ^= round;
    }
}

fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0;
    for part in parts {
        for &byte in *part {
            state[offset / 8] ^= u64::from(byte) << (8 * (offset % 8));
            offset += 1;
            if offset == RATE {
                keccak_f1600(&mut state);
                offset = 0;
            }
        }
    }

    // Ethereum's Keccak-256 suffix and the final padding bit.
    state[offset / 8] ^= 0x01 << (8 * (offset % 8));
    state[RATE / 8 - 1] ^= 0x80 << 56;
    keccak_f1600(&mut state);

    let mut digest = [0; 32];
    for (out, lane) in digest.chunks_exact_mut(8).zip(state) {
        out.copy_from_slice(&lane.to_le_bytes());
    }
    digest
}

/// Ethereum-compatible dual-domain Keccak-256 with 48 bytes of output.
pub struct K384;

impl K384 {
    pub const LEAF: u8 = 1;
    pub const INNER: u8 = 2;
    const INIT: u8 = 3;
    const ABSORB: u8 = 4;
    const SQUEEZE: u8 = 5;

    /// Concatenates Keccak(0x80 || tag || message) and the first 16 bytes
    /// of Keccak(0x81 || tag || message).
    pub fn hash(tag: u8, message: &[u8]) -> Digest384 {
        Self::hash_parts(tag, &[], message)
    }

    fn hash_parts(tag: u8, prefix: &[u8], message: &[u8]) -> Digest384 {
        let high = keccak256(&[&[0x80, tag], prefix, message]);
        let low = keccak256(&[&[0x81, tag], prefix, message]);
        let mut digest = [0; 48];
        digest[..32].copy_from_slice(&high);
        digest[32..].copy_from_slice(&low[..16]);
        digest
    }
}

/// A stateful K384 challenge sampler using the v0.3.1 transcript transitions.
#[derive(Clone, Debug)]
pub struct K384Transcript(Digest384);

impl K384Transcript {
    pub fn init(domain: &[u8]) -> Self {
        Self(K384::hash(K384::INIT, domain))
    }

    pub const fn from_state(state: Digest384) -> Self {
        Self(state)
    }

    pub const fn state(&self) -> Digest384 {
        self.0
    }

    pub fn absorb_bytes(&mut self, data: &[u8]) {
        self.0 = K384::hash_parts(K384::ABSORB, &self.0, data);
    }

    /// Advances the digest on every attempt and accepts its first big-endian
    /// word if that word is canonical.
    pub fn squeeze_fp(&mut self) -> Fp {
        reject_until_some(|| {
            self.0 = K384::hash(K384::SQUEEZE, &self.0);
            let mut word = [0; 8];
            word.copy_from_slice(&self.0[..8]);
            Fp::from_canonical_checked(u64::from_be_bytes(word))
        })
    }

    /// Draws four independent canonical coefficients under the ideal hash model.
    pub fn squeeze_fp4(&mut self) -> Fp4 {
        Fp4(core::array::from_fn(|_| self.squeeze_fp()))
    }

    /// Draws an out-of-domain challenge by retrying the whole value when
    /// the fourth coefficient is zero.
    pub fn squeeze_ood(&mut self) -> Fp4 {
        reject_until_some(|| {
            let value = self.squeeze_fp4();
            (value.0[3] != Fp::ZERO).then_some(value)
        })
    }
}

fn reject_until_some<T>(mut draw: impl FnMut() -> Option<T>) -> T {
    loop {
        if let Some(candidate) = draw() {
            return candidate;
        }
    }
}

#[cfg(test)]
#[test]
fn rejected_words_are_skipped() {
    let mut words = [crate::P, u64::MAX, crate::P - 1, 0].into_iter();
    let accepted = reject_until_some(|| Fp::from_canonical_checked(words.next().unwrap()));
    assert_eq!(accepted.as_u64(), crate::P - 1);
    assert_eq!(words.next(), Some(0));
}
