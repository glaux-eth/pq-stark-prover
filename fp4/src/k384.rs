// SPDX-License-Identifier: MIT
use crate::{Fp, Fp4};

pub type Digest384 = [u8; 48];

/// K384 domain separators. The first twelve retain their existing wire values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum K384Tag {
    Leaf = 0x01,
    Inner = 0x02,
    TranscriptInit = 0x03,
    TranscriptAbsorb = 0x04,
    TranscriptSqueeze = 0x05,
    TranscriptQuery = 0x06,
    TranscriptPow = 0x07,
    PublicInputs = 0x08,
    AbsorbFp = 0x09,
    AbsorbFp3 = 0x0a,
    AbsorbFpSlice = 0x0b,
    AbsorbFp3Slice = 0x0c,
    AbsorbFp4 = 0x0d,
    AbsorbFp4Slice = 0x0e,
}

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
            for (x, lane) in row.iter_mut().enumerate() {
                *lane = neighbors[x] ^ (!neighbors[(x + 1) % 5] & neighbors[(x + 2) % 5]);
            }
        }
        state[0] ^= round;
    }
}

fn keccak256(branch: u8, tag: K384Tag, message: impl Iterator<Item = u8>) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut offset = 0;
    for byte in [branch, tag as u8].into_iter().chain(message) {
        state[offset / 8] ^= u64::from(byte) << (8 * (offset % 8));
        offset += 1;
        if offset == RATE {
            keccak_f1600(&mut state);
            offset = 0;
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
    /// Concatenates Keccak(0x80 || tag || message) and the first 16 bytes
    /// of Keccak(0x81 || tag || message).
    pub fn hash(tag: K384Tag, message: &[u8]) -> Digest384 {
        Self::hash_iter(tag, message.iter().copied())
    }

    fn hash_iter(tag: K384Tag, message: impl Iterator<Item = u8> + Clone) -> Digest384 {
        let high = keccak256(0x80, tag, message.clone());
        let low = keccak256(0x81, tag, message);
        let mut digest = [0; 48];
        digest[..32].copy_from_slice(&high);
        digest[32..].copy_from_slice(&low[..16]);
        digest
    }
}

/// A stateful K384 challenge sampler with typed quartic absorption.
#[derive(Clone, Debug)]
pub struct K384Transcript(Digest384);

impl K384Transcript {
    pub fn init(domain: &[u8]) -> Self {
        Self(K384::hash(K384Tag::TranscriptInit, domain))
    }

    pub const fn from_state(state: Digest384) -> Self {
        Self(state)
    }

    pub const fn state(&self) -> Digest384 {
        self.0
    }

    fn step(&mut self, tag: K384Tag, data: impl Iterator<Item = u8> + Clone) {
        self.0 = K384::hash_iter(tag, self.0.into_iter().chain(data));
    }

    pub fn absorb_bytes(&mut self, data: &[u8]) {
        self.step(K384Tag::TranscriptAbsorb, data.iter().copied());
    }

    pub fn absorb_fp4(&mut self, value: Fp4) {
        self.step(K384Tag::AbsorbFp4, value.to_be_bytes().into_iter());
    }

    /// Absorbs the concatenated wire words in one transition, even for an empty slice.
    pub fn absorb_fp4_slice(&mut self, values: &[Fp4]) {
        self.step(
            K384Tag::AbsorbFp4Slice,
            values.iter().copied().flat_map(Fp4::to_be_bytes),
        );
    }

    fn squeeze_fp_once(&mut self) -> Option<Fp> {
        self.0 = K384::hash(K384Tag::TranscriptSqueeze, &self.0);
        let mut word = [0; 8];
        word.copy_from_slice(&self.0[..8]);
        Fp::from_be_bytes_checked(word)
    }

    /// Advances the digest on every attempt and accepts its first big-endian
    /// word if that word is canonical.
    pub fn squeeze_fp(&mut self) -> Fp {
        reject_until_some(|| self.squeeze_fp_once())
    }

    /// Draws four independent canonical coefficients under the ideal hash model.
    pub fn squeeze_fp4(&mut self) -> Fp4 {
        Fp4(core::array::from_fn(|_| self.squeeze_fp()))
    }

    /// Draws an out-of-domain challenge by retrying the whole value when
    /// the fourth coefficient is zero.
    pub fn squeeze_ood(&mut self) -> Fp4 {
        reject_until_some(|| ood_candidate(|| Some(self.squeeze_fp())))
    }

    /// Static child circuits allow no retries. A noncanonical word or zero
    /// fourth coefficient rejects the draw without changing the transcript.
    pub fn squeeze_ood_first_try(&mut self) -> Option<Fp4> {
        let mut trial = self.clone();
        let value = ood_candidate(|| trial.squeeze_fp_once())?;
        *self = trial;
        Some(value)
    }

    /// Checks the leading zero bits of the first Keccak branch without advancing.
    /// Difficulties above the protocol limit of 32 always fail.
    pub fn valid_nonce(&self, nonce: u64, bits: u8) -> bool {
        if bits > 32 {
            return false;
        }
        let input = self.0.into_iter().chain(nonce.to_be_bytes());
        let hash = keccak256(0x80, K384Tag::TranscriptPow, input);
        let mut prefix = [0; 4];
        prefix.copy_from_slice(&hash[..4]);
        u32::from_be_bytes(prefix).leading_zeros() >= u32::from(bits)
    }

    /// After absorbing the final coefficients, find the least valid nonce.
    /// Returns None for an unsupported difficulty or an exhausted nonce space.
    pub fn grind(&self, bits: u8) -> Option<u64> {
        if bits > 32 {
            return None;
        }
        (0..=u64::MAX).find(|&nonce| self.valid_nonce(nonce, bits))
    }

    /// Checks the proof of work and binds the eight-byte nonce before query draws.
    /// On failure the transcript is unchanged.
    pub fn absorb_nonce(&mut self, nonce: u64, bits: u8) -> Option<()> {
        if !self.valid_nonce(nonce, bits) {
            return None;
        }
        self.absorb_bytes(&nonce.to_be_bytes());
        Some(())
    }

    /// Draws the low bits of the first big-endian word after binding the width.
    pub fn squeeze_bits(&mut self, bits: u8) -> Option<u32> {
        if bits > 32 {
            return None;
        }
        self.step(K384Tag::TranscriptQuery, core::iter::once(bits));
        let mut word = [0; 8];
        word.copy_from_slice(&self.0[..8]);
        Some((u64::from_be_bytes(word) & ((1u64 << bits) - 1)) as u32)
    }

    /// Draws once, with replacement, from a power-of-two domain of at most 2^32.
    pub fn draw_query_index(&mut self, domain_size: u64) -> Option<u32> {
        if !domain_size.is_power_of_two() {
            return None;
        }
        self.squeeze_bits(domain_size.trailing_zeros() as u8)
    }
}

fn ood_candidate(mut draw: impl FnMut() -> Option<Fp>) -> Option<Fp4> {
    let value = Fp4([draw()?, draw()?, draw()?, draw()?]);
    (value.0[3] != Fp::ZERO).then_some(value)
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
fn ood_rejection_discards_the_whole_draw() {
    let mut words = [1, 2, 3, 0, 4, 5, 6, 7].into_iter();
    let accepted = reject_until_some(|| ood_candidate(|| words.next().map(Fp::new)));
    assert_eq!(accepted, Fp4([4, 5, 6, 7].map(Fp::new)));

    let mut words = [1, crate::P, 3, 4, 5].into_iter();
    assert_eq!(
        ood_candidate(|| Fp::from_canonical_checked(words.next()?)),
        None
    );
    assert_eq!(words.next(), Some(3));
}

#[cfg(test)]
#[test]
fn rejected_words_are_skipped() {
    let mut words = [crate::P, u64::MAX, crate::P - 1, 0].into_iter();
    let accepted = reject_until_some(|| Fp::from_canonical_checked(words.next().unwrap()));
    assert_eq!(accepted.as_u64(), crate::P - 1);
    assert_eq!(words.next(), Some(0));
}
