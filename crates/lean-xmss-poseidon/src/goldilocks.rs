//! 64-bit profile on the pinned `pq_hash` Poseidon2-W12 permutation.
//!
//! Compression lanes are `payload[8] || parameter[3] || tweak`, with feed-forward.
//! Every hash but the leaf is one permutation. The leaf sponge absorbs one chain
//! endpoint per six-lane block, which costs 16 more permutations than dense
//! packing and keeps the AIR free of a data-dependent absorption buffer.
use crate::{Counts, DIMENSION, Profile};
use pq_field::{Fp, P};
use pq_hash::{Poseidon2W12Sponge, compress_p2w12};
use std::array::from_fn;

/// Capacity tag of the leaf sponge, outside the tags used by `pq_hash`.
pub const LEAF_DOMAIN: u32 = 0x4c58;
/// Prefix block, one block per endpoint and the padding block.
const LEAF_PERMUTATIONS: u32 = DIMENSION as u32 + 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoldilocksPoseidon2W12;

type Digest = [Fp; 4];
type Parameter = [Fp; 3];

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

/// Little-endian words of at most seven bytes, injective on 256 bits.
pub fn message_words(message: &[u8; 32]) -> [Fp; 5] {
    from_fn(|i| {
        let bytes = message[7 * i..(7 * i + 7).min(32)].iter().rev();
        fp(bytes.fold(0, |v, &b| (v << 8) | u64::from(b)))
    })
}

fn compress(first: &[Fp], second: &[Fp], parameter: &Parameter, tweak: u64) -> [Fp; 6] {
    let mut lanes = [Fp::ZERO; 12];
    lanes[..first.len()].copy_from_slice(first);
    lanes[first.len()..8].copy_from_slice(second);
    lanes[8..11].copy_from_slice(parameter);
    lanes[11] = fp(tweak);
    compress_p2w12(*lanes.first_chunk().unwrap(), *lanes.last_chunk().unwrap())
}

fn node(hash: [Fp; 6]) -> Digest {
    *hash.first_chunk().unwrap()
}

impl Profile for GoldilocksPoseidon2W12 {
    const NAME: &'static str = "GoldilocksPoseidon2W12";
    const ID: u32 = 0x0264_0000;
    type Digest = Digest;
    type Parameter = Parameter;
    type Randomness = [Fp; 3];

    /// `P - 1 = 2^32 * (2^32 - 1)`. After rejecting `P - 1`, the low 32 bits are
    /// uniform. Each of five words supplies ten digits, lowest first.
    fn encode(
        parameter: &Parameter,
        tweak: u64,
        randomness: &Self::Randomness,
        message: &[u8; 32],
        counts: &mut Counts,
    ) -> Option<[u8; DIMENSION]> {
        counts.message += 1;
        let hash = compress(randomness, &message_words(message), parameter, tweak);
        let mut digits = [0; DIMENSION];
        for (group, word) in digits.chunks_mut(10).zip(hash) {
            if word.as_u64() == P - 1 {
                return None;
            }
            for (i, digit) in group.iter_mut().enumerate() {
                *digit = ((word.as_u64() >> (3 * i)) & 7) as u8;
            }
        }
        Some(digits)
    }

    fn step(parameter: &Parameter, tweak: u64, value: &Digest, counts: &mut Counts) -> Digest {
        counts.chain += 1;
        node(compress(value, &[Fp::ZERO; 4], parameter, tweak))
    }

    fn leaf(
        parameter: &Parameter,
        tweak: u64,
        ends: &[Digest; DIMENSION],
        counts: &mut Counts,
    ) -> Digest {
        counts.leaf += LEAF_PERMUTATIONS;
        let mut sponge = Poseidon2W12Sponge::new(LEAF_DOMAIN);
        sponge.absorb(parameter);
        sponge.absorb(&[fp(tweak), Fp::ZERO, Fp::ZERO]);
        for end in ends {
            sponge.absorb(end);
            sponge.absorb(&[Fp::ZERO; 2]);
        }
        node(sponge.finish())
    }

    fn parent(
        parameter: &Parameter,
        tweak: u64,
        left: &Digest,
        right: &Digest,
        counts: &mut Counts,
    ) -> Digest {
        counts.tree += 1;
        node(compress(left, right, parameter, tweak))
    }
}
