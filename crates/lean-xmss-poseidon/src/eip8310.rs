//! 31-bit profile. Chains use width 16. Message, leaf and tree hashes use width 24.
use crate::{
    Counts, DIMENSION, Profile,
    koalabear::{KoalaBear, P, WIDTH_16, WIDTH_24},
};
use std::array::from_fn;

const NODE: usize = 8;
const RATE: usize = 15;
/// First capacity lane of the leaf sponge, followed by the dimension and node width.
const LEAF_DOMAIN: u64 = 0x4c58;

/// KoalaBear parameter set shaped after leanSig. The permutation constants are
/// the reference constants of [`crate::koalabear`], not upstream constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Eip8310KoalaBear;

type Digest = [KoalaBear; NODE];
type Parameter = [KoalaBear; 5];

/// Tweaks have 59 bits. Two 30-bit limbs are canonical and injective.
fn limbs(tweak: u64) -> [KoalaBear; 2] {
    [
        KoalaBear::reduce(tweak & ((1 << 30) - 1)),
        KoalaBear::reduce(tweak >> 30),
    ]
}

/// Nine little-endian 29-bit limbs, injective on 256 bits.
fn message_words(message: &[u8; 32]) -> [KoalaBear; 9] {
    from_fn(|i| {
        let start = 29 * i;
        let mut limb = 0;
        for k in start..(start + 29).min(256) {
            let bit = (message[k / 8] >> (k % 8)) & 1;
            limb |= u64::from(bit) << (k - start);
        }
        KoalaBear::reduce(limb)
    })
}

/// Feed-forward compression of 16 payload lanes, the parameter and the tweak.
fn compress(first: &[KoalaBear], second: &[KoalaBear], parameter: &Parameter, t: u64) -> Digest {
    let mut lanes = [KoalaBear::ZERO; 24];
    lanes[..first.len()].copy_from_slice(first);
    lanes[first.len()..16].copy_from_slice(second);
    lanes[16..21].copy_from_slice(parameter);
    lanes[21..23].copy_from_slice(&limbs(t));
    let mut out = lanes;
    WIDTH_24.permute(&mut out);
    from_fn(|i| out[i] + lanes[i])
}

impl Profile for Eip8310KoalaBear {
    const NAME: &'static str = "Eip8310KoalaBear";
    const ID: u32 = 0x0131_0000;
    type Digest = Digest;
    type Parameter = Parameter;
    type Randomness = [KoalaBear; 7];

    /// `P - 1 = 127 * 8^8`. After rejecting `P - 1`, the quotient by 127 is
    /// uniform on 24 bits and yields eight digits, lowest first.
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
        for (group, word) in digits.chunks_mut(8).zip(hash) {
            if word.as_u32() == P - 1 {
                return None;
            }
            let quotient = word.as_u32() / 127;
            for (i, digit) in group.iter_mut().enumerate() {
                *digit = ((quotient >> (3 * i)) & 7) as u8;
            }
        }
        Some(digits)
    }

    fn step(parameter: &Parameter, tweak: u64, value: &Digest, counts: &mut Counts) -> Digest {
        counts.chain += 1;
        let mut lanes = [KoalaBear::ZERO; 16];
        lanes[..NODE].copy_from_slice(value);
        lanes[8..13].copy_from_slice(parameter);
        lanes[13..15].copy_from_slice(&limbs(tweak));
        let mut out = lanes;
        WIDTH_16.permute(&mut out);
        from_fn(|i| out[i] + lanes[i])
    }

    /// Fixed-length sponge on `parameter || tweak || ends`, exactly 25 blocks of
    /// 15 lanes. The capacity encodes the fixed shape, so there is no padding.
    fn leaf(
        parameter: &Parameter,
        tweak: u64,
        ends: &[Digest; DIMENSION],
        counts: &mut Counts,
    ) -> Digest {
        let mut input = parameter.to_vec();
        input.extend(limbs(tweak));
        input.extend(ends.as_flattened());
        let mut state = [KoalaBear::ZERO; 24];
        state[RATE] = KoalaBear::reduce(LEAF_DOMAIN);
        state[RATE + 1] = KoalaBear::reduce(DIMENSION as u64);
        state[RATE + 2] = KoalaBear::reduce(NODE as u64);
        for block in input.as_chunks::<RATE>().0 {
            for (x, &v) in state.iter_mut().zip(block) {
                *x += v;
            }
            WIDTH_24.permute(&mut state);
            counts.leaf += 1;
        }
        *state.first_chunk().unwrap()
    }

    fn parent(
        parameter: &Parameter,
        tweak: u64,
        left: &Digest,
        right: &Digest,
        counts: &mut Counts,
    ) -> Digest {
        counts.tree += 1;
        compress(left, right, parameter, tweak)
    }
}

const _: () = assert!(5 + 2 + DIMENSION * NODE == 25 * RATE);
