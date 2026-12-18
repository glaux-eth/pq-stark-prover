// SPDX-License-Identifier: MIT
//! Quartic Goldilocks arithmetic, K384 challenges, and the classical Johnson budget.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

mod k384;
mod soundness;

pub use k384::{Digest384, K384Tag, K384Transcript, K384};
pub use soundness::{soundness_bits_johnson, JohnsonLayer, V040_LAYERS, V040_LOOKUP_NUMERATOR};

/// Goldilocks prime, equal to 2^64 - 2^32 + 1.
pub const P: u64 = 0xffff_ffff_0000_0001;
const EPSILON: u64 = (1 << 32) - 1;

// A carry or borrow across bit 64 is worth EPSILON modulo P.
const fn correction(flag: bool) -> u64 {
    0u64.wrapping_sub(flag as u64) & EPSILON
}

/// A canonical element of the Goldilocks base field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Fp(u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Reduces any 64-bit input modulo the Goldilocks prime.
    pub const fn new(value: u64) -> Self {
        Self::add_words(value, 0)
    }

    // Callers pass two canonical words or b <= EPSILON^2 with any u64 a.
    // Either way a + b <= 2P - 2, so one subtraction of P suffices.
    const fn add_words(a: u64, b: u64) -> Self {
        let (sum, carry) = a.overflowing_add(b);
        Self(sum.wrapping_add(correction(carry | (sum >= P))))
    }

    /// Reduces any 128-bit input using a fixed sequence of word operations.
    pub const fn from_u128_reduced(value: u128) -> Self {
        // 2^64 = EPSILON and 2^96 = -1 modulo P.
        let high = (value >> 64) as u64;
        let (low, borrow) = (value as u64).overflowing_sub(high >> 32);
        let adjusted = low.wrapping_sub(correction(borrow));
        // EPSILON squared is below P.
        Self::add_words(adjusted, (high & EPSILON).wrapping_mul(EPSILON))
    }

    /// Accepts only canonical residues.
    pub const fn from_canonical_checked(value: u64) -> Option<Self> {
        if value < P {
            Some(Self(value))
        } else {
            None
        }
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    pub const fn from_be_bytes_checked(bytes: [u8; 8]) -> Option<Self> {
        Self::from_canonical_checked(u64::from_be_bytes(bytes))
    }

    pub fn inv(self) -> Option<Self> {
        (self != Self::ZERO).then(|| self.pow(P - 2))
    }
}

impl Add for Fp {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self::add_words(self.0, rhs.0)
    }
}

impl Sub for Fp {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        let (difference, borrow) = self.0.overflowing_sub(rhs.0);
        Self(difference.wrapping_sub(correction(borrow)))
    }
}

impl Neg for Fp {
    type Output = Self;

    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for Fp {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        let product = u128::from(self.0) * u128::from(rhs.0);
        Self::from_u128_reduced(product)
    }
}

const NONRESIDUE: Fp = Fp(7);
const FROBENIUS_FACTOR: Fp = Fp(1 << 48); // 7^((P - 1) / 4)

/// An element of Fp[w]/(w^4 - 7) in increasing coefficient order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Fp4(pub [Fp; 4]);

impl Fp4 {
    pub const ZERO: Self = Self([Fp::ZERO; 4]);
    pub const ONE: Self = Self::from_base(Fp::ONE);
    pub const W: Self = Self([Fp::ZERO, Fp::ONE, Fp::ZERO, Fp::ZERO]);

    pub const fn from_base(value: Fp) -> Self {
        Self([value, Fp::ZERO, Fp::ZERO, Fp::ZERO])
    }

    /// Raises this element to the base-field characteristic P.
    pub fn frobenius(self) -> Self {
        let [a, b, c, d] = self.0;
        Self([a, b * FROBENIUS_FACTOR, -c, -(d * FROBENIUS_FACTOR)])
    }

    fn other_conjugates(self) -> Self {
        let first = self.frobenius();
        let second = first.frobenius();
        first * second * second.frobenius()
    }

    /// Returns x times its three other Frobenius conjugates in the base field.
    pub fn norm(self) -> Fp {
        (self * self.other_conjugates()).0[0]
    }

    /// Divides the product of the other conjugates by the base-field norm.
    pub fn inv(self) -> Option<Self> {
        let numerator = self.other_conjugates();
        let scale = (self * numerator).0[0].inv()?;
        Some(Self(numerator.0.map(|coefficient| coefficient * scale)))
    }

    /// Encodes one big-endian EVM word with a in the high 64 bits and d in the low 64 bits.
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (out, coefficient) in bytes.chunks_exact_mut(8).zip(self.0) {
            out.copy_from_slice(&coefficient.to_be_bytes());
        }
        bytes
    }

    /// Decodes four big-endian limbs, rejecting any limb at least P.
    pub fn from_be_bytes_checked(bytes: [u8; 32]) -> Option<Self> {
        let mut coefficients = [Fp::ZERO; 4];
        for (coefficient, limb) in coefficients.iter_mut().zip(bytes.chunks_exact(8)) {
            *coefficient = Fp::from_be_bytes_checked(limb.try_into().ok()?)?;
        }
        Some(Self(coefficients))
    }
}

impl From<Fp> for Fp4 {
    fn from(value: Fp) -> Self {
        Self::from_base(value)
    }
}

impl Add for Fp4 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

impl Sub for Fp4 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}

impl Neg for Fp4 {
    type Output = Self;

    fn neg(self) -> Self {
        Self(self.0.map(Neg::neg))
    }
}

impl Mul for Fp4 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        // Each product and sum is reduced in Fp before the next operation.
        let mut coefficients = [Fp::ZERO; 4];
        for (i, a) in self.0.into_iter().enumerate() {
            for (j, b) in rhs.0.into_iter().enumerate() {
                let degree = i + j;
                let product = a * b;
                if degree < 4 {
                    coefficients[degree] += product;
                } else {
                    coefficients[degree - 4] += NONRESIDUE * product;
                }
            }
        }
        Self(coefficients)
    }
}

macro_rules! impl_field_ops {
    ($field:ty) => {
        impl $field {
            pub fn square(self) -> Self {
                self * self
            }

            /// Raises this element to a nonnegative 64-bit exponent.
            pub fn pow(self, mut exponent: u64) -> Self {
                let mut base = self;
                let mut result = Self::ONE;
                while exponent != 0 {
                    if exponent & 1 != 0 {
                        result *= base;
                    }
                    exponent >>= 1;
                    base = base.square();
                }
                result
            }
        }

        impl AddAssign for $field {
            fn add_assign(&mut self, rhs: Self) {
                *self = *self + rhs;
            }
        }

        impl SubAssign for $field {
            fn sub_assign(&mut self, rhs: Self) {
                *self = *self - rhs;
            }
        }

        impl MulAssign for $field {
            fn mul_assign(&mut self, rhs: Self) {
                *self = *self * rhs;
            }
        }
    };
}

impl_field_ops!(Fp);
impl_field_ops!(Fp4);

#[cfg(test)]
mod tests {
    use super::*;

    fn next_word(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn next_fp(state: &mut u64) -> Fp {
        Fp::new(next_word(state))
    }

    fn next_fp4(state: &mut u64) -> Fp4 {
        Fp4(core::array::from_fn(|_| next_fp(state)))
    }

    #[test]
    fn goldilocks_reduction_matches_wide_remainder() {
        let modulus = u128::from(P);
        let reference = |x: u128| (x % modulus) as u64;
        let check = |x: u128| assert_eq!(Fp::from_u128_reduced(x).as_u64(), reference(x));
        let check_pair = |a: u64, b: u64| {
            let (x, y) = (Fp::new(a), Fp::new(b));
            let (a, b) = (u128::from(a), u128::from(b));
            check(a * b);
            check((a << 64) | b);
            assert_eq!((x * y).as_u64(), reference(a * b));
            assert_eq!((x + y).as_u64(), reference(a + b));
            assert_eq!((x - y).as_u64(), reference(a + 2 * modulus - b));
        };
        let edges = [0, 1, EPSILON, 1 << 32, P - 1, P, u64::MAX];
        for a in edges {
            check(u128::from(a));
            assert_eq!(Fp::new(a).as_u64(), reference(u128::from(a)));
            for b in edges {
                check_pair(a, b);
            }
        }
        let mut state = 0xcafe_0123_4567_89ab;
        for _ in 0..10_000 {
            check_pair(next_word(&mut state), next_word(&mut state));
        }
    }

    #[test]
    fn base_field_edge_arithmetic_and_inverses() {
        let last = Fp::from_canonical_checked(P - 1).unwrap();
        assert_eq!(P, 0xffff_ffff_0000_0001);
        assert_eq!(Fp::new(P), Fp::ZERO);
        assert_eq!(Fp::new(u64::MAX).as_u64(), (1 << 32) - 2);
        assert_eq!(last + last, Fp::new(P - 2));
        assert_eq!(last * last, Fp::ONE);
        assert_eq!(Fp::ZERO - Fp::ONE, last);
        assert_eq!(-last, Fp::ONE);
        assert_eq!(-Fp::ZERO, Fp::ZERO);
        assert_eq!(Fp::ZERO.pow(0), Fp::ONE);
        assert_eq!(Fp::ZERO.inv(), None);
        assert_eq!(Fp::from_be_bytes_checked(P.to_be_bytes()), None);

        let mut state = 0x4a2d_6c79_ac03_b7f1;
        for value in [Fp::ONE, last]
            .into_iter()
            .chain((0..128).map(|_| next_fp(&mut state)))
        {
            assert_ne!(value, Fp::ZERO);
            assert_eq!(value * value.inv().unwrap(), Fp::ONE);
            assert_eq!(value.pow(P), value);
            assert_eq!(Fp::from_be_bytes_checked(value.to_be_bytes()), Some(value));
        }
    }

    #[test]
    fn basis_products_and_irreducibility_certificate() {
        let basis = [Fp4::ONE, Fp4::W, Fp4::W.pow(2), Fp4::W.pow(3)];
        assert_eq!(Fp4::W.pow(4), Fp4::from_base(Fp::new(7)));
        for (i, a) in basis.into_iter().enumerate() {
            for (j, b) in basis.into_iter().enumerate() {
                let mut expected = [Fp::ZERO; 4];
                expected[(i + j) % 4] = if i + j < 4 { Fp::ONE } else { Fp::new(7) };
                assert_eq!(a * b, Fp4(expected));
            }
        }
        assert_eq!(
            Fp4([Fp::new(P - 1); 4]).square(),
            Fp4([22, 16, 10, 4].map(Fp::new))
        );

        // v^2 = 7 defines a quadratic field by Euler's criterion.
        // Norm(v) = -7 is also nonsquare, so v is nonsquare in that field.
        // Adjoining a square root of v gives the degree-four extension.
        let seven = Fp::new(7);
        let i = seven.pow((P - 1) / 4);
        assert_eq!(P % 4, 1);
        assert_eq!(i, Fp::new(1 << 48));
        assert_eq!(i.square(), -Fp::ONE);
        assert_eq!(seven.pow((P - 1) / 2), -Fp::ONE);
        assert_eq!((-seven).pow((P - 1) / 2), -Fp::ONE);
        assert_eq!(Fp4::W.frobenius(), Fp4([Fp::ZERO, i, Fp::ZERO, Fp::ZERO]));
    }

    #[test]
    fn quartic_field_axioms_frobenius_norm_and_inverses() {
        let mut state = 0xbb67_ae85_84ca_a73b;
        assert_eq!(Fp4::ZERO.inv(), None);
        assert_eq!(Fp4::ZERO.norm(), Fp::ZERO);
        assert_eq!(Fp4::ONE.inv(), Some(Fp4::ONE));
        assert_eq!(Fp4::W.norm(), -Fp::new(7));
        for _ in 0..128 {
            let x = next_fp4(&mut state);
            let y = next_fp4(&mut state);
            let z = next_fp4(&mut state);
            assert_eq!(x + Fp4::ZERO, x);
            assert_eq!(x * Fp4::ONE, x);
            assert_eq!(x * Fp4::ZERO, Fp4::ZERO);
            assert_eq!(x + (-x), Fp4::ZERO);
            assert_eq!((x - y) + y, x);
            assert_eq!(x + y, y + x);
            assert_eq!(x * y, y * x);
            assert_eq!((x + y) + z, x + (y + z));
            assert_eq!((x * y) * z, x * (y * z));
            assert_eq!(x * (y + z), x * y + x * z);
            assert_eq!(x.pow(0), Fp4::ONE);

            let xp = x.frobenius();
            let xp2 = xp.frobenius();
            let xp3 = xp2.frobenius();
            assert_eq!(xp, x.pow(P));
            assert_eq!(xp3.frobenius(), x);
            assert_eq!((x + y).frobenius(), xp + y.frobenius());
            assert_eq!((x * y).frobenius(), xp * y.frobenius());
            assert_eq!(x * xp * xp2 * xp3, Fp4::from_base(x.norm()));
            assert_eq!((x * y).norm(), x.norm() * y.norm());
            assert_ne!(x.norm(), Fp::ZERO);
            assert_eq!(x * x.inv().unwrap(), Fp4::ONE);
            assert_eq!(Fp4::from_be_bytes_checked(x.to_be_bytes()), Some(x));
        }
    }

    #[test]
    fn big_endian_evm_word_golden_vector() {
        let value = Fp4([
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            0x2122_2324_2526_2728,
            0x3132_3334_3536_3738,
        ]
        .map(Fp::new));
        let bytes = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x31, 0x32, 0x33, 0x34,
            0x35, 0x36, 0x37, 0x38,
        ];
        assert_eq!(value.to_be_bytes(), bytes);
        assert_eq!(Fp4::from_be_bytes_checked(bytes), Some(value));
    }

    #[test]
    fn big_endian_encoding_rejects_each_noncanonical_limb() {
        let value = Fp4([Fp::new(P - 1); 4]);
        let bytes = value.to_be_bytes();
        assert_eq!(Fp4::from_be_bytes_checked(bytes), Some(value));
        for offset in [0, 8, 16, 24] {
            for noncanonical in [P, P + 1, u64::MAX] {
                let mut mutated = bytes;
                mutated[offset..offset + 8].copy_from_slice(&noncanonical.to_be_bytes());
                assert_eq!(Fp4::from_be_bytes_checked(mutated), None);
            }
        }
    }

    fn digest(hex: &str) -> Digest384 {
        assert_eq!(hex.len(), 96);
        core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    #[test]
    fn k384_solidity_hash_vectors_and_rate_boundaries() {
        let input: [u8; 192] = core::array::from_fn(|i| i as u8);
        for (tag, message, expected) in [
            (K384Tag::Leaf, &b""[..], "dbf0c0669c552aae7309f1f8a841fe1bdb94fcaaaeff0db3dd722d38b129662e41e04a0dcba072ec01a24eb76f2d735e"),
            (K384Tag::Leaf, &b"abc"[..], "e8fc9e722493d466b573504b11037784461efc2601c8183ac2a3017591877527463c4f9082877d092764093e4a7eb363"),
            (K384Tag::PublicInputs, &input[..], "152305f7891571cc1f13adc2ffb342d4d3b8cfdcb9c2fb78620647810770c549f4bbcd3449273401579164d1daab7067"),
            (K384Tag::PublicInputs, &input[..133], "43c1b3766387a422f528e75fc844ecbcdf115522d5d9cd29b0128d0e4ab2255643c5732f3196cab7ba8850001f4fd56b"),
            (K384Tag::PublicInputs, &input[..134], "d6de7fc027e3950e8a07025d7c103ea02f15069a9249636fdacff59f2720fd245942cfed416277274cddf9fb755db114"),
            (K384Tag::PublicInputs, &input[..135], "0472f11172ee4cd5797d43f96a4770514ad83bc33ceb5bd8c905864935af613ed59b96854590c9d64c212f6bae6b3ace"),
        ] {
            assert_eq!(K384::hash(tag, message), digest(expected));
        }
        let leaf: [u8; 48] =
            core::array::from_fn(|i| if i % 8 == 7 { (i / 8 + 1) as u8 } else { 0 });
        let mut children = [0; 96];
        children[..48].copy_from_slice(&K384::hash(K384Tag::Leaf, &leaf));
        children[48..].copy_from_slice(&K384::hash(K384Tag::Leaf, b"abc"));
        assert_eq!(
            K384::hash(K384Tag::Inner, &children),
            digest("78b412385c295170405529d8bc243290d83df8529ad56fe3278e2a94cbfd23452a4a93454a66a77d83f98987674863ca")
        );
    }

    #[test]
    fn k384_transcript_uses_four_successive_big_endian_squeezes() {
        let mut transcript = K384Transcript::init(b"test");
        assert_eq!(
            transcript.state(),
            digest("1ca7afb4ef6c37fb84141dadd9f201d3e4b86b71111bf0a8f2f9f96344c1d3c106a271bf0fd44603cbebeca6167169ef")
        );
        transcript.absorb_bytes(b"abc");
        assert_eq!(
            transcript.state(),
            digest("ca81601663c5ff633c900b3379cfd1c2004ed6a0094e9259e91f6d8ee488260b6411486435f56c1fe0304c1662a97e1b")
        );

        let mut transcript = K384Transcript::from_state(digest(
            "d75717e4dc80edf89198cb1fa5a2065aac2517cf6b69106d63562d89126a41d0aa568e2452c92bf70c9161a36e750ad2",
        ));
        let mut ood = transcript.clone();
        let mut child = transcript.clone();
        let expected = Fp4([
            0x5f15_7be3_b9ba_537f,
            0x6c4c_dc3a_d09e_2a5d,
            0x9c60_7b20_f643_2be8,
            0x3fdf_c33a_fd4a_a2b9,
        ]
        .map(Fp::new));
        assert_eq!(transcript.squeeze_fp4(), expected);
        assert_eq!(ood.squeeze_ood(), expected);
        assert_eq!(child.squeeze_ood_first_try(), Some(expected));
        assert_eq!(child.state(), transcript.state());
        assert_eq!(
            transcript.state(),
            digest("3fdfc33afd4aa2b91c3575a68a9f6ffa5fd19de572b40da751d3029a093df4fdbc1a4ce790528a735a0e19f256711848")
        );
        assert_eq!(ood.state(), transcript.state());
    }

    #[test]
    fn k384_quartic_transcript_and_pow_vectors() {
        // Independent Keccak-256 vectors for wire bytes 0..32 and 0..96.
        let coefficients: [Fp4; 3] = core::array::from_fn(|i| {
            Fp4::from_be_bytes_checked(core::array::from_fn(|j| (32 * i + j) as u8)).unwrap()
        });
        let mut t = K384Transcript::init(b"quartic");
        let mut singleton = t.clone();
        singleton.absorb_fp4_slice(&coefficients[..1]);
        assert_eq!(
            singleton.state(),
            digest("f8585301e023f1b7a297c2b7229c9488ea8af90ba7a7bb5b9f0cb13fa0d227a8838db0958e1e3ce2ecc9246118eec07f")
        );
        t.absorb_fp4(coefficients[0]);
        assert_eq!(
            t.state(),
            digest("c7d0d3b332e887c7f9aea4073dbc00f00be6a0c2d9b954533b64d776a7e889f6687e1c4dd1f918b9873c20eabbb08371")
        );
        t.absorb_fp4_slice(&coefficients);
        let before = t.state();
        assert_eq!(
            before,
            digest("bd21540c8ac980ace247049b7ca4cb0d7c781332be4ac60d0f8c0d73d0b2439aed427401d006e932b763d7c83b250f98")
        );
        assert_eq!(t.grind(0), Some(0));
        let witness = t.grind(8).expect("8-bit PoW");
        assert_eq!(witness, 45);
        assert!(t.valid_nonce(witness, 9));
        assert!(!t.valid_nonce(witness, 10));
        assert_eq!(t.absorb_nonce(witness - 1, 8), None);
        assert_eq!(t.state(), before);
        assert_eq!(t.absorb_nonce(witness, 8), Some(()));
        assert_eq!(
            t.state(),
            digest("a541172a26d53ba187a64638027970dfef7119a55a8187121532efaa0161971ec0d03ee0dc3639669a575f722544cd76")
        );
        assert_eq!(t.draw_query_index(1 << 24), Some(0xe174c4));
        assert_eq!(t.draw_query_index(1 << 22), Some(0x089990));
        assert_eq!(t.squeeze_bits(32), Some(0x334a31e7));
        assert_eq!(t.squeeze_bits(0), Some(0));
        assert_eq!(
            t.state(),
            digest("2ef5c76320eb30a57dc74a4ee76ad09137f583858e1a53bf66c060551268cabcb547122b742242c44b674a37cb742776")
        );
    }

    #[test]
    fn k384_rejects_bad_widths_and_domains_without_advancing() {
        let mut t = K384Transcript::init(b"bounds");
        let before = t.state();
        assert_eq!(t.grind(33), None);
        let zero = core::hint::black_box(0);
        assert!(!t.valid_nonce(zero, 33));
        assert_eq!(t.absorb_nonce(zero, 33), None);
        assert_eq!(t.squeeze_bits(33), None);
        for size in [0, 3, 1 << 33] {
            assert_eq!(t.draw_query_index(size), None);
        }
        assert_eq!(t.state(), before);
        t.absorb_fp4_slice(&[]);
        assert_eq!(t.state(), K384::hash(K384Tag::AbsorbFp4Slice, &before));
    }

    fn assert_bits(actual: f64, expected: f64) {
        assert!(actual <= expected, "{actual} exceeds {expected}");
        assert!(
            expected - actual < 1e-9,
            "{actual} should approach {expected}"
        );
    }

    #[test]
    fn johnson_target_and_alternate_profiles() {
        let target = soundness_bits_johnson(&V040_LAYERS, V040_LOOKUP_NUMERATOR);
        assert!(target >= 128.0);
        assert_bits(target, 130.423_027_667_555_03);

        let mut alternate = V040_LAYERS;
        alternate[2].0.blowup = 256;
        alternate[2].0.queries = 28;
        assert_bits(
            soundness_bits_johnson(&alternate, V040_LOOKUP_NUMERATOR),
            130.276_821_097_126_9,
        );

        let mut field_change_only = V040_LAYERS;
        for ((layer, _), (blowup, queries)) in
            field_change_only
                .iter_mut()
                .zip([(16, 48), (64, 30), (64, 28), (512, 17)])
        {
            layer.blowup = blowup;
            layer.queries = queries;
        }
        assert_bits(
            soundness_bits_johnson(&field_change_only, V040_LOOKUP_NUMERATOR),
            101.430_301_428_583_28,
        );
    }

    #[test]
    fn johnson_lookup_and_nonquery_ceiling() {
        assert_bits(
            soundness_bits_johnson(&[], V040_LOOKUP_NUMERATOR),
            222.873_939_700_638_3,
        );

        let mut l2 = V040_LAYERS[3];
        l2.0.queries = 2_000;
        let ceiling = soundness_bits_johnson(&[l2], 0);
        assert_bits(ceiling, 173.970_674_985_675_2);
        l2.0.grinding = 2_000;
        assert_eq!(soundness_bits_johnson(&[l2], 0), ceiling);
    }

    #[test]
    fn johnson_invalid_budgets_fail_closed() {
        let layer = V040_LAYERS[0].0;
        assert_eq!(soundness_bits_johnson(&[], 0), 0.0);
        assert_eq!(soundness_bits_johnson(&[(layer, 0)], 0), 0.0);
        let mut mixed = V040_LAYERS;
        mixed[2].1 = 0;
        assert_eq!(soundness_bits_johnson(&mixed, V040_LOOKUP_NUMERATOR), 0.0);
        for invalid in [
            JohnsonLayer { rows: 8, ..layer },
            JohnsonLayer { rows: 17, ..layer },
            JohnsonLayer { blowup: 1, ..layer },
            JohnsonLayer { blowup: 3, ..layer },
            JohnsonLayer {
                fri_arity: 2,
                ..layer
            },
            JohnsonLayer {
                fri_arity: 6,
                ..layer
            },
            JohnsonLayer {
                final_len: 0,
                ..layer
            },
            JohnsonLayer {
                final_len: layer.rows,
                ..layer
            },
            JohnsonLayer {
                constraints: 0,
                ..layer
            },
        ] {
            assert_eq!(soundness_bits_johnson(&[(invalid, 1)], 1), 0.0);
        }
    }
}
