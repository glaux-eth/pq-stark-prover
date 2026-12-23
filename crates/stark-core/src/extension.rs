//! Extension arithmetic and transcript operations shared by both STARK protocols.
use crate::{Error, Result, Scalar, security::ChallengeField};
use alloc::vec::Vec;
use core::ops::{AddAssign, Neg, SubAssign};
use pq_field::{Fp, Fp3, Fp4};
use pq_hash::{K384P2Transcript, K384Transcript, Poseidon2W12Transcript, Transcript};

pub(crate) mod sealed {
    pub trait Sealed {}
    pub trait SealedTranscript<E> {}
}

/// Only backends with the protocol's tagged quartic operations implement
/// this for Fp4. Cubic transcripts retain their existing transitions.
///
/// Sealed against external implementations:
/// ```compile_fail
/// use pq_field::{Fp, Fp4};
/// use pq_hash::Transcript;
/// use stark_core::ExtTranscript;
///
/// struct Custom;
/// impl Transcript for Custom {
///     type Digest = ();
///     fn init(_: &[u8]) -> Self { Self }
///     fn absorb_digest(&mut self, _: ()) {}
///     fn absorb_bytes(&mut self, _: &[u8]) {}
///     fn squeeze_fp(&mut self) -> Fp { Fp::ZERO }
///     fn squeeze_bits(&mut self, _: u8) -> u32 { 0 }
///     fn valid_nonce(&self, _: u64, _: u8) -> bool { true }
/// }
/// impl ExtTranscript<Fp4> for Custom {
///     fn squeeze_ext(&mut self) -> Fp4 { Fp4::ZERO }
///     fn absorb_ext_slice(&mut self, _: &[Fp4]) {}
/// }
/// ```
pub trait ExtTranscript<E>: sealed::SealedTranscript<E> + Transcript {
    fn squeeze_ext(&mut self) -> E;
    fn absorb_ext_slice(&mut self, values: &[E]);
}
impl<T: Transcript> sealed::SealedTranscript<Fp3> for T {}
impl<T: Transcript> ExtTranscript<Fp3> for T {
    fn squeeze_ext(&mut self) -> Fp3 {
        self.squeeze_fp3()
    }
    fn absorb_ext_slice(&mut self, values: &[Fp3]) {
        self.absorb_fp3_slice(values)
    }
}
macro_rules! quartic_transcript {
    ($t:ty) => {
        impl sealed::SealedTranscript<Fp4> for $t {}
        impl ExtTranscript<Fp4> for $t {
            fn squeeze_ext(&mut self) -> Fp4 {
                self.squeeze_fp4()
            }
            fn absorb_ext_slice(&mut self, values: &[Fp4]) {
                self.absorb_fp4_slice(values)
            }
        }
    };
}
quartic_transcript!(Poseidon2W12Transcript);
quartic_transcript!(K384Transcript);
quartic_transcript!(pq_hash::K320Transcript);
quartic_transcript!(K384P2Transcript);

/// Coefficients and wire limbs are ordered by increasing basis degree.
///
/// Sealed against external implementations:
/// ```compile_fail
/// use stark_core::ExtField;
/// fn assert_sealed<T: ExtField>() {}
/// struct Custom;
/// impl ExtField for Custom {
///     const ZERO: Self = Self;
///     const ONE: Self = Self;
///     const LIMBS: usize = 4;
///     const FIELD: stark_core::security::ChallengeField =
///         stark_core::security::ChallengeField::Quartic;
///     fn inv(self) -> Option<Self> { None }
///     fn pow(self, _: u64) -> Self { Self }
///     fn limbs(&self) -> &[pq_field::Fp] { &[] }
///     fn from_fn(_: impl FnMut(usize) -> pq_field::Fp) -> Self { Self }
///     fn read(_: &mut &[u8]) -> stark_core::Result<Self> { Ok(Self) }
/// }
/// ```
pub trait ExtField:
    sealed::Sealed + Scalar + Eq + Neg<Output = Self> + AddAssign + SubAssign
{
    const ZERO: Self;
    const ONE: Self;
    const LIMBS: usize;
    const FIELD: ChallengeField;
    fn inv(self) -> Option<Self>;
    fn pow(self, exp: u64) -> Self;
    fn limbs(&self) -> &[Fp];
    fn from_fn(f: impl FnMut(usize) -> Fp) -> Self;
    fn valid_ood(self) -> bool {
        self.limbs()[Self::LIMBS - 1] != Fp::ZERO
    }
    fn squeeze(t: &mut impl ExtTranscript<Self>) -> Self {
        t.squeeze_ext()
    }
    /// Decode one already width-checked Merkle row element.
    fn from_row(row: &[Fp]) -> Self {
        assert_eq!(row.len(), Self::LIMBS);
        Self::from_fn(|i| row[i])
    }
    fn write(self, out: &mut Vec<u8>) {
        out.extend(self.limbs().iter().flat_map(|x| x.to_be_bytes()));
    }
    fn read(bytes: &mut &[u8]) -> Result<Self>;
}

macro_rules! extension {
    ($field:ident, $n:literal, $kind:ident, $decode:ident) => {
        impl Scalar for $field {
            fn scale(self, v: Fp) -> Self {
                self.mul_base(v)
            }
            fn append(self, out: &mut Vec<Fp>) {
                out.extend(self.0)
            }
        }
        impl sealed::Sealed for $field {}
        impl ExtField for $field {
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::ONE;
            const LIMBS: usize = $n;
            const FIELD: ChallengeField = ChallengeField::$kind;
            fn inv(self) -> Option<Self> {
                self.inv()
            }
            fn pow(self, exp: u64) -> Self {
                self.pow(exp)
            }
            fn limbs(&self) -> &[Fp] {
                &self.0
            }
            fn from_fn(f: impl FnMut(usize) -> Fp) -> Self {
                Self(core::array::from_fn(f))
            }
            fn read(bytes: &mut &[u8]) -> Result<Self> {
                let (word, rest) = bytes.split_first_chunk().ok_or(Error::Shape)?;
                *bytes = rest;
                Self::$decode(*word).ok_or(Error::Shape)
            }
        }
    };
}
extension!(Fp3, 3, Cubic, from_be_192);
extension!(Fp4, 4, Quartic, from_be_bytes_checked);
