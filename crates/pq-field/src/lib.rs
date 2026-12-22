//! Canonical Goldilocks arithmetic and its quadratic, cubic and quartic extensions.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod fp3;
pub mod fp4;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
pub use fp3::Fp3;
pub use fp4::Fp4;

pub const P: u64 = 0xFFFF_FFFF_0000_0001;
const EPSILON: u64 = (1 << 32) - 1;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct Fp(u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const fn from_canonical_checked(x: u64) -> Option<Self> {
        if x < P { Some(Self(x)) } else { None }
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
    #[inline]
    pub fn from_u128_reduced(x: u128) -> Self {
        // 2^64 = 2^32 - 1 and 2^96 = -1 modulo P.
        let hi = (x >> 64) as u64;
        let (lo, borrow) = (x as u64).overflowing_sub(hi >> 32);
        let adjusted = lo.wrapping_sub(if borrow { EPSILON } else { 0 });
        // adjusted may be >= P, but the second addend is strictly below P.
        Self::add_words(adjusted, (hi & EPSILON) * EPSILON)
    }
    #[inline]
    fn add_words(a: u64, b: u64) -> Self {
        let (sum, carry) = a.overflowing_add(b);
        Self(if carry || sum >= P {
            sum.wrapping_add(EPSILON)
        } else {
            sum
        })
    }
}
impl From<u32> for Fp {
    fn from(x: u32) -> Self {
        Self(x.into())
    }
}
impl Add for Fp {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::add_words(self.0, rhs.0)
    }
}
impl Sub for Fp {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (v, b) = self.0.overflowing_sub(rhs.0);
        Self(v.wrapping_sub(if b { EPSILON } else { 0 }))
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
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::from_u128_reduced(self.0 as u128 * rhs.0 as u128)
    }
}

pub const W: Fp = Fp(7);
/// Coefficients in the basis (1, u), where u² = 7.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Fp2(pub [Fp; 2]);
impl Fp2 {
    pub const ZERO: Self = Self([Fp::ZERO; 2]);
    pub const ONE: Self = Self([Fp::ONE, Fp::ZERO]);
    pub fn inv(self) -> Option<Self> {
        let [a, b] = self.0;
        let scale = (a.square() - W * b.square()).inv()?;
        Some(Self([a * scale, -b * scale]))
    }
    pub fn to_be_bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.0[0].to_be_bytes());
        bytes[8..].copy_from_slice(&self.0[1].to_be_bytes());
        bytes
    }
    pub fn from_be_bytes_checked(bytes: [u8; 16]) -> Option<Self> {
        Some(Self([
            Fp::from_be_bytes_checked(bytes[..8].try_into().ok()?)?,
            Fp::from_be_bytes_checked(bytes[8..].try_into().ok()?)?,
        ]))
    }
}
impl Add for Fp2 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let [a, b] = self.0;
        let [c, d] = rhs.0;
        Self([a + c, b + d])
    }
}
impl Sub for Fp2 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        let [a, b] = self.0;
        let [c, d] = rhs.0;
        Self([a - c, b - d])
    }
}
impl Neg for Fp2 {
    type Output = Self;
    fn neg(self) -> Self {
        let [a, b] = self.0;
        Self([-a, -b])
    }
}
impl Mul for Fp2 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        let [a, b] = self.0;
        let [c, d] = rhs.0;
        Self([a * c + W * b * d, a * d + b * c])
    }
}

macro_rules! field_ops {
    ($field:ty) => {
        impl $field {
            #[inline]
            pub fn square(self) -> Self {
                self * self
            }
            pub fn pow(self, mut exp: u64) -> Self {
                let mut base = self;
                let mut result = Self::ONE;
                while exp != 0 {
                    if exp & 1 != 0 {
                        result *= base;
                    }
                    base = base.square();
                    exp >>= 1;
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
field_ops!(Fp);
field_ops!(Fp2);
field_ops!(Fp3);
field_ops!(Fp4);

/// Entry k has order 2^k.
pub const TWO_ADIC_GENERATORS: [Fp; 33] = {
    let mut roots = [Fp::ONE; 33];
    roots[32] = Fp(1753635133440165772);
    let mut k = 32;
    while k > 0 {
        let x = roots[k].0 as u128;
        roots[k - 1] = Fp(((x * x) % P as u128) as u64);
        k -= 1;
    }
    roots
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generators() {
        for (k, g) in TWO_ADIC_GENERATORS.into_iter().enumerate() {
            assert_eq!(g.pow(1 << k), Fp::ONE);
            if k > 0 {
                assert_eq!(g.pow(1 << (k - 1)), Fp(P - 1));
            }
        }
    }
    #[test]
    fn canonical() {
        for x in [P, u64::MAX] {
            assert!(Fp::from_canonical_checked(x).is_none());
            assert!(Fp::from_be_bytes_checked(x.to_be_bytes()).is_none());
            for offset in [0, 8] {
                let mut bytes = [0; 16];
                bytes[offset..offset + 8].copy_from_slice(&x.to_be_bytes());
                assert!(Fp2::from_be_bytes_checked(bytes).is_none());
            }
        }
    }
    #[test]
    fn arithmetic() {
        let values = [0, 1, P - 1, P - 2, 1 << 32, EPSILON, 1 << 63, 7].map(Fp);
        assert!(Fp::ZERO.inv().is_none());
        assert!(Fp2::ZERO.inv().is_none());
        for a in values {
            assert_eq!(Fp::from_be_bytes_checked(a.to_be_bytes()), Some(a));
            if a != Fp::ZERO {
                assert_eq!(a * a.inv().unwrap(), Fp::ONE);
            }
            for b in values {
                let (x, y, p) = (a.0 as u128, b.0 as u128, P as u128);
                assert_eq!((a * b).0 as u128, x * y % p);
                assert_eq!((a + b).0 as u128, (x + y) % p);
                assert_eq!((a - b).0 as u128, (x + p - y) % p);
                let u = Fp2([a, b]);
                assert_eq!(Fp2::from_be_bytes_checked(u.to_be_bytes()), Some(u));
                if u != Fp2::ZERO {
                    assert_eq!(u * u.inv().unwrap(), Fp2::ONE);
                }
                assert_eq!(u.pow(P), Fp2([a, -b]));
                for c in values {
                    let v = Fp2([b, c]);
                    let w = Fp2([c, a]);
                    assert_eq!((a * b) * c, a * (b * c));
                    assert_eq!((a + b) + c, a + (b + c));
                    assert_eq!(a * (b + c), a * b + a * c);
                    assert_eq!((u * v) * w, u * (v * w));
                    assert_eq!((u + v) + w, u + (v + w));
                    assert_eq!(u * (v + w), u * v + u * w);
                }
            }
        }
    }
    #[test]
    fn wide_products() {
        let mut x = 1_u128;
        for _ in 0..100_000 {
            x = x.wrapping_mul(0xda942042e4dd58b5).wrapping_add(1);
            assert_eq!(Fp::from_u128_reduced(x).0 as u128, x % P as u128);
        }
    }
}
