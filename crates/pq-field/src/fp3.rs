//! Coefficients in the basis (1, u, u²) with u³ = 2.
use super::Fp;
use core::ops::{Add, Mul, Neg, Sub};

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fp3(pub [Fp; 3]);

const OMEGA: Fp = Fp(0xffff_ffff);
const OMEGA2: Fp = Fp(0xffff_fffe_0000_0001);

impl Fp3 {
    pub const ZERO: Self = Self([Fp::ZERO; 3]);
    pub const ONE: Self = Self::from_base(Fp::ONE);
    pub const fn from_base(x: Fp) -> Self {
        Self([x, Fp::ZERO, Fp::ZERO])
    }
    #[inline]
    pub fn mul_base(self, x: Fp) -> Self {
        Self(self.0.map(|a| a * x))
    }
    pub fn inv(self) -> Option<Self> {
        let [a, b, c] = self.0;
        let adj = Self([
            a.square() - (b + b) * c,
            (c + c) * c - a * b,
            b.square() - a * c,
        ]);
        let [x, y, z] = adj.0;
        let t = b * z + c * y;
        Some(adj.mul_base((a * x + t + t).inv()?))
    }
    pub fn frobenius(self) -> Self {
        let [a, b, c] = self.0;
        Self([a, b * OMEGA, c * OMEGA2])
    }
    pub fn frobenius_sq(self) -> Self {
        let [a, b, c] = self.0;
        Self([a, b * OMEGA2, c * OMEGA])
    }
    pub fn to_bytes_le(self) -> [u8; 24] {
        self.0
            .map(|v| v.as_u64().to_le_bytes())
            .as_flattened()
            .try_into()
            .unwrap()
    }
    pub fn from_bytes_le(mut bytes: [u8; 24]) -> Option<Self> {
        for limb in bytes.as_chunks_mut::<8>().0 {
            limb.reverse();
        }
        Self::from_be_192(bytes)
    }
    pub fn to_be_192(self) -> [u8; 24] {
        self.0
            .map(Fp::to_be_bytes)
            .as_flattened()
            .try_into()
            .unwrap()
    }
    pub fn from_be_192(bytes: [u8; 24]) -> Option<Self> {
        let v = bytes.as_chunks::<8>().0;
        let limb = Fp::from_be_bytes_checked;
        Some(Self([limb(v[0])?, limb(v[1])?, limb(v[2])?]))
    }
}
impl Add for Fp3 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}
impl Sub for Fp3 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] - rhs.0[i]))
    }
}
impl Neg for Fp3 {
    type Output = Self;
    fn neg(self) -> Self {
        Self(self.0.map(Neg::neg))
    }
}
impl Mul for Fp3 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        // Reduce every product in Fp. Even two unreduced products can exceed u128.
        let [a, b, c] = self.0;
        let [x, y, z] = rhs.0;
        let t = b * z + c * y;
        let u = c * z;
        Self([a * x + t + t, a * y + b * x + u + u, a * z + b * y + c * x])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::P;
    #[test]
    fn irreducible() {
        assert_eq!(Fp(2).pow(P - 1), Fp::ONE);
        assert_eq!(Fp(2).pow((P - 1) / 3), OMEGA);
        assert_ne!(OMEGA, Fp::ONE);
        assert_eq!(OMEGA.square(), OMEGA2);
        assert_eq!(
            Fp3([Fp::ZERO, Fp::ONE, Fp::ZERO]).pow(3),
            Fp3::from_base(Fp(2))
        );
    }
    fn schoolbook(a: Fp3, b: Fp3) -> Fp3 {
        let mut v = [Fp::ZERO; 5];
        for i in 0..3 {
            for j in 0..3 {
                v[i + j] += a.0[i] * b.0[j];
            }
        }
        Fp3([v[0] + Fp(2) * v[3], v[1] + Fp(2) * v[4], v[2]])
    }
    #[test]
    fn maximal_limbs() {
        let x = Fp3([Fp(P - 1); 3]);
        assert_eq!(x * x, schoolbook(x, x));
        assert_eq!(x * x, Fp3([Fp(5), Fp(4), Fp(3)]));
        for i in 0..3 {
            let mut v = x;
            v.0[i] = Fp(P);
            assert!(Fp3::from_be_192(v.to_be_192()).is_none());
            assert!(Fp3::from_bytes_le(v.to_bytes_le()).is_none());
        }
    }
    #[test]
    fn field_laws() {
        assert_eq!(Fp3::ZERO.inv(), None);
        let mut seed = 1u64;
        let mut sample = || {
            Fp3(core::array::from_fn(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                Fp(seed % P)
            }))
        };
        for i in 0..512 {
            let a = match i {
                0 => Fp3::ZERO,
                1 => Fp3::ONE,
                2 => Fp3([Fp(P - 1); 3]),
                _ => sample(),
            };
            let (b, c) = (sample(), sample());
            assert_eq!(a + b, b + a);
            assert_eq!(a * b, b * a);
            assert_eq!(a * b, schoolbook(a, b));
            assert_eq!(a + Fp3::ZERO, a);
            assert_eq!(a * Fp3::ONE, a);
            assert_eq!(a + (-a), Fp3::ZERO);
            assert_eq!((a + b) - b, a);
            assert_eq!((a + b) + c, a + (b + c));
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            if a != Fp3::ZERO {
                assert_eq!(a * a.inv().unwrap(), Fp3::ONE);
            }
            let ap = a.pow(P);
            assert_eq!(ap, a.frobenius());
            assert_eq!(ap.pow(P), a.frobenius_sq());
            assert_eq!(ap.pow(P).pow(P), a);
            assert_eq!(Fp3::from_be_192(a.to_be_192()), Some(a));
            assert_eq!(Fp3::from_bytes_le(a.to_bytes_le()), Some(a));
        }
    }
}
