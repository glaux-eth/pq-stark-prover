//! Quartic Goldilocks arithmetic in the basis (1, w, w², w³) with w⁴ = 7.
use super::{Fp, Fp2, W};
use core::ops::{Add, Mul, Neg, Sub};

/// Coefficients in increasing degree order, matching the Solidity wire word.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fp4(pub [Fp; 4]);

const FROBENIUS_FACTOR: Fp = Fp(1 << 48); // 7^((P - 1) / 4)

impl Fp4 {
    pub const ZERO: Self = Self([Fp::ZERO; 4]);
    pub const ONE: Self = Self::from_base(Fp::ONE);
    pub const W: Self = Self([Fp::ZERO, Fp::ONE, Fp::ZERO, Fp::ZERO]);

    pub const fn from_base(x: Fp) -> Self {
        Self([x, Fp::ZERO, Fp::ZERO, Fp::ZERO])
    }

    pub fn mul_base(self, x: Fp) -> Self {
        Self(self.0.map(|a| a * x))
    }

    // Write x = A + w B over Fp2 with v = w² and v² = 7.
    fn split(self) -> (Fp2, Fp2) {
        let [a, b, c, d] = self.0;
        (Fp2([a, c]), Fp2([b, d]))
    }

    fn join(Fp2([a, c]): Fp2, Fp2([b, d]): Fp2) -> Self {
        Self([a, b, c, d])
    }

    fn mul_v(Fp2([r, s]): Fp2) -> Fp2 {
        Fp2([W * s, r])
    }

    fn norm_fp2(self) -> Fp2 {
        let (a, b) = self.split();
        a.square() - Self::mul_v(b.square())
    }

    /// The product of all four Frobenius conjugates.
    pub fn norm(self) -> Fp {
        let [r, s] = self.norm_fp2().0;
        r.square() - W * s.square()
    }

    /// (A - w B) / (A² - v B²), using one base-field inversion.
    pub fn inv(self) -> Option<Self> {
        let (a, b) = self.split();
        let scale = self.norm_fp2().inv()?;
        Some(Self::join(a * scale, -b * scale))
    }

    pub fn frobenius(self) -> Self {
        let [a, b, c, d] = self.0;
        Self([a, b * FROBENIUS_FACTOR, -c, -(d * FROBENIUS_FACTOR)])
    }

    pub fn frobenius_sq(self) -> Self {
        let [a, b, c, d] = self.0;
        Self([a, -b, c, -d])
    }

    pub fn to_limbs(self) -> [u64; 4] {
        self.0.map(Fp::as_u64)
    }

    /// Reject any noncanonical coefficient instead of reducing it.
    pub fn from_limbs([a, b, c, d]: [u64; 4]) -> Option<Self> {
        let limb = Fp::from_canonical_checked;
        Some(Self([limb(a)?, limb(b)?, limb(c)?, limb(d)?]))
    }

    /// One packed EVM word, with the constant coefficient in the high 64 bits.
    pub fn to_be_bytes(self) -> [u8; 32] {
        self.0
            .map(Fp::to_be_bytes)
            .as_flattened()
            .try_into()
            .unwrap()
    }

    pub fn from_be_bytes_checked(bytes: [u8; 32]) -> Option<Self> {
        let (limbs, _) = bytes.as_chunks::<8>();
        Self::from_limbs(core::array::from_fn(|i| u64::from_be_bytes(limbs[i])))
    }
}

impl From<Fp> for Fp4 {
    fn from(x: Fp) -> Self {
        Self::from_base(x)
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
        let (a, b) = self.split();
        let (c, d) = rhs.split();
        let ac = a * c;
        let bd = b * d;
        Self::join(ac + Self::mul_v(bd), (a + b) * (c + d) - ac - bd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::P;

    // Vectors from quorum/examples/fp4-bench/GoldilocksExt4.t.sol.
    #[test]
    fn solidity_basis_and_square() {
        let w = Fp4::W;
        assert_eq!(w.pow(4), Fp4::from_base(Fp(7)));
        assert_eq!(W.pow((P - 1) / 4), FROBENIUS_FACTOR);
        assert_eq!(FROBENIUS_FACTOR.square(), -Fp::ONE);
        assert_eq!((-W).pow((P - 1) / 2), -Fp::ONE);
        assert_eq!(w.frobenius().to_limbs(), [0, 1 << 48, 0, 0]);
        assert_eq!(w.norm(), -W);
        let basis = [Fp4::ONE, w, w.square(), w.pow(3)];
        for (i, a) in basis.into_iter().enumerate() {
            for (j, b) in basis.into_iter().enumerate() {
                let mut expected = [0; 4];
                expected[(i + j) % 4] = if i + j < 4 { 1 } else { 7 };
                assert_eq!((a * b).to_limbs(), expected);
            }
        }
        let last = Fp4::from_limbs([P - 1; 4]).unwrap();
        assert_eq!(last.square().to_limbs(), [22, 16, 10, 4]);
        assert_eq!(last * last.inv().unwrap(), Fp4::ONE);
    }

    #[test]
    fn solidity_evm_word_and_canonical_limbs() {
        let limbs = [
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            0x2122_2324_2526_2728,
            0x3132_3334_3536_3738,
        ];
        let bytes = core::array::from_fn(|i| (16 * (i / 8) + i % 8 + 1) as u8);
        let value = Fp4::from_limbs(limbs).unwrap();
        assert_eq!(value.to_limbs(), limbs);
        assert_eq!(value.to_be_bytes(), bytes);
        assert_eq!(Fp4::from_be_bytes_checked(bytes), Some(value));
        for i in 0..4 {
            for invalid in [P, P + 1, u64::MAX] {
                let mut words = [P - 1; 4];
                words[i] = invalid;
                assert_eq!(Fp4::from_limbs(words), None);
                let mut encoded = bytes;
                encoded[8 * i..8 * i + 8].copy_from_slice(&invalid.to_be_bytes());
                assert_eq!(Fp4::from_be_bytes_checked(encoded), None);
            }
        }
    }

    // Independent polynomial multiplication as in fp4/src/lib.rs.
    fn schoolbook(a: Fp4, b: Fp4) -> Fp4 {
        let mut out = Fp4::ZERO;
        for (i, x) in a.0.into_iter().enumerate() {
            for (j, y) in b.0.into_iter().enumerate() {
                let scale = if i + j < 4 { Fp::ONE } else { W };
                out.0[(i + j) % 4] += x * y * scale;
            }
        }
        out
    }

    #[test]
    fn field_laws_and_conjugates() {
        assert_eq!(Fp4::ZERO.inv(), None);
        assert_eq!(Fp4::ZERO.pow(0), Fp4::ONE);
        assert_eq!(Fp4::ONE.inv(), Some(Fp4::ONE));
        // Replay the Solidity and standalone Rust xorshift64 inputs.
        let mut seed = 0xbb67_ae85_84ca_a73bu64;
        let mut sample = || {
            Fp4(core::array::from_fn(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                Fp(seed % P)
            }))
        };
        for _ in 0..512 {
            let (a, b, c) = (sample(), sample(), sample());
            assert_eq!(a + Fp4::ZERO, a);
            assert_eq!(a + -a, Fp4::ZERO);
            assert_eq!((a + b) - b, a);
            assert_eq!((a + b) + c, a + (b + c));
            assert_eq!(a * Fp4::ONE, a);
            assert_eq!(a * b, schoolbook(a, b));
            assert_eq!(a.mul_base(b.0[0]), a * Fp4::from_base(b.0[0]));
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a * a.inv().unwrap(), Fp4::ONE);
            let ap = a.frobenius();
            assert_eq!(ap, a.pow(P));
            assert_eq!(ap.frobenius(), a.frobenius_sq());
            assert_eq!(a.frobenius_sq().frobenius_sq(), a);
            assert_eq!((a * b).frobenius(), ap * b.frobenius());
            assert_eq!((a + b).frobenius(), ap + b.frobenius());
            assert_eq!(
                a * ap * a.frobenius_sq() * ap.frobenius_sq(),
                Fp4::from_base(a.norm())
            );
            assert_eq!((a * b).norm(), a.norm() * b.norm());
            assert_eq!(Fp4::from_be_bytes_checked(a.to_be_bytes()), Some(a));
        }
    }

    #[test]
    fn subfield_and_single_coordinate_inverses() {
        let nonzero = [
            Fp::ONE,
            Fp(2),
            W,
            Fp(1 << 32),
            Fp(P - 1),
            Fp(0x0123_4567_89ab_cdef),
        ];

        // Base subfield (a, 0, 0, 0) and every single nonzero coordinate.
        for a in nonzero {
            let base = Fp4([a, Fp::ZERO, Fp::ZERO, Fp::ZERO]);
            let base_inv = base.inv().unwrap();
            assert_eq!(base * base_inv, Fp4::ONE);
            assert_eq!(base_inv, Fp4::from_base(a.inv().unwrap()));

            for idx in 1..4 {
                let mut limbs = [Fp::ZERO; 4];
                limbs[idx] = a;
                let single = Fp4(limbs);
                let inv = single.inv().unwrap();
                assert_eq!(single * inv, Fp4::ONE);
                assert_eq!(inv * single, Fp4::ONE);
                assert_eq!(inv.inv(), Some(single));
            }
        }

        // Quadratic subfield (a, 0, c, 0) and odd subspace (0, b, 0, d).
        for a in nonzero {
            for c in nonzero {
                let even = Fp4([a, Fp::ZERO, c, Fp::ZERO]);
                let even_inv = even.inv().unwrap();
                assert_eq!(even * even_inv, Fp4::ONE);
                assert_eq!(even_inv.0[1], Fp::ZERO);
                assert_eq!(even_inv.0[3], Fp::ZERO);

                let odd = Fp4([Fp::ZERO, a, Fp::ZERO, c]);
                let odd_inv = odd.inv().unwrap();
                assert_eq!(odd * odd_inv, Fp4::ONE);
                assert_eq!(odd_inv.0[0], Fp::ZERO);
                assert_eq!(odd_inv.0[2], Fp::ZERO);
            }
        }
    }
}
