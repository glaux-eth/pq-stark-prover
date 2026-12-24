use crate::Error;
use pq_field::{Fp, Fp3, W};
use stark_core::{
    ExtField, Params,
    security::{ChallengeField, JohnsonLayer, V060_LAYERS},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capacity {
    C16,
    C64,
    C128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layer {
    L0,
    L1a,
    L1b(Capacity),
    L2,
    Fp4Compact128,
    SingleStatementL2,
    /// One Falcon-512 signature. Quartic challenges only.
    FalconL0,
    /// Four Falcon-512 verifier slots of 65,536 rows. Quartic challenges only.
    FalconL1a,
    Fp4Compact128V2,
}

impl Layer {
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::L0 => 1,
            Self::L1a => 2,
            Self::L1b(Capacity::C16) => 3,
            Self::L1b(Capacity::C64) => 4,
            Self::L1b(Capacity::C128) => 5,
            Self::L2 => 6,
            Self::Fp4Compact128 => 7,
            Self::SingleStatementL2 => 8,
            Self::FalconL0 => 9,
            Self::FalconL1a => 10,
            Self::Fp4Compact128V2 => 11,
        }
    }

    pub(crate) fn unsalted(self) -> bool {
        matches!(
            self,
            Self::Fp4Compact128 | Self::Fp4Compact128V2 | Self::SingleStatementL2
        )
    }

    pub fn folds(self) -> &'static [usize] {
        match self {
            Self::Fp4Compact128 | Self::SingleStatementL2 => &[16, 16],
            Self::Fp4Compact128V2 => &[8, 8, 4],
            Self::FalconL0 => &[8, 4],
            Self::FalconL1a => &[8, 8, 8, 4],
            Self::L0 | Self::L1b(Capacity::C64) => &[8, 8, 8, 4],
            Self::L1a => &[8, 8, 8, 2],
            Self::L1b(Capacity::C16) | Self::L2 => &[8, 8, 8],
            Self::L1b(Capacity::C128) => &[8, 8, 8, 8],
        }
    }

    fn quartic_schedule(self) -> JohnsonLayer {
        V060_LAYERS[match self {
            Self::L0 => 0,
            Self::L1a => 1,
            Self::L1b(_) => 2,
            Self::L2 => 3,
            Self::SingleStatementL2 => {
                return JohnsonLayer {
                    rows: 16384,
                    queries: 21,
                    grinding: 28,
                    constraints: 253,
                    ood_openings: 307,
                    final_len: 65,
                    ..stark_core::security::FP4_COMPACT128_L2
                };
            }
            Self::Fp4Compact128V2 => return stark_core::security::FP4_COMPACT128_V2_L2,
            Self::Fp4Compact128 => return stark_core::security::FP4_COMPACT128_L2,
            Self::FalconL0 => {
                return JohnsonLayer {
                    rows: 1024,
                    blowup: 512,
                    queries: 30,
                    grinding: 24,
                    constraints: 3718,
                    ood_openings: 4139,
                    final_len: 35,
                    ..V060_LAYERS[0].0
                };
            }
            Self::FalconL1a => {
                return JohnsonLayer {
                    rows: 262_144,
                    constraints: 314,
                    final_len: 129,
                    ..V060_LAYERS[1].0
                };
            }
        }]
        .0
    }

    pub fn blowup(self) -> usize {
        self.blowup_ext::<Fp3>()
    }

    pub fn blowup_ext<E: ExtField>(self) -> usize {
        if E::FIELD == ChallengeField::Quartic {
            return self.quartic_schedule().blowup as usize;
        }
        match self {
            Self::L0 => 16,
            Self::L1a | Self::L1b(_) | Self::FalconL1a => 64,
            Self::L2
            | Self::Fp4Compact128
            | Self::Fp4Compact128V2
            | Self::SingleStatementL2
            | Self::FalconL0 => 512,
        }
    }

    /// Main, fixed, auxiliary and shifted columns of the blinded AIR.
    pub fn dimensions<E: ExtField>(self) -> (usize, usize, usize, usize) {
        match (self, E::LIMBS) {
            (Self::L0, _) => (216, 66, 12, 99),
            (Self::FalconL0, _) => (2438, 16, 3, 1674),
            (Self::FalconL1a, _) | (Self::L1a, 4) => (193, 62, 7, 40),
            (Self::SingleStatementL2, _) | (Self::L1b(_), 4) => (193, 59, 7, 40),
            (Self::L2 | Self::Fp4Compact128 | Self::Fp4Compact128V2, 4) => (85, 0, 0, 26),
            (Self::L1a, _) => (185, 62, 7, 38),
            (Self::L1b(_), _) => (185, 59, 7, 38),
            (Self::L2 | Self::Fp4Compact128 | Self::Fp4Compact128V2, _) => (70, 0, 0, 45),
        }
    }

    pub fn degree(self) -> Degree {
        self.degree_ext::<Fp3>()
    }

    pub fn params_ext<E: ExtField>(self) -> Params {
        let d = self.degree_ext::<E>();
        Params {
            blowup: self.blowup_ext::<E>(),
            queries: d.queries(),
            grinding: if E::FIELD == ChallengeField::Quartic {
                self.quartic_schedule().grinding as u8
            } else if self == Self::L2 {
                29
            } else {
                24
            },
            arity: self.folds()[0],
            dedup_queries: matches!(
                self,
                Self::L2 | Self::Fp4Compact128 | Self::Fp4Compact128V2 | Self::SingleStatementL2
            ),
            final_len: d.final_len(self.folds()).expect("aligned blinding degree"),
        }
    }

    pub fn degree_ext<E: ExtField>(self) -> Degree {
        let (n, q) = match self {
            Self::L0 => (262144, 48),
            Self::L1a => (65536, 30),
            Self::L1b(cap) => (
                match cap {
                    Capacity::C16 => 32768,
                    Capacity::C64 => 131072,
                    Capacity::C128 => 262144,
                },
                28,
            ),
            Self::SingleStatementL2 => (16384, 21),
            Self::FalconL0 => (1024, 30),
            Self::FalconL1a => (262144, 51),
            Self::L2 | Self::Fp4Compact128 | Self::Fp4Compact128V2 => (32768, 17),
        };
        // Both recursive periods double to accommodate 80 and 51 child queries.
        let n = if E::LIMBS == 4 && matches!(self, Self::L1a | Self::L1b(_)) {
            2 * n
        } else {
            n
        };
        let q = if E::FIELD == ChallengeField::Quartic {
            self.quartic_schedule().queries as usize
        } else {
            q
        };
        let product = self.folds().iter().product();
        let r = (2 * q + 22usize).next_multiple_of(product);
        Degree::new(n, q, r).expect("valid pinned blinding layer")
    }
}

/// Exclusive degree bounds. The quotient FFT always uses 16n points.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Degree {
    pub(crate) n: usize,
    q: usize,
    pub(crate) r: usize,
}

impl Degree {
    pub fn new(n: usize, q: usize, r: usize) -> Result<Self, Error> {
        // The shared FFT normalizes via a u32 length. H is contained in the
        // 16n subgroup, so W^(16n) != 1 proves disjointness for the whole coset.
        let size = n.checked_mul(16).ok_or(Error::Parameters)?;
        if !n.is_power_of_two()
            || size > u32::MAX as usize
            || q == 0
            || W.pow(size as u64) == Fp::ONE
        {
            return Err(Error::Parameters);
        }
        let min = q
            .checked_mul(2)
            .and_then(|v| v.checked_add(22))
            .ok_or(Error::Degree)?;
        if r < min || r >= n / 8 || 7 * n + 8 * r >= 8 * n {
            return Err(Error::Degree);
        }
        Ok(Self { n, q, r })
    }
    pub fn n(self) -> usize {
        self.n
    }
    pub fn queries(self) -> usize {
        self.q
    }
    pub fn r(self) -> usize {
        self.r
    }
    pub fn k(self) -> usize {
        self.n + self.r
    }
    pub fn quotient_bound(self) -> usize {
        7 * self.n + 8 * self.r
    }

    pub fn final_len(self, folds: &[usize]) -> Result<usize, Error> {
        folds.iter().try_fold(self.k(), |k, &a| {
            if !matches!(a, 2 | 4 | 8 | 16) || !k.is_multiple_of(a) {
                return Err(Error::Degree);
            }
            Ok(k / a)
        })
    }

    /// Loss of the finite query term alone, in bits.
    pub fn query_loss_bits(self) -> f64 {
        self.q as f64 * (self.k() as f64 / self.n as f64).log2() / 2.0
    }
}

/// L1 units are rows per child. L2 units are permutation slots per draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub free_before: usize,
    pub prefixes: usize,
    pub wider_quotient: usize,
}

impl Budget {
    pub fn l1a() -> Self {
        Self::child(12288 - 11316, Layer::L0)
    }
    pub fn l1b() -> Self {
        Self::child(7168 - 6759, Layer::L1a)
    }

    fn child(free_before: usize, layer: Layer) -> Self {
        let draws = layer.degree().queries();
        Self {
            free_before,
            prefixes: draws * (3 + layer.folds().len()),
            wider_quotient: draws,
        }
    }

    pub const L2_QUERY_STRIDE: usize = 256;

    /// Live v0.5.1 Fp3 table totals include the salted heads and wider quotient.
    /// The v0.6.0 Fp4 projection (215/244/253) is separate in quorum-air.
    pub fn l2(capacity: Capacity) -> Self {
        let slots = match capacity {
            Capacity::C16 => 206,
            Capacity::C64 => 235,
            Capacity::C128 => 243,
        };
        let prefixes = 3 + Layer::L1b(capacity).folds().len();
        let wider_quotient = 1;
        // remaining() debits both costs. Reconstruct the pre-blinding allowance
        // (e.g. C128 used 243 - 7 - 1 = 235 slots before those charges).
        Self {
            free_before: Self::L2_QUERY_STRIDE - slots + prefixes + wider_quotient,
            prefixes,
            wider_quotient,
        }
    }

    /// Also charge the caller's measured arithmetic and routing cost.
    pub fn remaining(self, extra: usize) -> Result<usize, Error> {
        self.free_before
            .checked_sub(self.prefixes)
            .and_then(|v| v.checked_sub(self.wider_quotient))
            .and_then(|v| v.checked_sub(extra))
            .ok_or(Error::Budget)
    }
}
