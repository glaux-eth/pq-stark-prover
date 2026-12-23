//! Exact counters from accepted verifications and an explicit hypothetical L0 layout.
//! No AIR or on-chain verifier is implemented here.
use crate::{K, L, OMEGA, PK_LEN, Q, SIG_LEN};

pub const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
// With canonical residues even a five-term dot product fits before reduction.
const _: () = assert!(L as u64 * (Q as u64 - 1).pow(2) < GOLDILOCKS);

/// SHAKE fields count calls to Keccak-f, including absorption and squeezing.
/// Ring operations count individual coefficients, not whole polynomials.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub expand_a: usize,
    pub tr: usize,
    pub mu: usize,
    pub sample_in_ball: usize,
    pub c_tilde: usize,
    pub matrix_candidates: usize,
    pub ball_candidates: usize,
    pub forward_ntts: usize,
    pub inverse_ntts: usize,
    pub butterflies: usize,
    pub inverse_scales: usize,
    pub t1_scales: usize,
    pub pointwise_products: usize,
    pub accumulations: usize,
    pub subtractions: usize,
    pub range_checks: usize,
    pub use_hint: usize,
    pub hint_weight: usize,
}

impl Counts {
    pub fn shake128(&self) -> usize {
        self.expand_a
    }
    pub fn shake256(&self) -> usize {
        self.tr + self.mu + self.sample_in_ball + self.c_tilde
    }

    /// Products requiring a quotient and remainder. Scaling t1 is a bounded shift.
    pub fn lifted_products(&self) -> usize {
        self.butterflies + self.inverse_scales + self.pointwise_products
    }

    /// One bit-sliced Keccak round per row. Other phases reuse the wide columns
    /// for eight parallel lanes, with a serial cursor for challenge swaps and hints.
    pub fn estimate(&self) -> Estimate {
        let lanes = |n: usize| n.div_ceil(8);
        let keccak = 24 * (self.shake128() + self.shake256());
        let sampling = lanes(self.matrix_candidates) + self.ball_candidates;
        let transforms = lanes(self.butterflies) + lanes(self.inverse_scales);
        let linear = lanes(self.t1_scales)
            + lanes(self.pointwise_products)
            + lanes(self.accumulations)
            + lanes(self.subtractions);
        // Fuse unpack with the z bound and t1 scale, and w1 packing with UseHint.
        let checks = lanes(self.range_checks) + lanes(self.use_hint) + OMEGA + K;
        let active = keccak + sampling + transforms + linear + checks;
        // Keccak core + 42 rate words + control. Arithmetic shares main columns
        // but needs its own gated constraints. Include a separate bus budget.
        let geometry = Geometry {
            rows: active.next_power_of_two(),
            main: 3584 + 42 + 64,
            fixed: 128,
            auxiliary: 64,
            constraints: 4004 + 8 * 288 + 256,
        };
        Estimate {
            keccak,
            sampling,
            transforms,
            linear,
            checks,
            active,
            geometry,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estimate {
    pub keccak: usize,
    pub sampling: usize,
    pub transforms: usize,
    pub linear: usize,
    pub checks: usize,
    pub active: usize,
    pub geometry: Geometry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub rows: usize,
    pub main: usize,
    pub fixed: usize,
    pub auxiliary: usize,
    pub constraints: usize,
}
/// Auxiliary columns hold Fp3 elements, committed as three Goldilocks limbs each.
pub const AUX_LIMBS: usize = 3;
impl Geometry {
    /// Trace-domain Goldilocks words before blowup, excluding fixed columns.
    pub fn witness_words(&self) -> usize {
        self.rows * (self.main + AUX_LIMBS * self.auxiliary)
    }
    /// Dense base-domain proxy, before blowup and without weighting by degree.
    pub fn constraint_slots(&self) -> usize {
        self.rows * self.constraints
    }
}
pub const SLH: Geometry = Geometry {
    rows: 262_144,
    main: 216,
    fixed: 66,
    auxiliary: 12,
    constraints: 282,
};
pub const LEAN: Geometry = Geometry {
    rows: 32_768,
    main: 3618,
    fixed: 90,
    auxiliary: 9,
    constraints: 5729,
};
/// Hypothetical row count, 11 times the checked-in AIR. Not derived from a layout here.
pub const LEAN_COMPARISON_ROWS: usize = 360_448;

pub const QUORUM_CALLDATA: u64 = 104_388;
pub const QUORUM_GAS: u64 = 4_915_856;
/// Packed signature plus public key. Execution is per signature and excludes calldata.
#[derive(Clone, Copy, Debug)]
pub struct Direct {
    pub bytes: u64,
    pub execution: u64,
}
pub const RAW_SLH: Direct = Direct {
    bytes: 7856 + 32,
    execution: 856_821,
};
pub const RAW_LEAN: Direct = Direct {
    bytes: 6772 + 40,
    execution: 91_330,
};
/// Supply an explicit scenario for ML-DSA. No measured EVM cost is available.
pub const fn raw_ml(execution: u64) -> Direct {
    Direct {
        bytes: (PK_LEN + SIG_LEN) as u64,
        execution,
    }
}

impl Direct {
    /// Prague, all nonzero calldata, no ABI framing, no refunds.
    pub fn marginal_gas(self) -> u64 {
        (16 * self.bytes + self.execution).max(40 * self.bytes)
    }
    pub fn transaction(self, t: u64) -> u64 {
        21_000 + t * self.marginal_gas()
    }
    /// First strict savings against the fixed controller fixture.
    pub fn gas_break_even(self) -> u64 {
        (QUORUM_GAS - 21_000) / self.marginal_gas() + 1
    }
    pub fn bytes_break_even(self) -> u64 {
        QUORUM_CALLDATA / self.bytes + 1
    }
}
