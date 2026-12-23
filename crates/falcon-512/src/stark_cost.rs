//! Observed verifier operations and a proposed Goldilocks trace layout.
//! The trace and gas projections do not execute a prover.
use crate::{N, Q, SIG_LEN};

pub const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
const _: () = assert!((Q as u64).pow(2) < GOLDILOCKS);
const _: () = assert!((N as u64) * (6144 * 6144 + 2047 * 2047) < GOLDILOCKS);

/// Counts on an accepted input. A range is a bounded coefficient, including
/// bounds enforced by construction (centering or canonical decoding).
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub permutations: usize,
    pub draws: usize,
    pub payload_bits: usize,
    pub forward_butterflies: usize,
    pub inverse_butterflies: usize,
    pub inverse_scales: usize,
    pub pointwise_products: usize,
    pub s1_ranges: usize,
    pub s2_ranges: usize,
    pub squares: usize,
    pub accumulations: usize,
    pub squared_norm: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub rows: usize,
    pub main: usize,
    pub fixed: usize,
    pub auxiliary: usize,
    pub constraints: usize,
}

impl Geometry {
    pub fn constraint_slots(self) -> usize {
        self.rows * self.constraints
    }
}

// Repository AIRs and comparison inputs. The ML layout is a projection for
// the deterministic 32-byte benchmark message in the companion backend.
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
/// Assumed comparison input, not derived from the implemented lean AIR above.
pub const LEAN_COMPARISON_ROWS: usize = 360_448;
pub const ML_DSA_65: Geometry = Geometry {
    rows: 16_384,
    main: 3690,
    fixed: 128,
    auxiliary: 64,
    constraints: 6564,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Estimate {
    pub unpack: usize,
    pub keccak: usize,
    pub sampling: usize,
    pub ring: usize,
    pub norm: usize,
    pub active: usize,
    pub geometry: Geometry,
}

impl Counts {
    pub fn butterflies(self) -> usize {
        self.forward_butterflies + self.inverse_butterflies
    }

    /// One Keccak round per row. Reuse those columns for eight independent
    /// arithmetic lanes. The signature bit cursor and rejection sampler are serial.
    pub fn estimate(self) -> Estimate {
        const LANES: usize = 8;
        let packed = |ops: usize| ops.div_ceil(LANES);
        // One 24-bit window per codeword, then check every remaining pad bit.
        let pad_bits = (SIG_LEN - 41) * 8 - self.payload_bits;
        let unpack = packed(N) + self.s2_ranges + pad_bits.div_ceil(24);
        let keccak = self.permutations * 24;
        let sampling = self.draws;
        let ring = packed(self.butterflies())
            + packed(self.pointwise_products)
            + packed(self.inverse_scales);
        // Fuse centered subtraction and both squares with a running sum.
        let norm = packed(self.s1_ranges) + 1;
        let active = unpack + keccak + sampling + ring + norm;
        let geometry = Geometry {
            rows: active.next_power_of_two(),
            // Keccak state witnesses, rate words, and controller.
            main: 3584 + 34 + 64,
            fixed: 128,
            auxiliary: 64,
            // Keccak core, bounded arithmetic per lane, codec and routing.
            constraints: 4004 + LANES * 192 + 256,
        };
        Estimate {
            unpack,
            keccak,
            sampling,
            ring,
            norm,
            active,
            geometry,
        }
    }
}

/// All-nonzero calldata, no refund. Controller measurement from the blinded
/// capacity-16 fixture. Hold this fixed only for scenario comparisons.
pub const QUORUM_GAS: u64 = 4_915_856;
const BASE: u64 = 21_000;

#[derive(Clone, Copy, Debug)]
pub struct Direct {
    pub bytes: u64,
    pub execution: u64,
}

// Packed signatures, assuming enrolled keys. Falcon uses the largest observed
// successful verify frame among 16 vectors per suite.
pub const SHAKE: Direct = Direct {
    bytes: SIG_LEN as u64,
    execution: 1_365_693,
};
pub const KECCAK: Direct = Direct {
    bytes: SIG_LEN as u64,
    execution: 569_267,
};
pub const RAW_SLH: Direct = Direct {
    bytes: 7856,
    execution: 856_821,
};
pub const RAW_LEAN: Direct = Direct {
    bytes: 6772,
    execution: 91_330,
};

impl Direct {
    pub fn marginal_gas(self) -> u64 {
        (self.execution + 16 * self.bytes).max(40 * self.bytes)
    }

    /// First t with strict savings over a single raw transaction containing t approvals.
    pub fn break_even(self) -> u64 {
        (QUORUM_GAS - BASE) / self.marginal_gas() + 1
    }
}
