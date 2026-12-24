//! Finite classical Johnson soundness accounting for the 3-layer `leanXMSS` stack.
//!
//! Uses `stark_core::security::{SoundnessReport, JohnsonLayer, soundness_bits_johnson}`
//! (`m = 4` finite list-size BCIKS20 Thm 1.5 / ethSTARK v1.2 §§5.10.2, 6.2), including
//! the LogUp memory/range cleared-denominator degrees, denominator pole probabilities,
//! and Horner public-input accumulators across both recursive layers (`L1` and `L2`).

use crate::{
    CAPACITY,
    engine::{L1_PARAMS, L1_PERIOD, L2_PARAMS, L2_PERIOD, LeanXmssL1Air, LeanXmssL2Air},
    l0::{L0_PARAMS, LeanXmssL0Air},
};
use pq_field::Fp4;
use stark_core::{
    Air, ood_len_ext,
    security::{ChallengeField, JohnsonLayer, SoundnessReport, soundness_bits_johnson},
};

/// Total LogUp + Horner lookup numerator over `Fp4` (`P^4`):
/// Per row in L1 (`131,072` rows) and L2 (`16,384` rows): 8 quartic memory tuples
/// (degree 5 in `(gamma, beta)` + 1 pole = 6 each -> 48) + 4 scalar range terms
/// (degree 1 + 1 pole = 2 each -> 8) = 56 per row, plus `240` public Horner terms per layer.
pub const LOOKUP_NUMERATOR: u64 = 56 * ((CAPACITY * L1_PERIOD + L2_PERIOD) as u64)
    + 2 * (LeanXmssL1Air::PUBLIC_INPUTS_LEN as u64);

#[derive(Debug)]
pub struct SoundnessSummary {
    pub l0: SoundnessReport,
    pub l1: SoundnessReport,
    pub l2: SoundnessReport,
    /// Outward-rounded finite classical Johnson 3-layer union bound (`16 * e_L0 + e_L1 + e_L2 + e_lookup`).
    pub union_johnson_bits: f64,
}

fn layer<A: Air<Fp4>>(rows: usize, params: stark_core::Params) -> JohnsonLayer {
    JohnsonLayer {
        rows: rows as u64,
        blowup: params.blowup as u64,
        queries: params.queries as u32,
        grinding: u32::from(params.grinding),
        max_degree: A::MAX_DEGREE as u64,
        constraints: A::NUM_CONSTRAINTS as u64,
        ood_openings: ood_len_ext::<A, Fp4>() as u64,
        final_len: params.final_len as u64,
        fri_arity: params.arity as u64,
    }
}

fn report<A: Air<Fp4>>(rows: usize, params: stark_core::Params) -> SoundnessReport {
    let batch = A::NUM_CONSTRAINTS.max(ood_len_ext::<A, Fp4>());
    SoundnessReport::calculate(
        params,
        rows,
        A::MAX_DEGREE,
        ChallengeField::Quartic,
        batch,
        A::NUM_CONSTRAINTS,
    )
}

/// Compute per-layer and 3-layer union-bound finite classical Johnson soundness reports.
pub fn soundness_summary() -> SoundnessSummary {
    let l0_rows = lean_xmss_air::ROWS;
    let l1_rows = CAPACITY * L1_PERIOD;
    let l2_rows = L2_PERIOD;
    let l0 = report::<LeanXmssL0Air>(l0_rows, L0_PARAMS);
    let l1 = report::<LeanXmssL1Air>(l1_rows, L1_PARAMS);
    let l2 = report::<LeanXmssL2Air>(l2_rows, L2_PARAMS);
    let layers = [
        (layer::<LeanXmssL0Air>(l0_rows, L0_PARAMS), CAPACITY as u64),
        (layer::<LeanXmssL1Air>(l1_rows, L1_PARAMS), 1),
        (layer::<LeanXmssL2Air>(l2_rows, L2_PARAMS), 1),
    ];
    let union_johnson_bits = soundness_bits_johnson(&layers, u128::from(LOOKUP_NUMERATOR));
    SoundnessSummary {
        l0,
        l1,
        l2,
        union_johnson_bits,
    }
}
