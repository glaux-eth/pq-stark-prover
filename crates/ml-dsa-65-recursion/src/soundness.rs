//! Finite classical Johnson list-parameter-four union soundness budget for `SCHEME_ID = 0x04`.

use super::*;
use stark_core::security::{ChallengeField::Cubic, SoundnessReport as Report};

fn estimate<A: Air>(params: Params, rows: usize) -> Report {
    Report::calculate(
        params,
        rows,
        A::MAX_DEGREE,
        Cubic,
        A::NUM_CONSTRAINTS.max(stark_core::ood_len::<A>()),
        A::NUM_CONSTRAINTS,
    )
}

fn bits(mut error: f64) -> f64 {
    let mut result = 0.0;
    while error < 1.0 {
        result += 1.0;
        error *= 2.0;
    }
    let mut weight = 0.5;
    for _ in 0..53 {
        error *= error;
        if error >= 2.0 {
            result -= weight;
            error *= 0.5;
        }
        weight *= 0.5;
    }
    result
}

/// C16 finite classical Johnson union bound across 16 L0 proofs, 4 L1a proofs,
/// 1 L1b proof, and 1 L2 `MlDsa65WrapAir` proof, including all Phase-2 polynomial
/// identities, stream bindings, LogUp denominators, and public Horner evaluations.
pub fn single_l2_union_bits() -> f64 {
    union_for::<4>()
}

/// Parameterized 4-layer union bound for `M` L1a groups (`4 * M` L0 signatures).
pub fn union_for<const M: usize>() -> f64 {
    const { assert!(matches!(M, 4 | 16 | 32)) };
    let m = M as f64;
    let n = 4.0 * m;
    let l0 = estimate::<MlDsa65RecL0Air>(L0_PARAMS, l0_air::ROWS);
    let a = estimate::<L1a>(L1A_PARAMS, L1A_ROWS);
    let b = estimate::<L1b<M>>(L1B_PARAMS, L1b::<M>::ROWS);
    let outer = estimate::<MlDsa65WrapAir>(SINGLE_PARAMS, SingleSlot::ROWS);

    // L0 Phase-2 Schwartz-Zippel degree sum per proof:
    // 6 * 511 (negacyclic products) + 7 * 255 (saved_rhs + SampleInBall)
    // + 15,360 (t1 bits) + 1,536 (w1 nibbles) + 400 (ball bytes) + 49 (signs) + 20 (public).
    let l0_phase2 =
        6 * 511 + 7 * 255 + 15_360 + 1_536 + 400 + 49 + MlDsa65RecL0Air::PUBLIC_INPUTS_LEN;
    let per_rec_row = 8 * (4 + 1) + 4 * (1 + 1);
    let lookup_a = per_rec_row * L1A_ROWS + L1a::PUBLIC_INPUTS_LEN;
    let lookup_b = per_rec_row * L1b::<M>::ROWS + L1b::<M>::PUBLIC_INPUTS_LEN;
    let lookup_outer = per_rec_row * SingleSlot::ROWS + MlDsa65WrapAir::PUBLIC_INPUTS_LEN;
    let p = pq_field::P as f64;
    let extra =
        (n * l0_phase2 as f64 + m * lookup_a as f64 + lookup_b as f64 + lookup_outer as f64)
            / (p * p * p);
    bits(n * l0.total_error + m * a.total_error + b.total_error + outer.total_error + extra)
}
