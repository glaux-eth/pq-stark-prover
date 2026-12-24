//! Finite Johnson list parameter four. As in stark-core, grinding
//! reduces only the query term. Hash attacks and reduction losses are excluded.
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

// Binary log by repeated squaring, without libm.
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

/// Bound for 4M signatures using the 84-query L0 recursion profile.
pub fn lean_sphincs_union_bits<const M: usize>() -> f64 {
    union_bits_for::<M>(Profile::Recursive)
}

/// The initial AIR test profile has a smaller query budget.
pub fn union_bits_for<const M: usize>(profile: Profile) -> f64 {
    union_with::<M>(
        profile,
        Report::calculate(L2_PARAMS, L2_ROWS, 8, Cubic, 120, 114),
        0,
    )
}

/// C16 union for the single-slot verifier, including L2 lookup and Horner errors.
pub fn single_l2_union_bits() -> f64 {
    union_with::<4>(
        Profile::Recursive,
        estimate::<LeanSphincsWrapAir>(SINGLE_PARAMS, SingleSlot::ROWS),
        48 * SingleSlot::ROWS + LeanSphincsWrapAir::PUBLIC_INPUTS_LEN,
    )
}

fn union_with<const M: usize>(profile: Profile, outer: Report, lookup_outer: usize) -> f64 {
    const { assert!(matches!(M, 4 | 16 | 32)) };
    let m = M as f64;
    let n = 4.0 * m;
    let l0 = estimate::<LeanSphincsAir>(profile.params(), lean_sphincs_air::ROWS);
    let a = estimate::<L1a>(L1A_PARAMS, L1A_ROWS);
    let b = estimate::<L1b<M>>(L1B_PARAMS, L1b::<M>::ROWS);
    // Each denominator contributes its beta degree plus one possible pole.
    // L0 has 8 block, 2 digest and 42 node ports, with tag and key.
    let lookup0 = (8 * (34 + 2 + 1) + 2 * (8 + 2 + 1) + 42 * (20 + 2 + 1)) * lean_sphincs_air::ROWS;
    // Each L1 row has eight degree-four bus terms and four scalar ranges.
    // The public Horner check spans the whole parent trace.
    let per_row = 8 * (4 + 1) + 4 * (1 + 1);
    let lookup_a = per_row * L1A_ROWS + L1a::PUBLIC_INPUTS_LEN;
    let lookup_b = per_row * L1b::<M>::ROWS + L1b::<M>::PUBLIC_INPUTS_LEN;
    let p = pq_field::P as f64;
    let lookup = (n * lookup0 as f64 + m * lookup_a as f64 + lookup_b as f64 + lookup_outer as f64)
        / (p * p * p);
    bits(n * l0.total_error + m * a.total_error + b.total_error + outer.total_error + lookup)
}
