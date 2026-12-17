//! Finite classical Johnson error budget for the four-layer profile.
use crate::{QuorumFoldAir, QuorumL1bAir, l1a, l1b, wrap};
use pq_field::P;
use stark_core::{
    Air, Params, ood_len,
    security::{ChallengeField::Cubic, SoundnessReport},
};

fn report<A: Air>(params: Params, rows: usize) -> SoundnessReport {
    SoundnessReport::calculate(
        params,
        rows,
        A::MAX_DEGREE,
        Cubic,
        A::NUM_CONSTRAINTS.max(ood_len::<A>()),
        A::NUM_CONSTRAINTS,
    )
}

pub fn l0() -> SoundnessReport {
    report::<slh_air::SlhAir>(slh_air::SLH_L0_PARAMS, slh_air::SLH_L0_ROWS)
}

pub fn l1a() -> SoundnessReport {
    report::<QuorumFoldAir>(l1a::PARAMS, l1a::ROWS)
}

pub fn l1b<const M: usize>() -> SoundnessReport {
    assert!(l1b::Capacity::from_m(M).is_ok());
    report::<QuorumL1bAir<M>>(l1b::L1_PARAMS, l1b::L1B_PERIOD * M)
}

/// The outer AIR has the same proof parameters and dimensions for every capacity.
pub fn l2() -> SoundnessReport {
    report::<wrap::QuorumWrapAir<4>>(wrap::L2_PARAMS, wrap::ROWS)
}

pub struct Budget {
    pub layers: [SoundnessReport; 4],
    pub union_bits: f64,
}

impl Budget {
    pub fn meets_minimum(&self) -> bool {
        self.union_bits > 101.0 && self.layers.iter().all(|l| l.proven_johnson_bits >= 100.0)
    }
}

pub fn budget<const M: usize>() -> Budget {
    let layers = [l0(), l1a(), l1b::<M>(), l2()];
    let groups = M as f64;
    let slots = (l1a::SLOT_COUNT * M) as f64;
    // Include cleared-denominator degrees, lookup poles and public Horner batching.
    let lookup = (slots * 276.0 * slh_air::SLH_L0_ROWS as f64
        + slots * (48.0 * l1a::PERIOD as f64 + QuorumFoldAir::PUBLIC_INPUTS_LEN as f64)
        + groups * (48.0 * l1b::L1B_PERIOD as f64 + QuorumL1bAir::<M>::PUBLIC_INPUTS_LEN as f64))
        / (P as f64).powi(3);
    let error = slots * layers[0].total_error
        + groups * layers[1].total_error
        + layers[2].total_error
        + layers[3].total_error
        + lookup;
    Budget {
        layers,
        union_bits: -error.log2(),
    }
}

pub fn union_bits<const M: usize>() -> f64 {
    budget::<M>().union_bits
}
