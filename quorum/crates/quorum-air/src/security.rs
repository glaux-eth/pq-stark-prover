//! Finite classical Johnson error budget for the four-layer profile.
use crate::{QuorumFoldAir, QuorumL1bAir, l1a, l1b, wrap};
use pq_field::P;
use quorum_zk::{Capacity, Layer, stark::ood_len};
use stark_core::{Air, Params};

/// Interactive finite-error estimate, conditional on the blinded batching argument.
#[derive(Debug)]
pub struct SoundnessReport {
    pub rate: f64,
    pub finite_query_bits: f64,
    pub composition_error: f64,
    pub proximity_error: f64,
    pub deep_error: f64,
    pub masking_error: f64,
    pub fri_error: f64,
    pub total_error: f64,
    pub proven_johnson_bits: f64,
}
fn report<A: Air>(params: Params, layer: Layer) -> SoundnessReport {
    let d = layer.degree();
    assert_eq!(params.final_len, d.final_len(layer.folds()).unwrap());
    let domain = (d.n() * params.blowup) as f64;
    let k = d.k() as f64;
    let rate = k / domain;
    let size = (P as f64).powi(3);
    let batch = A::NUM_CONSTRAINTS.max(ood_len::<A>()) as f64;
    let m = 4.0;
    let list = m / (rate - 2.0 * m / domain);
    let finite = (rate.sqrt() * (1.0 + 0.5 / m)).powi(params.queries as i32)
        * 2f64.powi(-i32::from(params.grinding));
    let gap = (m + 0.5).powi(7) * domain.powi(2) / (rate.powf(1.5) * size);
    let proximity_error = (batch + 1.0) * gap / 3.0;
    let composition_error = (A::NUM_CONSTRAINTS - 1) as f64 / size;
    let deep_error = batch * list / size
        + ((A::MAX_DEGREE as f64 + 1.0) * k + 2.0) * list.powi(2)
            / (size - size / P as f64 - 2.0 * domain - k);
    // Charge a further proximity gap for the affine batch and a collision
    // among candidate pairs for a fresh nonzero cubic challenge.
    let masking_error = gap / 3.0 + list.powi(2) / (size - 1.0);
    let arities = layer.folds().iter().sum::<usize>() as f64;
    let fri_error = gap / 6.0 + (2.0 * m + 1.0) * (domain + 1.0) * arities / (rate.sqrt() * size);
    let total_error =
        finite + composition_error + proximity_error + deep_error + masking_error + fri_error;
    SoundnessReport {
        rate,
        finite_query_bits: -finite.log2(),
        composition_error,
        proximity_error,
        deep_error,
        masking_error,
        fri_error,
        total_error,
        proven_johnson_bits: -total_error.log2(),
    }
}
pub fn l0() -> SoundnessReport {
    report::<slh_air::SlhAir>(crate::l0::SLH_L0_PARAMS, Layer::L0)
}

pub fn l1a() -> SoundnessReport {
    report::<QuorumFoldAir>(l1a::PARAMS, Layer::L1a)
}

pub fn l1b<const M: usize>() -> SoundnessReport {
    assert!(l1b::Capacity::from_m(M).is_ok());
    report::<QuorumL1bAir<M>>(
        l1b::L1_PARAMS,
        Layer::L1b(match M {
            4 => Capacity::C16,
            16 => Capacity::C64,
            _ => Capacity::C128,
        }),
    )
}

/// The outer AIR has the same proof parameters and dimensions for every capacity.
pub fn l2() -> SoundnessReport {
    report::<wrap::QuorumWrapAir<4>>(wrap::L2_PARAMS, Layer::L2)
}

pub struct Budget {
    pub layers: [SoundnessReport; 4],
    pub union_bits: f64,
}

impl Budget {
    pub fn meets_minimum(&self) -> bool {
        self.union_bits > 101.0 && self.layers.iter().all(|l| l.proven_johnson_bits >= 102.0)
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
