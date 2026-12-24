//! Finite classical Johnson error budget for the four-layer profile.
use crate::{QuorumFoldAir, QuorumL1bAir, l1a, l1b, wrap};
use pq_field::{Fp3, P};
use quorum_zk::{Capacity, Layer, stark::ood_len_ext};
use stark_core::{Air, ExtField, security::ChallengeField};

/// Interactive finite-error estimate, conditional on the blinded batching argument.
#[derive(Debug)]
pub struct SoundnessReport {
    pub field: ChallengeField,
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

/// Finite Johnson soundness report for an AIR parameterized over `E`.
pub fn report<A: Air<E>, E: ExtField>(layer: Layer) -> SoundnessReport {
    report_projected::<A, E, E>(layer)
}

fn report_projected<A: Air<F>, F: ExtField, E: ExtField>(layer: Layer) -> SoundnessReport {
    let params = layer.params_ext::<E>();
    let d = layer.degree_ext::<E>();
    assert_eq!(params.final_len, d.final_len(layer.folds()).unwrap());
    let domain = (d.n() * params.blowup) as f64;
    let k = d.k() as f64;
    let rate = k / domain;
    let size = E::FIELD.size();
    let batch = A::NUM_CONSTRAINTS.max(ood_len_ext::<A, F>()) as f64;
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
    // among candidate pairs for a fresh nonzero extension challenge.
    let masking_error = gap / 3.0 + list.powi(2) / (size - 1.0);
    let arities = layer.folds().iter().sum::<usize>() as f64;
    let fri_error = gap / 6.0 + (2.0 * m + 1.0) * (domain + 1.0) * arities / (rate.sqrt() * size);
    let total_error =
        finite + composition_error + proximity_error + deep_error + masking_error + fri_error;
    SoundnessReport {
        field: E::FIELD,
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
    report::<slh_air::SlhAir, Fp3>(Layer::L0)
}

pub fn l1a() -> SoundnessReport {
    report::<QuorumFoldAir, Fp3>(Layer::L1a)
}

pub fn l1b<const M: usize>() -> SoundnessReport {
    assert!(l1b::Capacity::from_m(M).is_ok());
    report::<QuorumL1bAir<M>, Fp3>(Layer::L1b(match M {
        4 => Capacity::C16,
        16 => Capacity::C64,
        _ => Capacity::C128,
    }))
}

/// The outer AIR has the same proof parameters and dimensions for every capacity.
pub fn l2() -> SoundnessReport {
    report::<wrap::QuorumWrapAir<4>, Fp3>(Layer::L2)
}

pub struct Budget {
    outer: Layer,
    pub layers: [SoundnessReport; 4],
    pub union_bits: f64,
}

impl Budget {
    pub fn meets_minimum(&self) -> bool {
        if self.layers[0].field == ChallengeField::Quartic {
            let min = if matches!(
                self.outer,
                Layer::Fp4Compact128 | Layer::Fp4Compact128V2 | Layer::SingleStatementL2
            ) {
                128.0
            } else {
                160.0
            };
            self.union_bits >= min && self.layers.iter().all(|l| l.proven_johnson_bits >= min)
        } else {
            self.union_bits > 101.0 && self.layers.iter().all(|l| l.proven_johnson_bits >= 102.0)
        }
    }
}

pub fn budget<const M: usize>() -> Budget {
    budget_for_airs::<M, slh_air::SlhAir, QuorumFoldAir, QuorumL1bAir<M>, wrap::QuorumWrapAir<4>, Fp3>(
    )
}

/// Four-layer finite Johnson budget for AIRs natively parameterized over `E`.
pub fn budget_for_airs<
    const M: usize,
    L0: Air<E>,
    L1a: Air<E>,
    L1b: Air<E>,
    L2: Air<E>,
    E: ExtField,
>() -> Budget {
    budget_projected::<M, L0, L1a, L1b, L2, E, E>(Layer::L2)
}

fn budget_projected<
    const M: usize,
    L0: Air<F>,
    L1a: Air<F>,
    L1b: Air<F>,
    L2: Air<F>,
    F: ExtField,
    E: ExtField,
>(
    outer: Layer,
) -> Budget {
    assert!(l1b::Capacity::from_m(M).is_ok());
    let cap = match M {
        4 => Capacity::C16,
        16 => Capacity::C64,
        _ => Capacity::C128,
    };
    let layers = [
        report_projected::<L0, F, E>(Layer::L0),
        report_projected::<L1a, F, E>(Layer::L1a),
        report_projected::<L1b, F, E>(Layer::L1b(cap)),
        report_projected::<L2, F, E>(outer),
    ];
    let groups = M as f64;
    let slots = (l1a::SLOT_COUNT * M) as f64;
    // Include cleared-denominator degrees, lookup poles and public Horner batching.
    let period_a = Layer::L1a.degree_ext::<E>().n() / 4;
    let period_b = Layer::L1b(cap).degree_ext::<E>().n() / M;
    // The quartic memory bus has one extra challenge power per tuple.
    let lookup_degree = if E::LIMBS == 4 { 60.0 } else { 48.0 };
    let lookup = (slots * 276.0 * slh_air::SLH_L0_ROWS as f64
        + slots * (lookup_degree * period_a as f64 + L1a::PUBLIC_INPUTS_LEN as f64)
        + groups * (lookup_degree * period_b as f64 + L1b::PUBLIC_INPUTS_LEN as f64))
        / E::FIELD.size();
    let lookup = if outer == Layer::SingleStatementL2 {
        lookup
            + (lookup_degree * outer.degree_ext::<E>().n() as f64 + L2::PUBLIC_INPUTS_LEN as f64)
                / E::FIELD.size()
    } else {
        lookup
    };
    let error = slots * layers[0].total_error
        + groups * layers[1].total_error
        + layers[2].total_error
        + layers[3].total_error
        + lookup;
    Budget {
        outer,
        layers,
        union_bits: -error.log2(),
    }
}

/// Include the single verifier slot's memory, range and public input checks.
pub fn budget_single_l2() -> Budget {
    budget_single_l2_for::<4>()
}
pub fn budget_single_l2_for<const M: usize>() -> Budget {
    use crate::fp4::*;
    budget_projected::<
        M,
        SlhAir,
        QuorumFoldAir,
        QuorumL1bAir<M>,
        single::SingleStatementL2For<M>,
        pq_field::Fp4,
        pq_field::Fp4,
    >(Layer::SingleStatementL2)
}

/// Falcon-512 leaves under the single-slot outer proof. The union charges every
/// physical slot, all recursive buses and the leaf ring identity.
pub fn budget_falcon<const M: usize>() -> Budget {
    use crate::fp4::falcon::*;
    use pq_field::Fp4;
    let cap = l1b::Capacity::from_m(M)
        .expect("supported group count")
        .zk_capacity();
    let layers = [
        report::<falcon_512_recursion::FalconAir, Fp4>(Layer::FalconL0),
        report::<FalconFoldAir, Fp4>(Layer::FalconL1a),
        report::<FalconL1bAir<M>, Fp4>(Layer::L1b(cap)),
        report::<FalconL2<M>, Fp4>(Layer::SingleStatementL2),
    ];
    let groups = M as f64;
    let slots = (l1a::SLOT_COUNT * M) as f64;
    // The ring identity multiplies two degree-511 polynomials and a linear
    // factor, so a false equation has at most 1,023 roots.
    let ring = slots * 1023.0;
    // The quartic recursive buses use the same degree 60 as the SLH-DSA profile.
    let bus =
        |copies: f64, period: usize, public: usize| copies * (60.0 * period as f64 + public as f64);
    let lookup = bus(slots, FOLD_PERIOD, 36)
        + bus(groups, crate::fp4::L1B_PERIOD, 18)
        + bus(1.0, L2_ROWS, 18);
    let error = slots * layers[0].total_error
        + groups * layers[1].total_error
        + layers[2].total_error
        + layers[3].total_error
        + (ring + lookup) / Fp4::FIELD.size();
    Budget {
        outer: Layer::SingleStatementL2,
        layers,
        union_bits: -error.log2(),
    }
}

#[test]
fn falcon_budget() {
    let budgets = [
        budget_falcon::<4>(),
        budget_falcon::<16>(),
        budget_falcon::<32>(),
    ];
    for (mut b, slh) in budgets.into_iter().zip([
        budget_single_l2_for::<4>(),
        budget_single_l2_for::<16>(),
        budget_single_l2_for::<32>(),
    ]) {
        let bits = b.layers.each_ref().map(|l| l.proven_johnson_bits);
        println!("Falcon-512 layers {bits:?} union {:.12}", b.union_bits);
        assert!(b.meets_minimum());
        assert_eq!(b.layers[0].rate, 1120.0 / 524_288.0);
        // Both profiles are limited by the same 21-query outer proof.
        assert!((b.union_bits - slh.union_bits).abs() < 1e-3);
        b.union_bits = 127.999;
        assert!(!b.meets_minimum());
    }
}

/// Budget for the live blinded quartic quorum.
pub fn budget_fp4<const M: usize>() -> Budget {
    use crate::fp4::*;
    budget_for_airs::<
        M,
        SlhAir,
        QuorumFoldAir,
        QuorumL1bAir<M>,
        wrap::QuorumWrapAir<M>,
        pq_field::Fp4,
    >()
}

/// Field projection using cubic column counts. Use [budget_fp4] for v0.6.0.
pub fn budget_ext<const M: usize, E: ExtField>() -> Budget {
    budget_projected::<
        M,
        slh_air::SlhAir,
        QuorumFoldAir,
        QuorumL1bAir<M>,
        wrap::QuorumWrapAir<4>,
        Fp3,
        E,
    >(Layer::L2)
}

pub fn union_bits<const M: usize>() -> f64 {
    budget::<M>().union_bits
}

#[test]
fn quartic_masking_and_full_capacity_union() {
    use pq_field::Fp4;
    let mut budget = budget_fp4::<32>();
    let size = (P as f64).powi(4);
    for (r, layer) in
        budget
            .layers
            .iter()
            .zip([Layer::L0, Layer::L1a, Layer::L1b(Capacity::C128), Layer::L2])
    {
        let d = layer.degree_ext::<Fp4>();
        let domain = (d.n() * layer.blowup_ext::<Fp4>()) as f64;
        let rate = d.k() as f64 / domain;
        let list = 4.0 / (rate - 8.0 / domain);
        let gap = 4.5f64.powi(7) * domain.powi(2) / (rate.powf(1.5) * size);
        assert_eq!(r.rate, rate);
        assert_eq!(r.masking_error, gap / 3.0 + list.powi(2) / (size - 1.0));
    }
    assert!(budget.meets_minimum());
    assert!(
        (budget.union_bits - 161.157386).abs() < 5e-7,
        "{}",
        budget.union_bits
    );
    budget.union_bits = 159.99;
    assert!(!budget.meets_minimum());
    budget.union_bits = 160.0;
    budget.layers[0].proven_johnson_bits = 159.99;
    assert!(!budget.meets_minimum());
}

#[test]
fn report_tracks_widened_quartic_air_ood_openings() {
    use air::Field;
    use pq_field::Fp4;
    use stark_core::Frame;

    struct Mirror<A>(core::marker::PhantomData<A>);
    impl<A: Air> Air<Fp4> for Mirror<A> {
        const DOMAIN: &'static [u8] = A::DOMAIN;
        const MAIN_COLS: usize = A::MAIN_COLS;
        const PREP_COLS: usize = A::PREP_COLS;
        const AUX_COLS: usize = A::AUX_COLS;
        const NEXT_COLS: &'static [usize] = A::NEXT_COLS;
        const NUM_CONSTRAINTS: usize = A::NUM_CONSTRAINTS;
        const PUBLIC_INPUTS_LEN: usize = A::PUBLIC_INPUTS_LEN;
        const MAX_DEGREE: usize = A::MAX_DEGREE;
        fn eval_constraints<F: Field>(&self, _: Frame<'_, F>, _: impl FnMut(F)) {}
    }

    struct WideL2;
    impl Air<Fp4> for WideL2 {
        const DOMAIN: &'static [u8] = wrap::QuorumWrapAir::<4>::DOMAIN;
        const MAIN_COLS: usize = wrap::QuorumWrapAir::<4>::MAIN_COLS + 50;
        const PREP_COLS: usize = wrap::QuorumWrapAir::<4>::PREP_COLS;
        const AUX_COLS: usize = wrap::QuorumWrapAir::<4>::AUX_COLS;
        const NEXT_COLS: &'static [usize] = &[0; 60];
        const NUM_CONSTRAINTS: usize = wrap::QuorumWrapAir::<4>::NUM_CONSTRAINTS;
        const PUBLIC_INPUTS_LEN: usize = wrap::QuorumWrapAir::<4>::PUBLIC_INPUTS_LEN;
        const MAX_DEGREE: usize = wrap::QuorumWrapAir::<4>::MAX_DEGREE;
        fn eval_constraints<F: Field>(&self, _: Frame<'_, F>, _: impl FnMut(F)) {}
    }

    type BaseL2 = Mirror<wrap::QuorumWrapAir<4>>;
    let base_ood = ood_len_ext::<BaseL2, Fp4>();
    let wide_ood = ood_len_ext::<WideL2, Fp4>();
    assert_eq!((base_ood, wide_ood), (123, 188));

    let base = report::<BaseL2, Fp4>(Layer::L2);
    let wide = report::<WideL2, Fp4>(Layer::L2);
    // Proximity error scales linearly with (batch + 1) where batch = max(constraints, ood_len_ext).
    let expected_ratio = (wide_ood as f64 + 1.0) / (base_ood as f64 + 1.0);
    assert!(
        (wide.proximity_error / base.proximity_error - expected_ratio).abs() < 1e-12,
        "{} vs {expected_ratio}",
        wide.proximity_error / base.proximity_error
    );
    assert!(wide.deep_error > base.deep_error);
    assert!(wide.proven_johnson_bits < base.proven_johnson_bits);

    type BaseL0 = Mirror<slh_air::SlhAir>;
    type BaseL1a = Mirror<QuorumFoldAir>;
    type BaseL1b = Mirror<QuorumL1bAir<32>>;
    let projected = budget_ext::<32, Fp4>();
    let native = budget_for_airs::<32, BaseL0, BaseL1a, BaseL1b, BaseL2, Fp4>();
    let widened = budget_for_airs::<32, BaseL0, BaseL1a, BaseL1b, WideL2, Fp4>();
    assert_eq!(native.union_bits, projected.union_bits);
    assert!(widened.union_bits < native.union_bits);
    assert!(widened.meets_minimum());
}

/// Reuse all three blinded inner budgets, including their lookup multiplicities.
pub fn budget_compact128<const M: usize>() -> Budget {
    compact_budget::<M>(Layer::Fp4Compact128)
}

pub fn budget_compact128_v2<const M: usize>() -> Budget {
    compact_budget::<M>(Layer::Fp4Compact128V2)
}

fn compact_budget<const M: usize>(outer: Layer) -> Budget {
    use crate::fp4::*;
    budget_projected::<
        M,
        SlhAir,
        QuorumFoldAir,
        QuorumL1bAir<M>,
        wrap::QuorumWrapAir<M>,
        pq_field::Fp4,
        pq_field::Fp4,
    >(outer)
}

#[test]
fn compact128_budget() {
    for (mut b, expected) in [
        (budget_compact128::<4>(), 130.138150158286),
        (budget_compact128::<16>(), 130.138150158147),
        (budget_compact128::<32>(), 130.138150157962),
    ] {
        assert!(b.meets_minimum());
        assert!((b.union_bits - expected).abs() < 1e-11);
        assert_eq!(b.layers[3].rate, 33024.0 / 33554432.0);
        b.union_bits = 127.999;
        assert!(!b.meets_minimum());
    }
}

#[test]
fn compact128_v2_budget() {
    for (b, expected) in [
        (budget_compact128_v2::<16>(), 129.164766045832),
        (budget_compact128_v2::<32>(), 129.164766045738),
    ] {
        assert!(b.meets_minimum());
        assert!((b.union_bits - expected).abs() < 1e-11);
        let outer = &b.layers[3];
        assert_eq!(outer.rate, 33024.0 / 67108864.0);
        let no_work =
            2f64.powf(-b.union_bits) + 2f64.powf(-outer.finite_query_bits) * (2f64.powi(28) - 1.0);
        assert!(no_work > 2f64.powi(-128));
    }
}
