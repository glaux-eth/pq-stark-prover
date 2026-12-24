//! Classical Johnson error budgets. See ethSTARK v1.2 §§5.10.2, 6.2 and
//! BCIKS20 Thm 1.5. Grinding bits add to the query-only soundness bits by
//! reducing the query error by a factor of 2 to the power of the grinding bits.
//! The other error terms are independent of grinding.
//! [SoundnessReport::union_bound_4layer] combines the four SLH proof layers and
//! includes lookup errors. These estimates exclude hash attacks and reduction losses.
use super::Params;
use pq_field::P;

// Share the standalone no_std implementation for arbitrary weighted budgets,
// including its outward rounding and fail-closed validation.
pub use fp4_goldilocks::{JohnsonLayer, soundness_bits_johnson};
use fp4_goldilocks::{V040_LAYERS, V040_LOOKUP_NUMERATOR};

/// Transparent projection for 128 slots. L2 reserves 132 batched terms
/// for Squeeze (a projected cap, not a measured AIR width). Blinded AIRs
/// must separately account for K = n + r and the masking error.
pub const V060_LAYERS: [(JohnsonLayer, u64); 4] = [
    (
        JohnsonLayer {
            queries: 80,
            ..V040_LAYERS[0].0
        },
        128,
    ),
    (
        JohnsonLayer {
            blowup: 64,
            queries: 51,
            ..V040_LAYERS[1].0
        },
        32,
    ),
    (
        JohnsonLayer {
            queries: 49,
            ..V040_LAYERS[2].0
        },
        1,
    ),
    (
        JohnsonLayer {
            blowup: 2048,
            queries: 26,
            grinding: 32,
            ood_openings: 132,
            ..V040_LAYERS[3].0
        },
        1,
    ),
];

/// Compact quartic outer schedule. The blinded report in quorum-air
/// evaluates the effective dimension 32768 + 256 and the two radix-16 rounds.
pub const FP4_COMPACT128_L2: JohnsonLayer = JohnsonLayer {
    rows: 32768,
    blowup: 1024,
    queries: 22,
    grinding: 24,
    max_degree: 8,
    constraints: 123,
    ood_openings: 119,
    final_len: 129,
    fri_arity: 16,
};

/// K320 V2. The blinded budget uses the full mixed-radix schedule in quorum-zk.
pub const FP4_COMPACT128_V2_L2: JohnsonLayer = JohnsonLayer {
    blowup: 2048,
    queries: 19,
    grinding: 28,
    fri_arity: 8,
    ..FP4_COMPACT128_L2
};

/// Weighted finite Johnson lower bound including the SLH lookup numerator.
pub fn v060_union_bits() -> f64 {
    soundness_bits_johnson(&V060_LAYERS, V040_LOOKUP_NUMERATOR)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChallengeField {
    Base,
    Quadratic,
    Cubic,
    Quartic,
}

impl ChallengeField {
    pub fn size(self) -> f64 {
        power(
            P as f64,
            match self {
                Self::Base => 1,
                Self::Quadratic => 2,
                Self::Cubic => 3,
                Self::Quartic => 4,
            },
        )
    }
}

#[derive(Debug)]
pub struct SoundnessReport {
    pub field: ChallengeField,
    pub johnson_radius: f64,
    pub limiting_query_bits: f64,
    pub finite_query_bits: f64,
    pub conjectured_query_bits: f64,
    pub grinding_error: f64,
    pub composition_error: f64,
    pub proximity_error: f64,
    pub deep_error: f64,
    pub fri_error: f64,
    pub total_error: f64,
    pub proven_johnson_bits: f64,
    /// Informational only. Excluded from the acceptance budget.
    pub conjectured_bits: f64,
}

// Binary logarithm by repeated squaring, also available without libm.
fn bits(mut probability: f64) -> f64 {
    if probability >= 1.0 {
        return 0.0;
    }
    if probability == 0.0 {
        return f64::INFINITY;
    }
    let mut result = 0.0;
    while probability < 1.0 {
        probability *= 2.0;
        result += 1.0;
    }
    let mut unit = 0.5;
    for _ in 0..53 {
        probability *= probability;
        if probability >= 2.0 {
            result -= unit;
            probability *= 0.5;
        }
        unit *= 0.5;
    }
    result
}
fn power(mut x: f64, mut n: usize) -> f64 {
    let mut y = 1.0;
    while n > 0 {
        if n & 1 != 0 {
            y *= x;
        }
        x *= x;
        n >>= 1;
    }
    y
}
impl SoundnessReport {
    /// Classical four-layer bound in bits for four SLH signatures per L1a proof.
    /// Include both the cleared-denominator degrees and the chance of a lookup pole.
    pub fn union_bound_4layer(
        m_l1b: usize,
        l0_slh: &Self,
        l1a: &Self,
        l1b: &Self,
        l2: &Self,
    ) -> f64 {
        if m_l1b == 0 {
            return 0.0;
        }
        let m = m_l1b as f64;
        let n_sigs = 4.0 * m;
        // Per row, L0 has degree 207 and 69 denominators, L1 has degree 36
        // and 12 denominators. Each L1 child also has 48 public coefficients.
        let lookup_l0 = n_sigs * (276.0 * 262_144.0) / l0_slh.field.size();
        let lookup_l1a = n_sigs * (48.0 * 16_384.0 + 48.0) / l1a.field.size();
        let lookup_l1b = m * (48.0 * 8_192.0 + 48.0) / l1b.field.size();
        bits(
            n_sigs * l0_slh.total_error
                + m * l1a.total_error
                + l1b.total_error
                + l2.total_error
                + lookup_l0
                + lookup_l1a
                + lookup_l1b,
        )
    }

    /// Classical three-layer union bound in bits, including the lookup error.
    pub fn union_bound(children: usize, l0: &Self, l1: &Self, l2: &Self) -> f64 {
        // Eight memory tuples of degree four and four scalar range terms per row,
        // plus at most 48 public Horner coefficients per child.
        if children == 0 {
            return 0.0;
        }
        let lookup = (36.0 * 8192.0 + 48.0) * children as f64 / l1.field.size();
        bits(children as f64 * l0.total_error + l1.total_error + l2.total_error + lookup)
    }
    /// Use batch_factor = 1 for independent weights or the number of
    /// batched terms for powers of one challenge. m = 4 throughout.
    pub fn calculate(
        p: Params,
        rows: usize,
        degree: usize,
        field: ChallengeField,
        batch_factor: usize,
        num_constraints: usize,
    ) -> Self {
        assert!(rows.is_power_of_two() && rows > 8 && p.blowup.is_power_of_two() && p.blowup > 1);
        assert!(
            p.final_len.is_power_of_two()
                && p.final_len < rows
                && p.arity.is_power_of_two()
                && p.arity > 1
                && batch_factor > 0
                && num_constraints > 0
        );
        let base = P as f64;
        let size = field.size();
        let rho = 1.0 / p.blowup as f64;
        let log_b = p.blowup.ilog2();
        let sqrt_rho = power(0.5, (log_b / 2) as usize)
            * if log_b % 2 == 1 {
                core::f64::consts::FRAC_1_SQRT_2
            } else {
                1.0
            };
        let n = rows as f64;
        let domain = n / rho;
        let m = 4.0;
        let list = m / (rho - 2.0 * m / domain);
        let grinding_error = power(0.5, p.grinding as usize);
        let query = |a| power(a, p.queries) * grinding_error;
        let finite = query(sqrt_rho * (1.0 + 0.5 / m));
        let conjectured = query(rho);
        let gap = power(m + 0.5, 7) * domain * domain / (rho * sqrt_rho * size);
        // Power batching, plus a separate gap for the (x + lambda) adjustment.
        let proximity_error = (batch_factor as f64 + 1.0) * gap / 3.0;
        // Two opening points. The extension sampler excludes a zero top limb.
        let ood_size = if field == ChallengeField::Base {
            size
        } else {
            size - size / base
        };
        let deep_error = batch_factor as f64 * list / size
            + ((degree as f64 + 1.0) * n + 2.0) * list * list / (ood_size - 2.0 * domain - n);
        let mut d = rows;
        let mut arities = 0;
        while d > p.final_len {
            let k = p.arity.min(d / p.final_len);
            arities += k;
            d /= k;
        }
        // Remaining geometric sum of proximity errors and fold challenges.
        let fri_error =
            gap / 6.0 + (2.0 * m + 1.0) * (domain + 1.0) * arities as f64 / (sqrt_rho * size);
        // Composition batches constraints with successive powers of one challenge.
        let composition_error = (num_constraints - 1) as f64 / size;
        let before = composition_error + proximity_error + deep_error + fri_error;
        Self {
            field,
            johnson_radius: 1.0 - sqrt_rho,
            limiting_query_bits: bits(query(sqrt_rho)),
            finite_query_bits: bits(finite),
            conjectured_query_bits: bits(conjectured),
            grinding_error,
            composition_error,
            proximity_error,
            deep_error,
            fri_error,
            total_error: before + finite,
            proven_johnson_bits: bits(before + finite),
            conjectured_bits: bits(before + conjectured),
        }
    }
}
#[test]
fn profiles() {
    use ChallengeField::*;
    for (blowup, queries, grinding, log_rows) in
        [(16, 46, 23, 18), (64, 28, 24, 18), (512, 17, 29, 15)]
    {
        let p = Params {
            blowup,
            queries,
            grinding,
            arity: 8,
            dedup_queries: blowup == 512,
            final_len: 64,
        };
        let r = SoundnessReport::calculate(p, 1 << log_rows, 8, Cubic, 300, 247);
        assert_eq!(r.composition_error, 246.0 / power(P as f64, 3));
        assert!(r.proven_johnson_bits >= 100.0 && r.conjectured_bits > r.proven_johnson_bits);
        assert!(
            SoundnessReport::calculate(p, 1 << log_rows, 8, Base, 1, 1).proven_johnson_bits < 64.0
        );
    }
    let p = Params {
        blowup: 8,
        queries: 40,
        grinding: 16,
        arity: 4,
        dedup_queries: true,
        final_len: 16,
    };
    let r = SoundnessReport::calculate(p, 1 << 17, 8, Quadratic, 169, 169);
    assert!((r.proven_johnson_bits - 62.0).abs() < 1.0);
    assert!((r.limiting_query_bits - 76.0).abs() < 1e-8);
    let actual = Params {
        blowup: 16,
        queries: 19,
        grinding: 24,
        arity: 16,
        dedup_queries: true,
        final_len: 16,
    };
    let r = SoundnessReport::calculate(actual, 1 << 16, 8, Quadratic, 169, 169);
    assert_eq!(r.limiting_query_bits, 62.0);
    assert!(r.proven_johnson_bits < 62.0);
}

#[cfg(test)]
mod quartic {
    use super::*;
    fn report(layer: JohnsonLayer) -> SoundnessReport {
        let p = Params {
            blowup: layer.blowup as usize,
            queries: layer.queries as usize,
            grinding: u8::try_from(layer.grinding).unwrap(),
            arity: layer.fri_arity as usize,
            final_len: layer.final_len as usize,
            dedup_queries: false,
        };
        SoundnessReport::calculate(
            p,
            layer.rows as usize,
            layer.max_degree as usize,
            ChallengeField::Quartic,
            layer.constraints.max(layer.ood_openings) as usize,
            layer.constraints as usize,
        )
    }

    fn close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() <= 1e-9,
            "{actual:.12} vs {expected:.12}"
        );
    }

    fn compare(layers: [(JohnsonLayer, u64); 4]) -> f64 {
        for (layer, weight) in layers {
            let r = report(layer);
            close(
                bits(weight as f64 * r.total_error),
                soundness_bits_johnson(&[(layer, weight)], 0),
            );
        }
        let [a, b, c, d] = layers.map(|(l, _)| report(l));
        let union = SoundnessReport::union_bound_4layer(32, &a, &b, &c, &d);
        close(
            union,
            soundness_bits_johnson(&layers, V040_LOOKUP_NUMERATOR),
        );
        union
    }

    #[test]
    fn reference_profiles_and_nonquery_ceiling() {
        close(compare(V040_LAYERS), 130.423_027_667_555_03);
        let mut alternate = V040_LAYERS;
        alternate[2].0.blowup = 256;
        alternate[2].0.queries = 28;
        close(compare(alternate), 130.276_821_097_126_9);
        let mut field_only = V040_LAYERS;
        for ((layer, _), (b, q)) in
            field_only
                .iter_mut()
                .zip([(16, 48), (64, 30), (64, 28), (512, 17)])
        {
            layer.blowup = b;
            layer.queries = q;
        }
        close(compare(field_only), 101.430_301_428_583_28);
        let lookup = bits(V040_LOOKUP_NUMERATOR as f64 / ChallengeField::Quartic.size());
        close(lookup, soundness_bits_johnson(&[], V040_LOOKUP_NUMERATOR));
        close(lookup, 222.873_939_700_638_3);
        let mut l2 = V040_LAYERS[3];
        l2.0.queries = 2000;
        let ceiling = report(l2.0).proven_johnson_bits;
        close(ceiling, 173.970_674_985_675_2);
        close(ceiling, soundness_bits_johnson(&[l2], 0));
        l2.0.grinding = 2000;
        close(ceiling, soundness_bits_johnson(&[l2], 0));
    }

    #[test]
    fn v060_weighted_layers() {
        for ((layer, weight), target) in V060_LAYERS
            .into_iter()
            .zip([163.40, 163.33, 162.67, 166.73])
        {
            let weighted = bits(weight as f64 * report(layer).total_error);
            assert!((weighted - target).abs() < 0.01, "{weighted}");
        }
        close(compare(V060_LAYERS), v060_union_bits());
        assert!(v060_union_bits() >= 161.4);
    }

    #[test]
    fn invalid_budgets_fail_closed() {
        let layer = V060_LAYERS[0].0;
        assert_eq!(soundness_bits_johnson(&[], 0), 0.0);
        assert_eq!(soundness_bits_johnson(&[(layer, 0)], 0), 0.0);
        let mut mixed = V060_LAYERS;
        mixed[2].1 = 0;
        assert_eq!(soundness_bits_johnson(&mixed, V040_LOOKUP_NUMERATOR), 0.0);
        for bad in [
            JohnsonLayer { rows: 8, ..layer },
            JohnsonLayer { rows: 17, ..layer },
            JohnsonLayer { blowup: 1, ..layer },
            JohnsonLayer { blowup: 3, ..layer },
            JohnsonLayer {
                fri_arity: 2,
                ..layer
            },
            JohnsonLayer {
                fri_arity: 6,
                ..layer
            },
            JohnsonLayer {
                final_len: 0,
                ..layer
            },
            JohnsonLayer {
                final_len: layer.rows,
                ..layer
            },
            JohnsonLayer {
                constraints: 0,
                ..layer
            },
        ] {
            assert_eq!(soundness_bits_johnson(&[(bad, 1)], 1), 0.0);
        }
    }
}
