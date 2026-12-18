// SPDX-License-Identifier: MIT
use crate::P;

/// Geometry and query parameters of one finite Johnson-regime proof layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JohnsonLayer {
    pub rows: u64,
    pub blowup: u64,
    pub queries: u32,
    pub grinding: u32,
    pub max_degree: u64,
    pub constraints: u64,
    pub ood_openings: u64,
    pub final_len: u64,
    pub fri_arity: u64,
}

/// Projected v0.4.0 schedule for 128 padded SLH signatures, in proof order.
/// Each entry pairs a layer with its multiplicity in the union bound.
pub const V040_LAYERS: [(JohnsonLayer, u64); 4] = [
    (
        JohnsonLayer {
            rows: 262_144,
            blowup: 16,
            queries: 63,
            grinding: 24,
            max_degree: 8,
            constraints: 282,
            ood_openings: 400,
            final_len: 128,
            fri_arity: 8,
        },
        128,
    ),
    (
        JohnsonLayer {
            rows: 65_536,
            blowup: 256,
            queries: 30,
            grinding: 24,
            max_degree: 8,
            constraints: 247,
            ood_openings: 277,
            final_len: 64,
            fri_arity: 8,
        },
        32,
    ),
    (
        JohnsonLayer {
            rows: 262_144,
            blowup: 64,
            queries: 38,
            grinding: 24,
            max_degree: 8,
            constraints: 247,
            ood_openings: 276,
            final_len: 64,
            fri_arity: 8,
        },
        1,
    ),
    (
        JohnsonLayer {
            rows: 32_768,
            blowup: 512,
            queries: 24,
            grinding: 29,
            max_degree: 8,
            constraints: 114,
            ood_openings: 120,
            final_len: 64,
            fri_arity: 8,
        },
        1,
    ),
];

/// Cleared denominators, lookup poles, and public Horner checks for the schedule.
pub const V040_LOOKUP_NUMERATOR: u128 =
    128 * 276 * 262_144 + 128 * (48 * 16_384 + 48) + 32 * (48 * 8_192 + 48);

/// Lower bound in bits for the grinding-adjusted classical Johnson budget at list
/// parameter four, including the sum of weighted layer errors and the lookup
/// error `lookup_numerator / P^4`. OOD draws exclude a zero fourth coefficient.
/// Returns zero for an empty budget, any invalid layer, or total error at least one.
/// A nonzero lookup numerator alone gives a lookup-only estimate.
///
/// Rows, blowup, FRI arity, and final length must be powers of two.
/// Rows must exceed eight, blowup must exceed one, FRI arity must be at least
/// four, and final length must be below the row count. Every layer must have
/// positive multiplicity and at least one constraint.
pub fn soundness_bits_johnson(layers: &[(JohnsonLayer, u64)], lookup_numerator: u128) -> f64 {
    // P rounds to P - 1 in binary64, so it is already a lower bound.
    let base = P as f64;
    let p_squared = down(base * base);
    let field_size = down(p_squared * p_squared);
    let ood_size = down(field_size * down(1.0 - up(1.0 / base)));

    let mut total = 0.0;
    if lookup_numerator != 0 {
        total = up(up(lookup_numerator as f64) / field_size);
    }
    for &(layer, multiplicity) in layers {
        if multiplicity == 0 {
            return 0.0;
        }
        let Some(error) = layer_error(layer, field_size, ood_size) else {
            return 0.0;
        };
        total = up(total + up(up(multiplicity as f64) * error));
    }
    lower_bound_bits(total)
}

fn layer_error(layer: JohnsonLayer, size: f64, ood_size: f64) -> Option<f64> {
    if !layer.rows.is_power_of_two()
        || layer.rows <= 8
        || !layer.blowup.is_power_of_two()
        || layer.blowup <= 1
        || !layer.fri_arity.is_power_of_two()
        || layer.fri_arity < 4
        || !layer.final_len.is_power_of_two()
        || layer.final_len >= layer.rows
        || layer.constraints == 0
    {
        return None;
    }

    let rows = layer.rows as f64;
    let blowup = layer.blowup as f64;
    let log_blowup = layer.blowup.trailing_zeros();
    let sqrt_rate = 1.0 / ((1u64 << (log_blowup / 2)) as f64)
        * if log_blowup % 2 == 0 {
            1.0
        } else {
            core::f64::consts::FRAC_1_SQRT_2 // Rounds upward.
        };
    let sqrt_blowup = blowup * sqrt_rate;
    let domain = rows * blowup;
    let terms = u128::from(layer.constraints.max(layer.ood_openings));
    let list = up(4.0 * blowup / down(1.0 - 8.0 / rows));

    // BCIKS20 proximity gap is 4.5^7 * domain^2 * B^1.5 / P^4.
    let gap_scale = power_up(4.5, 7);
    let gap = up(up(gap_scale * sqrt_blowup * (domain * domain * blowup)) / size);
    let composition = up(up((layer.constraints - 1) as f64) / size);
    let proximity = up(up(up((terms + 1) as f64) * gap) / 3.0);

    let degree_points = (u128::from(layer.max_degree) + 1) * u128::from(layer.rows) + 2;
    let opening_space = down(ood_size - up(2.0 * domain + rows));
    let deep_batch = up(up(up(terms as f64) * list) / size);
    let deep_candidates = up(list * list);
    let deep_link = up(up(up(degree_points as f64) * deep_candidates) / opening_space);

    let mut remaining = layer.rows / layer.final_len;
    let mut fold_arities = 0u128;
    while remaining > 1 {
        let arity = remaining.min(layer.fri_arity);
        fold_arities += u128::from(arity);
        remaining /= arity;
    }
    let fri_points = up(9.0 * up(domain + 1.0));
    let fri_rounds = up(up(fold_arities as f64) * sqrt_blowup);
    let fri_fold = up(up(fri_points * fri_rounds) / size);
    let fri = up(up(gap / 6.0) + fri_fold);

    let query_rate = up((9.0 / 8.0) * sqrt_rate);
    let query = up(power_up(query_rate, layer.queries) * power_up(0.5, layer.grinding));
    let before_queries = up(up(composition + proximity) + up(up(deep_batch + deep_link) + fri));
    Some(up(before_queries + query))
}

// Adjacent binary64 values bound the rounding error of positive operations.
fn up(value: f64) -> f64 {
    f64::from_bits(value.to_bits() + 1)
}

fn down(value: f64) -> f64 {
    f64::from_bits(value.to_bits() - 1)
}

fn power_up(mut base: f64, mut exponent: u32) -> f64 {
    let mut result = 1.0;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = up(result * base);
        }
        exponent >>= 1;
        base = up(base * base);
    }
    result
}

fn lower_bound_bits(mut error: f64) -> f64 {
    if !(error > 0.0 && error < 1.0) {
        return 0.0;
    }

    // Normalize exactly, then extract binary log digits with upward-rounded
    // squaring. Subtract the remaining possible digit tail for a lower bound.
    let mut bits = 0.0_f64;
    while error < 1.0 {
        error *= 2.0;
        bits += 1.0;
    }
    let mut digit = 0.5;
    for _ in 0..40 {
        error = up(error * error);
        if error >= 2.0 {
            bits -= digit;
            error *= 0.5;
        }
        digit *= 0.5;
    }
    (bits - 2.0 * digit).max(0.0)
}
