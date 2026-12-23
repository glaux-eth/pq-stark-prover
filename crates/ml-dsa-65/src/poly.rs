//! Coefficient arithmetic in Z_q[X]/(X^256 + 1). NTT values use ordinary residues.
use super::{D, GAMMA2, K, L, N, Q, stark_cost::Counts};

pub type Poly = [i32; N];
pub type Matrix = [[Poly; L]; K];

pub fn centered(a: i32) -> i32 {
    (a + Q / 2).rem_euclid(Q) - Q / 2
}

// Lift canonical residues into Goldilocks. Both sides of a*b = q*k + r
// are below p, so the integer witness also satisfies the field equation.
const fn product_witness(a: i32, b: i32) -> (u64, i32) {
    debug_assert!(a >= 0 && a < Q && b >= 0 && b < Q);
    let wide = a as u64 * b as u64;
    (wide / Q as u64, (wide % Q as u64) as i32)
}

const fn mul(a: i32, b: i32) -> i32 {
    product_witness(a, b).1
}

// Entry i is 1753^BitRev8(i). Index zero is unused by both transforms.
const ZETAS: Poly = {
    let mut table = [0; N];
    let (mut i, mut power) = (0, 1);
    while i < N {
        table[(i as u8).reverse_bits() as usize] = power;
        power = mul(power, 1753);
        i += 1;
    }
    table
};

pub fn ntt(input: Poly, ops: &mut Counts) -> Poly {
    let mut a = input.map(|v| v.rem_euclid(Q));
    ops.forward_ntts += 1;
    let mut index = 0;
    for stage in (0..8).rev() {
        let half = 1 << stage;
        for block in a.chunks_exact_mut(2 * half) {
            index += 1;
            let (left, right) = block.split_at_mut(half);
            for (u, v) in left.iter_mut().zip(right) {
                let t = mul(ZETAS[index], *v);
                *v = (*u - t).rem_euclid(Q);
                *u = (*u + t).rem_euclid(Q);
                ops.butterflies += 1;
            }
        }
    }
    a
}

pub fn inverse(mut a: Poly, ops: &mut Counts) -> Poly {
    ops.inverse_ntts += 1;
    let mut index = N;
    for stage in 0..8 {
        let half = 1 << stage;
        for block in a.chunks_exact_mut(2 * half) {
            index -= 1;
            let (left, right) = block.split_at_mut(half);
            for (u, v) in left.iter_mut().zip(right) {
                let t = *u;
                *u = (*u + *v).rem_euclid(Q);
                *v = mul(Q - ZETAS[index], (t - *v).rem_euclid(Q));
                ops.butterflies += 1;
            }
        }
    }
    for x in &mut a {
        *x = mul(*x, 8347681); // 256^-1 mod q
        ops.inverse_scales += 1;
    }
    a
}

pub fn pointwise(a: &Poly, b: &Poly, ops: &mut Counts) -> Poly {
    std::array::from_fn(|i| {
        ops.pointwise_products += 1;
        mul(a[i], b[i])
    })
}

pub fn mat_vec(matrix: &Matrix, v: [Poly; L], ops: &mut Counts) -> [Poly; K] {
    let transformed = v.map(|p| ntt(p, ops));
    matrix.each_ref().map(|row| {
        let mut acc = pointwise(&row[0], &transformed[0], ops);
        for col in 1..L {
            let term = pointwise(&row[col], &transformed[col], ops);
            for (x, y) in acc.iter_mut().zip(term) {
                *x = (*x + y) % Q;
                ops.accumulations += 1;
            }
        }
        acc
    })
}

pub fn power2round(r: i32) -> (i32, i32) {
    let high = (r + (1 << (D - 1)) - 1) >> D;
    (high, r - (high << D))
}

pub fn decompose(r: i32) -> (i32, i32) {
    let r = r.rem_euclid(Q);
    let high = (r + GAMMA2 - 1) / (2 * GAMMA2);
    // The last interval wraps through q, with one extra negative endpoint.
    if high == 16 {
        (0, r - Q)
    } else {
        (high, r - high * 2 * GAMMA2)
    }
}
pub fn high_bits(r: i32) -> i32 {
    decompose(r).0
}
pub fn low_bits(r: i32) -> i32 {
    decompose(r).1
}
pub fn make_hint(z: i32, r: i32) -> bool {
    high_bits(r) != high_bits(r + z)
}
pub fn use_hint(h: bool, r: i32) -> i32 {
    let (hi, lo) = decompose(r);
    match (h, lo > 0) {
        (false, _) => hi,
        (true, true) => (hi + 1) % 16,
        (true, false) => (hi + 15) % 16,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_goldilocks_products() {
        for a in ZETAS.into_iter().chain([0, Q - 1]) {
            for b in [0, 1, Q / 2, Q - 1] {
                let (quotient, residue) = product_witness(a, b);
                let lifted = a as u64 * b as u64;
                assert!(lifted < crate::stark_cost::GOLDILOCKS);
                assert!(quotient < Q as u64 && (0..Q).contains(&residue));
                assert_eq!(lifted, quotient * Q as u64 + residue as u64);
            }
        }
    }

    #[test]
    fn negacyclic_product() {
        let mut ops = Counts::default();
        let a = std::array::from_fn(|i| i as i32 - 100);
        let b = std::array::from_fn(|i| (i * i) as i32);
        let product = pointwise(&ntt(a, &mut ops), &ntt(b, &mut ops), &mut ops);
        let mut expected = [0; N];
        for (i, x) in a.iter().enumerate() {
            for (j, y) in b.iter().enumerate() {
                let term = if i + j < N { x * y } else { -x * y };
                expected[(i + j) % N] = (expected[(i + j) % N] + term).rem_euclid(Q);
            }
        }
        assert_eq!(inverse(product, &mut ops), expected);
    }

    #[test]
    fn rounding_endpoints() {
        assert_eq!(power2round(4096), (0, 4096));
        assert_eq!(power2round(4097), (1, -4095));
        assert_eq!(decompose(GAMMA2), (0, GAMMA2));
        assert_eq!(decompose(GAMMA2 + 1), (1, 1 - GAMMA2));
        assert_eq!(decompose(Q - GAMMA2), (0, -GAMMA2));
        assert_eq!(decompose(Q - GAMMA2 - 1), (15, GAMMA2));
        assert_eq!(use_hint(true, Q - 1), 15);
        assert_eq!(use_hint(true, Q - GAMMA2 - 1), 0);
    }
}
