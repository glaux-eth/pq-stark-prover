//! Poseidon2-W12 parameter checks against the pinned constants.
//!
//! 1. The internal matrix `M_I = 1 1^T + diag(DIAG)` (ePrint 2023/323) is
//!    invertible, has distinct nonzero diagonal entries, and admits no
//!    subspace trail that avoids the single partial-round S-box for more than
//!    `t - 1` rounds (Grassi-Rechberger-Schofnegger, ePrint 2020/500).
//! 2. The round-number inequalities of the Poseidon2 parameter script
//!    (statistical, interpolation, Groebner 1-3, and GB4 from ePrint 2023/537)
//!    hold for `(R_F, R_P) = (8, 22)` at `M = 128, 160, 192`.
//!
//! Nothing here changes a constant; the tests only re-derive properties of
//! `DIAG`, `R_F` and `R_P` as they ship.
#![allow(clippy::needless_range_loop)]

use pq_field::{Fp, P};
use pq_hash::poseidon2_w12::{DIAG, EXTERNAL_FINAL, EXTERNAL_INITIAL, INTERNAL};

const T: usize = 12;
const ALPHA: u64 = 7;
const R_F: u64 = (EXTERNAL_INITIAL.len() + EXTERNAL_FINAL.len()) as u64;
const R_P: u64 = INTERNAL.len() as u64;
/// `DIAG = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/4, -1/4, 1/8]` over `Fp`.
const NUM: [i64; T] = [-2, 1, 2, 1, 3, 4, -1, -3, -4, 1, -1, 1];
const DEN: [u32; T] = [1, 1, 1, 2, 1, 1, 2, 1, 1, 4, 4, 8];

type Mat = Vec<Vec<Fp>>;
type Poly = Vec<Fp>;

fn fp(x: u64) -> Fp {
    Fp::from_canonical_checked(x).unwrap()
}

fn int(x: i64) -> Fp {
    let m = fp(x.unsigned_abs());
    if x < 0 { -m } else { m }
}

/// `M_I = 1 1^T + diag(DIAG)`: `permute` maps `x_i` to `sum(x) + DIAG[i] x_i`.
fn internal_matrix() -> Mat {
    let mut m = vec![vec![Fp::ONE; T]; T];
    for i in 0..T {
        m[i][i] += fp(DIAG[i]);
    }
    m
}

fn det(mut m: Mat) -> Fp {
    let n = m.len();
    let mut acc = Fp::ONE;
    for col in 0..n {
        let Some(pivot) = (col..n).find(|&r| m[r][col] != Fp::ZERO) else {
            return Fp::ZERO;
        };
        if pivot != col {
            m.swap(pivot, col);
            acc = -acc;
        }
        let top = m[col].clone();
        acc *= top[col];
        let inv = top[col].inv().unwrap();
        for row in &mut m[col + 1..] {
            let f = row[col] * inv;
            for c in col..n {
                row[c] -= f * top[c];
            }
        }
    }
    acc
}

fn rank(mut rows: Mat) -> usize {
    let mut rank = 0;
    for col in 0..rows[0].len() {
        if let Some(pivot) = (rank..rows.len()).find(|&r| rows[r][col] != Fp::ZERO) {
            rows.swap(rank, pivot);
            let top = rows[rank].clone();
            let inv = top[col].inv().unwrap();
            for row in &mut rows[rank + 1..] {
                let f = row[col] * inv;
                for c in col..top.len() {
                    row[c] -= f * top[c];
                }
            }
            rank += 1;
        }
    }
    rank
}

fn apply(m: &Mat, v: &[Fp]) -> Vec<Fp> {
    let mut out = vec![Fp::ZERO; v.len()];
    for i in 0..v.len() {
        for j in 0..v.len() {
            out[i] += m[i][j] * v[j];
        }
    }
    out
}

fn mat_mul(a: &Mat, b: &Mat) -> Mat {
    let n = a.len();
    let mut c = vec![vec![Fp::ZERO; n]; n];
    for i in 0..n {
        for j in 0..n {
            for k in 0..n {
                c[i][j] += a[i][k] * b[k][j];
            }
        }
    }
    c
}

/// `x I - a`.
fn shifted(a: &Mat, x: Fp) -> Mat {
    let mut s: Mat = a
        .iter()
        .map(|row| row.iter().map(|&v| -v).collect())
        .collect();
    for i in 0..s.len() {
        s[i][i] += x;
    }
    s
}

/// Product of `(x - r)`, little-endian coefficients.
fn from_roots(roots: impl IntoIterator<Item = Fp>) -> Poly {
    let mut p = vec![Fp::ONE];
    for r in roots {
        let mut q = vec![Fp::ZERO; p.len() + 1];
        for (k, &c) in p.iter().enumerate() {
            q[k + 1] += c;
            q[k] -= r * c;
        }
        p = q;
    }
    p
}

/// `det(x I - 1 1^T - diag(d)) = prod_i (x - d_i) - sum_j prod_{i != j} (x - d_i)`
/// by the matrix determinant lemma.
fn charpoly_ones_plus_diag(d: &[Fp]) -> Poly {
    let mut p = from_roots(d.iter().copied());
    for j in 0..d.len() {
        let mut others = d.to_vec();
        others.remove(j);
        for (c, q) in p.iter_mut().zip(from_roots(others)) {
            *c -= q;
        }
    }
    p
}

fn eval(p: &[Fp], x: Fp) -> Fp {
    p.iter().rev().fold(Fp::ZERO, |acc, &c| acc * x + c)
}

fn trim(mut p: Poly) -> Poly {
    while p.last() == Some(&Fp::ZERO) {
        p.pop();
    }
    p
}

/// Remainder of `a` modulo the trimmed, nonzero `b`.
fn rem(a: Poly, b: &[Fp]) -> Poly {
    let lead_inv = b.last().unwrap().inv().unwrap();
    let mut a = trim(a);
    while a.len() >= b.len() {
        let shift = a.len() - b.len();
        let f = *a.last().unwrap() * lead_inv;
        for (k, &c) in b.iter().enumerate() {
            a[shift + k] -= f * c;
        }
        a = trim(a);
    }
    a
}

fn monic_gcd(a: Poly, b: Poly) -> Poly {
    let (mut a, mut b) = (trim(a), trim(b));
    while !b.is_empty() {
        let r = rem(a, &b);
        a = b;
        b = r;
    }
    let inv = a.last().unwrap().inv().unwrap();
    a.into_iter().map(|c| c * inv).collect()
}

#[test]
fn internal_matrix_criteria() {
    assert_eq!(DIAG.len(), T);
    assert_eq!(EXTERNAL_INITIAL[0].len(), T);
    let d = DIAG.map(fp).to_vec();
    for i in 0..T {
        assert_eq!(d[i] * Fp::from(DEN[i]), int(NUM[i]), "DIAG[{i}]");
        assert_ne!(d[i], Fp::ZERO, "DIAG[{i}] is zero");
        assert!(d[..i].iter().all(|&x| x != d[i]), "DIAG[{i}] repeats");
    }

    // Invertibility. det(1 1^T + D) = prod(d) (1 + sum 1/d) = (-9/8)(1 + 9).
    let m = internal_matrix();
    let det_m = det(m.clone());
    assert_eq!(det_m * int(4), int(-45));
    let inv_sum = d.iter().fold(Fp::ZERO, |s, x| s + x.inv().unwrap());
    let prod = d.iter().fold(Fp::ONE, |p, &x| p * x);
    assert_eq!(det_m, prod * (Fp::ONE + inv_sum));
    // The 11 x 11 trailing minor: (9/16)(1 + 19/2) = 189/32.
    let minor: Mat = m[1..].iter().map(|row| row[1..].to_vec()).collect();
    assert_eq!(det(minor.clone()) * int(32), int(189));

    // Characteristic polynomials, checked against det(x I - A) at 13 points,
    // which determines both (degrees 12 and 11).
    let chi = charpoly_ones_plus_diag(&d);
    let chi_minor = charpoly_ones_plus_diag(&d[1..]);
    assert_eq!((chi.len(), chi_minor.len()), (T + 1, T));
    for x in 0..=T as u32 {
        let x = Fp::from(x);
        assert_eq!(eval(&chi, x), det(shifted(&m, x)));
        assert_eq!(eval(&chi_minor, x), det(shifted(&minor, x)));
    }
    // chi(M_I) = 0 (Cayley-Hamilton); with the Krylov rank below, chi is
    // also the minimal polynomial of M_I.
    let mut acc = vec![vec![Fp::ZERO; T]; T];
    for &c in chi.iter().rev() {
        acc = mat_mul(&acc, &m);
        for i in 0..T {
            acc[i][i] += c;
        }
    }
    assert!(acc.iter().flatten().all(|&x| x == Fp::ZERO));

    // Partial rounds apply the S-box to lane 0 only. A subspace V of inputs
    // passes r partial rounds without activating it iff V lies in
    // ker(e_0^T M_I^i) for all i < r. M_I is symmetric, so that intersection
    // has dimension 12 - rank{e_0, ..., M_I^(r-1) e_0}. Full Krylov rank
    // means every such trail dies after at most t - 1 = 11 rounds, and no
    // nonzero M_I-invariant subspace lies in {x_0 = 0}.
    assert!((0..T).all(|i| (0..T).all(|j| m[i][j] == m[j][i])));
    let mut krylov = Vec::with_capacity(T);
    let mut v = vec![Fp::ZERO; T];
    v[0] = Fp::ONE;
    for r in 1..=T {
        krylov.push(v.clone());
        assert_eq!(rank(krylov.clone()), r, "Krylov rank at r = {r}");
        v = apply(&m, &v);
    }
    // Equivalent test via the trailing minor: for symmetric M_I, e_0 is
    // cyclic iff chi(M_I) and chi(M_I[1.., 1..]) are coprime, since
    // ((x I - M_I)^-1)_00 = chi_minor / chi.
    assert_eq!(monic_gcd(chi, chi_minor), vec![Fp::ONE]);
}

/// Log2 factorials, covering every binomial the parameter search reaches.
fn log2_factorials() -> Vec<f64> {
    let mut table = vec![0.0; 4096];
    for n in 2..table.len() {
        table[n] = table[n - 1] + (n as f64).log2();
    }
    table
}

/// Unrounded lower bounds on `R_F` from `sat_inequiv_alpha` in the Poseidon2
/// parameter script: statistical, interpolation, Groebner 1, 2 and 3.
fn rf_bounds(m: u64, r_p: u64) -> [f64; 5] {
    let (m, t, alpha, r_p) = (m as f64, T as f64, ALPHA as f64, r_p as f64);
    let log2_p = (P as f64).log2();
    let n = log2_p.ceil();
    let log_alpha_2 = 2f64.ln() / alpha.ln();
    let log_alpha_t = t.ln() / alpha.ln();
    let stat_limit = (log2_p - (alpha - 1.0) / 2.0).floor() * (t + 1.0);
    let stat = if m <= stat_limit { 6.0 } else { 10.0 };
    let interp = 1.0 + (log_alpha_2 * m.min(n)).ceil() + log_alpha_t.ceil() - r_p;
    let gb1 = log_alpha_2 * m.min(log2_p) - r_p;
    let gb2 = t - 1.0 + log_alpha_2 * (m / (t + 1.0)).min(log2_p / 2.0) - r_p;
    let gb3 = (t - 2.0 + m / (2.0 * alpha.log2()) - r_p) / (t - 1.0);
    [stat, interp, gb1, gb2, gb3]
}

/// `2 log2 binomial(over, under)` for the ePrint 2023/537 bound; the script
/// requires `ceil` of this to be at least `M`.
fn gb4_log2(r_f: u64, r_p: u64, lf: &[f64]) -> f64 {
    let (t, r) = (T as u64, T as u64 / 3);
    assert!(
        r_f.is_multiple_of(2),
        "R_F / 2.0 is integral only for even R_F"
    );
    let over = (r_f - 1) * t + r_p + r + r * r_f / 2 + r_p + ALPHA;
    let under = r * r_f / 2 + r_p + ALPHA;
    let log2_binomial = lf[over as usize] - lf[under as usize] - lf[(over - under) as usize];
    2.0 * log2_binomial
}

fn satisfies(m: u64, r_f: u64, r_p: u64, lf: &[f64]) -> bool {
    let need = rf_bounds(m, r_p).map(f64::ceil);
    let r_f_max = need.into_iter().fold(f64::MIN, f64::max);
    r_f as f64 >= r_f_max && gb4_log2(r_f, r_p, lf).ceil() >= m as f64
}

/// The script's `find_FD_round_numbers` with `security_margin = True`: the
/// cheapest `t R_F + R_P` after adding two full rounds and 7.5% partial
/// rounds. Only the first admissible `R_F` for each `R_P` can win, because a
/// larger `R_F` at the same `R_P` always costs more.
fn select_rounds(m: u64, lf: &[f64]) -> (u64, u64) {
    let (mut best, mut min_cost) = ((0, 0), u64::MAX);
    for r_p in 1..500 {
        let admissible = |r_f: &u64| satisfies(m, *r_f, r_p, lf);
        let Some(r_f) = (4..100).step_by(2).find(admissible) else {
            continue;
        };
        let (r_f, r_p) = (r_f + 2, (r_p as f64 * 1.075).ceil() as u64);
        let cost = T as u64 * r_f + r_p;
        if cost < min_cost || (cost == min_cost && r_f < best.0) {
            (best, min_cost) = ((r_f, r_p), cost);
        }
    }
    best
}

#[test]
fn round_numbers_cover_m128_m160_m192() {
    assert_eq!((R_F, R_P), (8, 22));
    let lf = log2_factorials();

    // GB4 at the three schedules that decide the outcome. Each value lies
    // well away from an integer, so f64 rounding cannot change the ceiling.
    for (r_f, r_p, cost) in [(8, 22, 262), (6, 20, 215), (6, 21, 219)] {
        let x = gb4_log2(r_f, r_p, &lf);
        assert_eq!(x.ceil() as u64, cost, "GB4 at ({r_f}, {r_p})");
        let gap = x.ceil() - x;
        assert!(gap > 1e-6 && gap < 1.0 - 1e-6, "GB4 at ({r_f}, {r_p})");
    }

    // Required R_F (rounded up) at R_P = 22 for [statistical, interpolation,
    // Groebner 1, 2, 3]. R_F = 8 beats the binding statistical bound by 2.
    let expected: [(u64, [i64; 5]); 3] = [
        (128, [6, 4, 1, -7, 1]),
        (160, [6, 4, 1, -6, 2]),
        (192, [6, 4, 1, -5, 3]),
    ];
    for (m, bounds) in expected {
        let need = rf_bounds(m, R_P).map(|x| x.ceil() as i64);
        assert_eq!(need, bounds, "M = {m}");
        assert!(satisfies(m, R_F, R_P, &lf), "M = {m}");
    }

    // Without a margin, (8, 22) meets every inequality up to M = 262, where
    // GB4 (ceil = 262) binds.
    assert!((128..=262).all(|m| satisfies(m, R_F, R_P, &lf)));
    assert!(!satisfies(263, R_F, R_P, &lf));

    // With the script's margin, the raw optimum (6, 20) becomes (8, 22) for
    // every M up to 215, the GB4 value at (6, 20). From M = 216 the script
    // moves to (6, 21) and outputs (8, 23).
    for m in 128..=215 {
        assert_eq!(select_rounds(m, &lf), (R_F, R_P), "M = {m}");
    }
    assert_eq!(select_rounds(216, &lf), (8, 23));
}
