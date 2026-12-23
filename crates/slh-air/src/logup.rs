//! Shared lookup tuples for the AIR, multiplicity counter and second phase.
use crate::{SLH_L0_ROWS, columns::*, fp, schedule};
use air::Field;
use alloc::{vec, vec::Vec};
use pq_field::{Fp, Fp3};
use stark_core::{Columns, Error, Result};

fn constant<F: Field>(n: usize) -> F {
    F::lift(fp(n))
}
type Port = (usize, usize, usize); // dense column, spread column (or 0), tag
pub(crate) const INITIAL: [Port; 12] = [
    (B, B + 2, 16),
    (B + 1, B + 3, 16),
    (C, C + 2, 16),
    (C + 1, C + 3, 16),
    (D, 0, 48),
    (D + 1, 0, 48),
    (F_WORD, F_WORD + 2, 16),
    (F_WORD + 1, F_WORD + 3, 16),
    (G, G + 2, 16),
    (G + 1, G + 3, 16),
    (H, 0, 48),
    (H + 1, 0, 48),
];
pub(crate) const MUX: [Port; 23] = {
    let mut a = [(CARRY_W, 0, 35); 23];
    let mut i = 0;
    while i < 7 {
        a[i] = (U + i, SU + i, U_WIDTH[i]);
        a[7 + i] = (V + i, SV + i, V_WIDTH[i]);
        i += 1;
    }
    i = 0;
    while i < 8 {
        let j = S0 + 8 * (i / 4) + i % 4;
        a[14 + i] = (j, j + 4, 16);
        i += 1;
    }
    a
};
/// On rounds 0 and 1 the otherwise idle expansion columns carry copies.
/// This makes each lookup denominator affine even off the trace domain.
pub(crate) fn copies<F: Field>(c: &[F], p: &[F]) -> [F; 45] {
    let mut out = [F::default(); 45];
    for (i, &(dense, spread, _)) in MUX.iter().enumerate().take(16) {
        out[dense - U] = p[P_R1] * c[PREV_LO + i];
        if let Some(&(x, s, _)) = INITIAL.get(i) {
            out[dense - U] = out[dense - U] + p[P_R0] * c[x];
            if s != 0 {
                out[spread - U] = p[P_R0] * c[s]
            }
        }
    }
    out
}
pub(crate) fn queries<F: Field>(c: &[F], p: &[F], mut add: impl FnMut(F, F, F)) {
    let z = F::default();
    for (base, widths) in [(A_CHUNK, A_WIDTH), (E_CHUNK, E_WIDTH)] {
        for (i, w) in widths.into_iter().enumerate() {
            add(constant(w), c[base + i], c[base + 8 + i])
        }
    }
    for base in [SIG0, SIG1, MAJ, EF, NEG] {
        for i in 0..4 {
            add(constant(16), c[base + i], c[base + 4 + i])
        }
    }
    for i in [CARRY_A, CARRY_E] {
        add(constant(35), c[i], z)
    }
    for i in [W_LO, W_HI] {
        add(constant(48), c[i], z)
    }
    add(p[P_RC0_TAG], c[RC0], z);
    add(p[P_RC1_TAG], c[RC1], z);
    let idle = constant::<F>(49);
    for (i, &(x, s, w)) in MUX.iter().enumerate() {
        let mut tag = idle + p[P_R16_63] * (constant::<F>(w) - idle);
        if let Some(&(_, _, t)) = INITIAL.get(i) {
            tag = tag + p[P_R0] * (constant::<F>(t) - idle)
        }
        if i < 16 {
            tag = tag - p[P_R1]
        }
        add(tag, c[x], if s == 0 { z } else { c[s] })
    }
}

pub(crate) fn fractions<F: Field>(c: &[F], p: &[F], [gamma, beta]: [F; 2]) -> [(F, F); 11] {
    let one = constant::<F>(1);
    let b2 = beta * beta;
    let b3 = b2 * beta;
    let d = |tag: F, x: F, y: F| gamma + beta * tag + b2 * x + b3 * y;
    // (numerator, denominator) of the sum of fractions so far.
    let mut groups = [(F::default(), one); 11];
    let mut push = |i: usize, den: F, m: F| {
        let (a, b) = groups[i];
        groups[i] = (a * den + b * m, b * den);
    };
    let mut i = 0;
    queries(c, p, |t, x, y| {
        push(i / 7, d(t, x, y), F::default() - one);
        i += 1
    });
    push(9, d(p[P_TBL_TAG], p[P_TBL_VAL], p[P_TBL_SPREAD]), c[MULT]);
    for j in 0..2 {
        let bypass = p[P_WOTS_IN_HI + j];
        let delayed = p[P_WOTS_EMIT_PREV];
        let addr = p[P_MEM0_ADDR + 2 * j]
            + constant::<F>(8) * (bypass * c[CHAIN] + delayed * c[TIP_CHAIN]);
        let mult = p[P_MEM0_MULT + 2 * j] + bypass * c[ZERO_STEP] + delayed * c[EMIT_TIP];
        push(10, d(constant(64), addr, c[MEM0 + j]), mult);
    }
    let emit = p[P_WOTS_DIGIT_EMIT];
    let key = emit * p[P_CONST_B] + p[P_R0] * (constant::<F>(64) * p[P_WOTS_LAYER] + c[CHAIN]);
    let digit = emit * c[RC0] + p[P_R0] * c[STEP];
    push(
        10,
        d(constant(65), key, digit),
        emit - p[P_R0] * c[ACTIVE] * c[START],
    );
    groups
}
pub(crate) fn eval<F: Field>(
    c: &[F],
    p: &[F],
    next: F,
    challenges: [F; 2],
    mut emit: impl FnMut(F),
) {
    emit(p[P_TBL_PAD] * c[MULT]);
    let mut sum = F::default();
    for (i, (num, den)) in fractions(c, p, challenges).into_iter().enumerate() {
        emit(c[AUX + i] * den - num);
        sum = sum + c[AUX + i]
    }
    emit(p[P_FIRST_ROW] * c[ACC]);
    emit(next - c[ACC] - sum)
}

pub fn auxiliary(main: &Columns<Fp>, _public: &[Fp], challenges: [Fp3; 2]) -> Result<Columns<Fp3>> {
    auxiliary_ext(main, challenges)
}

pub fn auxiliary_ext<E: stark_core::ExtField>(
    main: &Columns<Fp>,
    challenges: [E; 2],
) -> Result<Columns<E>> {
    if main.len() != MAIN_COLS || main.iter().any(|c| c.len() != SLH_L0_ROWS) {
        return Err(Error::Shape);
    }
    let mut cols = vec![vec![E::ZERO; SLH_L0_ROWS]; 12];
    let mut products = Vec::with_capacity(SLH_L0_ROWS * 11);
    let mut prod = E::ONE;
    let mut c = [E::ZERO; MAIN_COLS];
    for i in 0..SLH_L0_ROWS {
        let p = schedule::row(i).map(E::lift);
        for (v, col) in c.iter_mut().zip(main) {
            *v = E::lift(col[i])
        }
        for (col, (num, den)) in cols.iter_mut().zip(fractions(&c, &p, challenges)) {
            col[i] = num * prod;
            products.push(den);
            prod = prod * den;
        }
    }
    // Montgomery's trick. In reverse order the running inverse cancels each prefix.
    let mut inv = prod.inv().ok_or(Error::Witness)?;
    for i in (0..SLH_L0_ROWS).rev() {
        for col in cols[..11].iter_mut().rev() {
            col[i] = col[i] * inv;
            inv = inv * products.pop().unwrap()
        }
    }
    let mut acc = E::ZERO;
    for i in 0..SLH_L0_ROWS {
        cols[11][i] = acc;
        for col in &cols[..11] {
            acc += col[i]
        }
    }
    Ok(cols)
}
