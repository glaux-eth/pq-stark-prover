//! The same affine tuple compression is used on the trace and at the OOD point.
use crate::{
    ROWS,
    columns::*,
    constraints::{constant, dispatch, layer, pack_bits},
    schedule,
};
use air::Field;
use alloc::{vec, vec::Vec};
use lean_sphincs_core::{DomainPad, K, N, V};
use pq_field::{Fp, Fp3};
use stark_core::{Columns, Error, Result};

const GROUPS: usize = AUX_COLS - 1;
const PORTS: usize = 12 + V;

fn fractions<F: Field>(c: &[F], p: &[F], [gamma, beta]: [F; 2]) -> [(F, F); GROUPS] {
    let zero = F::default();
    let mut groups = [(zero, constant(1)); GROUPS];
    let b2 = beta * beta;
    let b3 = b2 * beta;
    let mut port = 0;
    let mut push = |tag, key, values: &[F], m| {
        let v = values.iter().rev().fold(zero, |acc, &x| x + beta * acc);
        let den = gamma + beta * constant::<F>(tag) + b2 * key + b3 * v;
        let (num, prod) = &mut groups[port / 7];
        *num = *num * den + *prod * m;
        *prod = *prod * den;
        port += 1;
    };
    push(1, p[SLOT], &c[IO..IO + RATE_WORDS], p[IS_ROUND_0]);
    push(2, p[SLOT], &c[IO..IO + 8], p[CALL_END]);

    let call = dispatch(c, p);
    let roots = p[FORS_ROOTS];
    let pk = p[WOTS_PK];
    for (i, words) in c[BLOCKS..BLOCKS + 7 * RATE_WORDS]
        .as_chunks::<RATE_WORDS>()
        .0
        .iter()
        .enumerate()
    {
        let read = match i {
            0 => call,
            1 | 2 => roots + pk,
            _ => pk,
        };
        push(1, c[CURSOR] + constant(i), words, zero - read);
    }
    let digest: [F; 8] =
        core::array::from_fn(|i| pack_bits(&c[DIGEST + i * 32..DIGEST + (i + 1) * 32]));
    push(
        2,
        c[CURSOR] + constant::<F>(2) * roots + constant::<F>(6) * pk,
        &digest,
        zero - call,
    );

    let node: [F; N] =
        core::array::from_fn(|i| pack_bits(&c[DIGEST + i * 8..DIGEST + (i + 1) * 8]));
    push(3, p[INDEX], &node, p[FORS_LAST]);
    let offset = constant::<F>(V) * layer(p);
    push(
        3,
        constant::<F>(K) + offset + p[INDEX],
        &c[X..X + N],
        p[TIP],
    );
    let base = constant::<F>(K) * pk + offset;
    for (i, node) in c[NODES..BLOCKS].as_chunks::<N>().0.iter().enumerate() {
        let read = if i < K { roots + pk } else { pk };
        push(3, base + constant(i), node, zero - read);
    }
    debug_assert_eq!(port, PORTS);
    groups
}

pub(crate) fn eval<F: Field>(
    c: &[F],
    p: &[F],
    next: F,
    challenges: [F; 2],
    mut emit: impl FnMut(F),
) {
    let mut sum = F::default();
    for (i, (num, den)) in fractions(c, p, challenges).into_iter().enumerate() {
        emit(c[AUX + i] * den - num);
        sum = sum + c[AUX + i];
    }
    emit(p[H_MSG] * c[ACC]);
    emit(next - c[ACC] - sum);
}

pub(crate) fn auxiliary(
    main: &Columns<Fp>,
    pad: DomainPad,
    challenges: [Fp3; 2],
) -> Result<Columns<Fp3>> {
    if main.len() != MAIN_COLS || main.iter().any(|c| c.len() != ROWS) {
        return Err(Error::Shape);
    }
    let mut cols = vec![vec![Fp3::ZERO; ROWS]; AUX_COLS];
    let mut products = Vec::with_capacity(ROWS * GROUPS);
    let mut prod = Fp3::ONE;
    let mut c = vec![Fp3::ZERO; MAIN_COLS];
    for i in 0..ROWS {
        let p = schedule::row(i, pad).map(Fp3::from_base);
        for (v, col) in c.iter_mut().zip(main) {
            *v = Fp3::from_base(col[i]);
        }
        for (col, (num, den)) in cols.iter_mut().zip(fractions(&c, &p, challenges)) {
            col[i] = num * prod;
            products.push(den);
            prod *= den;
        }
    }
    // One inverse for every group on every row, including inactive ports.
    let mut inv = prod.inv().ok_or(Error::Witness)?;
    for i in (0..ROWS).rev() {
        for col in cols[..GROUPS].iter_mut().rev() {
            col[i] *= inv;
            inv *= products.pop().unwrap();
        }
    }
    let mut acc = Fp3::ZERO;
    for i in (schedule::SEMANTIC..ROWS).chain(0..schedule::SEMANTIC) {
        cols[GROUPS][i] = acc;
        for col in &cols[..GROUPS] {
            acc += col[i];
        }
    }
    Ok(cols)
}
