//! Fixed program generated independently of the signature and public inputs.
use crate::{ROWS, columns::*, fp};
use alloc::vec;
use lean_sphincs_core::{
    A, DomainPad, K, LAYERS, V, VERIFY_PERMUTATIONS, W,
    keccak::{RC, ROUNDS},
};
use pq_field::Fp;
use stark_core::Columns;

pub const SEMANTIC: usize = VERIFY_PERMUTATIONS * ROUNDS;
pub const ROOTS_SLOT: usize = 1 + K * (A + 1);
pub const LAYER_SLOTS: [usize; 3] = [191, 429, 667];
pub const LAYER_ROWS: [usize; 3] = [22269, 22916, 23563];
pub const END: usize = LAYER_ROWS[2] + 1 + V * W + 1 + LAYERS[2];

/// Relative position and length of the compression call covering this slot.
/// All other calls occupy just one slot.
pub fn block(slot: usize) -> (usize, usize) {
    if (ROOTS_SLOT..ROOTS_SLOT + 3).contains(&slot) {
        return (slot - ROOTS_SLOT, 3);
    }
    for start in LAYER_SLOTS {
        let pk = start + 226;
        if (pk..pk + 7).contains(&slot) {
            return (slot - pk, 7);
        }
    }
    (0, 1)
}

pub(crate) fn row(i: usize, pad: DomainPad) -> [Fp; PREP_COLS] {
    let mut p = [Fp::ZERO; PREP_COLS];
    if i < SEMANTIC {
        let (slot, r) = (i / ROUNDS, i % ROUNDS);
        let (b, len) = block(slot);
        p[ACTIVE] = Fp::ONE;
        p[IS_ROUND_0] = fp((r == 0) as usize);
        p[IS_ROUND_23] = fp((r == ROUNDS - 1) as usize);
        p[IS_CHAINED] = fp((r == 0 && b != 0) as usize);
        p[CALL_END] = fp((r == ROUNDS - 1 && b + 1 == len) as usize);
        p[SLOT] = fp(slot);
        for z in 0..64 {
            p[RC_BITS + z] = Fp::from(((RC[r] >> z) & 1) as u32);
        }
        return p;
    }
    if i >= END {
        return p;
    }
    p[SUFFIX] = fp(pad as usize);
    if i == SEMANTIC {
        p[H_MSG] = Fp::ONE;
    } else if i < LAYER_ROWS[0] {
        p[LAYER] = Fp::ONE;
        let t = i - SEMANTIC - 1;
        let (j, h) = (t / (A + 1), t % (A + 1));
        if j == K {
            p[FORS_ROOTS] = Fp::ONE;
        } else {
            p[if h == 0 { FORS_LEAF } else { FORS_PARENT }] = Fp::ONE;
            p[INDEX] = fp(j);
            p[STEP] = fp(h);
            p[FORS_LAST] = fp((h == A) as usize);
            let offset = j << (A - h);
            p[OFFSET_HI] = fp(offset >> 8);
            p[OFFSET_LO] = fp(offset & 255);
        }
    } else {
        let l = LAYER_ROWS.partition_point(|&start| start <= i) - 1;
        p[LAYER + l] = Fp::ONE;
        let t = i - LAYER_ROWS[l];
        if t == 0 {
            p[ENCODING] = Fp::ONE;
        } else if t <= V * W {
            let (j, s) = ((t - 1) / W, (t - 1) % W);
            p[INDEX] = fp(j);
            if s == W - 1 {
                p[TIP] = Fp::ONE;
            } else {
                p[CANDIDATE] = Fp::ONE;
                p[START] = fp((s == 0) as usize);
                p[STEP] = fp(s);
            }
        } else if t == V * W + 1 {
            p[WOTS_PK] = Fp::ONE;
        } else {
            let h = t - V * W - 1;
            p[HT_PARENT] = Fp::ONE;
            p[STEP] = fp(h);
            p[LAYER_LAST] = fp((h == LAYERS[l]) as usize);
        }
    }
    p
}

pub fn fixed_columns(pad: DomainPad) -> Columns<Fp> {
    let mut cols = vec![vec![Fp::ZERO; ROWS]; PREP_COLS];
    for i in 0..ROWS {
        for (col, v) in cols.iter_mut().zip(row(i, pad)) {
            col[i] = v;
        }
    }
    cols
}
