//! In-place negacyclic transform. Slot i evaluates at 49^(2*rev9(i)+1).
use crate::{N, Q, stark_cost::Counts};

const fn powers(root: u32) -> [u32; N] {
    let mut table = [0; N];
    let mut power = 1;
    let mut i = 0usize;
    while i < N {
        table[i.reverse_bits() >> (usize::BITS - N.ilog2())] = power;
        power = power * root % Q;
        i += 1;
    }
    table
}

const ROOT: u32 = 49;
const ROOT_INV: u32 = 1254;
const N_INV: u32 = 12265;
const _: () = assert!(ROOT * ROOT_INV % Q == 1 && N as u32 * N_INV % Q == 1);
const FORWARD: [u32; N] = powers(ROOT);
const INVERSE: [u32; N] = powers(ROOT_INV);

// Each product has two reduced operands. Add Q before subtracting.
pub(crate) fn forward(a: &mut [u32; N], counts: &mut Counts) {
    let mut groups = 1;
    while groups < N {
        let width = N / groups;
        for (chunk, &w) in a.chunks_exact_mut(width).zip(&FORWARD[groups..]) {
            let (lo, hi) = chunk.split_at_mut(width / 2);
            for (x, y) in lo.iter_mut().zip(hi) {
                let v = *y * w % Q;
                (*x, *y) = ((*x + v) % Q, (*x + Q - v) % Q);
                counts.forward_butterflies += 1;
            }
        }
        groups *= 2;
    }
}

fn inverse(a: &mut [u32; N], counts: &mut Counts) {
    let mut groups = N / 2;
    while groups > 0 {
        let width = N / groups;
        for (chunk, &w) in a.chunks_exact_mut(width).zip(&INVERSE[groups..]) {
            let (lo, hi) = chunk.split_at_mut(width / 2);
            for (x, y) in lo.iter_mut().zip(hi) {
                (*x, *y) = ((*x + *y) % Q, ((*x + Q - *y) % Q) * w % Q);
                counts.inverse_butterflies += 1;
            }
        }
        groups /= 2;
    }
    for value in a {
        *value = *value * N_INV % Q;
        counts.inverse_scales += 1;
    }
}

pub(crate) fn multiply(mut h: [u32; N], s2: &[i32; N], counts: &mut Counts) -> [u32; N] {
    let mut s = s2.map(|x| x.rem_euclid(Q as i32) as u32);
    forward(&mut h, counts);
    forward(&mut s, counts);
    for (x, y) in s.iter_mut().zip(h) {
        *x = *x * y % Q;
        counts.pointwise_products += 1;
    }
    inverse(&mut s, counts);
    s
}
