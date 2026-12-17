//! Reconstruct the rate blocks from registers. Only the committed LE32 words
//! enter the lookup, keeping every lookup denominator affine.
use crate::{
    columns::*,
    constraints::{constant, dispatch, layer, pack_bits},
};
use air::Field;
use lean_sphincs_core::{FRAME, K, N, V, keccak::RATE};

/// Pack up to 32 little-endian bits into four big-endian address bytes.
fn be32<F: Field>(bits: &[F]) -> [F; 4] {
    let mut bytes = [F::default(); 4];
    for (out, chunk) in bytes.iter_mut().rev().zip(bits.chunks(8)) {
        *out = pack_bits(chunk);
    }
    bytes
}

pub(crate) fn leaf<F: Field>(c: &[F], p: &[F]) -> [F; 20] {
    core::array::from_fn(|i| {
        if i < 5 {
            c[POSITION + i]
        } else {
            p[LAYER + 2] * c[POSITION + i]
        }
    })
}

fn address<F: Field>(c: &[F], p: &[F]) -> [F; 22] {
    let mut a = [F::default(); 22];
    a[0] = layer(p);
    // The top tree is zero. Both lower layers consume five bits.
    let tree = be32(&c[POSITION + 5..PATH]);
    let keypair = be32(&leaf(c, p));
    let one = constant::<F>(1);
    let parent = p[FORS_PARENT] + p[HT_PARENT];
    let index = be32(&c[PATH + 1..DIGITS]);
    let selected: [F; 10] = core::array::from_fn(|i| c[FORS_BITS + 9 - i]);
    let s = be32(&selected);
    for i in 0..4 {
        a[5 + i] = (one - p[LAYER + 2]) * tree[i];
        a[10 + i] = (one - p[HT_PARENT]) * keypair[i];
        a[18 + i] = parent * index[i] + p[FORS_LEAF] * s[i];
    }
    a[9] = p[WOTS_PK]
        + constant::<F>(2) * p[HT_PARENT]
        + constant::<F>(3) * (p[FORS_LEAF] + p[FORS_PARENT])
        + constant::<F>(4) * p[FORS_ROOTS]
        + constant::<F>(7) * p[ENCODING];
    a[17] = parent * p[STEP] + p[CANDIDATE] * p[INDEX];
    a[20] = a[20] + p[OFFSET_HI];
    a[21] = a[21] + p[OFFSET_LO] + p[CANDIDATE] * p[STEP];
    a
}

pub(crate) fn eval<F: Field>(
    c: &[F],
    p: &[F],
    private: &[F; N],
    public: &[F; 80],
    mut emit: impl FnMut(F),
) {
    let mut bytes = [F::default(); 7 * RATE];
    let msg = p[H_MSG];
    let call = dispatch(c, p);
    let tweak = call - msg;
    let parent = p[FORS_PARENT] + p[HT_PARENT];
    let chain = p[CANDIDATE] * c[FIRE];
    for i in 0..N {
        bytes[i] = msg * private[i] + tweak * c[KEY + i];
        bytes[60 + i] = msg * constant(FRAME[i] as usize);
    }
    for i in 0..40 {
        bytes[20 + i] = msg * public[i];
        bytes[80 + i] = msg * public[40 + i];
    }
    for (i, b) in address(c, p).into_iter().enumerate() {
        bytes[20 + i] = bytes[20 + i] + tweak * b;
    }
    for (i, &sibling) in private.iter().enumerate() {
        let x = c[X + i];
        let swap = c[PATH] * (sibling - x);
        bytes[42 + i] = bytes[42 + i]
            + p[FORS_LEAF] * sibling
            + parent * (x + swap)
            + (p[ENCODING] + chain) * x;
        bytes[62 + i] = bytes[62 + i] + parent * (sibling - swap);
        if i < 4 {
            bytes[62 + i] = bytes[62 + i] + p[ENCODING] * sibling;
        }
    }
    for i in 0..V * N {
        let use_node = if i < K * N {
            p[FORS_ROOTS] + p[WOTS_PK]
        } else {
            p[WOTS_PK]
        };
        bytes[42 + i] = bytes[42 + i] + use_node * c[NODES + i];
    }
    for (len, gate) in [
        (120, msg),
        (62, p[FORS_LEAF] + chain),
        (82, parent),
        (382, p[FORS_ROOTS]),
        (66, p[ENCODING]),
        (842, p[WOTS_PK]),
    ] {
        bytes[len] = bytes[len] + gate * p[SUFFIX];
        let end = (len / RATE + 1) * RATE - 1;
        bytes[end] = bytes[end] + gate * constant(128);
    }
    let radix = constant::<F>(256);
    for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let packed = word
            .iter()
            .rev()
            .fold(F::default(), |acc, &b| acc * radix + b);
        let gate = match i / RATE_WORDS {
            0 => call,
            1 | 2 => p[FORS_ROOTS] + p[WOTS_PK],
            _ => p[WOTS_PK],
        };
        emit(gate * c[BLOCKS + i] - packed);
    }
}
