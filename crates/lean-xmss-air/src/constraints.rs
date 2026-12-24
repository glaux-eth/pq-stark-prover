//! Every equation holds on all 256 rows, including the wrap from last to first.
//! Fixed selectors are zero on idle rows, where the permutation input must be zero.
use crate::*;
use lean_xmss_poseidon::{BASE, LEAF_DOMAIN, TARGET_SUM};

const PERMUTATION: usize = poseidon::COLS - 12;
const ROUTING: usize = 2 + 12 + 4 + 12;
const COUNTERS: usize = 2 + 2;
const ENCODING: usize = DIGITS + 4 + 1 + WORDS + (WORDS - 1) + 1 + HIGH_LEN + 1;
const TREE_AND_PUBLIC: usize = 3 + 4 + 2;
pub(crate) const TOTAL: usize = PERMUTATION + ROUTING + COUNTERS + ENCODING + TREE_AND_PUBLIC;

fn int<F: Field>(x: u64) -> F {
    F::lift(fp(x))
}

/// Little-endian digits in the given radix.
fn pack<F: Field>(digits: &[F], radix: u64) -> F {
    let radix = int::<F>(radix);
    digits
        .iter()
        .rev()
        .fold(F::default(), |v, &d| v * radix + d)
}

pub(crate) fn evaluate<F: Field>(frame: &Frame<'_, F>, emit: &mut impl FnMut(F)) {
    let public = core::array::from_fn(|i| F::lift(frame.public[i]));
    eval_symbolic(frame.current, frame.next, &public, emit);
}

/// Evaluate all 261 row equations over symbolic main/fixed, shifted-next, and public words.
pub fn eval_symbolic<F: Field>(
    current: &[F],
    next_row: &[F],
    public_words: &[F; PUBLIC_LEN],
    mut emit: impl FnMut(F),
) {
    let (c, f) = current.split_at(MAIN_COLS);
    let next = |col: usize| next_row[col - SHIFTED];
    let public = |i: usize| public_words[i];
    let one = int::<F>(1);

    let input: [F; 12] = c[..12].try_into().unwrap();
    poseidon::run(input, |i, v| {
        emit(c[i] - v);
        c[i]
    });
    let output = |i: usize| c[OUTPUT + i];
    let feed_forward = |i: usize| c[OUTPUT + i] + c[i];

    // A chain row either absorbs an endpoint or advances the current chain.
    let absorb = c[ABSORB];
    let bit = c[BIT];
    emit(absorb * (absorb - f[CHAINS]));
    emit(bit * (bit - f[TREE]));
    let step = f[CHAINS] - absorb;
    let sponge = absorb + f[FINISH];

    // Input lanes. Message rows take free randomness in lanes 0..3.
    let epoch_tweak = public(PUBLIC_EPOCH) * int(1 << 16);
    let leaf_tweak = int::<F>(tweak::LEAF) + epoch_tweak;
    let uses_node = f[CHAINS] + f[TREE];
    for i in 0..4 {
        let (node, state) = (c[NODE + i], c[SPONGE + i]);
        let scheduled = if i < 3 {
            f[MESSAGE] * c[i] + f[PREFIX] * public(PUBLIC_PARAMETER + i)
        } else {
            f[MESSAGE] * public(PUBLIC_MESSAGE) + f[PREFIX] * leaf_tweak
        };
        // On Merkle rows the bit swaps the node and its sibling.
        let mut want = scheduled + node * uses_node + state * sponge + bit * (state - node);
        if i == 0 {
            want = want + f[FINISH];
        }
        emit(c[i] - want);
    }
    for i in 0..4 {
        let (node, sibling) = (c[NODE + i], c[SPONGE + i]);
        let mut want = f[MESSAGE] * public(PUBLIC_MESSAGE + 1 + i)
            + c[SPONGE + 4 + i] * sponge
            + f[TREE] * sibling
            + bit * (node - sibling);
        if i == 2 {
            want = want + f[PREFIX] * int(LEAF_DOMAIN.into());
        }
        emit(c[4 + i] - want);
    }
    let compression = f[MESSAGE] + step + f[TREE];
    for i in 0..3 {
        let parameter = public(PUBLIC_PARAMETER + i);
        emit(c[8 + i] - compression * parameter - c[SPONGE + 8 + i] * sponge);
    }
    let step_tweak = int::<F>(tweak::CHAIN) + epoch_tweak + c[CHAIN] * int(1 << 8) + c[POSITION];
    let want = f[TWEAK]
        + f[MESSAGE] * epoch_tweak
        + step * step_tweak
        + f[TREE] * next(INDEX)
        + c[SPONGE + 11] * sponge;
    emit(c[11] - want);

    // A new chain value after an absorption is free signature data.
    for i in 0..4 {
        let hashed = (step + f[TREE]) * (next(NODE + i) - feed_forward(i));
        emit(hashed + f[FINISH] * (next(NODE + i) - output(i)));
    }
    for i in 0..12 {
        let (state, after) = (c[SPONGE + i], next(SPONGE + i));
        emit((f[PREFIX] + absorb) * (after - output(i)) + step * (after - state));
    }

    // Each chain starts at its digit, ends at position 7 and is absorbed once.
    let position = next(POSITION);
    emit(
        f[PREFIX] * (position - c[QUEUE])
            + absorb * (position - c[QUEUE + 1])
            + step * (position - c[POSITION] - one),
    );
    emit(absorb * (c[POSITION] - int(u64::from(BASE) - 1)));
    let chain = next(CHAIN);
    emit(f[PREFIX] * chain + f[CHAINS] * (chain - c[CHAIN] - absorb));
    emit(f[FINISH] * (c[CHAIN] - int(DIMENSION as u64)));

    // The digit queue advances once per chain, then over the spare digits.
    let shift = absorb + f[SPARE_SHIFT];
    let live = f[MESSAGE] + f[PREFIX] + f[CHAINS] + f[SPARE_SHIFT];
    for i in 0..DIGITS {
        let digit = c[QUEUE + i];
        let following = if i + 1 < DIGITS {
            c[QUEUE + i + 1]
        } else {
            F::default()
        };
        emit(live * (next(QUEUE + i) - digit) - shift * (following - digit));
    }
    let digit_bits = &c[DIGIT_BITS..DIGIT_BITS + 3];
    emit(c[QUEUE] - pack(digit_bits, 2));
    for &b in digit_bits {
        emit(b * (b - one));
    }
    let digits = &c[QUEUE..QUEUE + DIGITS];
    let sum = digits[..DIMENSION].iter().fold(F::default(), |a, &b| a + b);
    emit(f[MESSAGE] * (sum - int(TARGET_SUM.into())));

    // word = 30 digit bits + 2^30 (2 bits) + 2^32 (upper half). An upper half
    // below 2^32 - 1 makes this the canonical form and excludes P - 1.
    for (i, word) in digits.as_chunks::<WORD_DIGITS>().0.iter().enumerate() {
        let value = pack(word, BASE.into()) + c[HIGH + i] * int(1 << 30);
        emit(f[MESSAGE] * (feed_forward(i) - value));
    }
    for i in 0..WORDS - 1 {
        emit(f[HIGH_SHIFT] * (next(HIGH + i) - c[HIGH + i + 1]));
    }
    let high_bits = &c[HIGH_BITS..HIGH_BITS + HIGH_LEN];
    emit(c[HIGH] - pack(high_bits, 2));
    for &b in high_bits {
        emit(b * (b - one));
    }
    let slack = int::<F>((1 << 32) - 1) - pack(&high_bits[2..], 2);
    emit(slack * c[INVERSE] - one);

    // Climb by the binary digits of the public epoch.
    let parent = next(INDEX);
    emit(f[FINISH] * (parent - public(PUBLIC_EPOCH)));
    emit(f[TREE] * (c[INDEX] - parent - parent - bit));
    emit(f[ROOT] * parent);
    for i in 0..4 {
        emit(f[ROOT] * (feed_forward(i) - public(PUBLIC_ROOT + i)));
    }
    emit(f[PARAM_ID] - f[MESSAGE] * public(PUBLIC_PARAM_ID));
    emit(f[MESSAGE] * (public(PUBLIC_ACCEPT) - one));
}
